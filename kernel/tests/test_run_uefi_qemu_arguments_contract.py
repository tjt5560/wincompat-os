# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for the arguments passed to QEMU by the UEFI runner."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"


class RunUEFIQemuArgumentsContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-qemu-args-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.base = self.root / "systemd-image"
        self.base.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        code = self.root / "code.fd"
        variables = self.root / "vars.fd"
        code.write_bytes(b"code")
        variables.write_bytes(b"vars")
        self.image = self.root / "base.img"
        self.image.write_bytes(b"base image")
        self.capture = self.root / "args.json"
        self.log = self.root / "serial.log"

        qemu = self.stub("qemu-system-x86_64", """
import json, os, sys
with open(os.environ["CAPTURE"], "w", encoding="utf-8") as f:
    json.dump(sys.argv[1:], f)
""")
        self.stub("qemu-img", """
import sys
with open(sys.argv[-1], "wb") as f:
    f.write(b"overlay")
""")
        mkfs = self.stub("mkfs.ext4", "")
        self.stub("timeout", """
import os, sys
os.execvp(sys.argv[2], sys.argv[2:])
""")
        for name in ("host-watch.py", "stall-watch.py"):
            (self.base / name).write_text("", encoding="utf-8")

        text = RUNNER.read_text(encoding="utf-8")
        replacements = {
            "/usr/share/OVMF/OVMF_CODE_4M.fd": str(code),
            "/usr/share/OVMF/OVMF_VARS_4M.fd": str(variables),
            "/sbin/mkfs.ext4": str(mkfs),
        }
        for old, new in replacements.items():
            self.assertIn(old, text)
            text = text.replace(old, new)
        self.runner = self.base / "run-uefi-qemu.sh"
        self.runner.write_text(text, encoding="utf-8")
        self.assertTrue(qemu.is_file())

    def stub(self, name, body):
        path = self.bin / name
        path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def run_runner(self, extra_units=False, **env):
        args = ["bash", str(self.runner)]
        if extra_units:
            directory = self.root / "extra"
            directory.mkdir(exist_ok=True)
            args += ["--extra-units", str(directory)]
        args.append(str(self.image))
        environment = {
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "QEMU_LOG": str(self.log),
            "QEMU_SMP": "2",
            "CAPTURE": str(self.capture),
        }
        environment.update(env)
        cwd = self.root / "cwd"
        cwd.mkdir(exist_ok=True)
        proc = subprocess.run(args, env=environment, cwd=cwd, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.image.read_bytes(), b"base image")
        self.assertEqual(list(cwd.iterdir()), [])
        self.assertEqual(list((self.base / "work").glob("run-*")), [])
        result = json.loads(self.capture.read_text(encoding="utf-8"))
        self.assertNotIn("", result)
        self.assertEqual(result[result.index("-smp") + 1], "2")
        return result

    def assert_pair(self, args, option, value):
        self.assertTrue(
            any(args[i] == option and args[i + 1] == value for i in range(len(args) - 1)),
            (option, value, args),
        )

    def test_default_run_passes_separate_monitor_arguments(self):
        args = self.run_runner()
        self.assert_pair(args, "-monitor", "none")
        self.assert_pair(args, "-serial", f"file:{self.log}")
        self.assertEqual(args[-1], "-no-reboot")
        self.assertFalse(any("wcosextra" in a for a in args))

    def test_extra_units_disk_is_attached_as_separate_arguments(self):
        args = self.run_runner(extra_units=True)
        drives = [
            args[i + 1] for i, a in enumerate(args[:-1])
            if a == "-drive" and "id=wcosextra" in args[i + 1]
        ]
        self.assertEqual(len(drives), 1)
        self.assertTrue(drives[0].endswith(",if=none,id=wcosextra,format=raw,readonly=on"))
        self.assert_pair(args, "-device", "virtio-blk-pci,drive=wcosextra,serial=wcosextra")
        self.assert_pair(args, "-monitor", "none")

    def test_additional_arguments_monitor_and_reboot_options(self):
        args = self.run_runner(
            QEMU_EXTRA="-device virtio-rng-pci\t-name\nsynthetic *",
            QEMU_STALL_SECS="30",
            QEMU_REBOOT="1",
        )
        self.assertEqual(args[-5:], ["-device", "virtio-rng-pci", "-name", "synthetic", "*"])
        monitors = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-monitor"]
        self.assertEqual(len(monitors), 1)
        self.assertTrue(monitors[0].startswith("unix:"))
        self.assertTrue(monitors[0].endswith("/mon.sock,server,nowait"))
        self.assertNotIn("-no-reboot", args)


if __name__ == "__main__":
    unittest.main()
