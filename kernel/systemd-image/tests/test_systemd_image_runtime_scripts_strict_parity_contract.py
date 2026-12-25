#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 6 kernel/systemd-image runtime shell scripts:

- kernel/systemd-image/power-loss-test.sh
- kernel/systemd-image/pstore-test.sh
- kernel/systemd-image/run-uefi-qemu.sh
- kernel/systemd-image/service-supervision-test.sh
- kernel/systemd-image/systemd-boot-test.sh
- kernel/systemd-image/virtio-gpu-test.sh

Zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
SCRIPTS = (
    IMG_DIR / "power-loss-test.sh",
    IMG_DIR / "pstore-test.sh",
    IMG_DIR / "run-uefi-qemu.sh",
    IMG_DIR / "service-supervision-test.sh",
    IMG_DIR / "systemd-boot-test.sh",
    IMG_DIR / "virtio-gpu-test.sh",
)


class TestSystemdImageRuntimeScriptsStrictParity(unittest.TestCase):
    def test_bash_syntax_and_strict_parity_guards(self) -> None:
        for path in SCRIPTS:
            with self.subTest(script=path.name):
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                src = path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("set -euo pipefail", src)
                self.assertIn("IFS=$'\\n\\t'", src)
                self.assertIn("umask 077", src)
                self.assertIn("[[:cntrl:]]", src)
                self.assertIn("refusing special file", src)

    def test_pstore_systemd_boot_and_run_uefi_refuse_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "log.fifo"
            os.mkfifo(fifo)
            bad_paths = ("", "   ", f"{td}/bad\nlog", str(fifo), "/dev/null", f"{td}/../escape")

            for bad in bad_paths:
                for name in ("pstore-test.sh", "systemd-boot-test.sh"):
                    env = dict(os.environ)
                    env["QEMU_LOG"] = bad
                    with self.subTest(script=name, env_log=bad):
                        res = subprocess.run(
                            ["bash", str(IMG_DIR / name)],
                            env=env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(res.returncode, 2, res.stderr)

                with self.subTest(script="run-uefi-qemu.sh", arg=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "run-uefi-qemu.sh"), bad],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

    def test_power_loss_supervision_and_virtio_gpu_refuse_unsafe_check_logs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "serial.fifo"
            os.mkfifo(fifo)
            real = root / "serial.log"
            real.write_text("ok\n", encoding="utf-8")
            link = root / "serial.link"
            link.symlink_to(real)
            bad_paths = ("", "   ", f"{td}/bad\nlog", str(fifo), str(link), "/proc/self", f"{td}/../escape")

            for bad in bad_paths:
                with self.subTest(script="power-loss-test.sh", arg=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "power-loss-test.sh"), "--check-logs", bad, str(real)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

                for name in ("service-supervision-test.sh", "virtio-gpu-test.sh"):
                    with self.subTest(script=name, arg=bad):
                        res = subprocess.run(
                            ["bash", str(IMG_DIR / name), "--check-logs", bad],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(res.returncode, 2, res.stderr)


if __name__ == "__main__":
    unittest.main()
