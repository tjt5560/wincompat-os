#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 core kernel/boot shell scripts:

- kernel/boot/boot-test.sh
- kernel/boot/build-initramfs.sh
- kernel/boot/build-kernel.sh
- kernel/boot/build-rootfs.sh
- kernel/boot/verify-config.sh

Zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
SCRIPTS = (
    "boot-test.sh",
    "build-initramfs.sh",
    "build-kernel.sh",
    "build-rootfs.sh",
    "verify-config.sh",
)


class TestBootCoreScriptsStrictParity(unittest.TestCase):
    def test_bash_syntax_and_strict_parity_guards(self) -> None:
        for name in SCRIPTS:
            path = BOOT_DIR / name
            with self.subTest(script=name):
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                src = path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("set -euo pipefail", src)
                self.assertIn("IFS=$'\\n\\t'", src)
                self.assertIn("umask 077", src)
                self.assertIn("[[:cntrl:]]", src)
                self.assertIn("refusing special file", src)

    def test_boot_test_refuses_empty_control_char_and_fifo(self) -> None:
        script = str(BOOT_DIR / "boot-test.sh")
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "k.fifo"
            os.mkfifo(fifo)
            for arg in ("", "   ", f"{td}/bad\nkernel", str(fifo), "/dev/null", f"{td}/../escape"):
                with self.subTest(arg=arg):
                    res = subprocess.run(["bash", script, arg], capture_output=True, text=True, check=False)
                    self.assertEqual(res.returncode, 2, res.stderr)

    def test_build_initramfs_and_build_rootfs_refuse_unexpected_args(self) -> None:
        for name in ("build-initramfs.sh", "build-rootfs.sh"):
            with self.subTest(script=name):
                res = subprocess.run(
                    ["bash", str(BOOT_DIR / name), "--unexpected"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, res.stderr)

    def test_build_kernel_refuses_empty_control_char_and_fifo_paths(self) -> None:
        script = str(BOOT_DIR / "build-kernel.sh")
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "frag.fifo"
            os.mkfifo(fifo)
            cases = (
                ["--config-fragment", "", "--dry-run"],
                ["--config-fragment", f"{td}/bad\tfrag.config", "--dry-run"],
                ["--config-fragment", str(fifo), "--dry-run"],
                ["--modules-out", "", "--dry-run"],
                ["--modules-out", f"{td}/bad\nmods", "--dry-run"],
                ["--modules-out", "/proc/self", "--dry-run"],
            )
            for argv in cases:
                with self.subTest(argv=argv):
                    res = subprocess.run(["bash", script, *argv], capture_output=True, text=True, check=False)
                    self.assertEqual(res.returncode, 2, res.stderr)

    def test_verify_config_refuses_empty_control_char_symlink_and_fifo(self) -> None:
        script = str(BOOT_DIR / "verify-config.sh")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "cfg.fifo"
            os.mkfifo(fifo)
            real = root / "real.config"
            real.write_text("CONFIG_X=y\n", encoding="utf-8")
            link = root / "link.config"
            link.symlink_to(real)
            for arg in ("", "  ", f"{td}/bad\r.config", str(fifo), str(link), "/sys/kernel/notes", f"{td}/../cfg"):
                with self.subTest(arg=arg):
                    res = subprocess.run(["bash", script, arg], capture_output=True, text=True, check=False)
                    self.assertEqual(res.returncode, 2, res.stderr)


if __name__ == "__main__":
    unittest.main()
