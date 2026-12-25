#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 kernel/boot install & fetch scripts:

- kernel/boot/build-wine-prefix-template.sh
- kernel/boot/ensure-pkgs.sh
- kernel/boot/fetch-distro-kernel.sh
- kernel/boot/install-guest.sh
- kernel/boot/install-security.sh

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
    "build-wine-prefix-template.sh",
    "ensure-pkgs.sh",
    "fetch-distro-kernel.sh",
    "install-guest.sh",
    "install-security.sh",
)


class TestBootInstallAndFetchScriptsStrictParity(unittest.TestCase):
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

    def test_rootfs_scripts_refuse_empty_control_char_symlink_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "rootfs.fifo"
            os.mkfifo(fifo)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            bad_paths = ("", "   ", f"{td}/bad\nrootfs", str(fifo), str(link_dir), "/dev/null", f"{td}/../escape")

            for name in ("build-wine-prefix-template.sh", "install-guest.sh", "install-security.sh"):
                for arg in bad_paths:
                    with self.subTest(script=name, arg=arg):
                        res = subprocess.run(
                            ["bash", str(BOOT_DIR / name), arg],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(res.returncode, 2, res.stderr)

            for arg in bad_paths:
                with self.subTest(script="ensure-pkgs.sh", arg=arg):
                    res = subprocess.run(
                        ["bash", str(BOOT_DIR / "ensure-pkgs.sh"), arg, "busybox"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

    def test_fetch_distro_kernel_refuses_unexpected_args(self) -> None:
        res = subprocess.run(
            ["bash", str(BOOT_DIR / "fetch-distro-kernel.sh"), "--unexpected"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2, res.stderr)


if __name__ == "__main__":
    unittest.main()
