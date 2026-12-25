#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 kernel/systemd-image core shell scripts:

- kernel/systemd-image/ab-rollback-test.sh
- kernel/systemd-image/build-image.sh
- kernel/systemd-image/desktop/install-desktop.sh
- kernel/systemd-image/hwcheck-test.sh
- kernel/systemd-image/late-efi-test.sh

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
    IMG_DIR / "ab-rollback-test.sh",
    IMG_DIR / "build-image.sh",
    IMG_DIR / "desktop" / "install-desktop.sh",
    IMG_DIR / "hwcheck-test.sh",
    IMG_DIR / "late-efi-test.sh",
)


class TestSystemdImageCoreScriptsStrictParity(unittest.TestCase):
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

    def test_ab_rollback_and_build_image_refuse_unsafe_env_and_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "img.fifo"
            os.mkfifo(fifo)
            bad_paths = ("", "   ", f"{td}/bad\nimg", str(fifo), "/dev/null", f"{td}/../escape")

            for script in (IMG_DIR / "ab-rollback-test.sh", IMG_DIR / "build-image.sh"):
                with self.subTest(script=script.name, case="unexpected_arg"):
                    res = subprocess.run(
                        ["bash", str(script), "--unexpected"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

            for bad in bad_paths:
                env = dict(os.environ)
                env["ABTEST_IMG"] = bad
                with self.subTest(script="ab-rollback-test.sh", env_val=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "ab-rollback-test.sh")],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

                env_b = dict(os.environ)
                env_b["KERNEL"] = bad
                with self.subTest(script="build-image.sh", env_val=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "build-image.sh")],
                        env=env_b,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

    def test_install_desktop_hwcheck_and_late_efi_refuse_unsafe_cli_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "target.fifo"
            os.mkfifo(fifo)
            real = root / "real"
            real.write_text("x", encoding="utf-8")
            link = root / "link"
            link.symlink_to(real)
            bad_paths = ("", "   ", f"{td}/bad\npath", str(fifo), str(link), "/proc/self", f"{td}/../escape")

            for bad in bad_paths:
                with self.subTest(script="install-desktop.sh", arg=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "desktop" / "install-desktop.sh"), bad],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

                with self.subTest(script="hwcheck-test.sh", arg=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "hwcheck-test.sh"), "--check-logs", bad],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

                with self.subTest(script="late-efi-test.sh", arg=bad):
                    res = subprocess.run(
                        ["bash", str(IMG_DIR / "late-efi-test.sh"), bad],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)


if __name__ == "__main__":
    unittest.main()
