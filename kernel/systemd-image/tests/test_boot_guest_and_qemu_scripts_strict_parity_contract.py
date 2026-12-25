#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 kernel/boot guest & QEMU scripts:

- kernel/boot/run-qemu.sh
- kernel/boot/wine-boot-test.sh
- kernel/boot/guest/wcos-diag.sh
- kernel/boot/guest/wcos-guest-init
- kernel/boot/guest/wcos-wine-tests.sh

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
BASH_SCRIPTS = (
    BOOT_DIR / "run-qemu.sh",
    BOOT_DIR / "wine-boot-test.sh",
)
SH_SCRIPTS = (
    BOOT_DIR / "guest" / "wcos-diag.sh",
    BOOT_DIR / "guest" / "wcos-guest-init",
    BOOT_DIR / "guest" / "wcos-wine-tests.sh",
)


class TestBootGuestAndQemuScriptsStrictParity(unittest.TestCase):
    def test_syntax_and_strict_parity_guards(self) -> None:
        for path in BASH_SCRIPTS:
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

        for path in SH_SCRIPTS:
            with self.subTest(script=path.name):
                res = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                src = path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("umask 077", src)
                self.assertIn("[[:cntrl:]]", src)
                self.assertIn("refusing special file", src)

    def test_qemu_scripts_refuse_empty_control_char_symlink_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "kernel.fifo"
            os.mkfifo(fifo)
            real = root / "bzImage"
            real.write_bytes(b"img")
            link = root / "bzImage.link"
            link.symlink_to(real)
            bad_paths = ("", "   ", f"{td}/bad\nimg", str(fifo), str(link), "/dev/null", f"{td}/../escape")

            for script in BASH_SCRIPTS:
                for arg in bad_paths:
                    with self.subTest(script=script.name, arg=arg):
                        res = subprocess.run(
                            ["bash", str(script), arg],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(res.returncode, 2, res.stderr)

            # Empty WINE_IMG env fails closed with exit 2
            env = dict(os.environ)
            env["WINE_IMG"] = ""
            res = subprocess.run(
                ["bash", str(BOOT_DIR / "wine-boot-test.sh"), str(real)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, res.stderr)

    def test_guest_scripts_refuse_unexpected_args_and_unsafe_env_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "home.fifo"
            os.mkfifo(fifo)

            for script in SH_SCRIPTS:
                with self.subTest(script=script.name, case="unexpected_arg"):
                    res = subprocess.run(
                        ["sh", str(script), "--unexpected"],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

            for bad in ("", "   ", f"{td}/bad\nhome", str(fifo), "/proc/self", f"{td}/../escape"):
                env_init = dict(os.environ)
                env_init["WCOS_APP_HOME"] = bad
                with self.subTest(script="wcos-guest-init", env_home=bad):
                    res = subprocess.run(
                        ["sh", str(BOOT_DIR / "guest" / "wcos-guest-init")],
                        env=env_init,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)

                env_wine = dict(os.environ)
                env_wine["HOME"] = bad
                env_wine["WINEPREFIX"] = f"{td}/prefix"
                with self.subTest(script="wcos-wine-tests.sh", env_home=bad):
                    res = subprocess.run(
                        ["sh", str(BOOT_DIR / "guest" / "wcos-wine-tests.sh")],
                        env=env_wine,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)


if __name__ == "__main__":
    unittest.main()
