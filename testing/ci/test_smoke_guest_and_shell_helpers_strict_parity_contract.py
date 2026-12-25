#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/smoke/network/guest_network.py
- testing/smoke/desktop/guest_shell_live.py
- testing/smoke/shell_scroll.py
- testing/smoke/shell_session.py
- testing/smoke/shell_themes.py
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGETS = [
    REPO_ROOT / "testing" / "smoke" / "network" / "guest_network.py",
    REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_shell_live.py",
    REPO_ROOT / "testing" / "smoke" / "shell_scroll.py",
    REPO_ROOT / "testing" / "smoke" / "shell_session.py",
    REPO_ROOT / "testing" / "smoke" / "shell_themes.py",
]


def _load(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SmokeGuestAndShellHelpersStrictParityTest(unittest.TestCase):
    def test_all_five_modules_declare_strict_guards(self) -> None:
        for p in TARGETS:
            src = p.read_text(encoding="utf-8")
            self.assertIn("os.umask(0o077)", src, str(p))
            self.assertIn("S_ISFIFO", src, str(p))
            self.assertIn("O_NOFOLLOW", src, str(p))
            self.assertIn("O_NONBLOCK", src, str(p))
            self.assertIn("O_CLOEXEC", src, str(p))
            self.assertIn("O_NOCTTY", src, str(p))

    def test_guest_and_session_helpers_refuse_whitespace_control_and_fifo(self) -> None:
        gn = _load(REPO_ROOT / "testing" / "smoke" / "network" / "guest_network.py", "_gn_strict")
        gsl = _load(REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_shell_live.py", "_gsl_strict")
        ss = _load(REPO_ROOT / "testing" / "smoke" / "shell_session.py", "_ss_strict")
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            for bad in ("", "   ", "/tmp/a\x07b", "../escape", str(fifo)):
                with self.assertRaises(ValueError):
                    gn._read_regular_text(bad)
                with self.assertRaises(ValueError):
                    gsl._read_regular_bytes(bad)
                with self.assertRaises(ValueError):
                    ss._assert_safe_path(bad)
            with self.assertRaises(ValueError):
                gsl.configure("   ")

    def test_clis_refuse_bad_args_and_paths_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            for script in (
                REPO_ROOT / "testing" / "smoke" / "network" / "guest_network.py",
                REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_shell_live.py",
            ):
                res = subprocess.run(
                    [sys.executable, str(script), "--unexpected-flag"],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"{script.name}: rc={res.returncode} stderr={res.stderr}")
            for script in (
                REPO_ROOT / "testing" / "smoke" / "shell_scroll.py",
                REPO_ROOT / "testing" / "smoke" / "shell_themes.py",
            ):
                for bad in ("", "   ", "/tmp/a\x07b", str(fifo), "/proc/self"):
                    res = subprocess.run(
                        [sys.executable, str(script), "--verdict-only", bad],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"{script.name} {bad!r}: rc={res.returncode} stderr={res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
