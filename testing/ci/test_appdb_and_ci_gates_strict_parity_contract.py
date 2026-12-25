#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/appdb/gen_list.py
- testing/ci/check_change_ships_test.py
- testing/ci/hypothesis_check.py
- testing/ci/pc_queue.py
- testing/ci/rust_check.py
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PATH_TARGETS = [
    REPO_ROOT / "testing" / "appdb" / "gen_list.py",
    REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py",
    REPO_ROOT / "testing" / "ci" / "pc_queue.py",
    REPO_ROOT / "testing" / "ci" / "rust_check.py",
]
ALL_TARGETS = [
    *PATH_TARGETS,
    REPO_ROOT / "testing" / "ci" / "hypothesis_check.py",
]


class AppdbAndCiGatesStrictParityTest(unittest.TestCase):
    def test_all_five_modules_declare_strict_guards(self) -> None:
        for p in ALL_TARGETS:
            src = p.read_text(encoding="utf-8")
            self.assertIn("os.umask(0o077)", src, str(p))
            self.assertIn(".strip()", src, str(p))
        for p in PATH_TARGETS:
            src = p.read_text(encoding="utf-8")
            self.assertIn("S_ISFIFO", src, str(p))
            self.assertIn("os.lstat", src, str(p))

    def test_all_five_clis_refuse_whitespace_control_and_fifo_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            path_cases = [
                (REPO_ROOT / "testing" / "appdb" / "gen_list.py", lambda bad: ["--corpus", bad]),
                (REPO_ROOT / "testing" / "ci" / "pc_queue.py", lambda bad: ["status", "--queue", bad]),
                (REPO_ROOT / "testing" / "ci" / "rust_check.py", lambda bad: ["--list", "--root", bad]),
            ]
            for script, mk_args in path_cases:
                for bad in ("", "   ", "/tmp/a\x07b", str(fifo), "/proc/self"):
                    res = subprocess.run(
                        [sys.executable, str(script), *mk_args(bad)],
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
            for bad_ref in ("", "   ", "-evil", "a..b", "bad\x07ref"):
                res = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"), "--head", bad_ref],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"check_change_ships_test {bad_ref!r}: rc={res.returncode}")
            for bad_ex in ("", "   ", "0", "-5", "10001", "10\x07"):
                res = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "testing" / "ci" / "hypothesis_check.py"), "--max-examples", bad_ex],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"hypothesis_check {bad_ex!r}: rc={res.returncode}")


if __name__ == "__main__":
    unittest.main()
