#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/docs/check_docs_consistency.py
- testing/hooks/commit_guard.py
- testing/phase5/check_phase5_exits.py
- testing/phase6/check_phase6_exits.py
- testing/phase7/check_phase7_exits.py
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
    REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py",
    REPO_ROOT / "testing" / "hooks" / "commit_guard.py",
    REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py",
    REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py",
    REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py",
]


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class DocsHooksAndPhaseExitsStrictParityTest(unittest.TestCase):
    def test_all_five_scripts_declare_strict_guards_and_no_raw_read_text(self) -> None:
        for p in TARGETS:
            src = p.read_text(encoding="utf-8")
            self.assertIn("os.umask(0o077)", src, str(p))
            self.assertIn("S_ISFIFO", src, str(p))
            self.assertIn("O_NOFOLLOW", src, str(p))
            self.assertIn("O_NONBLOCK", src, str(p))
            self.assertIn("O_CLOEXEC", src, str(p))
            self.assertIn("O_NOCTTY", src, str(p))
            self.assertNotIn(".read_text(", src, str(p))

    def test_cli_scripts_refuse_whitespace_control_and_fifo_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            cases = [
                (REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py", "--repo"),
                (REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py", "--evidence"),
                (REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py", "--repo-root"),
                (REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py", "--plan"),
                (REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py", "--write-evidence"),
            ]
            for script, flag in cases:
                for bad in ("   ", "/tmp/a\x07b", str(fifo), "/proc/self"):
                    res = subprocess.run(
                        [sys.executable, str(script), flag, bad],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"{script.name} {flag} {bad!r}: rc={res.returncode} stderr={res.stderr}",
                    )

    def test_commit_guard_helper_refuses_whitespace_control_and_fifo(self) -> None:
        mod = _load_module("wcos_commit_guard_strict_test", REPO_ROOT / "testing" / "hooks" / "commit_guard.py")
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "msg.fifo"
            os.mkfifo(fifo, 0o600)
            for bad in ("", "   ", "/tmp/a\x07b", "../escape", str(fifo), "/proc/self"):
                with self.assertRaises(ValueError, msg=f"commit_guard accepted {bad!r}"):
                    mod._assert_safe_path(bad)


if __name__ == "__main__":
    unittest.main()
