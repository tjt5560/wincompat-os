#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-hardening contract tests for testing/hooks/commit_guard.py,
testing/phase5/check_phase5_exits.py, testing/phase6/check_phase6_exits.py, and
testing/phase7/check_phase7_exits.py. Zero network, zero QEMU."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
COMMIT_GUARD = REPO / "testing/hooks/commit_guard.py"
PHASE5 = REPO / "testing/phase5/check_phase5_exits.py"
PHASE6 = REPO / "testing/phase6/check_phase6_exits.py"
PHASE7 = REPO / "testing/phase7/check_phase7_exits.py"

sys.path.insert(0, str(REPO / "testing/hooks"))
import commit_guard  # noqa: E402


class CommitGuardStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_virtual_fs_rejected_by_assert_safe_path(self):
        for bad in ("", "/tmp/bad\nmsg", "/tmp/bad\x7fmsg", "/dev/null", "/proc/self/cmdline"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    commit_guard._assert_safe_path(bad)
        # Advisory CLI must never crash or block commits even on empty/control-char paths
        r = subprocess.run([sys.executable, str(COMMIT_GUARD), ""],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0)
        self.assertIn("commit-guard: skipped", r.stderr)


class Phase5ExitsStrictBoundaryTest(unittest.TestCase):
    def test_empty_and_control_char_cli_paths_exit_2(self):
        for argv in (
            ["--evidence-dir", ""],
            ["--live-evidence", ""],
            ["--iso", ""],
            ["--evidence-dir", "/tmp/bad\ndir"],
            ["--live-evidence", "/tmp/bad\x7f.json"],
            ["--iso", "/dev/null"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(PHASE5), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class Phase6ExitsStrictBoundaryTest(unittest.TestCase):
    def test_empty_and_control_char_cli_paths_exit_2(self):
        for argv in (
            ["--repo-root", ""],
            ["--repo-root", "/tmp/bad\nrepo"],
            ["--demo-evidence", ""],
            ["--demo-evidence", "/tmp/bad\x7f.json"],
            ["--feedback-evidence", ""],
            ["--feedback-evidence", "/proc/self"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(PHASE6), "--dry-run", *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class Phase7ExitsStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_fifo_write_evidence_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "ev.fifo"
            os.mkfifo(fifo, 0o600)
            for argv in (
                ["--plan", ""],
                ["--plan", f"{td}/bad\nplan.md"],
                ["--write-evidence", ""],
                ["--write-evidence", f"{td}/bad\x7f.json"],
                ["--write-evidence", str(fifo)],
                ["--write-evidence", "/dev/null"],
            ):
                with self.subTest(argv=argv):
                    r = subprocess.run([sys.executable, str(PHASE7), "--dry-run", *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)


class StaticHardeningInvariantsTest(unittest.TestCase):
    def test_o_noctty_control_char_and_allow_nan_guards_and_zero_network(self):
        for path in (COMMIT_GUARD, PHASE5, PHASE6, PHASE7):
            src = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("_has_control_chars", src)
                for net in ("import urllib", "import requests", "import http.client"):
                    self.assertNotIn(net, src)
        for path in (PHASE5, PHASE6, PHASE7):
            self.assertIn("allow_nan=False", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
