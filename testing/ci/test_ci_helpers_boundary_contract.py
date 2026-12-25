#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-hardening contract tests for testing/ci/check_change_ships_test.py,
testing/ci/hypothesis_check.py, testing/ci/pc_queue.py, and testing/ci/rust_check.py.
Zero network, zero QEMU."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CHANGE_GATE = REPO / "testing/ci/check_change_ships_test.py"
HYPOTHESIS_CHECK = REPO / "testing/ci/hypothesis_check.py"
PC_QUEUE = REPO / "testing/ci/pc_queue.py"
RUST_CHECK = REPO / "testing/ci/rust_check.py"

sys.path.insert(0, str(REPO / "testing/ci"))
import check_change_ships_test  # noqa: E402
import hypothesis_check  # noqa: E402
import pc_queue  # noqa: E402
import rust_check  # noqa: E402


class CheckChangeShipsTestStrictBoundary(unittest.TestCase):
    def test_control_char_root_and_unsafe_git_refs_exit_2(self):
        for bad_root in ("", "/tmp/bad\nrepo", "/tmp/bad\x7frepo", "/dev/null", "/proc/self"):
            with self.subTest(bad_root=bad_root):
                self.assertEqual(check_change_ships_test.main(["--head", "HEAD"], root=bad_root), 2)
        for argv in (
            ["--head", ""],
            ["--head", "--exec=evil"],
            ["--head", "HEAD\nfoo"],
            ["--base", ""],
            ["--base", "--upload-pack=evil"],
            ["--base", "HEAD\x7f"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(CHANGE_GATE), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class HypothesisCheckStrictBoundary(unittest.TestCase):
    def test_bool_and_out_of_range_max_examples_rejected(self):
        for bad in (True, False, 0, -5, 10_001):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    hypothesis_check._validate_max_examples(bad)
        for arg in ("0", "-1", "10001", "notanint"):
            with self.subTest(arg=arg):
                r = subprocess.run([sys.executable, str(HYPOTHESIS_CHECK), "--max-examples", arg],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class PcQueueStrictBoundary(unittest.TestCase):
    def test_empty_control_char_paths_and_fifo_target_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "queue.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                pc_queue._write_atomic_text(fifo, "data", "queue")
            for argv in (
                ["status", "--queue", ""],
                ["status", "--queue", f"{root}/bad\nQUEUE.md"],
                ["status", "--queue", f"{root}/bad\x7fQUEUE.md"],
                ["status", "--queue", str(fifo)],
                ["check", "--queue", ""],
                ["prepare", "--team", "Testing", "--job", "x", "--rev", "HEAD\x7f"],
                ["prepare", "--team", "Testing", "--job", "x", "--out-dir", ""],
                ["record", "--manifest", "", "--status", "pass"],
            ):
                with self.subTest(argv=argv):
                    r = subprocess.run([sys.executable, str(PC_QUEUE), *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)


class RustCheckStrictBoundary(unittest.TestCase):
    def test_empty_control_char_and_missing_root_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "does-not-exist")
            for bad in ("", f"{td}/bad\nroot", f"{td}/bad\x7froot", "/dev/null", "/proc/self", missing):
                with self.subTest(bad=bad):
                    r = subprocess.run([sys.executable, str(RUST_CHECK), "--list", "--root", bad],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)
        with self.assertRaises(ValueError):
            rust_check._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            rust_check._strict_json_loads('{"a": NaN}')


class StaticHardeningInvariants(unittest.TestCase):
    def test_control_char_and_o_noctty_guards_and_zero_network(self):
        for p in (CHANGE_GATE, HYPOTHESIS_CHECK, PC_QUEUE, RUST_CHECK):
            src = p.read_text(encoding="utf-8")
            with self.subTest(path=str(p)):
                self.assertIn("_has_control_chars", src)
                for net in ("import urllib", "import requests", "import http.client"):
                    self.assertNotIn(net, src)
        for p in (PC_QUEUE, RUST_CHECK):
            src = p.read_text(encoding="utf-8")
            with self.subTest(o_noctty=str(p)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)


if __name__ == "__main__":
    unittest.main()
