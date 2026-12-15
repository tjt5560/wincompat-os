#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for the optional suite key forbid_stdout (smoke.py).

Runs smoke.py against throw-away suites in a temp results dir: no QEMU, nothing under
testing/results/ of the real repo is touched.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SMOKE = HERE.parent / "smoke" / "smoke.py"
sys.path.insert(0, str(SMOKE.parent))
import smoke  # noqa: E402


class ForbidEvaluate(unittest.TestCase):
    def test_absent_passes(self):
        t = {"name": "x", "expect_stdout": ["registered"], "forbid_stdout": ["calling loader directly"]}
        self.assertEqual(smoke.evaluate(t, "binfmt_misc handler registered", 0), ("pass", ""))

    def test_present_fails(self):
        t = {"name": "x", "forbid_stdout": ["calling loader directly"]}
        status, reason = smoke.evaluate(t, "WCOS-INIT: binfmt_misc unavailable, calling loader directly", 0)
        self.assertEqual(status, "fail")
        self.assertEqual(reason, "forbidden output 'calling loader directly'")

    def test_missing_key_changes_nothing(self):
        self.assertEqual(smoke.evaluate({"name": "x"}, "calling loader directly", 0), ("pass", ""))


class ForbidEndToEnd(unittest.TestCase):
    def run_suite(self, body):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "suite.toml").write_text(body)
            p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(d / "suite.toml"),
                                "--results-dir", str(d / "results")], capture_output=True, text=True, timeout=60)
            runs = [r for r in (d / "results").iterdir() if r.is_dir()]
            summary = json.loads((runs[0] / "summary.json").read_text())
            return p, summary

    def test_forbidden_output_fails_the_entry(self):
        p, s = self.run_suite('[[test]]\nname = "bad"\ncmd = "echo registered; echo calling loader directly"\n'
                              'expect_stdout = ["registered"]\nforbid_stdout = ["calling loader directly"]\ntags = ["fast"]\n')
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(s["results"][0]["status"], "fail")
        self.assertIn("forbidden output 'calling loader directly'", s["results"][0]["reason"])

    def test_clean_output_passes(self):
        p, s = self.run_suite('[[test]]\nname = "good"\ncmd = "echo registered"\n'
                              'expect_stdout = ["registered"]\nforbid_stdout = ["calling loader directly"]\ntags = ["fast"]\n')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(s["counts"]["pass"], 1)


if __name__ == "__main__":
    unittest.main()
