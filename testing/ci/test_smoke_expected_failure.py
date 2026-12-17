#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for the optional suite key expected_failure (smoke.py XFAIL / XPASS).

Runs smoke.py against throw-away suites in a temp results dir: no QEMU, nothing under
testing/results/ of the real repo is touched.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
SMOKE = HERE.parent / "smoke" / "smoke.py"
sys.path.insert(0, str(SMOKE.parent))
import smoke  # noqa: E402


def entry(name, cmd, extra=""):
    return f'[[test]]\nname = "{name}"\ncmd = "{cmd}"\ntags = ["fast"]\n{extra}\n'


class ExpectedFailureField(unittest.TestCase):
    def test_omitted_false_empty_are_normal(self):
        for t in ({"name": "x"}, {"name": "x", "expected_failure": False}, {"name": "x", "expected_failure": ""}):
            self.assertIsNone(smoke.expected_failure(t))

    def test_true_and_string(self):
        self.assertEqual(smoke.expected_failure({"name": "x", "expected_failure": True}), "expected failure")
        self.assertEqual(smoke.expected_failure({"name": "x", "expected_failure": " quirk A "}), "quirk A")

    def test_invalid_values_rejected(self):
        for v in (1, 0, "   ", ["a"], 2.5):
            with self.subTest(v=v), self.assertRaises(ValueError):
                smoke.expected_failure({"name": "x", "expected_failure": v})


class ExpectedFailureEndToEnd(unittest.TestCase):
    def run_suite(self, body, *args):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(d)]))
        (d / "suite.toml").write_text(body)
        p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(d / "suite.toml"),
                            "--results-dir", str(d / "results"), *args], capture_output=True, text=True)
        runs = sorted((d / "results").glob("*-box-*")) if (d / "results").is_dir() else []
        summary = json.loads((runs[-1] / "summary.json").read_text()) if runs else None
        junit = ET.parse(runs[-1] / "junit.xml").getroot() if runs else None
        return p, summary, junit

    @staticmethod
    def by_name(summary):
        return {r["name"]: r for r in summary["results"]}

    def test_failing_expected_failure_is_xfail_and_exit_0(self):
        p, s, j = self.run_suite(entry("q.fail", "echo boom; exit 1", 'expected_failure = "known quirk"\n'))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        r = self.by_name(s)["q.fail"]
        self.assertEqual(r["status"], "xfail")
        self.assertEqual(r["underlying_status"], "fail")
        self.assertEqual(r["expected_failure"], "known quirk")
        self.assertIn("exit 1 != 0", r["reason"])
        self.assertEqual(s["counts"]["xfail"], 1)
        self.assertEqual(s["counts"]["fail"], 0)
        self.assertRegex(p.stdout, r"(?m)^XFAIL q\.fail ")
        self.assertIn("smoke: 0 passed, 0 failed, 0 skipped, 1 xfail", p.stdout)
        tc = j.find("testcase")
        sk = tc.find("skipped")
        self.assertEqual(sk.get("type"), "xfail")
        self.assertIn("known quirk", sk.get("message"))
        self.assertEqual(j.get("failures"), "0")
        self.assertEqual(j.get("skipped"), "1")

    def test_timeout_expected_failure_is_xfail(self):
        p, s, j = self.run_suite(entry("q.slow", "sleep 5", "timeout = 1\nexpected_failure = true\n"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        r = self.by_name(s)["q.slow"]
        self.assertEqual(r["status"], "xfail")
        self.assertEqual(r["underlying_status"], "timeout")
        self.assertIn("timeout after 1s", r["reason"])
        self.assertEqual(s["counts"]["timeout"], 0)

    def test_passing_expected_failure_is_xpass_exit_0_with_warning(self):
        p, s, j = self.run_suite(entry("q.fixed", "true", 'expected_failure = "was broken"\n'))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        r = self.by_name(s)["q.fixed"]
        self.assertEqual(r["status"], "xpass")
        self.assertIn("unexpected pass", r["reason"])
        self.assertEqual(s["counts"]["xpass"], 1)
        self.assertRegex(p.stdout, r"(?m)^XPASS q\.fixed ")
        self.assertIn("smoke: 0 passed, 0 failed, 0 skipped, 1 xpass", p.stdout)
        self.assertIn("WARNING: XPASS", p.stdout)
        tc = j.find("testcase")
        self.assertIsNone(tc.find("failure"))
        self.assertIn("XPASS", tc.find("system-out").text)

    def test_strict_xpass_fails(self):
        p, s, j = self.run_suite(entry("q.fixed", "true", "expected_failure = true\n"), "--strict-xpass")
        self.assertEqual(p.returncode, 1)
        self.assertIn("ERROR: XPASS", p.stdout)
        self.assertEqual(j.find("testcase").find("failure").get("type"), "xpass")
        self.assertEqual(j.get("failures"), "1")

    def test_strict_xpass_without_xpass_is_exit_0(self):
        p, s, j = self.run_suite(entry("ok", "true"), "--strict-xpass")
        self.assertEqual(p.returncode, 0)

    def test_skipped_expected_failure_stays_skip(self):
        body = (entry("q.skip77", "echo 'SKIP: not today'; exit 77", "expected_failure = true\n")
                + entry("q.missing", "true", 'requires = ["wcos-no-such-tool-xyz"]\nexpected_failure = "q"\n'))
        p, s, j = self.run_suite(body)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        res = self.by_name(s)
        self.assertEqual(res["q.skip77"]["status"], "skip")
        self.assertEqual(res["q.missing"]["status"], "skip")
        self.assertEqual(s["counts"]["skip"], 2)
        self.assertEqual(s["counts"]["xfail"], 0)
        self.assertEqual(s["counts"]["xpass"], 0)

    def test_real_failure_still_fails_alongside_xfail(self):
        body = entry("q.fail", "exit 1", "expected_failure = true\n") + entry("real.fail", "exit 1")
        p, s, j = self.run_suite(body)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(s["counts"]["fail"], 1)
        self.assertEqual(s["counts"]["xfail"], 1)

    def test_boolean_true_reason_and_normal_entries_have_no_field(self):
        p, s, j = self.run_suite(entry("q", "exit 1", "expected_failure = true\n") + entry("n", "true"))
        res = self.by_name(s)
        self.assertEqual(res["q"]["expected_failure"], "expected failure")
        self.assertNotIn("expected_failure", res["n"])

    def test_invalid_field_is_suite_error(self):
        p, s, j = self.run_suite(entry("bad", "true", "expected_failure = 3\n"), "--list")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("expected_failure must be", p.stderr + p.stdout)

    def test_list_notes_expected_failure(self):
        p, s, j = self.run_suite(entry("q", "true", 'expected_failure = "quirk Z"\n'), "--list")
        self.assertEqual(p.returncode, 0)
        self.assertIn("expected failure: quirk Z", p.stdout)

    def test_backwards_compatible_summary_line_and_counts(self):
        p, s, j = self.run_suite(entry("a", "true") + entry("b", "echo 'SKIP: x'; exit 77"))
        self.assertEqual(p.returncode, 0)
        self.assertRegex(p.stdout, r"smoke: 1 passed, 0 failed, 1 skipped  -> ")
        self.assertNotIn("xfail", p.stdout)
        self.assertNotIn("xpass", p.stdout)
        self.assertEqual(s["counts"], {"pass": 1, "fail": 0, "skip": 1, "timeout": 0, "xfail": 0, "xpass": 0})
        self.assertIsNone(j.find("testcase").find("skipped"))


if __name__ == "__main__":
    unittest.main()
