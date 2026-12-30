#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract for testing/ci/scan_unregistered_tests.py on a throwaway git repo with fake tests."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/ci"))
import scan_unregistered_tests as scan  # noqa: E402

PASSING = "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
FAILING = ("import unittest\nclass T(unittest.TestCase):\n    def test_bad(self):\n"
           "        self.assertEqual(1, 2, 'hidden red')\n")
SKIPPING = ("import unittest\nclass T(unittest.TestCase):\n    def test_s(self):\n"
            "        self.skipTest('no tool')\n")
SLOW = "import time, unittest\nclass T(unittest.TestCase):\n    def test_slow(self):\n        time.sleep(30)\n"
# Script-style tests: no TestCase, they only work as `python3 PATH` from a given folder.
SCRIPT_OK = ("import os, sys\nif __name__ == '__main__':\n"
             "    sys.exit(0 if os.path.isfile('marker.txt') else 3)\n")
SCRIPT_RED = "import sys\nif __name__ == '__main__':\n    print('script red')\n    sys.exit(4)\n"
ROOT_SCRIPT = ("import os, sys\nif __name__ == '__main__':\n"
               "    sys.exit(0 if os.path.isfile('compat/marker.txt') else 3)\n")
SUITE = '''[[test]]
name = "testing.registered"
cmd = "python3 -m unittest testing/tests/test_registered.py 2>&1"

[[test]]
name = "compat.dotted"
cmd = "python3 -m unittest compat.tests.test_dotted"

[[test]]
name = "kernel.discover"
cmd = "python3 -m unittest discover -s kernel/tests -p 'test_disc*.py' 2>&1"
'''
FILES = {
    "testing/tests/test_registered.py": FAILING,       # registered: never run by the scan
    "compat/tests/test_dotted.py": FAILING,            # registered as a dotted module
    "kernel/tests/test_discovered.py": FAILING,        # registered through discover -s/-p
    "kernel/tests/test_hidden_red.py": FAILING,
    "security/tests/test_unregistered_ok.py": PASSING,
    "security/tests/test_skips.py": SKIPPING,
    "shell/tests/test_slow.py": SLOW,
    "docs/security/test_doc_owner.py": PASSING,
    "art/test_unowned.py": FAILING,
    "security/tests/helper_test.py": FAILING,          # not test_*.py: ignored
    "Makefile": "check:\n\tpython3 -m unittest security/tests/test_skips.py\n",
    "security/sp/tests/test_script_style.py": SCRIPT_OK,
    "security/sp/tests/test_script_red.py": SCRIPT_RED,
    "security/sp/marker.txt": "x\n",
    "security/sp/tests/smoke.sh": ("cd \"$(dirname \"$0\")/..\"\n"
                                   "python3 tests/test_script_style.py && echo ok\n"
                                   "python3 \"tests/test_script_red.py\" || exit 1\n"),
    "compat/test_rootscript.py": ROOT_SCRIPT,
    "compat/marker.txt": "x\n",
    "testing/smoke/suite.toml": SUITE,
}


class UnregisteredTestScanContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.repo = Path(self._td.name) / "repo"
        for rel, body in FILES.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        (self.repo / "untracked").mkdir()
        (self.repo / "untracked/test_untracked.py").write_text(FAILING, encoding="utf-8")
        git = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@localhost"]
        subprocess.run(git[:3] + ["init", "-q"], check=True)
        subprocess.run(git + ["add", *FILES], check=True)
        subprocess.run(git + ["commit", "-qm", "fixture"], check=True)
        self.out = Path(self._td.name) / "out"

    def tearDown(self) -> None:
        self._td.cleanup()

    def run_scan(self, *extra: str) -> tuple[int, dict, str]:
        buf = io.StringIO()
        runner = json.dumps([sys.executable, "-m", "unittest"])
        with redirect_stdout(buf):
            rc = scan.main(["--repo", str(self.repo), "--out", str(self.out), "--timeout", "3",
                            "--runner", runner, "--script-runner", json.dumps([sys.executable]), *extra])
        return rc, json.loads((self.out / "summary.json").read_text(encoding="utf-8")), buf.getvalue()

    def by_path(self, summary: dict) -> dict:
        return {r["path"]: r for r in summary["results"]}

    def test_registration_detection(self) -> None:
        rc, s, _ = self.run_scan("--list-only")
        self.assertEqual(rc, 0)
        self.assertEqual((s["tracked_tests"], s["registered"], s["unregistered"]), (12, 3, 9))
        got = set(self.by_path(s))
        self.assertNotIn("testing/tests/test_registered.py", got)
        self.assertNotIn("compat/tests/test_dotted.py", got)
        self.assertNotIn("kernel/tests/test_discovered.py", got)
        self.assertNotIn("untracked/test_untracked.py", got, "untracked files must be ignored")
        self.assertNotIn("security/tests/helper_test.py", got)
        self.assertTrue(all(r["status"] == "not-run" for r in s["results"]))

    def test_runs_each_unregistered_file_once_and_classifies(self) -> None:
        rc, s, out = self.run_scan()
        self.assertEqual(rc, 1)
        r = self.by_path(s)
        self.assertEqual(r["kernel/tests/test_hidden_red.py"]["status"], "fail")
        self.assertIn("hidden red", r["kernel/tests/test_hidden_red.py"]["first_failure"] +
                      json.dumps(r["kernel/tests/test_hidden_red.py"]))
        self.assertEqual(r["security/tests/test_unregistered_ok.py"]["status"], "pass")
        self.assertEqual(r["security/tests/test_skips.py"]["status"], "pass-with-skips")
        self.assertEqual(r["shell/tests/test_slow.py"]["status"], "timeout")
        self.assertEqual(r["shell/tests/test_slow.py"]["exit"], 124)
        self.assertEqual((s["failed"], s["timed_out"], s["passed"]), (3, 1, 5))
        self.assertEqual(out.count("kernel/tests/test_hidden_red.py"), 1)

    def test_script_style_tests_run_the_way_they_are_referenced(self) -> None:
        _, s, _ = self.run_scan()
        r = self.by_path(s)
        ok = r["security/sp/tests/test_script_style.py"]
        self.assertEqual((ok["status"], ok["ran_as"]), ("pass", "script:security/sp"))
        self.assertNotIn(ok["unittest_status"], ("pass-with-skips", "timeout"))
        red = r["security/sp/tests/test_script_red.py"]
        self.assertEqual((red["status"], red["exit"], red["ran_as"]), ("fail", 4, "script:security/sp"))
        self.assertIn("script red", red["last_line"])
        root = r["compat/test_rootscript.py"]
        self.assertEqual((root["status"], root["ran_as"]), ("pass", "script-unreferenced:."))
        plain = r["kernel/tests/test_hidden_red.py"]
        self.assertEqual((plain["ran_as"], plain["unittest_status"]), ("unittest", "fail"),
                         "a real unittest failure with no script reference is not rerun")
        self.assertEqual(r["security/tests/test_unregistered_ok.py"]["ran_as"], "unittest")
        self.assertEqual(s["rerun_as_script"], 3)
        md = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertIn("run as python3 PATH, script:security/sp", md)

    def test_script_invocation_resolves_the_cwd(self) -> None:
        files = scan.tracked_files(self.repo)
        self.assertEqual(scan.script_invocations(self.repo, files, "security/sp/tests/test_script_style.py"),
                         [("security/sp", "tests/test_script_style.py")])
        self.assertEqual(scan.script_invocations(self.repo, files, "kernel/tests/test_hidden_red.py"), [])

    def test_owners_and_grouped_report(self) -> None:
        _, s, _ = self.run_scan()
        r = self.by_path(s)
        self.assertEqual(r["kernel/tests/test_hidden_red.py"]["owner"], "Kernel")
        self.assertEqual(r["docs/security/test_doc_owner.py"]["owner"], "Security")
        self.assertEqual(r["art/test_unowned.py"]["owner"], "Unowned (art)")
        self.assertEqual(s["by_owner"]["Kernel"], {"unregistered": 1, "failed": 1, "timed_out": 0})
        md = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertIn("## Kernel", md)
        self.assertIn("## Shell", md)
        self.assertNotIn("## Testing", md, "owners with no failures get no section")
        self.assertLess(md.index("## Kernel"), md.index("## Shell"))

    def test_referenced_elsewhere_flag(self) -> None:
        _, s, _ = self.run_scan("--list-only")
        r = self.by_path(s)
        self.assertEqual(r["security/tests/test_skips.py"]["referenced_elsewhere"], 1)
        self.assertEqual(r["kernel/tests/test_hidden_red.py"]["referenced_elsewhere"], 0)

    def test_summary_is_integers_and_strings_only_and_scan_changes_nothing(self) -> None:
        before = subprocess.run(["git", "-C", str(self.repo), "status", "--porcelain"], capture_output=True,
                                text=True, check=True).stdout
        _, s, _ = self.run_scan()

        def walk(o):
            if isinstance(o, dict):
                for v in o.values():
                    yield from walk(v)
            elif isinstance(o, list):
                for v in o:
                    yield from walk(v)
            else:
                yield o
        for v in walk(s):
            self.assertIsInstance(v, (int, str))
            self.assertNotIsInstance(v, (bool, float))
        after = subprocess.run(["git", "-C", str(self.repo), "status", "--porcelain"], capture_output=True,
                               text=True, check=True).stdout
        self.assertEqual(before, after, "the scan must not register, fix or delete anything")

    def test_default_runner_is_niced_unittest_and_offline(self) -> None:
        src = (ROOT / "testing/ci/scan_unregistered_tests.py").read_text(encoding="utf-8")
        self.assertIn('["nice", "-n", "19", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest"]', src)
        for banned in ("import socket", "import urllib", "import requests", "qemu-system"):
            self.assertNotIn(banned, src)
        self.assertNotIn('"add"', src)

    def test_bad_repo_is_a_usage_error(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = scan.main(["--repo", str(Path(self._td.name)), "--list-only"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
