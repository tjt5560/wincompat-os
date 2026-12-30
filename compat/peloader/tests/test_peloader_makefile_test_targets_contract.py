#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: every prerequisite of compat/peloader `make test` has a build rule.

Catches a test binary listed under `test:` (or run in its recipe) whose plain or `_asan`
rule is missing, which stops `make test` (and CI's build-test step) before anything runs.
Static parse plus `make -n test` when make is installed; nothing is compiled here.
"""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

PE = Path(__file__).resolve().parents[1]
MAKEFILE = PE / "Makefile"


def makefile_text() -> str:
    return MAKEFILE.read_text(encoding="utf-8").replace("\\\n", " ")


class PeloaderMakefileTestTargets(unittest.TestCase):
    def test_every_test_prerequisite_has_a_rule(self) -> None:
        text = makefile_text()
        m = re.search(r"^test:([^\n]*)$", text, re.M)
        self.assertIsNotNone(m, "no test: target")
        prereqs = [p for p in m.group(1).split() if p.startswith("$(B)/")]
        self.assertGreater(len(prereqs), 50)
        rules = set(re.findall(r"^(\$\(B\)/[A-Za-z0-9_.\-]+):", text, re.M))
        missing = sorted(p for p in prereqs if p not in rules)
        self.assertEqual(missing, [])

    def test_plain_and_asan_rules_come_in_pairs(self) -> None:
        text = makefile_text()
        prereqs = set(re.search(r"^test:([^\n]*)$", text, re.M).group(1).split())
        for p in sorted(prereqs):
            if p.startswith("$(B)/test_") and p.endswith("_asan"):
                with self.subTest(target=p):
                    self.assertIn(p[: -len("_asan")], prereqs)

    def test_threads_rule_builds_the_threads_test(self) -> None:
        text = makefile_text()
        m = re.search(r"^\$\(B\)/test_win32_kernel32_threads:[^\n]*\n\t([^\n]*)$", text, re.M)
        self.assertIsNotNone(m)
        self.assertIn("tests/test_win32_kernel32_threads.c", m.group(1))
        self.assertNotIn("$(SAN)", m.group(1))

    def test_make_dry_run_resolves(self) -> None:
        make = shutil.which("make")
        if make is None:
            self.skipTest("make is not installed")
        p = subprocess.run([make, "-n", "-C", str(PE), "test"], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        self.assertNotIn("No rule to make target", p.stderr)


if __name__ == "__main__":
    unittest.main()
