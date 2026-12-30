#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract for testing/ci/check_prerun_gate_strict.py: a skip or a degraded scanner must fail CI."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/ci"))
import check_prerun_gate_strict as strict  # noqa: E402

CLEAN = ("test_a (m.T.test_a) ... ok\ntest_b (m.T.test_b) ... ok\n\n"
         "----------------------------------------------------------------------\nRan 2 tests in 0.1s\n\nOK\n")
SKIPPED = ("test_a (m.T.test_a) ... ok\n"
           "test_pinned_7za_is_allowed (m.T.test_pinned_7za_is_allowed) ... skipped 'pinned 7za.exe is not staged on this host'\n"
           "\n----------------------------------------------------------------------\nRan 2 tests in 0.1s\n\nOK (skipped=1)\n")
GOOD_DOC = {"decision": "allow", "reason": "clean", "engines": ["sha256", "yara"], "summary": {"yara_available": True}}


class PrerunGateStrictContract(unittest.TestCase):
    def test_clean_output_passes(self) -> None:
        self.assertEqual(strict.check_unittest_output("x", 0, CLEAN), [])

    def test_fake_skipped_result_is_rejected(self) -> None:
        problems = strict.check_unittest_output("x", 0, SKIPPED)
        self.assertTrue(any("skipped in CI" in p for p in problems), problems)

    def test_skip_count_only_is_rejected(self) -> None:
        self.assertNotEqual(strict.check_unittest_output("x", 0, CLEAN.replace("\nOK\n", "\nOK (skipped=3)\n")), [])

    def test_nonzero_exit_or_missing_ok_is_rejected(self) -> None:
        self.assertNotEqual(strict.check_unittest_output("x", 1, CLEAN), [])
        self.assertNotEqual(strict.check_unittest_output("x", 0, "Ran 0 tests\n"), [])

    def test_cli_rejects_fake_skipped_output(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "out.txt")
            p.write_text(SKIPPED, encoding="utf-8")
            res = subprocess.run([sys.executable, str(ROOT / "testing/ci/check_prerun_gate_strict.py"),
                                  "--check-output", str(p)], capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("prerun-gate-strict: FAIL", res.stdout)
            p.write_text(CLEAN, encoding="utf-8")
            res = subprocess.run([sys.executable, str(ROOT / "testing/ci/check_prerun_gate_strict.py"),
                                  "--check-output", str(p)], capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(res.returncode, 0, res.stdout)

    def test_gate_doc_rules(self) -> None:
        self.assertEqual(strict.check_gate_doc(GOOD_DOC), [])
        degraded = dict(GOOD_DOC, decision="block", reason="scanner_degraded", engines=["sha256"])
        self.assertTrue(any("scanner_degraded" in p for p in strict.check_gate_doc(degraded)))
        self.assertNotEqual(strict.check_gate_doc(dict(GOOD_DOC, engines=["sha256"])), [])
        self.assertNotEqual(strict.check_gate_doc(dict(GOOD_DOC, summary={"yara_available": False})), [])
        self.assertNotEqual(strict.check_gate_doc(None), [])

    def test_checks_exactly_the_three_gate_contracts(self) -> None:
        names = [n for n, _ in strict.CONTRACTS]
        self.assertEqual(names, ["security.pe-prerun-gate-contract", "security.pe-prerun-gate-overlay-contract",
                                 "security.pe-prerun-gate-imports-contract"])
        suite = (ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        for name, path in strict.CONTRACTS:
            self.assertIn(f'name = "{name}"', suite)
            self.assertTrue((ROOT / path).is_file(), path)

    def test_ci_stages_7za_and_runs_the_check(self) -> None:
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("testing/ci/check_prerun_gate_strict.py", ci)
        self.assertIn(strict.SEVENZA_SHA256, ci)
        self.assertLess(ci.index("/opt/wcos-ci/apps/7za.exe"), ci.index("testing/ci/check_prerun_gate_strict.py"))
        docker = (ROOT / "testing/ci/container/Dockerfile").read_text(encoding="utf-8")
        for needle in ("python3-yara", " 7zip ", "396c180f12d2247c24b0b1fcd482c6fc2a2700f61211ffede1061dd971f5e104",
                       strict.SEVENZA_SHA256, "/opt/wcos-ci/apps/7za.exe"):
            self.assertIn(needle, docker)
        corpus = (ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8")
        self.assertIn(f'member_sha256 = "{strict.SEVENZA_SHA256}"', corpus)


if __name__ == "__main__":
    unittest.main()
