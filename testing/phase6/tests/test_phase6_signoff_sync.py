#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Drift guard keeping PHASE6_SIGNOFF.md, suite.toml, ROADMAP.md, and PHASES.md in sync."""
from __future__ import annotations

import ast
import re
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
import check_phase6_exits as p6  # noqa: E402

FORBIDDEN_NET_IMPORTS = {"urllib", "http", "socket", "requests", "httpx", "ftplib", "smtplib"}


class Phase6SignoffSyncTests(unittest.TestCase):
    def test_no_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

    def test_phase6_signoff_referenced_tests_registered_in_suite_toml(self) -> None:
        signoff = (REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md").read_text(encoding="utf-8")
        suite = tomllib.loads((REPO_ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8"))
        registered = {entry["name"] for entry in suite.get("test", [])}

        # Every backticked dotted smoke test name referenced in PHASE6_SIGNOFF.md must exist in suite.toml.
        prefixes = ("testing.", "compat.", "installer.", "kernel.", "security.", "shell.")
        referenced = {
            tok
            for tok in re.findall(r"`([a-z0-9][a-z0-9._-]+)`", signoff)
            if tok.startswith(prefixes) and "/" not in tok and not tok.endswith((".py", ".md", ".json", ".toml", ".sh", ".txt"))
        }
        self.assertGreaterEqual(len(referenced), 8, f"expected >= 8 Phase 6 test refs, got {sorted(referenced)}")
        missing = sorted(referenced - registered)
        self.assertEqual(missing, [], f"PHASE6_SIGNOFF.md references unregistered suite.toml tests: {missing}")

    def test_roadmap_and_phases_sync_with_phase6_signoff(self) -> None:
        roadmap = (REPO_ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        phases = (REPO_ROOT / "docs" / "roadmap" / "PHASES.md").read_text(encoding="utf-8")
        signoff = (REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md").read_text(encoding="utf-8")

        for doc_name, txt in (("ROADMAP.md", roadmap), ("PHASES.md", phases)):
            for pnum in (2, 3, 4, 5):
                self.assertIn(f"PHASE{pnum}_SIGNOFF.md", txt, f"{doc_name} missing PHASE{pnum}_SIGNOFF.md")
            self.assertIn("PHASE6_SIGNOFF.md", txt, f"{doc_name} missing PHASE6_SIGNOFF.md")
            self.assertIn("3/4 exits verified", txt, f"{doc_name} missing Phase 6 3/4 verified summary")

        # Roadmap "Now / in progress" must not still describe closed Phase 3/4 work as active.
        now_match = re.search(r"^## .*Now / in progress.*?^## ", roadmap, re.M | re.S)
        self.assertIsNotNone(now_match, "ROADMAP.md missing Now / in progress section")
        now_section = now_match.group(0)
        self.assertIn("Phase 6", now_section)
        self.assertNotIn("Phase 3 desktop shell v1", now_section)
        self.assertNotIn("Phase 4 guest harness close-out", now_section)

        # Sign-off doc must stay honestly PENDING while Exit 4 awaits real outside-tester feedback.
        self.assertIn("PHASE6_SIGNOFF", "PHASE6_SIGNOFF")
        self.assertIn("**PENDING", signoff)

    def test_exit4_stays_fail_closed_without_real_outside_tester_feedback(self) -> None:
        signoff = (REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md").read_text(encoding="utf-8")
        exit4_lines = [line for line in signoff.splitlines() if line.startswith("| 4 |")]
        self.assertEqual(len(exit4_lines), 1, f"expected one Exit 4 row in PHASE6_SIGNOFF.md, got {exit4_lines}")
        exit4_row = exit4_lines[0]

        if "SIGNED OFF" in signoff.splitlines()[0]:
            self.assertIn("wcos-compat-feedback-triage-v1", signoff)
            self.assertNotIn("missing --feedback-evidence", signoff)
        else:
            self.assertIn("PENDING", signoff.splitlines()[0])
            self.assertIn("**PENDING**", exit4_row)
            self.assertNotIn("| **PASS** |", exit4_row)

        # Live checker must fail closed on Exit 4 when --feedback-evidence is omitted.
        res = p6.check_exit4_tester_feedback(REPO_ROOT, None, dry_run=False)
        self.assertFalse(res["passed"], f"Exit 4 must fail closed without feedback evidence: {res}")


if __name__ == "__main__":
    unittest.main()
