# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Cross-file Phase 6 release-readiness consistency matrix.

Verifies alignment across:
- docs/ROADMAP.md
- docs/roadmap/PHASE6_SIGNOFF.md
- testing/smoke/suite.toml
- docs/roadmap/FUTURE_STRUCTURE.md measurable signals
- live Exit 4 fail-closed gate in testing/phase6/check_phase6_exits.py
"""

from __future__ import annotations

import ast
import re
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ROADMAP_MD = REPO_ROOT / "docs" / "ROADMAP.md"
PHASE6_SIGNOFF_MD = REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"
FUTURE_STRUCTURE_MD = REPO_ROOT / "docs" / "roadmap" / "FUTURE_STRUCTURE.md"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
import check_phase6_exits as p6  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")
SUITE_NAME_RE = re.compile(r"`((?:testing|kernel|compat|security|shell|installer)\.[a-z0-9._-]+)`")

# Measurable signals from docs/roadmap/FUTURE_STRUCTURE.md mapped to registered fast suites.
MEASURABLE_SIGNAL_SUITES: dict[str, tuple[str, ...]] = {
    "settings_navigation_and_search": (
        "shell.native.start-search-progressive-disclosure-unit",
        "shell.native.neutral-search-local-history-privacy-unit",
    ),
    "installer_click_budget_and_errors": (
        "testing.phase6.installer-progressive-disclosure-errors-unit",
    ),
    "safe_mode_and_ab_rollback": (
        "kernel.corrupted-slot-auto-rollback-health-unit",
        "kernel.safe-mode-fault-injection-recovery-unit",
    ),
    "offline_and_zero_unprompted_telemetry": (
        "testing.phase6.offline-telemetry-invariants-unit",
        "security.privacy-defaults-firewall-quiet-unit",
    ),
    "outside_tester_feedback_and_redaction": (
        "compat.outside-tester-feedback-roundtrip-unit",
        "testing.phase6.exit4-feedback-evidence-gate-unit",
    ),
}


class Phase6ReleaseReadinessMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.roadmap_text = ROADMAP_MD.read_text(encoding="utf-8")
        cls.signoff_text = PHASE6_SIGNOFF_MD.read_text(encoding="utf-8")
        cls.future_text = FUTURE_STRUCTURE_MD.read_text(encoding="utf-8")
        with SUITE_TOML.open("rb") as fh:
            cls.suite_entries = tomllib.load(fh).get("test", [])
        cls.suite_by_name = {e["name"]: e for e in cls.suite_entries}

    def test_roadmap_and_signoff_agree_on_phase_status_and_exit4_pending(self) -> None:
        for signoff_file in (
            "PHASE2_SIGNOFF.md",
            "PHASE3_SIGNOFF.md",
            "PHASE4_SIGNOFF.md",
            "PHASE5_SIGNOFF.md",
            "PHASE6_SIGNOFF.md",
        ):
            self.assertIn(signoff_file, self.roadmap_text)
            self.assertTrue(
                (REPO_ROOT / "docs" / "roadmap" / signoff_file).is_file(),
                f"Missing referenced signoff file docs/roadmap/{signoff_file}",
            )

        self.assertIn("3/4 exits verified", self.roadmap_text)
        self.assertIn("Exit 4 pending real outside-tester feedback", self.roadmap_text)
        self.assertIn("PENDING", self.signoff_text)
        self.assertRegex(self.signoff_text, r"\|\s*4\s*\|.*PENDING")

    def test_zero_stale_links_or_suite_names_in_phase6_signoff(self) -> None:
        for target in MD_LINK_RE.findall(self.signoff_text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (PHASE6_SIGNOFF_MD.parent / target).resolve()
            self.assertTrue(
                resolved.exists(),
                f"Stale relative link in PHASE6_SIGNOFF.md: {target!r} -> {resolved}",
            )

        referenced_suites = sorted(set(SUITE_NAME_RE.findall(self.signoff_text)))
        self.assertGreaterEqual(len(referenced_suites), 15)
        for name in referenced_suites:
            self.assertIn(
                name,
                self.suite_by_name,
                f"Suite name '{name}' cited in PHASE6_SIGNOFF.md is missing from suite.toml",
            )

    def test_future_structure_measurable_signals_have_bounded_fast_suites(self) -> None:
        for idx in range(1, 7):
            self.assertRegex(self.future_text, rf"(?m)^## {idx}\.\s+")

        for signal, suite_names in MEASURABLE_SIGNAL_SUITES.items():
            for name in suite_names:
                with self.subTest(signal=signal, suite=name):
                    self.assertIn(name, self.suite_by_name)
                    entry = self.suite_by_name[name]
                    self.assertIn("fast", entry.get("tags", []))
                    timeout = entry.get("timeout")
                    self.assertIsInstance(timeout, int)
                    self.assertGreaterEqual(timeout, 1)
                    self.assertLessEqual(timeout, 60)

        for entry in self.suite_entries:
            if "fast" in entry.get("tags", []):
                timeout = entry.get("timeout")
                if timeout is not None:
                    self.assertLessEqual(
                        timeout,
                        300,
                        f"Fast suite '{entry['name']}' timeout {timeout}s exceeds 300s budget",
                    )

    def test_live_exit4_remains_fail_closed_while_exits1_and_3_pass(self) -> None:
        rep = p6.evaluate_phase6(REPO_ROOT, dry_run=False, strict_spdx=True)
        by_exit = {e["exit"]: e for e in rep["exits"]}
        self.assertTrue(by_exit[1]["passed"], msg=by_exit[1])
        self.assertTrue(by_exit[3]["passed"], msg=by_exit[3])
        self.assertEqual(by_exit[3]["spdx_audit"]["missing_count"], 0)
        self.assertFalse(by_exit[4]["passed"], "Exit 4 must stay fail-closed without --feedback-evidence")

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(sorted(roots & FORBIDDEN_NET_MODULES), [])


if __name__ == "__main__":
    unittest.main()
