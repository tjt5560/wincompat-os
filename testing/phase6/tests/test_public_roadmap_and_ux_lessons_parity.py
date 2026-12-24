# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only parity guard keeping docs/ROADMAP.md, docs/roadmap/PHASES.md,
docs/roadmap/PHASE6_SIGNOFF.md, and docs/research/OS_UX_LESSONS.md aligned
with registered fast smoke suites and a fail-closed Phase 6 Exit 4 gate.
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
PHASES_MD = REPO_ROOT / "docs" / "roadmap" / "PHASES.md"
PHASE6_SIGNOFF_MD = REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"
OS_UX_LESSONS_MD = REPO_ROOT / "docs" / "research" / "OS_UX_LESSONS.md"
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

# Core UX commitments from docs/research/OS_UX_LESSONS.md Sections 5-6 backed by registered fast suites.
UX_COMMITMENT_SUITES: dict[str, tuple[str, ...]] = {
    "no_ads_nags_or_upsells": (
        "shell.native.process-isolation-dismissable-hints-unit",
        "security.privacy-defaults-firewall-quiet-unit",
    ),
    "neutral_search_and_local_account_defaults": (
        "shell.native.neutral-search-local-history-privacy-unit",
        "installer.shared-settings-schema-answer-file-fuzz-unit",
    ),
    "plain_language_offline_help_and_errors": (
        "testing.phase6.installer-progressive-disclosure-errors-unit",
        "compat.launcher.core-workflow-regression-guards-unit",
        "security.update-schedule-blocked-file-ux-unit",
    ),
    "offline_defaults_and_zero_unprompted_telemetry": (
        "testing.phase6.offline-telemetry-invariants-unit",
    ),
}


class PublicRoadmapAndUxLessonsParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.roadmap_text = ROADMAP_MD.read_text(encoding="utf-8")
        cls.phases_text = PHASES_MD.read_text(encoding="utf-8")
        cls.signoff_text = PHASE6_SIGNOFF_MD.read_text(encoding="utf-8")
        cls.ux_text = OS_UX_LESSONS_MD.read_text(encoding="utf-8")
        with SUITE_TOML.open("rb") as fh:
            cls.suite_by_name = {e["name"]: e for e in tomllib.load(fh).get("test", [])}

    def test_roadmap_phases_and_signoff_agree_on_phase6_and_exit4_pending(self) -> None:
        for label, txt in (("ROADMAP.md", self.roadmap_text), ("PHASES.md", self.phases_text)):
            self.assertIn("PHASE6_SIGNOFF.md", txt, f"{label} must reference PHASE6_SIGNOFF.md")
            self.assertIn("3/4 exits verified", txt, f"{label} must report 3/4 Phase 6 exits verified")

        self.assertIn("## Phase 6: Polish & Ecosystem", self.phases_text)
        self.assertIn("Exit 4 pending real outside-tester feedback", self.roadmap_text)
        self.assertRegex(self.signoff_text, r"\|\s*4\s*\|.*PENDING")

        # Live Exit 4 checker must fail closed without --feedback-evidence.
        rep = p6.evaluate_phase6(REPO_ROOT, dry_run=False, strict_spdx=True)
        by_exit = {e["exit"]: e for e in rep["exits"]}
        self.assertTrue(by_exit[1]["passed"], msg=by_exit[1])
        self.assertTrue(by_exit[3]["passed"], msg=by_exit[3])
        self.assertFalse(by_exit[4]["passed"], "Exit 4 must stay fail-closed without --feedback-evidence")

    def test_ux_lessons_sections_exist_and_have_registered_fast_suites(self) -> None:
        self.assertIn("## 5. What WCOS adopts and avoids", self.ux_text)
        self.assertIn("## 6. Anti-patterns WCOS commits to never ship", self.ux_text)

        for commitment, suite_names in UX_COMMITMENT_SUITES.items():
            for name in suite_names:
                with self.subTest(commitment=commitment, suite=name):
                    self.assertIn(
                        name,
                        self.suite_by_name,
                        f"UX commitment '{commitment}' references missing suite '{name}'",
                    )
                    self.assertIn(
                        "fast",
                        self.suite_by_name[name].get("tags", []),
                        f"UX commitment suite '{name}' must carry the 'fast' tag",
                    )

    def test_zero_broken_relative_links_in_phases_and_ux_lessons(self) -> None:
        for doc in (PHASES_MD, OS_UX_LESSONS_MD):
            txt = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(txt):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link in {doc.relative_to(REPO_ROOT)}: {target!r}",
                )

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
