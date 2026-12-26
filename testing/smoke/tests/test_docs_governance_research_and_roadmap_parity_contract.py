#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for top-level docs/*.md governance files, docs/research/*.md, and docs/roadmap/*.md."""

import re
import stat
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TOP_LEVEL_DOCS = (
    "docs/ARCHITECTURE.md",
    "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
    "docs/DEPENDENCIES.md",
    "docs/LEGAL_CLEANROOM.md",
    "docs/LICENSE_ALLOWLIST.md",
    "docs/MINI_PC_TESTING.md",
    "docs/NEXT_ACTIONS.md",
    "docs/OPEN_SOURCE.md",
    "docs/PRODUCT_DIRECTION.md",
    "docs/PROJECT_PLAN.md",
    "docs/ROADMAP.md",
    "docs/TRIED_AND_DROPPED.md",
)

FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"/home/" + "box", re.IGNORECASE),
    re.compile(r"/workspace/" + "wincompat-os", re.IGNORECASE),
    re.compile(r"C:\\" + "Users" + r"\\", re.IGNORECASE),
    re.compile(r"C:/" + "Users/", re.IGNORECASE),
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _all_target_docs() -> list[str]:
    research = sorted(
        str(p.relative_to(REPO_ROOT))
        for p in (REPO_ROOT / "docs/research").iterdir()
        if p.is_file() and p.suffix == ".md"
    )
    roadmap = sorted(
        str(p.relative_to(REPO_ROOT))
        for p in (REPO_ROOT / "docs/roadmap").iterdir()
        if p.is_file() and p.suffix == ".md"
    )
    return list(TOP_LEVEL_DOCS) + research + roadmap


class TestDocsGovernanceResearchAndRoadmapParityContract(unittest.TestCase):
    def test_spdx_modes_links_and_zero_host_path_hygiene(self) -> None:
        targets = _all_target_docs()
        self.assertGreaterEqual(len(targets), 29)
        for rel in targets:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target doc: {rel}")
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode, 0o644, f"{rel} mode must be 0644, got {oct(mode)}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in l for l in lines[:10]),
                f"{rel} missing MPL-2.0 SPDX header",
            )
            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                )
            for match in MD_LINK_RE.finditer(text):
                link = match.group(1).strip()
                if not link or link.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = link.split("#", 1)[0]
                if target:
                    self.assertTrue(
                        (path.parent / target).exists(),
                        f"{rel} has broken relative link: {link}",
                    )

    def test_phase6_and_phase7_signoff_invariants(self) -> None:
        p6 = (REPO_ROOT / "docs/roadmap/PHASE6_SIGNOFF.md").read_text(encoding="utf-8")
        self.assertIn("PENDING", p6, "Phase 6 Exit 4 must stay fail-closed PENDING without real outside-tester feedback")
        p7 = (REPO_ROOT / "docs/roadmap/PHASE7_SIGNOFF.md").read_text(encoding="utf-8")
        self.assertIn("PASS", p7)
        self.assertIn("P7-DRV", p7)


if __name__ == "__main__":
    unittest.main()
