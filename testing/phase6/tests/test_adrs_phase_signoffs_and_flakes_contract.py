#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for ADRs 0001-0006, Phase 3-6 sign-offs, and FLAKES.md.

Covers:
  - docs/adr/0001-linux-base-kernel.md .. 0006-owner-decisions-2026-12-14.md
  - docs/roadmap/PHASE3_SIGNOFF.md .. PHASE6_SIGNOFF.md
  - testing/regression/FLAKES.md
"""

from __future__ import annotations

import ast
import py_compile
import re
import stat
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

ADR_FILES = (
    REPO_ROOT / "docs" / "adr" / "0001-linux-base-kernel.md",
    REPO_ROOT / "docs" / "adr" / "0002-wine-derived-compat.md",
    REPO_ROOT / "docs" / "adr" / "0003-shell-on-wayland.md",
    REPO_ROOT / "docs" / "adr" / "0004-reliability-and-fault-isolation.md",
    REPO_ROOT / "docs" / "adr" / "0005-privacy-defaults.md",
    REPO_ROOT / "docs" / "adr" / "0006-owner-decisions-2026-12-14.md",
)
SIGNOFF_FILES = (
    REPO_ROOT / "docs" / "roadmap" / "PHASE3_SIGNOFF.md",
    REPO_ROOT / "docs" / "roadmap" / "PHASE4_SIGNOFF.md",
    REPO_ROOT / "docs" / "roadmap" / "PHASE5_SIGNOFF.md",
    REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md",
)
FLAKES_MD = REPO_ROOT / "testing" / "regression" / "FLAKES.md"
ALL_MD_TARGETS = (*ADR_FILES, *SIGNOFF_FILES, FLAKES_MD)

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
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


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestAdrsPhaseSignoffsAndFlakesContract(unittest.TestCase):
    def test_adrs_0001_to_0006_status_and_decision_invariants(self) -> None:
        expected_markers = {
            "0001-linux-base-kernel.md": ("# ADR-0001:", "accepted", "kernel/config/wcos.config", "ntsync"),
            "0002-wine-derived-compat.md": ("# ADR-0002:", "accepted", "Wine", "LGPL-2.1-or-later"),
            "0003-shell-on-wayland.md": ("# ADR-0003:", "accepted", "Wayland", "GTK 4", "gtk4-layer-shell"),
            "0004-reliability-and-fault-isolation.md": ("# ADR-0004:", "accepted", "fault isolation"),
            "0005-privacy-defaults.md": ("# ADR-0005:", "accepted", "telemetry", "ads"),
            "0006-owner-decisions-2026-12-14.md": ("# ADR-0006:", "accepted", "## Decisions", "2026-12-14"),
        }
        for path in ADR_FILES:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(adr=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertIn("Status:", text)
                for marker in expected_markers[path.name]:
                    self.assertIn(marker, text, f"Missing {marker!r} in {rel}")

    def test_phase3_to_phase5_signoffs_closed_invariants(self) -> None:
        checks = (
            (
                REPO_ROOT / "docs" / "roadmap" / "PHASE3_SIGNOFF.md",
                "SIGNED OFF",
                "5/5",
                "PHASE3-SIGNOFF: PASS (5/5 exits)",
                "testing/smoke/phase3_signoff_check.py",
            ),
            (
                REPO_ROOT / "docs" / "roadmap" / "PHASE4_SIGNOFF.md",
                "SIGNED OFF",
                "7/7",
                "PHASE4-SIGNOFF: PASS (7/7 exits)",
                "testing/smoke/phase4_signoff_check.py",
            ),
            (
                REPO_ROOT / "docs" / "roadmap" / "PHASE5_SIGNOFF.md",
                "SIGNED OFF",
                "6/6",
                "PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)",
                "testing/phase5/check_phase5_exits.py",
            ),
        )
        for path, status, ratio, verdict, checker in checks:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(signoff=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertIn(status, text.splitlines()[0])
                self.assertIn(ratio, text)
                self.assertIn(verdict, text)
                self.assertIn(checker, text)
                self.assertTrue((REPO_ROOT / checker).is_file(), f"Missing checker {checker}")

    def test_phase6_signoff_exit4_fail_closed_guard(self) -> None:
        p6 = REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"
        self.assertTrue(p6.is_file())
        text = p6.read_text(encoding="utf-8")
        first_five = "\n".join(text.splitlines()[:5])
        self.assertIn("PENDING", first_five)
        self.assertNotIn("SIGNED OFF", first_five)
        for marker in (
            "3/4",
            "Exit 4",
            "fail-closed",
            "--feedback-evidence",
            "testing/phase6/check_phase6_exits.py",
            "| 4 |",
            "| **PENDING** |",
        ):
            self.assertIn(marker, text, f"Missing Phase 6 fail-closed marker {marker!r}")
        self.assertTrue((REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py").is_file())

    def test_flakes_register_table_and_relative_links_contract(self) -> None:
        self.assertTrue(FLAKES_MD.is_file())
        ftext = FLAKES_MD.read_text(encoding="utf-8")
        for marker in (
            "# WCOS flaky-test register",
            "Owner: Testing.",
            "America/Toronto",
            "| test | symptom | first seen (ET) | suspected cause | owner | status |",
        ):
            self.assertIn(marker, ftext)
        data_rows = [
            ln
            for ln in ftext.splitlines()
            if ln.startswith("| ")
            and not ln.startswith("| test |")
            and not ln.startswith("|---|")
        ]
        self.assertGreaterEqual(len(data_rows), 1, "FLAKES.md must keep at least one recorded row")

        for path in ALL_MD_TARGETS:
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            # Strip fenced code blocks before scanning Markdown links.
            stripped = re.sub(r"```.*?```", "", text, flags=re.S)
            for target in MD_LINK_RE.findall(stripped):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                link_path = target.split("#", 1)[0]
                if not link_path:
                    continue
                resolved = (path.parent / link_path).resolve()
                with self.subTest(doc=rel, link=target):
                    self.assertTrue(
                        resolved.exists(),
                        f"Broken relative link {target!r} in {rel} (resolved: {resolved})",
                    )
                    self.assertTrue(
                        resolved == REPO_ROOT or REPO_ROOT in resolved.parents,
                        f"Link escapes repo root: {target!r} in {rel}",
                    )

    def test_spdx_zero_network_ast_and_privacy_secret_hygiene(self) -> None:
        this_file = Path(__file__).resolve()
        self.assertTrue(this_file.stat().st_mode & stat.S_IXUSR)
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        py_compile.compile(str(this_file), doraise=True)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_NETWORK_MODULES, set())

        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        for path in (*ALL_MD_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            with self.subTest(hygiene=rel):
                self.assertEqual(
                    secret_leak_audit.scan_text_for_secrets(text, rel),
                    [],
                    f"Secret finding in {rel}",
                )
                for label, rx in patterns:
                    self.assertIsNone(
                        re.search(rx, text, re.IGNORECASE),
                        f"Privacy lint pattern {label!r} matched in {rel}",
                    )


if __name__ == "__main__":
    unittest.main()
