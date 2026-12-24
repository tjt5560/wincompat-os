#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity guard for D-0011, D-0012, docs/decisions/README.md
(D-0001..D-0038 index completeness), DCO/MPL-2.0 policy in CONTRIBUTING.md,
and docs/roadmap/PHASE2_SIGNOFF.md..PHASE5_SIGNOFF.md cross-links.
"""

from __future__ import annotations

import ast
import hashlib
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
DECISIONS_DIR = REPO_ROOT / "docs" / "decisions"
ROADMAP_DIR = REPO_ROOT / "docs" / "roadmap"

NETWORK_MODULES = frozenset(
    {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
)
ALLOWED_STATUSES = frozenset({"accepted", "deferred", "superseded", "proposed"})
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _check_relative_links(md_path: Path) -> list[str]:
    text = md_path.read_text(encoding="utf-8")
    broken: list[str] = []
    for raw_target in MD_LINK_RE.findall(text):
        target = raw_target.strip().split()[0]
        if (
            not target
            or target.startswith("#")
            or "://" in target
            or target.startswith("mailto:")
        ):
            continue
        rel = target.split("#", 1)[0]
        if not rel:
            continue
        resolved = (md_path.parent / rel).resolve()
        if not resolved.exists():
            broken.append(f"{md_path.relative_to(REPO_ROOT)} -> {raw_target}")
    return broken


def _load_suite_names() -> set[str]:
    data = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
    return {t["name"] for t in data.get("test", [])}


class DecisionIndexDcoAndPhaseSignoffsParityTests(unittest.TestCase):
    def test_decisions_d0011_and_d0012_and_contributing_dco_parity(self) -> None:
        d11_matches = sorted(DECISIONS_DIR.glob("D-0011-*.md"))
        d12_matches = sorted(DECISIONS_DIR.glob("D-0012-*.md"))
        self.assertEqual(len(d11_matches), 1, f"expected 1 D-0011 file: {d11_matches}")
        self.assertEqual(len(d12_matches), 1, f"expected 1 D-0012 file: {d12_matches}")

        d11 = d11_matches[0].read_text(encoding="utf-8")
        for needle in (
            "- id: D-0011",
            "- owner: tjt5560",
            "- status: accepted",
            "Open source and community",
            "No commercial plans",
            "free of ads",
        ):
            self.assertIn(needle, d11, f"D-0011 missing {needle!r}")

        d12 = d12_matches[0].read_text(encoding="utf-8")
        for needle in (
            "- id: D-0012",
            "- owner: tjt5560",
            "- status: accepted",
            "Mozilla Public License 2.0",
            "Developer Certificate of Origin",
            "inbound = outbound",
        ):
            self.assertIn(needle, d12, f"D-0012 missing {needle!r}")

        contrib_path = REPO_ROOT / "CONTRIBUTING.md"
        self.assertTrue(contrib_path.is_file())
        self.assertEqual(_check_relative_links(contrib_path), [])
        contrib = contrib_path.read_text(encoding="utf-8")
        for needle in (
            "Mozilla Public License 2.0",
            "inbound = outbound",
            "Signed-off-by:",
            "git commit -s",
            "Developer Certificate of Origin 1.1",
            "There is no CLA",
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
        ):
            self.assertIn(needle, contrib, f"CONTRIBUTING.md missing {needle!r}")
        self.assertTrue(
            (REPO_ROOT / ".github" / "pull_request_template.md").is_file()
        )

        lic_sha = hashlib.sha256((REPO_ROOT / "LICENSE").read_bytes()).hexdigest()
        mpl_sha = hashlib.sha256(
            (REPO_ROOT / "LICENSES" / "MPL-2.0.txt").read_bytes()
        ).hexdigest()
        self.assertEqual(lic_sha, mpl_sha)

    def test_decision_index_d0001_to_d0038_completeness(self) -> None:
        readme_path = DECISIONS_DIR / "README.md"
        self.assertTrue(readme_path.is_file())
        self.assertEqual(_check_relative_links(readme_path), [])
        readme = readme_path.read_text(encoding="utf-8")

        broken_links: list[str] = []
        for num in range(1, 39):
            dec_id = f"D-{num:04d}"
            matches = sorted(DECISIONS_DIR.glob(f"{dec_id}-*.md"))
            self.assertEqual(
                len(matches),
                1,
                f"expected exactly 1 decision file for {dec_id}, got {matches}",
            )
            dec_path = matches[0]
            text = dec_path.read_text(encoding="utf-8")
            self.assertIn(f"- id: {dec_id}", text, f"{dec_path.name} missing id line")
            self.assertRegex(text, r"(?m)^- date: \d{4}-\d{2}-\d{2}$")
            self.assertRegex(text, r"(?m)^- owner: .+$")
            m_status = re.search(r"(?m)^- status: (\S+)$", text)
            self.assertIsNotNone(m_status, f"{dec_path.name} missing status line")
            assert m_status is not None
            self.assertIn(
                m_status.group(1),
                ALLOWED_STATUSES,
                f"{dec_path.name} unexpected status {m_status.group(1)!r}",
            )
            self.assertIn(
                f"[{dec_id}]({dec_path.name})",
                readme,
                f"docs/decisions/README.md missing index link for {dec_id}",
            )
            broken_links.extend(_check_relative_links(dec_path))

        self.assertEqual(broken_links, [], f"broken links in decisions: {broken_links}")

    def test_phase2_to_phase5_signoff_records_and_cross_links(self) -> None:
        expectations = [
            (
                "PHASE2_SIGNOFF.md",
                (
                    "Phase 2 is signed off",
                    "[PHASES.md](PHASES.md)",
                    "12fe644e67ca9f6daf257298149ab603b5170136238a7179e1c4cb6afe8afb58",
                    'DB Browser is "Unstable"',
                ),
                None,
            ),
            (
                "PHASE3_SIGNOFF.md",
                (
                    "SIGNED OFF",
                    "5/5",
                    "[PHASES.md](PHASES.md)",
                    "9ed1cf67c336fc5d620a3bf54632d82395f13183a4886dc84d1c7756efc2fe90",
                    "testing/smoke/phase3_signoff_check.py",
                ),
                REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py",
            ),
            (
                "PHASE4_SIGNOFF.md",
                (
                    "SIGNED OFF",
                    "7/7",
                    "[PHASES.md](PHASES.md)",
                    "bcc4044e8a3004a83a9b2e1227f75cb0dfd9f7e06964d8fa2c6b474e4e838c66",
                    "testing/smoke/phase4_signoff_check.py",
                ),
                REPO_ROOT / "testing" / "smoke" / "phase4_signoff_check.py",
            ),
            (
                "PHASE5_SIGNOFF.md",
                (
                    "SIGNED OFF",
                    "6/6",
                    "[PHASES.md](PHASES.md)",
                    "1d667e69bab2089551a41375462e60934ae886178de056c3082b56df9cc29da9",
                    "testing/phase5/check_phase5_exits.py",
                ),
                REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py",
            ),
        ]

        for filename, needles, checker_path in expectations:
            path = ROADMAP_DIR / filename
            self.assertTrue(path.is_file(), f"missing {filename}")
            self.assertEqual(
                _check_relative_links(path),
                [],
                f"broken relative links in {filename}",
            )
            text = path.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{filename} missing {needle!r}")
            if checker_path is not None:
                self.assertTrue(checker_path.is_file(), f"missing {checker_path}")

    def test_phase_signoff_gates_and_phase6_fail_closed_parity(self) -> None:
        phase6_path = ROADMAP_DIR / "PHASE6_SIGNOFF.md"
        self.assertTrue(phase6_path.is_file())
        self.assertEqual(_check_relative_links(phase6_path), [])
        phase6_text = phase6_path.read_text(encoding="utf-8")
        self.assertIn("PENDING", phase6_text)
        self.assertIn("[PHASES.md](PHASES.md)", phase6_text)

        suite_names = _load_suite_names()
        for gate in (
            "testing.phase3-signoff-unit",
            "testing.phase4-signoff-unit",
            "testing.phase5.exits-unit",
            "testing.phase6.exits-unit",
            "testing.phase6.signoff-sync-unit",
            "testing.phase6.exit4-feedback-evidence-gate-unit",
        ):
            self.assertIn(gate, suite_names, f"missing suite.toml gate {gate}")

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(
            imported & NETWORK_MODULES,
            set(),
            f"unexpected network imports: {sorted(imported & NETWORK_MODULES)}",
        )


if __name__ == "__main__":
    unittest.main()
