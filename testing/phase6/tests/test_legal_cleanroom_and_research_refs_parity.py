#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity guard for docs/LEGAL_CLEANROOM.md,
docs/design-notes/TEMPLATE.md, docs/research/{coordinator-references,
testing-references,weekly-2026-12-21}.md, testing/README.md, and
testing/ci/README.md against live repo tooling.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
NETWORK_MODULES = frozenset(
    {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
)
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


class LegalCleanroomAndResearchRefsParityTests(unittest.TestCase):
    def test_legal_cleanroom_and_design_note_template_parity(self) -> None:
        legal_path = REPO_ROOT / "docs" / "LEGAL_CLEANROOM.md"
        self.assertTrue(legal_path.is_file())
        self.assertEqual(_check_relative_links(legal_path), [])
        legal = legal_path.read_text(encoding="utf-8")
        for needle in (
            "[CLEAN_ROOM_AND_IP_GUIDELINES.md](CLEAN_ROOM_AND_IP_GUIDELINES.md)",
            "No Microsoft source code, ever.",
            "No disassembly or decompilation by implementers.",
            "Documented sources only.",
        ):
            self.assertIn(needle, legal, f"LEGAL_CLEANROOM.md missing {needle!r}")

        tpl_path = REPO_ROOT / "docs" / "design-notes" / "TEMPLATE.md"
        self.assertTrue(tpl_path.is_file())
        self.assertEqual(_check_relative_links(tpl_path), [])
        tpl = tpl_path.read_text(encoding="utf-8")
        for needle in (
            "- id: DN-NNNN",
            "- date: YYYY-MM-DD",
            "- proposing team:",
            "- teams affected:",
            "- status:",
            "## Problem",
            "## Proposal",
            "## Alternatives",
            "## Tests",
            "## Objection round",
            "## Coordinator ruling",
        ):
            self.assertIn(needle, tpl, f"TEMPLATE.md missing {needle!r}")

        dn_dir = REPO_ROOT / "docs" / "design-notes"
        for n in range(1, 7):
            dn_id = f"DN-{n:04d}"
            matches = sorted(dn_dir.glob(f"{dn_id}-*.md"))
            self.assertEqual(len(matches), 1, f"expected 1 file for {dn_id}")
            dn_text = matches[0].read_text(encoding="utf-8")
            self.assertIn(f"- id: {dn_id}", dn_text)
            self.assertRegex(dn_text, r"(?m)^- status: (draft|in objection round|accepted|dropped)\b")
            self.assertIn("## Coordinator ruling", dn_text)

    def test_research_reference_docs_cleanroom_and_links(self) -> None:
        checks = [
            (
                REPO_ROOT / "docs" / "research" / "coordinator-references.md",
                (
                    "Ideas and links only; no code copied.",
                    "GPL-2.0-or-later",
                    "GPL code cannot go into an MPL-2.0 shell.",
                ),
            ),
            (
                REPO_ROOT / "docs" / "research" / "testing-references.md",
                (
                    "Ideas and architecture only; no code copied.",
                    "LGPL-2.1-or-later",
                    "BSD-3-Clause",
                    "JUnit XML",
                ),
            ),
            (
                REPO_ROOT / "docs" / "research" / "weekly-2026-12-21.md",
                (
                    "Ideas and links only",
                    "../CLEAN_ROOM_AND_IP_GUIDELINES.md",
                    "GPL-2.0-only",
                    "LGPL-2.1-or-later",
                    "ENGINE_BROKER_IPC.md",
                ),
            ),
        ]
        for path, needles in checks:
            self.assertTrue(path.is_file(), f"missing {path}")
            self.assertEqual(
                _check_relative_links(path),
                [],
                f"broken links in {path.relative_to(REPO_ROOT)}",
            )
            text = path.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{path.name} missing {needle!r}")

    def test_testing_readme_matches_live_smoke_runner_and_gitignore(self) -> None:
        readme_path = REPO_ROOT / "testing" / "README.md"
        self.assertTrue(readme_path.is_file())
        self.assertEqual(_check_relative_links(readme_path), [])
        readme = readme_path.read_text(encoding="utf-8")
        for needle in (
            "smoke/suite.toml",
            "smoke/smoke.py",
            "forbid_stdout",
            "make smoke",
            "make smoke-all",
            "--list",
            "--tags",
            "--only",
            "--suite",
            "--results-dir",
            "--runner",
            "WCOS_RUNNER",
        ):
            self.assertIn(needle, readme, f"testing/README.md missing {needle!r}")

        smoke_py = (REPO_ROOT / "testing" / "smoke" / "smoke.py").read_text(
            encoding="utf-8"
        )
        for flag in ("--list", "--tags", "--only", "--suite", "--results-dir", "--runner", "WCOS_RUNNER", "forbid_stdout"):
            self.assertIn(flag, smoke_py, f"smoke.py missing {flag!r}")

        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("testing/results/", gitignore)

    def test_testing_ci_readme_matches_live_ci_container_tooling(self) -> None:
        ci_readme_path = REPO_ROOT / "testing" / "ci" / "README.md"
        self.assertTrue(ci_readme_path.is_file())
        self.assertEqual(_check_relative_links(ci_readme_path), [])
        ci_readme = ci_readme_path.read_text(encoding="utf-8")
        for needle in (
            "container/run-job.sh",
            "requirements-ci.txt",
            "ci_local.sh",
            "test_ci_container.py",
            "make ci-local",
            "vm.mmap_rnd_bits=28",
        ):
            self.assertIn(needle, ci_readme, f"testing/ci/README.md missing {needle!r}")

        for rel in (
            "testing/ci/container/run-job.sh",
            "testing/ci/requirements-ci.txt",
            "testing/ci/ci_local.sh",
            "testing/ci/test_ci_container.py",
            ".github/workflows/ci.yml",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing {rel}")

        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertRegex(makefile, r"(?m)^ci-local:")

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
