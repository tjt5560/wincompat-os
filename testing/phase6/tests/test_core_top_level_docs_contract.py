#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for the 7 core top-level WCOS docs.

Covers:
  - docs/ARCHITECTURE.md
  - docs/DEPENDENCIES.md
  - docs/LEGAL_CLEANROOM.md
  - docs/MINI_PC_TESTING.md
  - docs/PRODUCT_DIRECTION.md
  - docs/PROJECT_PLAN.md
  - docs/TRIED_AND_DROPPED.md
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

CORE_DOCS = (
    REPO_ROOT / "docs" / "ARCHITECTURE.md",
    REPO_ROOT / "docs" / "DEPENDENCIES.md",
    REPO_ROOT / "docs" / "LEGAL_CLEANROOM.md",
    REPO_ROOT / "docs" / "MINI_PC_TESTING.md",
    REPO_ROOT / "docs" / "PRODUCT_DIRECTION.md",
    REPO_ROOT / "docs" / "PROJECT_PLAN.md",
    REPO_ROOT / "docs" / "TRIED_AND_DROPPED.md",
)

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

UNVERIFIED_RELEASE_CLAIM_RES = (
    re.compile(r"\bphase\s*6\s+(is\s+)?signed\s+off\b", re.IGNORECASE),
    re.compile(r"\bv1\.0\s+(is\s+)?released\b", re.IGNORECASE),
    re.compile(r"\bpublicly\s+released\b", re.IGNORECASE),
    re.compile(r"\bgenerally\s+available\b", re.IGNORECASE),
)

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


class TestCoreTopLevelDocsContract(unittest.TestCase):
    def test_core_docs_exist_with_canonical_headings_and_invariants(self) -> None:
        expected = {
            "ARCHITECTURE.md": ("# Architecture overview", "WCOS Shell", "Wine"),
            "DEPENDENCIES.md": ("# Team dependencies and critical path", "Legal / Clean-room"),
            "LEGAL_CLEANROOM.md": ("# Legal and clean-room process (summary)", "CLEAN_ROOM_AND_IP_GUIDELINES.md"),
            "MINI_PC_TESTING.md": ("# Near-term testing improvement: an accelerated test PC", "test PC"),
            "PRODUCT_DIRECTION.md": ("# WCOS product direction", "CLEAN_ROOM_AND_IP_GUIDELINES.md", "PROJECT_PLAN.md"),
            "PROJECT_PLAN.md": ("# WCOS project plan (charter)", "tjt5560", "open-source"),
            "TRIED_AND_DROPPED.md": ("# Tried and dropped", "decisions/"),
        }
        for path in CORE_DOCS:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(doc=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertGreater(len(text.strip()), 200, f"{rel} unexpectedly short")
                for marker in expected[path.name]:
                    self.assertIn(marker, text, f"Missing {marker!r} in {rel}")

    def test_internal_relative_markdown_links_resolve_inside_repo(self) -> None:
        for path in CORE_DOCS:
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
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

    def test_no_unverified_release_or_phase6_signoff_claims(self) -> None:
        for path in CORE_DOCS:
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            with self.subTest(doc=rel):
                for rx in UNVERIFIED_RELEASE_CLAIM_RES:
                    self.assertIsNone(
                        rx.search(text),
                        f"Unverified release/sign-off claim matched {rx.pattern!r} in {rel}",
                    )

    def test_zero_secrets_pii_and_personal_paths_hygiene(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        this_file = Path(__file__).resolve()
        for path in (*CORE_DOCS, this_file):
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

    def test_executable_bit_spdx_py_compile_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        self.assertTrue(this_file.stat().st_mode & stat.S_IXUSR)
        head = "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        py_compile.compile(str(this_file), doraise=True)
        self.assertEqual(_imported_roots(this_file) & FORBIDDEN_NETWORK_MODULES, set())


if __name__ == "__main__":
    unittest.main()
