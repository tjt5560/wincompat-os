#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for docs/research/ UX, differentiators, and reference documents.

Covers all 7 documents under ``docs/research/``:
  - ``DIFFERENTIATORS.md``
  - ``OS_UX_LESSONS.md``
  - ``coordinator-references.md``
  - ``kernel-references.md``
  - ``security-references.md``
  - ``testing-references.md``
  - ``weekly-2026-12-21.md``

Verifies:
  - Regular non-symlink Markdown files with canonical H1 headings
  - Every local relative Markdown link resolves inside the repo to an existing path
  - Clean-room / zero-ad / local-account UX parity in ``OS_UX_LESSONS.md``,
    ``DIFFERENTIATORS.md``, and ``coordinator-references.md``
  - Zero ``privacy_lint`` / secret / personal-path leaks across all 7 docs, and zero
    internal bot names in the 6 non-testing research docs
  - ``MPL-2.0`` SPDX header and AST zero-network guarantees on this test module

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RESEARCH_DIR = REPO_ROOT / "docs" / "research"
SECRET_AUDIT_PATH = REPO_ROOT / "security" / "scanner-proto" / "secret_leak_audit.py"

EXPECTED_DOCS = {
    "DIFFERENTIATORS.md": "# WCOS differentiators: research and brainstorm",
    "OS_UX_LESSONS.md": "# OS UX lessons: what users love and dislike in other desktop systems",
    "coordinator-references.md": "# Coordinator references: KDE Plasma for the Phase 3 desktop shell",
    "kernel-references.md": "# Kernel references: OSTree and Proton",
    "security-references.md": "# Security references: bubblewrap/Flatpak and ClamAV/YARA",
    "testing-references.md": "# Testing references: Wine and Proton test and CI setups",
    "weekly-2026-12-21.md": "# WCOS Weekly Research Brief — 2026-12-21",
}

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _load_secret_audit():
    spec = importlib.util.spec_from_file_location("wcos_secret_leak_audit", SECRET_AUDIT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


class TestUxResearchAndDifferentiatorsDocsContract(unittest.TestCase):
    def test_all_seven_research_docs_exist_with_canonical_headings(self) -> None:
        """All 7 docs/research/ files exist as regular files with their canonical H1 headings."""
        for name, heading in EXPECTED_DOCS.items():
            path = RESEARCH_DIR / name
            self.assertTrue(path.is_file() and not path.is_symlink(), f"{name} must be a regular file")
            text = path.read_text(encoding="utf-8")
            self.assertIn(heading, text, f"{name} missing canonical heading {heading!r}")

    def test_local_relative_markdown_links_resolve_inside_repo(self) -> None:
        """Every local relative Markdown link across all 7 docs resolves inside the repo."""
        checked = 0
        for name in EXPECTED_DOCS:
            doc = RESEARCH_DIR / name
            text = doc.read_text(encoding="utf-8")
            for raw_target in re.findall(r"\]\(([^)]+)\)", text):
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = raw_target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (doc.parent / target_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"{name} has broken local link {raw_target!r} -> {resolved}",
                )
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"{name} local link escapes repo: {raw_target!r}",
                )
                checked += 1
        self.assertGreaterEqual(checked, 15, f"expected >= 15 local links, found {checked}")

    def test_ux_lessons_and_differentiators_clean_room_and_no_ads_parity(self) -> None:
        """UX lessons, differentiators, and coordinator references uphold clean-room & zero-ad rules."""
        ux = (RESEARCH_DIR / "OS_UX_LESSONS.md").read_text(encoding="utf-8").lower()
        for needle in ("clean-room", "ads", "local account", "taskbar"):
            self.assertIn(needle, ux, f"OS_UX_LESSONS.md missing {needle!r}")

        diff = (RESEARCH_DIR / "DIFFERENTIATORS.md").read_text(encoding="utf-8").lower()
        for needle in ("ads", "local account", "telemetry", "offline"):
            self.assertIn(needle, diff, f"DIFFERENTIATORS.md missing {needle!r}")

        coord = (RESEARCH_DIR / "coordinator-references.md").read_text(encoding="utf-8")
        self.assertIn("our own implementation", coord)
        self.assertIn("Plasma", coord)

    def test_zero_secrets_pii_and_privacy_lint_clean(self) -> None:
        """All 7 docs pass privacy_lint with 0 hits and contain no private keys or personal paths."""
        audit = _load_secret_audit()
        bot_pat = re.compile(r"\b(?:a Shell team|Kernel|Compat|Security|Coordinator)\b")
        for name in EXPECTED_DOCS:
            path = RESEARCH_DIR / name
            text = path.read_text(encoding="utf-8")
            hits = audit.scan_text_for_secrets(text, f"docs/research/{name}")
            self.assertEqual(hits, [], f"secret_leak_audit flagged {name}: {hits}")
            for forbidden in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "/Users/", "C:\\Users\\"):
                self.assertNotIn(forbidden, text, f"{name} contains forbidden marker {forbidden!r}")
            self.assertIsNone(bot_pat.search(text), f"{name} leaks internal bot name")

    def test_spdx_header_and_ast_zero_network_invariants(self) -> None:
        """This test module carries an MPL-2.0 SPDX header and zero forbidden network imports."""
        head = "\n".join(Path(__file__).read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
