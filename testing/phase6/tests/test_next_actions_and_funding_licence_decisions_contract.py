#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract guard for docs/NEXT_ACTIONS.md,
docs/decisions/D-0011-funding.md, and docs/decisions/D-0012-licence-mpl-dco.md.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))

import privacy_lint  # noqa: E402
import secret_leak_audit  # noqa: E402

TARGETS: dict[str, str] = {
    "docs/NEXT_ACTIONS.md": "# Next actions and blockers",
    "docs/decisions/D-0011-funding.md": "# D-0011: Funding: open source and community",
    "docs/decisions/D-0012-licence-mpl-dco.md": "# D-0012: Project licence is MPL-2.0 with DCO",
}

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
    "websockets",
    "paramiko",
}

MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class NextActionsAndFundingLicenceDecisionsContractTest(unittest.TestCase):
    def test_canonical_files_and_headings(self) -> None:
        for rel, expected_h1 in TARGETS.items():
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target doc: {rel}")
            self.assertFalse(path.is_symlink(), f"Target doc must not be symlink: {rel}")
            first_line = path.read_text(encoding="utf-8").splitlines()[0].strip()
            self.assertTrue(
                first_line.startswith(expected_h1),
                f"{rel} H1 {first_line!r} does not start with {expected_h1!r}",
            )

    def test_relative_markdown_links_resolve_inside_repo(self) -> None:
        for rel in TARGETS:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            links = MARKDOWN_LINK_RE.findall(text)
            self.assertGreater(len(links), 0, f"Expected Markdown links in {rel}")
            for raw_target in links:
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = raw_target.split("#", 1)[0]
                resolved = (path.parent / target).resolve()
                self.assertTrue(
                    str(resolved).startswith(str(REPO_ROOT.resolve())),
                    f"Relative link {raw_target!r} in {rel} escapes repo root",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link {raw_target!r} in {rel} -> {resolved}",
                )

    def test_funding_and_licence_decision_invariants(self) -> None:
        d11 = (REPO_ROOT / "docs/decisions/D-0011-funding.md").read_text(encoding="utf-8")
        for token in (
            "- id: D-0011",
            "- owner: tjt5560",
            "- status: accepted",
            "Open source and community",
            "No commercial plans",
            "free of ads",
        ):
            self.assertIn(token, d11, f"D-0011 missing invariant: {token!r}")

        d12 = (REPO_ROOT / "docs/decisions/D-0012-licence-mpl-dco.md").read_text(encoding="utf-8")
        for token in (
            "- id: D-0012",
            "- owner: tjt5560",
            "- status: accepted",
            "Mozilla Public License 2.0",
            "Developer Certificate of Origin",
            "inbound = outbound",
        ):
            self.assertIn(token, d12, f"D-0012 missing invariant: {token!r}")

        na = (REPO_ROOT / "docs/NEXT_ACTIONS.md").read_text(encoding="utf-8")
        for token in ("PROJECT_PLAN.md", "D-0038", "Wave 0:", "Wave 1:", "Wave 2:", "Wave 3:"):
            self.assertIn(token, na, f"NEXT_ACTIONS.md missing expected section/ref: {token!r}")

    def test_privacy_and_secret_hygiene(self) -> None:
        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        for rel in TARGETS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            sec_hits = secret_leak_audit.scan_text_for_secrets(text, rel)
            self.assertEqual(sec_hits, [], f"Secret hits in {rel}: {sec_hits}")
            priv_hits = [
                label for label, rx in patterns if re.search(rx, text, re.IGNORECASE)
            ]
            self.assertEqual(priv_hits, [], f"Privacy lint hits in {rel}: {priv_hits}")
            self.assertNotIn("BEGIN PRIVATE KEY", text)
            self.assertNotIn("X5O!P%@AP[4", text)

    def test_self_spdx_and_zero_network_imports(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        head = "\n".join(src.splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        tree = ast.parse(src, filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
