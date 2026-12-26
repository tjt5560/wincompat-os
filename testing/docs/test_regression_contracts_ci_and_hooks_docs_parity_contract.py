#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only regression, contracts, testing/ci, and testing/hooks docs parity contract.

Locks offline invariants across:
  - testing/regression/*.md (FLAKES.md + all RUN_*.md records)
  - docs/contracts/{security-broker.md,verifier-cli.md}
  - testing/ci/README.md
  - testing/hooks/README.md
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REGRESSION_DIR = REPO_ROOT / "testing" / "regression"

EXTRA_DOCS = (
    "docs/contracts/security-broker.md",
    "docs/contracts/verifier-cli.md",
    "testing/ci/README.md",
    "testing/hooks/README.md",
)

MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FORBIDDEN_HOST_PII_RE = re.compile(
    r"(?:"
    + "/" + "home/" + "box"
    + r"|"
    + "C:" + r"\\" + "Users" + r"\\" + r"(?!wcos\b)"
    + r")",
    re.IGNORECASE,
)


def _iter_unquoted_md_lines(text: str):
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield lineno, line


class RegressionContractsCiAndHooksDocsParityContract(unittest.TestCase):
    def _assert_docs_clean(self, rel_paths: list[str]) -> None:
        missing_spdx: list[str] = []
        broken_links: list[str] = []
        pii_hits: list[str] = []

        for rel in rel_paths:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing audited doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"Empty audited doc: {rel}")
            head = "\n".join(text.splitlines()[:6])
            if "SPDX-License-Identifier: MPL-2.0" not in head:
                missing_spdx.append(rel)

            for lineno, line in _iter_unquoted_md_lines(text):
                for m in MD_LINK_RE.finditer(line):
                    href = m.group(1).strip().split()[0]
                    if href.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target_part = href.split("#", 1)[0]
                    if not target_part:
                        continue
                    resolved = (path.parent / target_part).resolve()
                    if not resolved.exists():
                        broken_links.append(f"{rel}:{lineno} -> {href}")

            for lineno, line in enumerate(text.splitlines(), 1):
                if FORBIDDEN_HOST_PII_RE.search(line):
                    pii_hits.append(f"{rel}:{lineno}")

        self.assertEqual(missing_spdx, [], f"Docs missing MPL-2.0 SPDX: {missing_spdx}")
        self.assertEqual(broken_links, [], f"Broken relative Markdown links: {broken_links}")
        self.assertEqual(pii_hits, [], f"Forbidden host/PII path hits: {pii_hits}")

    def test_testing_regression_docs_spdx_links_and_hygiene(self) -> None:
        reg_docs = sorted(str(p.relative_to(REPO_ROOT)) for p in REGRESSION_DIR.glob("*.md"))
        self.assertGreaterEqual(len(reg_docs), 30, "Expected FLAKES.md + >=29 RUN_*.md records")
        self.assertIn("testing/regression/FLAKES.md", reg_docs)
        self._assert_docs_clean(reg_docs)

    def test_contracts_ci_and_hooks_readmes_spdx_links_and_anchors(self) -> None:
        self._assert_docs_clean(list(EXTRA_DOCS))

        broker_text = (REPO_ROOT / "docs/contracts/security-broker.md").read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", broker_text)
        self.assertIn("clean", broker_text)

        verifier_text = (REPO_ROOT / "docs/contracts/verifier-cli.md").read_text(encoding="utf-8")
        self.assertIn("wcos-verify", verifier_text)

        ci_readme = (REPO_ROOT / "testing/ci/README.md").read_text(encoding="utf-8")
        self.assertIn("check_change_ships_test.py", ci_readme)

        hooks_readme = (REPO_ROOT / "testing/hooks/README.md").read_text(encoding="utf-8")
        self.assertIn("pre-commit", hooks_readme)


if __name__ == "__main__":
    unittest.main()
