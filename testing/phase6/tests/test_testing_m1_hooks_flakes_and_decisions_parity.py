#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity guard for Testing M1 spec, Git hooks, flakes register,
PR template, and Testing/CI decisions D-0034..D-0036.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import os
import re
import stat
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

AUDITED_DOCS = [
    REPO_ROOT / "testing/M1_SPEC.md",
    REPO_ROOT / "testing/hooks/README.md",
    REPO_ROOT / "testing/regression/FLAKES.md",
    REPO_ROOT / ".github/pull_request_template.md",
    REPO_ROOT / "docs/decisions/D-0034-ci-host.md",
    REPO_ROOT / "docs/decisions/D-0035-gitleaks-config-owner.md",
    REPO_ROOT / "docs/decisions/D-0036-licence-allowlist.md",
]

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


class TestTestingM1HooksFlakesAndDecisionsParity(unittest.TestCase):
    def test_testing_m1_spec_parity(self) -> None:
        m1 = (REPO_ROOT / "testing/M1_SPEC.md").read_text(encoding="utf-8")
        for token in (
            "testing/smoke/suite.toml",
            "testing/smoke/smoke.py",
            "kernel/boot/boot-test.sh",
            ".github/workflows/ci.yml",
            "testing/smoke/phase1/pending.sh",
            "testing/ci/pc_queue.py",
            "ci_local.sh",
            "--require-non-root",
            "build_artifacts",
            "booted_images",
            "Every change ships a test",
        ):
            self.assertIn(token, m1)

        for rel in (
            "testing/smoke/suite.toml",
            "testing/smoke/smoke.py",
            "kernel/boot/boot-test.sh",
            ".github/workflows/ci.yml",
            "testing/smoke/phase1/pending.sh",
            "testing/ci/pc_queue.py",
            "testing/ci/ci_local.sh",
            "testing/regression/RUN_20261215-081157-box-0217.md",
            "docs/adr/0004-reliability-and-fault-isolation.md",
            "docs/adr/0006-owner-decisions-2026-12-14.md",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing M1-referenced file: {rel}")

        smoke_py = (REPO_ROOT / "testing/smoke/smoke.py").read_text(encoding="utf-8")
        for tok in ("--require-non-root", "build_artifacts", "booted_images"):
            self.assertIn(tok, smoke_py)

    def test_hooks_readme_and_executables_parity(self) -> None:
        readme = (REPO_ROOT / "testing/hooks/README.md").read_text(encoding="utf-8")
        for token in (
            "`pre-commit`",
            "`pre-merge-commit`",
            "`commit-msg`",
            "commit_guard.py",
            "testing/privacy/privacy_lint.py",
            "testing/docs/check_docs_consistency.py",
            "testing/ci/check_change_ships_test.py",
            "make install-hooks",
            "git config core.hooksPath testing/hooks",
            "make test-ci",
        ):
            self.assertIn(token, readme)

        hooks_dir = REPO_ROOT / "testing/hooks"
        for exe in ("pre-commit", "pre-merge-commit", "commit-msg", "commit_guard.py"):
            p = hooks_dir / exe
            self.assertTrue(p.is_file(), f"Missing hook file: {exe}")
            self.assertTrue(os.stat(p).st_mode & stat.S_IXUSR, f"Hook not executable: {exe}")
        self.assertTrue((hooks_dir / "test_hooks.py").is_file())

        pre_commit = (hooks_dir / "pre-commit").read_text(encoding="utf-8")
        self.assertIn("testing/privacy/privacy_lint.py", pre_commit)
        self.assertIn("privacy-lint: OK", pre_commit)
        self.assertIn("testing/docs/check_docs_consistency.py", pre_commit)

        pre_merge = (hooks_dir / "pre-merge-commit").read_text(encoding="utf-8")
        self.assertIn("pre-commit", pre_merge)

        commit_msg = (hooks_dir / "commit-msg").read_text(encoding="utf-8")
        self.assertIn("commit_guard.py", commit_msg)
        self.assertIn("exit 0", commit_msg)

        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("install-hooks:", makefile)
        self.assertIn("git config core.hooksPath testing/hooks", makefile)
        self.assertIn("test-ci:", makefile)
        self.assertIn("testing/hooks", makefile)

    def test_flakes_register_and_pr_template_parity(self) -> None:
        flakes = (REPO_ROOT / "testing/regression/FLAKES.md").read_text(encoding="utf-8")
        self.assertIn(
            "| test | symptom | first seen (ET) | suspected cause | owner | status |",
            flakes,
        )
        rows = [
            line for line in flakes.splitlines()
            if line.startswith("| ") and not line.startswith("| test |")
        ]
        self.assertGreaterEqual(len(rows), 2)
        self.assertIn("security.scanner-proto", flakes)
        self.assertIn("boot.qemu.wcos-kernel", flakes)

        pr_tpl = (REPO_ROOT / ".github/pull_request_template.md").read_text(encoding="utf-8")
        for heading in (
            "## What and why",
            "## Areas touched",
            "## Test evidence",
            "## Provenance",
            "## Certifications",
            "## Reviewer checks (maintainers)",
        ):
            self.assertIn(heading, pr_tpl)
        for token in (
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
            "`make test`",
            "`make smoke`",
            "`make smoke-all`",
            "Signed-off-by:",
            "Developer Certificate of Origin 1.1",
            "Originality:",
            "Taint:",
        ):
            self.assertIn(token, pr_tpl)

        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("test:", "smoke:", "smoke-all:"):
            self.assertRegex(makefile, rf"(?m)^{re.escape(target)}")

    def test_decisions_d0034_d0035_d0036_parity(self) -> None:
        d34 = (REPO_ROOT / "docs/decisions/D-0034-ci-host.md").read_text(encoding="utf-8")
        self.assertIn("- id: D-0034", d34)
        self.assertIn("- status: accepted", d34)
        self.assertIn("GitHub Actions", d34)
        self.assertTrue((REPO_ROOT / ".github/workflows/ci.yml").is_file())

        d35 = (REPO_ROOT / "docs/decisions/D-0035-gitleaks-config-owner.md").read_text(encoding="utf-8")
        self.assertIn("- id: D-0035", d35)
        self.assertIn("- status: accepted", d35)
        self.assertIn(".gitleaks.toml", d35)
        self.assertTrue((REPO_ROOT / ".gitleaks.toml").is_file())
        privacy_lint = (REPO_ROOT / "testing/privacy/privacy_lint.py").read_text(encoding="utf-8")
        self.assertIn(".gitleaks.toml", privacy_lint)

        d36 = (REPO_ROOT / "docs/decisions/D-0036-licence-allowlist.md").read_text(encoding="utf-8")
        self.assertIn("- id: D-0036", d36)
        self.assertIn("- status: accepted", d36)
        allowlist = (REPO_ROOT / "docs/LICENSE_ALLOWLIST.md").read_text(encoding="utf-8")
        for lic in (
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "Unicode-3.0",
            "MPL-2.0",
            "NCSA",
            "LGPL",
            "Wine",
            "7-Zip",
        ):
            self.assertIn(lic, d36)
            self.assertIn(lic, allowlist)

    def test_relative_markdown_links_and_zero_network_ast(self) -> None:
        for doc in AUDITED_DOCS:
            text = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link in {doc.relative_to(REPO_ROOT)}: {target}",
                )

        for py_path in (
            Path(__file__),
            REPO_ROOT / "testing/hooks/commit_guard.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
