#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for git hooks, tools/install-deps.sh, and ci/README.md.

Covers:
  - testing/hooks/README.md
  - testing/hooks/commit-msg
  - testing/hooks/commit_guard.py
  - testing/hooks/pre-commit
  - testing/hooks/pre-merge-commit
  - tools/install-deps.sh
  - ci/README.md
"""

from __future__ import annotations

import ast
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOOKS_DIR = REPO_ROOT / "testing" / "hooks"
HOOKS_README = HOOKS_DIR / "README.md"
COMMIT_MSG = HOOKS_DIR / "commit-msg"
COMMIT_GUARD = HOOKS_DIR / "commit_guard.py"
PRE_COMMIT = HOOKS_DIR / "pre-commit"
PRE_MERGE_COMMIT = HOOKS_DIR / "pre-merge-commit"
INSTALL_DEPS = REPO_ROOT / "tools" / "install-deps.sh"
CI_README = REPO_ROOT / "ci" / "README.md"

SH_HOOKS = (COMMIT_MSG, PRE_COMMIT, PRE_MERGE_COMMIT)
EXEC_TARGETS = (COMMIT_MSG, COMMIT_GUARD, PRE_COMMIT, PRE_MERGE_COMMIT, INSTALL_DEPS)
ALL_TARGETS = (HOOKS_README, COMMIT_MSG, COMMIT_GUARD, PRE_COMMIT, PRE_MERGE_COMMIT, INSTALL_DEPS, CI_README)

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

URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)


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


class TestHooksInstallDepsAndCiReadmeContract(unittest.TestCase):
    def test_executable_bits_syntax_spdx_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        for path in (*EXEC_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(executable=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                self.assertTrue(
                    path.stat().st_mode & stat.S_IXUSR,
                    f"{rel} must be executable",
                )

        spdx_map = {
            COMMIT_MSG: "MIT",
            COMMIT_GUARD: "MIT",
            PRE_COMMIT: "MIT",
            PRE_MERGE_COMMIT: "MIT",
            INSTALL_DEPS: "MPL-2.0",
            this_file: "MPL-2.0",
        }
        for path, spdx_id in spdx_map.items():
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(spdx=rel):
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
                self.assertIn(
                    f"SPDX-License-Identifier: {spdx_id}",
                    head,
                    f"Expected SPDX-License-Identifier: {spdx_id} in {rel}",
                )

        for sh_path in SH_HOOKS:
            rel = str(sh_path.relative_to(REPO_ROOT))
            with self.subTest(sh_syntax=rel):
                cp = subprocess.run(["sh", "-n", str(sh_path)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)

        cp_bash = subprocess.run(["bash", "-n", str(INSTALL_DEPS)], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(cp_bash.returncode, 0, msg=cp_bash.stdout + cp_bash.stderr)

        for py_path in (COMMIT_GUARD, this_file):
            rel = str(py_path.relative_to(REPO_ROOT))
            with self.subTest(py=rel):
                py_compile.compile(str(py_path), doraise=True)
                net = _imported_roots(py_path) & FORBIDDEN_NETWORK_MODULES
                self.assertEqual(net, set(), f"Forbidden network imports in {rel}: {net}")

    def test_pre_commit_and_pre_merge_commit_privacy_guardrails(self) -> None:
        pc_text = PRE_COMMIT.read_text(encoding="utf-8")
        for token in (
            "#!/bin/sh",
            "set -u",
            "python3 testing/privacy/privacy_lint.py",
            "^privacy-lint: OK$",
            "exit 1",
            "testing/docs/check_docs_consistency.py",
        ):
            self.assertIn(token, pc_text, f"Missing {token!r} in pre-commit")

        pmc_text = PRE_MERGE_COMMIT.read_text(encoding="utf-8")
        self.assertIn("#!/bin/sh", pmc_text)
        self.assertIn('exec "$(dirname "$0")/pre-commit" "$@"', pmc_text)

        for dep in (
            "testing/privacy/privacy_lint.py",
            "testing/docs/check_docs_consistency.py",
            "testing/ci/check_change_ships_test.py",
        ):
            self.assertTrue((REPO_ROOT / dep).is_file(), f"Hook dependency missing: {dep}")

    def test_commit_msg_commit_guard_and_hooks_readme_contract(self) -> None:
        cm_text = COMMIT_MSG.read_text(encoding="utf-8")
        self.assertIn("#!/bin/sh", cm_text)
        self.assertIn("testing/hooks/commit_guard.py", cm_text)
        self.assertIn("exit 0", cm_text)

        cg_text = COMMIT_GUARD.read_text(encoding="utf-8")
        for token in (
            "check_change_ships_test.py",
            "git",
            "--cached",
            "No-Test: <reason>",
            "return 0",
        ):
            self.assertIn(token, cg_text, f"Missing {token!r} in commit_guard.py")

        readme = HOOKS_README.read_text(encoding="utf-8")
        for token in (
            "`pre-commit`",
            "`pre-merge-commit`",
            "`commit-msg`",
            "make install-hooks",
            "git config core.hooksPath testing/hooks",
            "--no-verify",
            "testing/privacy/privacy_lint.py",
            "testing/ci/check_change_ships_test.py",
            "testing/docs/check_docs_consistency.py",
        ):
            self.assertIn(token, readme, f"Missing {token!r} in testing/hooks/README.md")

    def test_install_deps_and_ci_readme_parity(self) -> None:
        deps_text = INSTALL_DEPS.read_text(encoding="utf-8")
        for token in (
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "DEBIAN_FRONTEND=noninteractive",
            "build-essential",
            "git",
            "make",
            "python3",
            "gcc-mingw-w64-x86-64",
            "qemu-system-x86",
            "busybox-static",
            "cpio",
            "xz-utils",
        ):
            self.assertIn(token, deps_text, f"Missing {token!r} in tools/install-deps.sh")

        ci_text = CI_README.read_text(encoding="utf-8")
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file())
        for token in (
            ".github/workflows/ci.yml",
            "make check",
            "private repo stays",
            "no remote",
            "JUnit XML",
        ):
            self.assertIn(token, ci_text, f"Missing {token!r} in ci/README.md")

    def test_zero_secrets_pii_and_url_hygiene(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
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
                if path != this_file:
                    self.assertIsNone(URL_SCHEME_RE.search(text), f"Hardcoded URL found in {rel}")


if __name__ == "__main__":
    unittest.main()
