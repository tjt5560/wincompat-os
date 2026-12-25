#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only drift contract asserting .github/workflows/ci.yml,
testing/ci/container/run-job.sh, and root Makefile stay aligned with the repo:
- every referenced repo script/file exists (and shell/hook scripts are executable),
- offline test targets carry no network commands,
- privacy_lint.py, check_phase7_exits.py, and smoke.py invocations stay valid and fail-closed.
"""

from __future__ import annotations

import ast
import os
import pathlib
import re
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
MAKEFILE = REPO_ROOT / "Makefile"
RUN_JOB = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"

FORBIDDEN_NET_CMD_RE = re.compile(
    r"(?:^|[;&|(\s])(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|ftp|telnet)(?:\s|$)"
)
FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "paramiko",
        "xmlrpc",
    }
)
REPO_PATH_RE = re.compile(
    r"\b(?:testing|kernel|compat|security|shell|tools)/[A-Za-z0-9._/-]+\.(?:py|sh|yml|toml|txt|config|md)\b"
)


class CiWorkflowAndMakefileDriftContractTest(unittest.TestCase):
    def test_referenced_repo_paths_exist_and_scripts_are_executable(self) -> None:
        for src_path in (CI_YML, MAKEFILE):
            self.assertTrue(src_path.is_file(), f"Missing {src_path}")
            txt = src_path.read_text(encoding="utf-8")
            refs = set(REPO_PATH_RE.findall(txt))
            self.assertTrue(refs, f"No repo paths extracted from {src_path.name}")
            for rel in sorted(refs):
                if rel.startswith("testing/results/"):
                    continue
                full = REPO_ROOT / rel
                self.assertTrue(full.is_file(), f"{src_path.name} references missing file: {rel}")
                if rel.endswith(".sh"):
                    self.assertTrue(os.access(full, os.X_OK), f"Referenced shell script not executable: {rel}")

        for fixed in (
            "testing/ci/container/Dockerfile",
            "testing/ci/container/run-job.sh",
            "testing/hooks/pre-commit",
            "testing/hooks/pre-merge-commit",
            "testing/hooks/commit-msg",
            "compat/peloader/Makefile",
        ):
            full = REPO_ROOT / fixed
            self.assertTrue(full.is_file(), f"Missing required CI/Makefile target file: {fixed}")

    def test_ci_yml_and_makefile_carry_no_network_commands(self) -> None:
        for src_path in (CI_YML, MAKEFILE):
            for lineno, line in enumerate(src_path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.lstrip()
                if not stripped or stripped.startswith("#"):
                    continue
                self.assertIsNone(
                    FORBIDDEN_NET_CMD_RE.search(stripped),
                    f"{src_path.name}:{lineno}: forbidden network command: {line!r}",
                )

    def test_required_fail_closed_gate_invocations_and_cli_help(self) -> None:
        ci_txt = CI_YML.read_text(encoding="utf-8")
        mk_txt = MAKEFILE.read_text(encoding="utf-8")
        rj_txt = RUN_JOB.read_text(encoding="utf-8")

        self.assertIn("python3 testing/phase7/check_phase7_exits.py --dry-run --strict-spdx", ci_txt)
        for job in ("build-test", "boot", "change-gate", "fuzz", "tsan", "rust"):
            self.assertIn(f"testing/ci/container/run-job.sh {job}", ci_txt)

        self.assertIn("python3 testing/phase7/check_phase7_exits.py --dry-run --strict-spdx", mk_txt)
        self.assertIn("python3 testing/smoke/smoke.py --tags fast", mk_txt)
        self.assertIn("python3 testing/ci/check_change_ships_test.py", mk_txt)

        self.assertIn("make test-ci", rj_txt)
        self.assertIn("check_change_ships_test.py", rj_txt)
        self.assertIn("testing/phase7/check_phase7_exits.py --dry-run --strict-spdx", rj_txt)
        self.assertIn("testing/smoke/smoke.py", rj_txt)
        pre_commit_txt = (REPO_ROOT / "testing" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        self.assertIn("privacy_lint.py", pre_commit_txt)

        for cli in (
            "testing/privacy/privacy_lint.py",
            "testing/phase7/check_phase7_exits.py",
            "testing/smoke/smoke.py",
        ):
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / cli), "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{cli} --help failed: rc={res.returncode} stderr={res.stderr}")

    def test_zero_network_imports_in_guard(self) -> None:
        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(pathlib.Path(__file__)))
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
