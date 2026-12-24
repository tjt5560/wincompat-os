#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for CI rust_check, hypothesis_check, change-gate, and CI unit suites.

Covers without duplicating test_ci_fuzz_tsan_and_data_partition_contract.py or
test_ci_container_requirements_and_queue_contract.py:
  - testing/ci/rust_check.py
  - testing/ci/hypothesis_check.py
  - testing/ci/check_change_ships_test.py
  - testing/ci/test_privacy_lint.py
  - testing/ci/test_rust_deny_exceptions.py
  - testing/ci/test_rust_exemption.py
  - testing/ci/test_make_test_rust_optout.py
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
CI_DIR = REPO_ROOT / "testing" / "ci"

RUST_CHECK = CI_DIR / "rust_check.py"
HYPOTHESIS_CHECK = CI_DIR / "hypothesis_check.py"
CHANGE_GATE = CI_DIR / "check_change_ships_test.py"
TEST_PRIVACY_LINT = CI_DIR / "test_privacy_lint.py"
TEST_RUST_DENY = CI_DIR / "test_rust_deny_exceptions.py"
TEST_RUST_EXEMPTION = CI_DIR / "test_rust_exemption.py"
TEST_MAKE_RUST_OPTOUT = CI_DIR / "test_make_test_rust_optout.py"

ALL_TARGETS = (
    RUST_CHECK,
    HYPOTHESIS_CHECK,
    CHANGE_GATE,
    TEST_PRIVACY_LINT,
    TEST_RUST_DENY,
    TEST_RUST_EXEMPTION,
    TEST_MAKE_RUST_OPTOUT,
)

UNIT_TEST_TARGETS = (
    TEST_PRIVACY_LINT,
    TEST_RUST_DENY,
    TEST_RUST_EXEMPTION,
    TEST_MAKE_RUST_OPTOUT,
)

SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
LICENSE_ALLOWLIST = REPO_ROOT / "docs" / "LICENSE_ALLOWLIST.md"
DENY_TOML = REPO_ROOT / "testing" / "rust" / "deny.toml"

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
        "xmlrpc",
    }
)

VALID_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(MPL-2\.0|MIT)\b")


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


def _has_testcase_subclass(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Attribute) and base.attr == "TestCase":
                    return True
                if isinstance(base, ast.Name) and base.id == "TestCase":
                    return True
    return False


class TestCiRustHypothesisAndPrivacyLintContract(unittest.TestCase):
    def test_spdx_syntax_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
                self.assertRegex(head, VALID_SPDX_RE, f"Missing SPDX header in {rel}")
                py_compile.compile(str(path), doraise=True)
                net = _imported_roots(path) & FORBIDDEN_NETWORK_MODULES
                self.assertEqual(net, set(), f"Forbidden network imports in {rel}: {net}")

        for exe_path in (RUST_CHECK, CHANGE_GATE, this_file):
            with self.subTest(exe=str(exe_path.relative_to(REPO_ROOT))):
                self.assertTrue(
                    exe_path.stat().st_mode & stat.S_IXUSR,
                    f"{exe_path.name} must be executable",
                )
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(this_file.read_text(encoding="utf-8").splitlines()[:5]),
        )

    def test_rust_check_offline_locked_gates_and_allowlist_parity(self) -> None:
        self.assertTrue(LICENSE_ALLOWLIST.is_file())
        self.assertTrue(DENY_TOML.is_file())
        text = RUST_CHECK.read_text(encoding="utf-8")
        for marker in (
            "--locked",
            "--offline",
            "--frozen",
            "-D",
            "warnings",
            "LICENSE_ALLOWLIST.md",
            "deny.toml",
            '"fmt"',
            '"clippy"',
            '"test"',
            '"license"',
            '"fuzz"',
        ):
            self.assertIn(marker, text, f"rust_check.py missing required marker: {marker}")

        proc = subprocess.run(
            [sys.executable, str(RUST_CHECK), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for flag in ("--smoke", "--root", "--gate", "--libfuzzer"):
            self.assertIn(flag, proc.stdout)

    def test_hypothesis_check_and_change_gate_contracts(self) -> None:
        hyp_text = HYPOTHESIS_CHECK.read_text(encoding="utf-8")
        for marker in (
            "database=None",
            "sys.exit(77)",
            "def roundtrip(",
            "def must_fail(",
            "false property caught",
        ):
            self.assertIn(marker, hyp_text, f"hypothesis_check.py missing marker: {marker}")

        cg_text = CHANGE_GATE.read_text(encoding="utf-8")
        for marker in ("No-Test:", "PR_BODY", '"test"', '"exempt"', '"source"', '"other"'):
            self.assertIn(marker, cg_text, f"check_change_ships_test.py missing marker: {marker}")

        proc = subprocess.run(
            [sys.executable, str(CHANGE_GATE), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for flag in ("--base", "--head", "--per-commit", "--json"):
            self.assertIn(flag, proc.stdout)

    def test_four_ci_unit_suites_discoverable_and_registered(self) -> None:
        suite_text = SUITE_TOML.read_text(encoding="utf-8")
        self.assertIn("name = \"testing.ci.unit\"", suite_text)
        self.assertIn("testing/ci", suite_text)
        for test_path in UNIT_TEST_TARGETS:
            rel = str(test_path.relative_to(REPO_ROOT))
            with self.subTest(suite=rel):
                self.assertTrue(test_path.name.startswith("test_") and test_path.name.endswith(".py"))
                self.assertTrue(
                    _has_testcase_subclass(test_path),
                    f"{rel} must define at least one unittest.TestCase subclass",
                )

    def test_zero_secrets_and_zero_pii_across_targets(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        import privacy_lint as pl  # type: ignore
        import secret_leak_audit as sla  # type: ignore

        patterns = pl.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        for path in ALL_TARGETS:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                text = path.read_text(encoding="utf-8")
                secret_hits = sla.scan_text_for_secrets(text, rel)
                self.assertEqual(secret_hits, [], f"Secret hits in {rel}: {secret_hits}")
                for label, rx in patterns:
                    m = re.search(rx, text, re.IGNORECASE)
                    self.assertIsNone(m, f"Privacy pattern {label!r} matched in {rel}")


if __name__ == "__main__":
    unittest.main()
