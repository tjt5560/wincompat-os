# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fast host-only guardrails for Phase 6 Exit 3 (LICENSE/SPDX) and Area 6 maintainability."""

from __future__ import annotations

import ast
import hashlib
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ROOT_LICENSE = REPO_ROOT / "LICENSE"
MPL_LICENSE = REPO_ROOT / "LICENSES" / "MPL-2.0.txt"
CONTRIBUTING = REPO_ROOT / "CONTRIBUTING.md"
MAKEFILE = REPO_ROOT / "Makefile"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
PHASE6_TESTS_DIR = REPO_ROOT / "testing" / "phase6" / "tests"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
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

MAKE_TARGET_DEF_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", re.MULTILINE)
BACKTICK_MAKE_RE = re.compile(r"`make\s+([^`]+)`")
REPO_SCRIPT_RE = re.compile(r"(?<![A-Za-z0-9_./-])((?:testing|compat|kernel|security|shell|installer)/[A-Za-z0-9_./-]+\.(?:py|sh))\b")


class SpdxAndContribGuardrailsTests(unittest.TestCase):
    def test_licenses_mpl2_matches_root_license(self) -> None:
        for path in (ROOT_LICENSE, MPL_LICENSE):
            self.assertTrue(path.is_file() and not path.is_symlink(), f"missing regular file {path}")
        root_bytes = ROOT_LICENSE.read_bytes()
        mpl_bytes = MPL_LICENSE.read_bytes()
        self.assertGreater(len(root_bytes), 1000)
        self.assertIn(b"Mozilla Public License Version 2.0", mpl_bytes)
        self.assertEqual(
            hashlib.sha256(root_bytes).hexdigest(),
            hashlib.sha256(mpl_bytes).hexdigest(),
            "LICENSES/MPL-2.0.txt must match root LICENSE byte-for-byte",
        )

    def test_contributing_make_targets_and_scripts_exist(self) -> None:
        contrib_txt = CONTRIBUTING.read_text(encoding="utf-8")
        mk_txt = MAKEFILE.read_text(encoding="utf-8")
        defined_targets = set(MAKE_TARGET_DEF_RE.findall(mk_txt))
        self.assertTrue(defined_targets)

        invocations = BACKTICK_MAKE_RE.findall(contrib_txt)
        self.assertTrue(invocations, "expected make commands in CONTRIBUTING.md")
        for args_str in invocations:
            tokens = args_str.split()
            if tokens[:1] == ["-C"] and len(tokens) >= 3:
                sub_dir = REPO_ROOT / tokens[1]
                sub_mk = sub_dir / "Makefile"
                self.assertTrue(sub_mk.is_file(), f"missing sub-Makefile {sub_mk}")
                sub_targets = set(MAKE_TARGET_DEF_RE.findall(sub_mk.read_text(encoding="utf-8")))
                self.assertIn(tokens[2], sub_targets, f"missing target {tokens[2]!r} in {sub_mk}")
                continue
            for tok in tokens:
                if tok.startswith("-") or "=" in tok:
                    continue
                self.assertIn(
                    tok,
                    defined_targets,
                    f"CONTRIBUTING.md references missing Makefile target {tok!r}",
                )

        self.assertIn("testing/privacy/privacy_lint.py", contrib_txt)
        self.assertTrue((REPO_ROOT / "testing/privacy/privacy_lint.py").is_file())

    def test_suite_toml_has_no_orphan_or_missing_test_paths(self) -> None:
        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        entries = suite_data.get("test", [])
        self.assertTrue(entries)

        all_cmds: list[str] = []
        for entry in entries:
            cmd = str(entry.get("cmd", ""))
            all_cmds.append(cmd)
            for rel in REPO_SCRIPT_RE.findall(cmd):
                full = REPO_ROOT / rel
                self.assertTrue(
                    full.is_file(),
                    f"suite.toml entry {entry.get('name')!r} references missing script {rel!r}",
                )

        joined_cmds = "\n".join(all_cmds)
        for p6_test in sorted(PHASE6_TESTS_DIR.glob("test_*.py")):
            rel = str(p6_test.relative_to(REPO_ROOT))
            self.assertIn(
                rel,
                joined_cmds,
                f"Phase 6 test file {rel!r} is orphaned (not registered in testing/smoke/suite.toml)",
            )

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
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
