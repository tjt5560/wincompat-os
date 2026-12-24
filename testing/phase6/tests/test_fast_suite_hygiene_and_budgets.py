# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only hygiene and budget guardrails for all `fast` entries in testing/smoke/suite.toml
and static AST zero-network imports across all testing/phase6/tests/test_*.py files.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
PHASE6_TESTS_DIR = REPO_ROOT / "testing" / "phase6" / "tests"

ALLOWED_FAST_TAGS = frozenset(
    {
        "fast",
        "kernel",
        "compat",
        "security",
        "shell",
        "testing",
        "privacy",
        "app-corpus",
        "fuzz",
        "rust",
        "sanitizer",
    }
)
OWNER_AREA_TAGS = frozenset({"kernel", "compat", "security", "shell", "testing", "privacy"})
MAX_FAST_TIMEOUT_S = 300
MAX_PHASE6_TIMEOUT_S = 60
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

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


class FastSuiteHygieneAndBudgetsTests(unittest.TestCase):
    def _load_suite(self) -> list[dict]:
        with SUITE_TOML.open("rb") as fh:
            data = tomllib.load(fh)
        entries = data.get("test", [])
        self.assertTrue(entries, "suite.toml must define tests")
        return entries

    def test_unique_ids_and_zero_duplicate_fast_commands(self) -> None:
        entries = self._load_suite()
        names = [str(e.get("name", "")).strip() for e in entries]
        self.assertTrue(all(names), "every suite.toml entry must have a non-empty name")
        dup_names = sorted(k for k, v in Counter(names).items() if v > 1)
        self.assertEqual(dup_names, [], f"duplicate test names in suite.toml: {dup_names}")

        fast_entries = [e for e in entries if "fast" in e.get("tags", [])]
        self.assertGreaterEqual(len(fast_entries), 100)
        norm_cmds = [" ".join(str(e.get("cmd", "")).split()) for e in fast_entries]
        self.assertTrue(all(norm_cmds), "every fast entry must have a non-empty cmd")
        dup_cmds = sorted(k for k, v in Counter(norm_cmds).items() if v > 1)
        self.assertEqual(dup_cmds, [], f"duplicate commands across fast entries: {dup_cmds}")

    def test_fast_entries_have_bounded_timeouts_and_valid_owner_tags(self) -> None:
        entries = self._load_suite()
        fast_entries = [e for e in entries if "fast" in e.get("tags", [])]

        for entry in fast_entries:
            name = entry["name"]
            tags = entry.get("tags", [])
            self.assertIsInstance(tags, list, f"{name}: tags must be a list")
            for tag in tags:
                self.assertIsInstance(tag, str, f"{name}: tag must be str")
                self.assertRegex(tag, TAG_RE, f"{name}: malformed tag {tag!r}")
                self.assertIn(
                    tag,
                    ALLOWED_FAST_TAGS,
                    f"{name}: unrecognized tag {tag!r} (update ALLOWED_FAST_TAGS if intentional)",
                )
            self.assertTrue(
                set(tags) & OWNER_AREA_TAGS,
                f"{name}: fast entry must include an owner/area tag from {sorted(OWNER_AREA_TAGS)}",
            )

            timeout = entry.get("timeout")
            if timeout is not None:
                self.assertIsInstance(timeout, int, f"{name}: timeout must be an integer")
                self.assertFalse(isinstance(timeout, bool), f"{name}: timeout must not be bool")
                self.assertGreaterEqual(timeout, 1, f"{name}: timeout must be >= 1s")
                self.assertLessEqual(
                    timeout,
                    MAX_FAST_TIMEOUT_S,
                    f"{name}: fast timeout {timeout}s exceeds {MAX_FAST_TIMEOUT_S}s cap",
                )

            if name.startswith("testing.phase6."):
                self.assertIsNotNone(timeout, f"{name}: Phase 6 fast entry must declare explicit timeout")
                self.assertLessEqual(
                    timeout,
                    MAX_PHASE6_TIMEOUT_S,
                    f"{name}: Phase 6 timeout {timeout}s exceeds {MAX_PHASE6_TIMEOUT_S}s cap",
                )

    def test_zero_network_imports_across_all_phase6_tests(self) -> None:
        test_files = sorted(PHASE6_TESTS_DIR.glob("test_*.py"))
        self.assertGreaterEqual(len(test_files), 8, "expected >= 8 Phase 6 test modules")
        for path in test_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            bad = sorted(roots & FORBIDDEN_NET_MODULES)
            self.assertEqual(
                bad,
                [],
                f"Forbidden network imports in {path.relative_to(REPO_ROOT)}: {bad}",
            )


if __name__ == "__main__":
    unittest.main()
