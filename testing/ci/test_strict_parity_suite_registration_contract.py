#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only regression guard asserting every tracked *strict_parity*.py contract
test across kernel/, compat/, security/, shell/, and testing/ is registered in
testing/smoke/suite.toml with SPDX header and fast/ResourceWarning hygiene.
"""

from __future__ import annotations

import ast
import pathlib
import subprocess
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
TEAM_ROOTS = ("kernel/", "compat/", "security/", "shell/", "testing/")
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


def _tracked_strict_parity_tests() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", *TEAM_ROOTS],
        cwd=str(REPO_ROOT),
        text=True,
    ).splitlines()
    return sorted(
        rel
        for rel in out
        if rel.endswith(".py") and "strict_parity" in pathlib.Path(rel).name
    )


class StrictParitySuiteRegistrationContractTest(unittest.TestCase):
    def test_every_tracked_strict_parity_test_is_registered_in_suite_toml(self) -> None:
        files = _tracked_strict_parity_tests()
        self.assertGreaterEqual(len(files), 82)
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        tests = suite.get("test", [])
        self.assertTrue(tests, "suite.toml has no [[test]] entries")

        missing: list[str] = []
        missing_spdx: list[str] = []
        bad_entries: list[str] = []
        for rel in files:
            p = REPO_ROOT / rel
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:5])
            if "SPDX-License-Identifier:" not in head:
                missing_spdx.append(rel)
            matches = [t for t in tests if rel in str(t.get("cmd", ""))]
            if not matches:
                missing.append(rel)
                continue
            for entry in matches:
                tags = entry.get("tags", [])
                if "fast" not in tags:
                    bad_entries.append(f"{entry.get('name')}: missing 'fast' tag")
                if "-W error::ResourceWarning" not in str(entry.get("cmd", "")):
                    bad_entries.append(f"{entry.get('name')}: missing -W error::ResourceWarning")

        self.assertEqual(missing_spdx, [], f"Missing SPDX headers: {missing_spdx}")
        self.assertEqual(missing, [], f"Unregistered *strict_parity*.py suites: {missing}")
        self.assertEqual(bad_entries, [], f"Non-compliant suite.toml entries: {bad_entries}")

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
