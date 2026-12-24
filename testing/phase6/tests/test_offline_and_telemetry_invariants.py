# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fast host-only unit tests for Phase 6 offline-by-default and telemetry invariants."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PHASE6_DIR = REPO_ROOT / "testing" / "phase6"
TESTER_BUNDLE = REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
NETWORK_QUIET = REPO_ROOT / "testing" / "smoke" / "network_quiet.py"
UPDATE_CHECK = REPO_ROOT / "security" / "scanner-proto" / "wcos_update_check.py"
SECURITY_STATUS = REPO_ROOT / "security" / "scanner-proto" / "security_center_status.py"
OPEN_GATE = REPO_ROOT / "security" / "scanner-proto" / "wcos_open_gate.py"
CRASH_ROLLBACK = REPO_ROOT / "security" / "scanner-proto" / "crash_rollback.py"

FORBIDDEN_ALL_NET_MODULES = frozenset(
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

FORBIDDEN_HTTP_CLIENT_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

# Matches concrete external URLs (scheme + non-empty host), not bare scheme prefixes like "https://"
EXTERNAL_URL_RE = re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9.-]+(?::\d+)?(?:/[^\s'\"\)\]]*)?")


def _ast_imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _string_literal_external_urls(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for match in EXTERNAL_URL_RE.findall(node.value):
                hits.append(match)
    return hits


class OfflineAndTelemetryInvariantsTests(unittest.TestCase):
    def test_official_source_stays_empty(self) -> None:
        self.assertTrue(UPDATE_CHECK.is_file(), f"missing {UPDATE_CHECK}")
        tree = ast.parse(UPDATE_CHECK.read_text(encoding="utf-8"), filename=str(UPDATE_CHECK))
        found = False
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "OFFICIAL_SOURCE":
                        found = True
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(
                            node.value.value,
                            "",
                            "wcos_update_check.OFFICIAL_SOURCE must stay empty by default",
                        )
        self.assertTrue(found, "OFFICIAL_SOURCE assignment not found in wcos_update_check.py")

    def test_telemetry_and_crash_reporting_off_by_default(self) -> None:
        sc_src = SECURITY_STATUS.read_text(encoding="utf-8")
        self.assertIn(
            '"telemetry_enabled": False',
            sc_src,
            "security_center_status.py must keep telemetry_enabled False by default",
        )
        og_src = OPEN_GATE.read_text(encoding="utf-8")
        self.assertRegex(
            og_src,
            re.compile(r"^\s*enabled\s*:\s*bool\s*=\s*False\b", re.MULTILINE),
            "wcos_open_gate.py must keep DN-0005 gate off by default",
        )
        self.assertTrue(CRASH_ROLLBACK.is_file(), f"missing {CRASH_ROLLBACK}")
        self.assertEqual(
            _ast_imported_roots(CRASH_ROLLBACK) & FORBIDDEN_ALL_NET_MODULES,
            set(),
            "crash_rollback.py must stay strictly offline with zero network imports",
        )
        self.assertEqual(
            _string_literal_external_urls(CRASH_ROLLBACK),
            [],
            "crash_rollback.py must not hardcode external crash-reporting URLs",
        )

    def test_no_hardcoded_external_urls_in_shipping_scripts(self) -> None:
        targets = sorted(PHASE6_DIR.rglob("*.py")) + [
            TESTER_BUNDLE,
            NETWORK_QUIET,
            UPDATE_CHECK,
            SECURITY_STATUS,
        ]
        for path in targets:
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                self.assertTrue(path.is_file(), f"missing {path}")
                urls = _string_literal_external_urls(path)
                self.assertEqual(
                    urls,
                    [],
                    f"{path.relative_to(REPO_ROOT)} contains hardcoded external URL(s): {urls}",
                )

    def test_zero_network_imports_in_phase6_and_tester_bundle(self) -> None:
        phase6_py = sorted(PHASE6_DIR.rglob("*.py"))
        self.assertGreaterEqual(len(phase6_py), 4)
        for path in phase6_py + [TESTER_BUNDLE]:
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                bad = _ast_imported_roots(path) & FORBIDDEN_ALL_NET_MODULES
                self.assertEqual(
                    bad,
                    set(),
                    f"{path.relative_to(REPO_ROOT)} imports forbidden network module(s): {sorted(bad)}",
                )

        bad_nq = _ast_imported_roots(NETWORK_QUIET) & FORBIDDEN_HTTP_CLIENT_MODULES
        self.assertEqual(
            bad_nq,
            set(),
            f"testing/smoke/network_quiet.py imports forbidden HTTP/client module(s): {sorted(bad_nq)}",
        )


if __name__ == "__main__":
    unittest.main()
