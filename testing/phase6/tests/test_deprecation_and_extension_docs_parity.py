# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only parity tests for Phase 6 Exit 3 and FUTURE_STRUCTURE Area 6:
every documented public extension point (themes, compatibility reports/profiles,
D-Bus security interface, shared settings schema) and versioned contract has live
documentation, consistent schema versions, and registered fast tests in suite.toml.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"
CONTRACTS_README = REPO_ROOT / "docs" / "contracts" / "README.md"
FUTURE_STRUCTURE = REPO_ROOT / "docs" / "roadmap" / "FUTURE_STRUCTURE.md"
TRIED_AND_DROPPED = REPO_ROOT / "docs" / "TRIED_AND_DROPPED.md"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
CONTRACT_ROW_RE = re.compile(
    r"^\|\s*\[([^\]]+)\]\(([^)]+)\)\s*\|\s*([0-9]+\.[0-9]+)\s*\|[^|]*\|[^|]*\|\s*(active|draft|superseded)\s*\|\s*`([^`]+)`\s*\|$",
    re.MULTILINE,
)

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

PUBLIC_EXTENSION_POINTS = {
    "themes": {
        "docs": {
            "docs/shell/THEME_AUTHORING.md": (
                "Aurora",
                "Glass Silk",
                "Dusk Ridges",
                "@wcos_base",
                "WCAG",
            ),
        },
        "suite_tests": (
            "shell.native.theme-pack-validation-unit",
            "shell.native.single-home-theme-fallback-unit",
        ),
    },
    "compat_reports_and_profiles": {
        "docs": {
            "docs/compat/HOW_TO_REPORT_APP_COMPAT.md": (
                "wcos-compat-report-v1",
                "compat_center.json",
                "compat_cli.py",
            ),
            "docs/compat/COMPATIBILITY_LIST.md": (
                "Works",
                "Unstable",
            ),
        },
        "suite_tests": (
            "compat.profile-schema-migration-parity-unit",
            "compat.reporting-pipeline-e2e-unit",
            "compat.compat-list-sync-unit",
        ),
    },
    "dbus_security_interface": {
        "docs": {
            "docs/contracts/security-broker.md": (
                "org.wcos.Security1",
                "Version",
                "GetStatus",
                "Scan",
            ),
        },
        "suite_tests": (
            "testing.contracts.security-broker",
            "security.dbus-contract-evolution-help-unit",
        ),
    },
    "shared_settings_schema": {
        "docs": {
            "docs/ARCHITECTURE.md": (
                "settings.toml",
                "unknown keys ignored",
            ),
            "docs/DEPENDENCIES.md": (
                "shared settings schema",
                "settings.toml",
            ),
            "installer/README.md": (
                "answer_file.py",
                "safe defaults",
            ),
        },
        "suite_tests": (
            "shell.native.contextual-help-settings-fuzz-unit",
            "installer.answer-file-unit",
        ),
    },
}


def _find_broken_local_links(doc_path: Path) -> list[str]:
    text = doc_path.read_text(encoding="utf-8")
    broken: list[str] = []
    for raw in LINK_RE.findall(text):
        target = raw.strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = target.split("#", 1)[0].strip()
        if not rel:
            continue
        resolved = (doc_path.parent / rel).resolve()
        if not resolved.exists():
            broken.append(f"{doc_path.relative_to(REPO_ROOT)} -> {target}")
    return broken


class DeprecationAndExtensionDocsParityTests(unittest.TestCase):
    def test_public_extension_points_have_live_docs_and_registered_fast_tests(self) -> None:
        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        by_name = {entry["name"]: entry for entry in suite_data.get("test", [])}

        for area, spec in PUBLIC_EXTENSION_POINTS.items():
            docs_map = spec["docs"]
            self.assertTrue(docs_map, f"{area}: expected at least one doc")
            for rel_doc, tokens in docs_map.items():
                doc_path = REPO_ROOT / rel_doc
                self.assertTrue(doc_path.is_file(), f"{area}: missing doc {rel_doc}")
                text = doc_path.read_text(encoding="utf-8")
                self.assertGreater(len(text.strip()), 100, f"{area}: doc {rel_doc} is too short")
                for tok in tokens:
                    self.assertIn(tok, text, f"{area}: {rel_doc} missing required token {tok!r}")
                broken = _find_broken_local_links(doc_path)
                self.assertEqual(broken, [], f"{area}: broken local links: {broken}")

            suite_tests = spec["suite_tests"]
            self.assertTrue(suite_tests, f"{area}: expected at least one suite.toml test")
            for test_name in suite_tests:
                self.assertIn(test_name, by_name, f"{area}: missing suite.toml test {test_name!r}")
                self.assertIn(
                    "fast",
                    by_name[test_name].get("tags", []),
                    f"{area}: suite.toml test {test_name!r} must carry the 'fast' tag",
                )

    def test_versioned_contracts_index_and_deprecation_policy_parity(self) -> None:
        self.assertTrue(CONTRACTS_README.is_file(), "docs/contracts/README.md missing")
        self.assertTrue(FUTURE_STRUCTURE.is_file(), "docs/roadmap/FUTURE_STRUCTURE.md missing")
        self.assertTrue(TRIED_AND_DROPPED.is_file(), "docs/TRIED_AND_DROPPED.md missing")

        readme_txt = CONTRACTS_README.read_text(encoding="utf-8")
        self.assertIn("MAJOR.MINOR", readme_txt)
        self.assertIn("breaking change raises MAJOR", readme_txt)
        self.assertIn("additive, compatible change raises MINOR", readme_txt)

        rows = CONTRACT_ROW_RE.findall(readme_txt)
        self.assertGreaterEqual(len(rows), 2, f"expected >= 2 versioned contracts, got {rows}")
        for name, rel_md, ver, _status, rel_test in rows:
            md_path = (CONTRACTS_README.parent / rel_md).resolve()
            self.assertTrue(md_path.is_file(), f"contract {name!r}: missing doc {rel_md}")
            md_txt = md_path.read_text(encoding="utf-8")
            self.assertIn(f"| version | {ver} |", md_txt, f"contract {name!r}: version mismatch in {rel_md}")
            test_path = REPO_ROOT / rel_test
            self.assertTrue(test_path.is_file(), f"contract {name!r}: missing test file {rel_test}")

        fs_txt = FUTURE_STRUCTURE.read_text(encoding="utf-8")
        for expected in (
            "documented, versioned interfaces",
            "deprecation policy",
            "Every public extension point has documentation and at least one test",
        ):
            self.assertIn(expected, fs_txt, f"FUTURE_STRUCTURE.md missing Area 6 clause {expected!r}")

    def test_extension_schema_versions_match_live_code(self) -> None:
        compat_report_src = (REPO_ROOT / "compat" / "apps" / "compat_report.py").read_text(encoding="utf-8")
        self.assertIn("wcos-compat-report-v1", compat_report_src)

        answer_file_src = (REPO_ROOT / "installer" / "answer_file.py").read_text(encoding="utf-8")
        self.assertIn("schema_version: int = 1", answer_file_src)
        allowlist_txt = (REPO_ROOT / "installer" / "package_allowlist.toml").read_text(encoding="utf-8")
        self.assertIn("schema_version = 1", allowlist_txt)

        wcos_dbus_src = (REPO_ROOT / "security" / "scanner-proto" / "wcos_dbus.py").read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", wcos_dbus_src)

        oobe_src = (REPO_ROOT / "shell" / "native" / "src" / "oobe.rs").read_text(encoding="utf-8")
        self.assertIn('"schema_version"', oobe_src)

    def test_zero_network_imports_ast(self) -> None:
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
