#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 1 & 5: compat search & help topics.

Verifies:
  - Windows app metadata and common-name queries are locally indexed for
    universal search with top-3 findability via `compat_cli.search_apps()`
    and `compat_cli.suggest_alternatives()`.
  - Generated `.desktop` metadata (`desktop_metadata.py`) exposes plain-language
    searchable `Name=`, `Comment=`, and `MimeType=` fields without leaking Wine
    prefixes, hardcoded user paths, or external URLs.
  - Every compatibility troubleshooting/help topic in `installer_preflight.py`
    (`LAUNCHER_RECOVERY_ACTIONS` and `KNOWN_WINE_IMPORT_GAPS`) uses offline,
    plain-language text with one clear next step (`action_label` + `action_step`).
  - Static AST checks confirm zero network imports across all search, metadata,
    and troubleshooting modules.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
COMPAT_CENTER_JSON = APPS_DIR / "compat_center.json"
COMPAT_CLI_PY = APPS_DIR / "compat_cli.py"
DESKTOP_METADATA_PY = APPS_DIR / "desktop_metadata.py"
INSTALLER_PREFLIGHT_PY = LAUNCHER_DIR / "installer_preflight.py"
COMPAT_STATUS_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"
COMPAT_GAPS_DOC = REPO_ROOT / "docs" / "compat" / "WINE_KNOWN_GAPS.md"

URL_RE = re.compile(r"https?://", re.IGNORECASE)
FORBIDDEN_USER_PATH_TOKENS = (
    "/home/",
    "/users/",
    "c:\\users\\",
    "/workspace/",
)
FORBIDDEN_WINE_LEAKS = (
    "drive_c",
    ".wine",
    "wineprefix",
    "wineserver",
)
FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CompatSearchAndHelpTopicsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with COMPAT_CENTER_JSON.open(encoding="utf-8") as fh:
            cls.center = json.load(fh)
        cls.cli = _load_module("compat_cli_search_test", COMPAT_CLI_PY)
        cls.dm = _load_module("desktop_metadata_search_test", DESKTOP_METADATA_PY)
        cls.preflight = _load_module("installer_preflight_help_test", INSTALLER_PREFLIGHT_PY)

    def test_universal_search_top3_findability_for_representative_queries(self) -> None:
        # Representative user queries & common names must surface the expected app in top 3
        expected_top3 = {
            "7-zip": "7zip-7zr-26.06",
            "notepad": "notepadpp-x64-8.9.9.1",
            "pdf": "sumatrapdf-3.6.1-x64",
            "sqlite": "sqlite-tools-3.55.0",
            "putty": "putty-0.85",
            "keepass": "keepassxc-portable-2.7.12",
            "peazip": "peazip-portable-11.5.0",
            "qview": "qview-7.1-x64",
            "windirstat": "windirstat-2.9.3-x64",
            "winscp": "winscp-portable-6.7.2",
            "python": "cpython-3.13.17-x64",
            "ripgrep": "ripgrep-16.0.0",
        }
        for query, expected_id in expected_top3.items():
            hits = self.cli.search_apps(query, compat_center_path=COMPAT_CENTER_JSON)
            top3_ids = [h["id"] for h in hits[:3]]
            self.assertIn(
                expected_id,
                top3_ids,
                f"Query {query!r} missed {expected_id!r} in top 3: {top3_ids}",
            )

    def test_desktop_entries_expose_local_searchable_metadata_without_leaked_paths(self) -> None:
        audit = self.dm.audit_corpus_metadata(COMPAT_CENTER_JSON)
        self.assertTrue(audit["ok"], f"Corpus desktop metadata audit failed: {audit}")

        for app in self.center["apps"]:
            if app["status"] != "works":
                continue
            entry_text = self.dm.render_desktop_entry(app, f"/usr/bin/wcos-open")
            apps_by_id = {a["id"]: a for a in self.center["apps"]}
            errors = self.dm.validate_desktop_entry(entry_text, apps_by_id)
            self.assertEqual(errors, [], f"Invalid .desktop entry for {app['id']}: {errors}")

            self.assertIn(f"Name={app['name']}", entry_text)
            self.assertIn("StartupWMClass=", entry_text)
            self.assertIn(f"X-WCOS-App={app['id']}", entry_text)
            self.assertTrue(app["summary"].strip(), f"Empty summary for {app['id']}")
            self.assertIsNone(URL_RE.search(entry_text), f"External URL in .desktop for {app['id']}")
            low = entry_text.lower()
            for token in FORBIDDEN_USER_PATH_TOKENS:
                self.assertNotIn(token, low, f"User path {token!r} leaked in .desktop for {app['id']}")
            for token in FORBIDDEN_WINE_LEAKS:
                self.assertNotIn(token, low, f"Wine token {token!r} leaked in .desktop for {app['id']}")

    def test_troubleshooting_help_topics_plain_language_and_one_clear_next_step(self) -> None:
        all_codes = list(self.preflight.LAUNCHER_RECOVERY_ACTIONS.keys())
        self.assertGreaterEqual(len(all_codes), 15)

        for code in all_codes:
            guidance = self.preflight.build_recovery_guidance(code)
            self.assertEqual(guidance["schema"], "wcos-launcher-recovery-v1")
            self.assertTrue(guidance["offline_only"], f"{code} must stay offline_only")
            self.assertTrue(guidance["headline"].strip(), f"{code} missing headline")
            self.assertTrue(guidance["explanation"].strip(), f"{code} missing explanation")
            self.assertTrue(guidance["action_label"].strip(), f"{code} missing action_label")
            self.assertTrue(guidance["action_step"].strip(), f"{code} missing action_step")

            combined = " ".join(
                (
                    guidance["headline"],
                    guidance["explanation"],
                    guidance["action_label"],
                    guidance["action_step"],
                )
            )
            self.assertIsNone(URL_RE.search(combined), f"External URL in recovery help for {code}")
            low = combined.lower()
            for token in FORBIDDEN_USER_PATH_TOKENS:
                self.assertNotIn(token, low, f"User path {token!r} in recovery help for {code}")
            self.assertNotIn("traceback", low)

        # Every documented WINE gap id has a matching recovery help topic
        for gap in self.preflight.KNOWN_WINE_IMPORT_GAPS:
            gap_id = gap["gap_id"]
            guidance = self.preflight.build_recovery_guidance(gap_id)
            self.assertEqual(guidance["code"], gap_id)
            self.assertTrue(guidance["offline_only"])
            self.assertTrue(guidance["action_step"].strip())

    def test_compat_alternatives_and_docs_stay_offline_and_verified(self) -> None:
        alt = self.cli.suggest_alternatives("sqlitebrowser-3.13.1-x86", compat_center_path=COMPAT_CENTER_JSON)
        self.assertTrue(alt["ok"])
        suggestion_ids = [s["id"] for s in alt["suggestions"]]
        self.assertIn("sqlite-tools-3.55.0", suggestion_ids)
        for s in alt["suggestions"]:
            self.assertEqual(s["status"], "works", f"Unverified alternative suggested: {s}")
            self.assertTrue(s["reason"].strip())
            self.assertIsNone(URL_RE.search(s["reason"]))

        for doc in (COMPAT_STATUS_DOC, COMPAT_GAPS_DOC):
            self.assertTrue(doc.is_file(), f"Missing doc: {doc}")
            low = doc.read_text(encoding="utf-8").lower()
            for token in FORBIDDEN_USER_PATH_TOKENS:
                self.assertNotIn(token, low, f"{doc.name} contains hardcoded user path {token!r}")

    def test_zero_hardcoded_user_paths_and_zero_network_imports_ast(self) -> None:
        for py_path in (
            COMPAT_CLI_PY,
            DESKTOP_METADATA_PY,
            INSTALLER_PREFLIGHT_PY,
            Path(__file__).resolve(),
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")


if __name__ == "__main__":
    unittest.main()
