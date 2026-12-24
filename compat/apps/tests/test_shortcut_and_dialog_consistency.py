#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 3 & 5: shortcut & dialog consistency.

Verifies:
  - Standard Windows-app shortcuts (copy, paste, cut, undo, redo, find, select-all,
    save, close-tab) are not hijacked by global compositor bindings in
    `shell/session/labwc/rc.xml`, while `Alt+F4` maps consistently to `Close`
    and `Alt+Tab` to `NextWindow`.
  - Every documented compatibility gap (`GAP-001`..`GAP-007`) in
    `docs/compat/WINE_KNOWN_GAPS.md` and `KNOWN_WINE_IMPORT_GAPS` provides
    offline plain-language contextual help with one clear next action.
  - Every non-`Works` app in `compat/apps/compat_center.json` exposes a
    plain-language caveat, a verified `Works` alternative, and consistent
    graceful-prompt metadata via `installer_preflight.build_graceful_prompt()`.
  - Zero network imports (static AST check).
"""

from __future__ import annotations

import ast
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LABWC_RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"
WINE_KNOWN_GAPS_MD = REPO_ROOT / "docs" / "compat" / "WINE_KNOWN_GAPS.md"
HOW_TO_REPORT_MD = REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md"
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"

sys.path.insert(0, str(LAUNCHER_DIR))
import installer_preflight as ip  # noqa: E402

# Standard Windows in-app shortcuts that must reach Windows apps unintercepted
WINDOWS_APP_EDIT_SHORTCUTS = {
    "c-c": "Copy",
    "c-v": "Paste",
    "c-x": "Cut",
    "c-z": "Undo",
    "c-y": "Redo",
    "c-f": "Find",
    "c-a": "Select All",
    "c-s": "Save",
    "c-w": "Close Tab",
}

FORBIDDEN_DIALOG_JARGON = (
    "traceback",
    "o_nofollow",
    "e_lfanew",
    "errno",
    "syscall",
    "ioctl",
    "segfault",
    "nullptr",
    "wineprefix",
    "drive_c",
    "http://",
    "https://",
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


class ShortcutAndDialogConsistencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with COMPAT_CENTER_JSON.open(encoding="utf-8") as fh:
            cls.apps = json.load(fh)["apps"]
        cls.gaps_doc = WINE_KNOWN_GAPS_MD.read_text(encoding="utf-8")
        cls.report_doc = HOW_TO_REPORT_MD.read_text(encoding="utf-8")

    def test_windows_app_shortcuts_do_not_clash_with_shell_bindings(self) -> None:
        self.assertTrue(LABWC_RC_XML.is_file(), f"Missing {LABWC_RC_XML}")
        root = ET.parse(LABWC_RC_XML).getroot()
        bindings: dict[str, list[str]] = {}
        for elem in root.iter():
            if elem.tag.endswith("keybind"):
                key = elem.attrib.get("key", "").strip().lower()
                actions = [a.attrib.get("name", "") for a in elem if a.tag.endswith("action")]
                if key:
                    bindings[key] = actions

        # In-app editing/navigation shortcuts must not be globally hijacked by labwc
        for key, label in WINDOWS_APP_EDIT_SHORTCUTS.items():
            self.assertNotIn(
                key,
                bindings,
                f"Shell rc.xml hijacks Windows app shortcut {label} ({key}): {bindings.get(key)}",
            )

        # Standard Windows window-management shortcuts remain consistent
        self.assertIn("Close", bindings.get("a-f4", []), "Alt+F4 must map to Close")
        self.assertIn("NextWindow", bindings.get("a-tab", []), "Alt+Tab must map to NextWindow")

    def test_every_known_gap_has_doc_and_plain_language_one_action_help(self) -> None:
        # Every GAP-00N documented in WINE_KNOWN_GAPS.md must be tracked cleanly
        doc_gap_ids = sorted(set(re.findall(r"\bGAP-\d{3}\b", self.gaps_doc)))
        self.assertGreaterEqual(len(doc_gap_ids), 7, f"Expected GAP-001..GAP-007, found {doc_gap_ids}")
        for gap_id in ("GAP-001", "GAP-002", "GAP-003", "GAP-004", "GAP-005", "GAP-006", "GAP-007"):
            self.assertIn(gap_id, doc_gap_ids)

        # Every automated preflight gap maps to one plain-language offline recovery action
        preflight_gap_ids = sorted({g["gap_id"] for g in ip.KNOWN_WINE_IMPORT_GAPS})
        self.assertEqual(
            preflight_gap_ids,
            ["GAP-001", "GAP-003", "GAP-004", "GAP-005", "GAP-006", "GAP-007"],
        )
        for gap_id in preflight_gap_ids:
            self.assertIn(gap_id, ip.LAUNCHER_RECOVERY_ACTIONS, f"{gap_id} missing from LAUNCHER_RECOVERY_ACTIONS")
            rec = ip.build_recovery_guidance(gap_id, tested_apps=self.apps)
            self.assertTrue(rec["offline_only"])
            for field in ("headline", "explanation", "action_label", "action_step"):
                val = rec[field]
                self.assertIsInstance(val, str)
                self.assertTrue(val.strip(), f"Empty {field} for {gap_id}")
                low = val.lower()
                for bad in FORBIDDEN_DIALOG_JARGON:
                    self.assertNotIn(bad, low, f"Jargon {bad!r} in {gap_id}.{field}: {val!r}")

    def test_every_non_works_corpus_app_has_plain_language_caveat_and_verified_alternative(self) -> None:
        non_works = [a for a in self.apps if a.get("status") != "works"]
        self.assertGreaterEqual(len(non_works), 1)
        works_ids = {a["id"] for a in self.apps if a.get("status") == "works"}

        for app in non_works:
            summary = app.get("summary", "")
            self.assertIsInstance(summary, str)
            self.assertTrue(summary.strip(), f"{app['id']} missing plain-language summary")
            low = summary.lower()
            for bad in FORBIDDEN_DIALOG_JARGON:
                self.assertNotIn(bad, low, f"{app['id']}.summary contains jargon {bad!r}: {summary!r}")

            alt = app.get("alternative")
            self.assertIsInstance(alt, dict, f"{app['id']} missing tested alternative")
            self.assertIn(alt.get("id"), works_ids, f"{app['id']} alternative must be a verified Works app")

            # Graceful prompt surfaces the verified alternative consistently
            fake_pf = {
                "installer_kind": "app",
                "arch": app.get("arch", "x86"),
                "is_installer": False,
                "can_try_anyway": True,
                "try_anyway_via": "wcos-run",
                "code": "ok",
                "message": summary,
            }
            prompt = ip.build_graceful_prompt(fake_pf, app=app, tested_apps=self.apps)
            self.assertIsNotNone(prompt["tested_alternative"])
            self.assertEqual(prompt["tested_alternative"]["id"], alt["id"])
            self.assertEqual(prompt["try_anyway_via"], "wcos-run")

        # Any GPU fallback notes on corpus entries stay plain-language and offline
        for app in self.apps:
            note = app.get("gpu_fallback_note", "")
            if note:
                low = note.lower()
                for bad in FORBIDDEN_DIALOG_JARGON:
                    self.assertNotIn(bad, low, f"{app['id']}.gpu_fallback_note contains {bad!r}")

    def test_offline_compat_help_docs_cover_local_triage(self) -> None:
        self.assertIn("compat_cli.py triage", self.report_doc)
        self.assertIn("compat_cli.py check", self.report_doc)
        self.assertIn("offline", self.report_doc.lower())

    def test_zero_network_imports_ast(self) -> None:
        for path in (LAUNCHER_DIR / "installer_preflight.py", Path(__file__).resolve()):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")


if __name__ == "__main__":
    unittest.main()
