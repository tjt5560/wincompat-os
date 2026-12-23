#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/desktop_metadata.py (Phase 3 desktop integration)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import desktop_metadata as dm  # noqa: E402


class DesktopMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.apps = json.loads(dm.COMPAT_CENTER_JSON.read_text(encoding="utf-8"))["apps"]
        cls.by_id = {a["id"]: a for a in cls.apps}

    def test_wine_app_id_and_window_hints(self) -> None:
        self.assertEqual(dm.wine_app_id_for_exe(r"C:\Program Files\Notepad++\notepad++.exe"), "notepad++.exe")
        self.assertEqual(dm.wine_app_id_for_exe("/opt/wcos/DB Browser for SQLite.exe"), "db browser for sqlite.exe")
        self.assertEqual(dm.wine_app_id_for_exe("bad\n\rname\x07.exe"), "bad name .exe")

        hints = dm.window_hints_for_app(self.by_id["qview-7.1-x64"])
        self.assertEqual(hints["app_id"], "qview.exe")
        self.assertEqual(hints["startup_wm_class"], "qview.exe")
        self.assertEqual(hints["display_backend"], "wayland")
        self.assertEqual(hints["forbidden_env"], ["DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET"])

    def test_normalize_window_title_strips_drive_prefix_and_controls(self) -> None:
        self.assertEqual(
            dm.normalize_window_title(r"Z:\tmp\npp-hello.txt - Notepad++"),
            "npp-hello.txt - Notepad++",
        )
        self.assertEqual(dm.normalize_window_title("Line1\nLine2\x1b[31m"), "Line1 Line2 [31m")
        self.assertLessEqual(len(dm.normalize_window_title("A" * 200)), 120)

    def test_match_window_to_app_exact_stem_ambiguous_and_no_title_spoof(self) -> None:
        # Exact match (case-insensitive)
        m1 = dm.match_window_to_app({"app_id": "qView.exe", "title": "photo.png"}, self.apps)
        self.assertIsNotNone(m1)
        self.assertEqual(m1["id"], "qview-7.1-x64")

        # .exe-stripped match
        m2 = dm.match_window_to_app({"app_id": "SumatraPDF", "title": "doc.pdf"}, self.apps)
        self.assertIsNotNone(m2)
        self.assertEqual(m2["id"], "sumatrapdf-3.6.1-x64")

        # Untrusted title alone must NEVER match an app
        self.assertIsNone(dm.match_window_to_app({"app_id": "", "title": "qView"}, self.apps))
        self.assertIsNone(dm.match_window_to_app({"app_id": "evil.exe", "title": "SumatraPDF"}, self.apps))

        # Ambiguous shared app_id (x64 + x86 Notepad++) returns None unless narrowed
        self.assertIsNone(dm.match_window_to_app({"app_id": "notepad++.exe", "title": "new 1"}, self.apps))
        only_x64 = [a for a in self.apps if a["id"] != "notepadpp-x86-8.9.9.1"]
        m3 = dm.match_window_to_app({"app_id": "notepad++.exe", "title": "new 1"}, only_x64)
        self.assertIsNotNone(m3)
        self.assertEqual(m3["id"], "notepadpp-x64-8.9.9.1")

    def test_render_and_validate_gui_console_and_installer_entries(self) -> None:
        # GUI with spaces in exe path and MIME associations
        db_app = self.by_id["sqlitebrowser-3.13.1-x86"]
        db_txt = dm.render_desktop_entry(db_app, "/opt/wcos/DB Browser for SQLite.exe")
        self.assertIn('Exec=/usr/bin/wcos-open start "/opt/wcos/DB Browser for SQLite.exe" %f', db_txt)
        self.assertIn("StartupWMClass=db browser for sqlite.exe", db_txt)
        self.assertIn("MimeType=application/vnd.sqlite3;application/x-sqlite3;", db_txt)
        self.assertIn("Terminal=false", db_txt)
        self.assertEqual(dm.validate_desktop_entry(db_txt, self.by_id), [])

        # Console app
        z_app = self.by_id["7zip-7zr-26.06"]
        z_txt = dm.render_desktop_entry(z_app, "/opt/wcos/7zr.exe")
        self.assertIn("Terminal=true", z_txt)
        self.assertNotIn("MimeType=", z_txt)
        self.assertEqual(dm.validate_desktop_entry(z_txt, self.by_id), [])

        # Installer app must set NoDisplay=true
        inst_app = self.by_id["7zip-x64-installer-26.06"]
        inst_txt = dm.render_desktop_entry(inst_app, "/opt/wcos/7z2606-x64.exe")
        self.assertIn("NoDisplay=true", inst_txt)
        self.assertEqual(dm.validate_desktop_entry(inst_txt, self.by_id), [])

    def test_validate_desktop_entry_rejects_unsafe_or_malformed_entries(self) -> None:
        # Direct wine invocation
        bad_wine = (
            "[Desktop Entry]\nType=Application\nName=Bad\nExec=/usr/bin/wine /opt/a.exe\n"
            "StartupWMClass=7zr.exe\nX-WCOS-App=7zip-7zr-26.06\n"
        )
        self.assertTrue(any("wcos-open or wcos-run" in p for p in dm.validate_desktop_entry(bad_wine, self.by_id)))

        # DISPLAY= injection (DN-0003 violation)
        bad_env = (
            "[Desktop Entry]\nType=Application\nName=Bad\nExec=env DISPLAY=:0 /usr/bin/wcos-open start /opt/a.exe\n"
            "StartupWMClass=7zr.exe\nX-WCOS-App=7zip-7zr-26.06\n"
        )
        self.assertTrue(any("display environment" in p for p in dm.validate_desktop_entry(bad_env, self.by_id)))

        # --anyway prompt bypass
        bad_anyway = (
            "[Desktop Entry]\nType=Application\nName=Bad\nExec=/usr/bin/wcos-open start --anyway /opt/a.exe\n"
            "StartupWMClass=7zr.exe\nX-WCOS-App=7zip-7zr-26.06\n"
        )
        self.assertTrue(any("--anyway" in p for p in dm.validate_desktop_entry(bad_anyway, self.by_id)))

        # Mismatched StartupWMClass + bad MimeType + missing trailing semicolon
        bad_meta = (
            "[Desktop Entry]\nType=Application\nName=Bad\nExec=/usr/bin/wcos-open start /opt/a.exe\n"
            "StartupWMClass=wrong.exe\nX-WCOS-App=7zip-7zr-26.06\nMimeType=text/plain;not a mime\n"
        )
        probs = dm.validate_desktop_entry(bad_meta, self.by_id)
        self.assertTrue(any("StartupWMClass" in p for p in probs))
        self.assertTrue(any("end with ';'" in p for p in probs))
        self.assertTrue(any("invalid MimeType" in p for p in probs))

        # Installer missing NoDisplay=true
        bad_inst = (
            "[Desktop Entry]\nType=Application\nName=Inst\nExec=/usr/bin/wcos-open start /opt/7z.exe\n"
            "StartupWMClass=7z2606-x64.exe\nX-WCOS-App=7zip-x64-installer-26.06\n"
        )
        self.assertTrue(any("NoDisplay=true" in p for p in dm.validate_desktop_entry(bad_inst, self.by_id)))

        # CR/NUL injection
        self.assertTrue(any("CR or NUL" in p for p in dm.validate_desktop_entry("[Desktop Entry]\r\n", self.by_id)))

    def test_committed_corpus_audit_and_cli_json(self) -> None:
        rep = dm.audit_corpus_metadata(dm.COMPAT_CENTER_JSON)
        self.assertTrue(rep["ok"], f"unexpected problems: {rep['problems']}")
        self.assertEqual(rep["apps_checked"], 24)
        self.assertEqual(rep["gui_apps_with_mime"], 7)
        self.assertIn("notepad++.exe", rep["shared_wm_classes"])

        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "compat/apps/desktop_metadata.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["apps_checked"], 24)


if __name__ == "__main__":
    unittest.main()
