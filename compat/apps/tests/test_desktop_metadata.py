#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/desktop_metadata.py (Phase 3 desktop integration)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import os
import shlex
import json
import tomllib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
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

    def test_atomic_register_and_unregister_desktop_and_mimeapps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dm-reg-") as td:
            apps_dir = Path(td) / "applications"
            mimeapps = Path(td) / "mimeapps.list"
            mimeapps.write_text(
                "[Default Applications]\ntext/plain=org.example.Editor.desktop;\n\n"
                "[Added Associations]\ntext/plain=org.example.Editor.desktop;\n",
                encoding="utf-8",
            )
            npp = self.by_id["notepadpp-x64-8.9.9.1"]
            dest = dm.register_desktop_entry(npp, "/opt/wcos/npp64/notepad++.exe", apps_dir, mimeapps, self.by_id)
            self.assertEqual(dest.name, "wcos-notepadpp-x64-8.9.9.1.desktop")
            self.assertTrue(dest.is_file())
            self.assertEqual(dm.validate_desktop_entry(dest.read_text(encoding="utf-8"), self.by_id), [])

            # Re-registering must be idempotent (no duplicate desktop ids in mimeapps.list)
            dm.register_desktop_entry(npp, "/opt/wcos/npp64/notepad++.exe", apps_dir, mimeapps, self.by_id)
            mtxt = mimeapps.read_text(encoding="utf-8")
            self.assertIn("[Default Applications]\ntext/plain=org.example.Editor.desktop;", mtxt)
            self.assertEqual(mtxt.count("wcos-notepadpp-x64-8.9.9.1.desktop"), 4)  # 4 MIME types, once each

            # Unregister removes .desktop and prunes only this app from mimeapps.list
            self.assertTrue(dm.unregister_desktop_entry("notepadpp-x64-8.9.9.1", apps_dir, mimeapps))
            self.assertFalse(dest.exists())
            mtxt2 = mimeapps.read_text(encoding="utf-8")
            self.assertNotIn("wcos-notepadpp-x64-8.9.9.1.desktop", mtxt2)
            self.assertIn("text/plain=org.example.Editor.desktop;", mtxt2)

    def test_register_refuses_symlinks_traversal_and_invalid_entries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dm-sec-") as td:
            root = Path(td)
            apps_dir = root / "applications"
            apps_dir.mkdir()
            npp = self.by_id["notepadpp-x64-8.9.9.1"]

            # Symlinked target .desktop refused
            victim = root / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            (apps_dir / "wcos-notepadpp-x64-8.9.9.1.desktop").symlink_to(victim)
            with self.assertRaises(ValueError):
                dm.register_desktop_entry(npp, "/opt/wcos/npp64/notepad++.exe", apps_dir, None, self.by_id)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

            # Symlinked mimeapps.list refused
            (apps_dir / "wcos-notepadpp-x64-8.9.9.1.desktop").unlink()
            bad_mime = root / "mimeapps.list"
            bad_mime.symlink_to(victim)
            with self.assertRaises(ValueError):
                dm.register_desktop_entry(npp, "/opt/wcos/npp64/notepad++.exe", apps_dir, bad_mime, self.by_id)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

            # Unsafe compat_id traversal rejected
            with self.assertRaises(ValueError):
                dm.desktop_entry_filename("../evil")

            # Invalid app (not in apps_by_id) fails validation before touching disk
            bad_app = dict(npp, id="unknown-app-id")
            with self.assertRaises(ValueError):
                dm.register_desktop_entry(bad_app, "/opt/wcos/npp64/notepad++.exe", apps_dir, None, self.by_id)
            self.assertFalse((apps_dir / "wcos-unknown-app-id.desktop").exists())

    def test_disambiguate_shared_startup_wm_class_via_installed_entries_and_exe_hint(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dm-disambig-") as td:
            apps_dir = Path(td) / "applications"
            npp64 = self.by_id["notepadpp-x64-8.9.9.1"]
            npp86 = self.by_id["notepadpp-x86-8.9.9.1"]

            # Only x64 installed -> notepad++.exe resolves unambiguously to x64
            dm.register_desktop_entry(npp64, "/opt/wcos/npp64/notepad++.exe", apps_dir, None, self.by_id)
            inst1 = dm.parse_installed_desktop_entries(apps_dir)
            m1 = dm.match_window_to_installed({"app_id": "notepad++.exe", "title": "new 1 - Notepad++"}, inst1)
            self.assertIsNotNone(m1)
            self.assertEqual(m1["X-WCOS-App"], "notepadpp-x64-8.9.9.1")

            # Both x64 and x86 installed -> without exe_path_hint returns None; with hint disambiguates cleanly
            dm.register_desktop_entry(npp86, "/opt/wcos/npp86/notepad++.exe", apps_dir, None, self.by_id)
            inst2 = dm.parse_installed_desktop_entries(apps_dir)
            self.assertIsNone(
                dm.match_window_to_installed({"app_id": "notepad++.exe", "title": "new 1 - Notepad++"}, inst2)
            )
            m_x86 = dm.match_window_to_installed(
                {"app_id": "notepad++.exe", "title": "new 1 - Notepad++"},
                inst2,
                exe_path_hint="/opt/wcos/npp86/notepad++.exe",
            )
            self.assertIsNotNone(m_x86)
            self.assertEqual(m_x86["X-WCOS-App"], "notepadpp-x86-8.9.9.1")

    def test_phase3_exit2_window_lifecycle_pass_for_npp_and_corpus_gui_apps(self) -> None:
        cases = [
            ("notepad++.exe", r"Z:\tmp\npp-hello.txt - Notepad++", "npp-hello.txt - Notepad++"),
            ("SumatraPDF.exe", r"Z:\docs\guide.pdf - SumatraPDF", "guide.pdf - SumatraPDF"),
            ("qView.exe", "photo.png - qView", "photo.png - qView"),
            ("DB Browser for SQLite.exe", "DB Browser for SQLite - sample.db", "sample.db"),
        ]
        for idx, (app_id, raw_title, expect_sub) in enumerate(cases, start=1):
            tr = dm.WindowLifecycleTracker()
            tr.open_window(idx, app_id, raw_title, geometry=(100, 80, 960, 640))
            tr.set_states(idx, {"activated"})
            tr.set_geometry(idx, 220, 140, 960, 640)  # move
            tr.set_states(idx, {"minimized"})
            tr.set_states(idx, {"activated"})         # restore
            tr.set_states(idx, {"activated", "maximized"})
            tr.set_geometry(idx, 0, 0, 1280, 748)     # maximized resize
            tr.set_states(idx, {"activated"})         # unmaximize
            tr.close_window(idx)
            self.assertEqual(dm.judge_phase3_exit2_lifecycle(tr, app_id, expect_sub), [], app_id)

    def test_phase3_exit2_window_lifecycle_catches_missing_ops_ghost_window_and_invalid_events(self) -> None:
        tr = dm.WindowLifecycleTracker()
        tr.open_window(1, "notepad++.exe", "new 1 - Notepad++", geometry=(50, 50, 800, 600))
        # Missing move/minimize/maximize and still active (ghost window)
        probs = dm.judge_phase3_exit2_lifecycle(tr, "notepad++.exe", "new 1 - Notepad++")
        self.assertTrue(any("move" in p for p in probs))
        self.assertTrue(any("minimize" in p for p in probs))
        self.assertTrue(any("maximize" in p for p in probs))
        self.assertTrue(any("close" in p for p in probs))
        self.assertTrue(any("lingering active" in p for p in probs))

        # Invalid states / geometry / post-close updates raise ValueError
        with self.assertRaises(ValueError):
            tr.set_states(1, {"bogus_state"})
        with self.assertRaises(ValueError):
            tr.set_geometry(1, 0, 0, 0, 500)
        tr.close_window(1)
        with self.assertRaises(ValueError):
            tr.update_title(1, "after close")

    def test_corpus_compat_center_and_desktop_metadata_stay_in_sync(self) -> None:
        gen_path = REPO_ROOT / "compat/apps/gen_compat_center.py"
        spec = importlib.util.spec_from_file_location("gen_compat_center_sync", gen_path)
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)

        corpus = tomllib.loads((REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))
        committed_raw = (REPO_ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8")
        generated_raw = gen.desktop_data(corpus)
        self.assertEqual(committed_raw, generated_raw, "compat_center.json drifted from gen_compat_center.py")

        corpus_entries = corpus.get("app", []) + corpus.get("bundle", [])
        apps = json.loads(committed_raw)["apps"]
        self.assertEqual(len(apps), len(corpus_entries))
        self.assertEqual(len(apps), 24)

        by_id = {a["id"]: a for a in apps}
        for app in apps:
            self.assertTrue(app["exe"], app["id"])
            hints = dm.window_hints_for_app(app)
            self.assertEqual(app["startup_wm_class"], hints["startup_wm_class"], app["id"])
            self.assertEqual(app["mime_types"], list(dm.mime_types_for_app(app)), app["id"])
            self.assertEqual(app["terminal"], app["kind"] == "console", app["id"])
            self.assertEqual(app["wayland_ready"], app["kind"] == "gui" and app["status"] == "works", app["id"])
            for mt in app["mime_types"]:
                self.assertIsNotNone(dm.MIME_TOKEN_RE.fullmatch(mt), f"{app['id']}: {mt}")
            if app["kind"] != "gui":
                self.assertEqual(app["mime_types"], [], app["id"])
            rendered = dm.render_desktop_entry(app, f"/opt/wcos/app/{app['exe']}")
            self.assertEqual(dm.validate_desktop_entry(rendered, by_id), [], app["id"])

        # Fail-closed: invalid exe name / control char causes desktop_data() to raise ValueError
        bad_corpus = {"app": [
            {"id": "bad-wm", "display_name": "Bad", "version": "1", "arch": "x64", "kind": "gui",
             "file": "bad\nname.exe", "status": "not-run"}
        ]}
        with self.assertRaises(ValueError):
            gen.desktop_data(bad_corpus)


class CorpusGuiRoundTripTests(unittest.TestCase):
    """End-to-end host contract: wcos-open register/unregister -> .desktop + mimeapps.list -> compat_center.json across all corpus GUI apps."""

    def setUp(self) -> None:
        loader = importlib.machinery.SourceFileLoader("wcos_open_gui_rt", str(REPO_ROOT / "compat/launcher/wcos-open"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        self.O = mod

        self.corpus = tomllib.loads((REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))
        self.committed = json.loads((REPO_ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        self.gui_apps = [a for a in self.committed["apps"] if a["kind"] == "gui"]

    def _run_open(self, data_path: Path, data_home: Path, *args: str, env_override: dict | None = None):
        env = {"XDG_DATA_HOME": str(data_home)}
        if env_override:
            env.update(env_override)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(self.O, "DATA", str(data_path)),              mock.patch.dict(os.environ, env),              contextlib.redirect_stdout(out),              contextlib.redirect_stderr(err):
            rc = self.O.main(list(args))
        raw = out.getvalue().strip()
        return rc, (json.loads(raw) if raw else None), err.getvalue()

    def test_all_corpus_gui_apps_register_and_unregister_round_trip(self) -> None:
        corpus_gui_ids = {
            e["id"] for e in (self.corpus.get("app", []) + self.corpus.get("bundle", []))
            if e.get("kind") == "gui"
        }
        self.assertEqual({a["id"] for a in self.gui_apps}, corpus_gui_ids)
        self.assertGreaterEqual(len(self.gui_apps), 10)

        with tempfile.TemporaryDirectory(prefix="wcos-gui-rt-") as td:
            root = Path(td)
            data_home = root / "xdg-data"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)
            mimeapps = apps_dir / "mimeapps.list"
            mimeapps.write_text(
                "[Default Applications]\ntext/plain=org.example.Keep.desktop;\n",
                encoding="utf-8",
            )

            # Build per-app dummy EXEs matching the committed compat_center.json metadata
            exe_by_id: dict[str, Path] = {}
            patched_apps = []
            for app in self.committed["apps"]:
                copy_app = dict(app)
                if app["kind"] == "gui":
                    app_dir = root / "installed" / app["id"]
                    app_dir.mkdir(parents=True)
                    exe = app_dir / app["exe"]
                    payload = f"MZ-dummy-{app['id']}".encode("utf-8")
                    exe.write_bytes(payload)
                    copy_app["sha256"] = hashlib.sha256(payload).hexdigest()
                    exe_by_id[app["id"]] = exe
                patched_apps.append(copy_app)

            patched_data = root / "compat_center.json"
            patched_data.write_text(json.dumps({"format": 1, "apps": patched_apps}), encoding="utf-8")
            by_id = {a["id"]: a for a in patched_apps}

            # Register every corpus GUI app via wcos-open register --json
            for app in self.gui_apps:
                exe = exe_by_id[app["id"]]
                rc, ev, err = self._run_open(patched_data, data_home, "register", "--json", str(exe))
                self.assertEqual((rc, err), (0, ""), app["id"])
                self.assertEqual(ev["event"], "registered", app["id"])
                self.assertEqual(ev["app_id"], app["id"])
                self.assertEqual(ev["startup_wm_class"], app["startup_wm_class"])
                self.assertEqual(ev["mime_types"], app["mime_types"])
                self.assertFalse(ev["terminal"])
                self.assertFalse(ev["no_display"])

                df = Path(ev["desktop_file"])
                self.assertTrue(df.is_file() and not df.is_symlink(), app["id"])
                dtxt = df.read_text(encoding="utf-8")
                self.assertEqual(dm.validate_desktop_entry(dtxt, by_id), [], app["id"])
                exec_line = next(l.split("=", 1)[1] for l in dtxt.splitlines() if l.startswith("Exec="))
                self.assertEqual(shlex.split(exec_line), ["/usr/bin/wcos-open", "start", str(exe)] + (["%f"] if app["mime_types"] else []), app["id"])

                mtxt = mimeapps.read_text(encoding="utf-8")
                for mt in app["mime_types"]:
                    self.assertIn(f"{mt}=", mtxt, app["id"])
                    self.assertIn(df.name, mtxt, app["id"])

            # Verify all 10 installed entries parse and match windows cleanly
            installed = dm.parse_installed_desktop_entries(apps_dir)
            self.assertEqual(len(installed), len(self.gui_apps))
            wm_counts: dict[str, int] = {}
            for app in self.gui_apps:
                wm_counts[app["startup_wm_class"]] = wm_counts.get(app["startup_wm_class"], 0) + 1
            for app in self.gui_apps:
                win = {"app_id": app["startup_wm_class"], "title": f"{app['name']} - sample"}
                if wm_counts[app["startup_wm_class"]] == 1:
                    matched = dm.match_window_to_installed(win, installed)
                    self.assertIsNotNone(matched, app["id"])
                    self.assertEqual(matched["X-WCOS-App"], app["id"])
                else:
                    self.assertIsNone(dm.match_window_to_installed(win, installed), app["id"])
                    matched = dm.match_window_to_installed(win, installed, exe_path_hint=str(exe_by_id[app["id"]]))
                    self.assertIsNotNone(matched, app["id"])
                    self.assertEqual(matched["X-WCOS-App"], app["id"])

            # Unregister every corpus GUI app and verify complete cleanup
            for app in self.gui_apps:
                rc, ev, err = self._run_open(patched_data, data_home, "unregister", "--json", app["id"])
                self.assertEqual((rc, err, ev["removed"]), (0, "", True), app["id"])

            self.assertEqual(dm.parse_installed_desktop_entries(apps_dir), [])
            self.assertEqual(list(apps_dir.glob("wcos-*.desktop")), [])
            final_mime = mimeapps.read_text(encoding="utf-8")
            self.assertNotIn("wcos-", final_mime)
            self.assertIn("text/plain=org.example.Keep.desktop;", final_mime)

    def test_corpus_gui_untrusted_paths_and_symlinks_rejected_fail_closed(self) -> None:
        npp = next(a for a in self.gui_apps if a["id"] == "notepadpp-x64-8.9.9.1")
        sumatra = next(a for a in self.gui_apps if a["id"] == "sumatrapdf-3.6.1-x64")

        with tempfile.TemporaryDirectory(prefix="wcos-gui-sec-") as td:
            root = Path(td)
            data_home = root / "xdg-data"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)

            exe = root / npp["exe"]
            exe.write_bytes(b"MZ-npp-sec")
            sha = hashlib.sha256(exe.read_bytes()).hexdigest()
            data_path = root / "compat_center.json"
            data_path.write_text(json.dumps({
                "format": 1,
                "apps": [dict(npp, sha256=sha), dict(sumatra, sha256="0" * 64)],
            }), encoding="utf-8")

            # 1. Symlinked exe refused
            link_exe = root / "link.exe"
            link_exe.symlink_to(exe)
            rc, ev, _ = self._run_open(data_path, data_home, "register", "--json", str(link_exe))
            self.assertEqual((rc, ev), (2, None))

            # 2. Relative / traversal XDG_DATA_HOME refused
            for bad_home in ("relative/xdg", str(root / "xdg-data" / ".." / "escape")):
                rc, ev, _ = self._run_open(data_path, data_home, "register", "--json", str(exe),
                                           env_override={"XDG_DATA_HOME": bad_home})
                self.assertEqual((rc, ev), (2, None), bad_home)

            # 3. Mismatched --id refused
            rc, ev, _ = self._run_open(data_path, data_home, "register", "--id", sumatra["id"], str(exe))
            self.assertEqual((rc, ev), (2, None))

            # 4. Control character in exe path refused
            rc, ev, _ = self._run_open(data_path, data_home, "register", str(root / "bad\nname.exe"))
            self.assertEqual((rc, ev), (2, None))

            # 5. Path traversal on unregister refused
            rc, ev, _ = self._run_open(data_path, data_home, "unregister", "../evil")
            self.assertEqual((rc, ev), (2, None))

            # 6. Symlinked mimeapps.list refused with victim untouched
            victim = root / "victim.txt"
            victim.write_text("untouched", encoding="utf-8")
            (apps_dir / "mimeapps.list").symlink_to(victim)
            rc, ev, _ = self._run_open(data_path, data_home, "register", "--json", str(exe))
            self.assertEqual((rc, ev), (2, None))
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")
            self.assertEqual(list(apps_dir.glob("wcos-*.desktop")), [])


class DesktopMetadataErrorRecoveryTests(unittest.TestCase):
    """Error-recovery tests for desktop_metadata.py and wcos-open register/unregister."""

    def setUp(self) -> None:
        loader = importlib.machinery.SourceFileLoader("wcos_open_err_rec", str(REPO_ROOT / "compat/launcher/wcos-open"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        self.O = mod
        self.committed = json.loads((REPO_ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        self.npp = next(a for a in self.committed["apps"] if a["id"] == "notepadpp-x64-8.9.9.1")

    def _run_open(self, data_path: Path, data_home: Path, *args: str):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(self.O, "DATA", str(data_path)),              mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(data_home)}),              contextlib.redirect_stdout(out),              contextlib.redirect_stderr(err):
            rc = self.O.main(list(args))
        raw = out.getvalue().strip()
        return rc, (json.loads(raw) if raw else None), err.getvalue()

    def _make_npp_fixture(self, root: Path):
        exe = root / self.npp["exe"]
        exe.write_bytes(b"MZ-npp-recovery")
        sha = hashlib.sha256(exe.read_bytes()).hexdigest()
        app = dict(self.npp, sha256=sha)
        data_path = root / "compat_center.json"
        data_path.write_text(json.dumps({"format": 1, "apps": [app]}), encoding="utf-8")
        return exe, app, data_path, {app["id"]: app}

    def test_corrupt_mimeapps_list_recovers_and_preserves_valid_sections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-err-mime-") as td:
            root = Path(td)
            exe, app, data_path, _ = self._make_npp_fixture(root)
            data_home = root / "xdg"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)
            mimeapps = apps_dir / "mimeapps.list"
            # Mix invalid UTF-8 bytes, NUL, truncated header, duplicates, and a valid [Default Applications] entry
            mimeapps.write_bytes(
                b"\xff\xfeBAD_UTF8_LINE\n"
                b"[Default Applications]\n"
                b"text/plain=org.example.Keep.desktop;\n"
                b"[BrokenHeader\n"
                b"[Added Associations]\n"
                b"text/plain=wcos-notepadpp-x64-8.9.9.1.desktop;wcos-notepadpp-x64-8.9.9.1.desktop;other.desktop;\n"
                b"bad\x00line=drop\n"
            )

            rc, ev, err = self._run_open(data_path, data_home, "register", "--json", str(exe))
            self.assertEqual((rc, err), (0, ""))
            self.assertEqual(ev["event"], "registered")
            repaired = mimeapps.read_text(encoding="utf-8")
            self.assertIn("text/plain=org.example.Keep.desktop;", repaired)
            # Duplicate desktop IDs collapsed to one
            self.assertEqual(repaired.count("wcos-notepadpp-x64-8.9.9.1.desktop"), len(app["mime_types"]))
            self.assertNotIn("BAD_UTF8_LINE", repaired)

            # Non-regular mimeapps.list (FIFO) fails closed and rolls back newly written .desktop
            fifo_dir = root / "xdg-fifo"
            (fifo_dir / "applications").mkdir(parents=True)
            os.mkfifo(fifo_dir / "applications" / "mimeapps.list", 0o600)
            rc2, ev2, _ = self._run_open(data_path, fifo_dir, "register", "--json", str(exe))
            self.assertEqual((rc2, ev2), (2, None))
            self.assertEqual(list((fifo_dir / "applications").glob("wcos-*.desktop")), [])

    def test_readonly_xdg_data_home_fails_cleanly_without_orphan_temp_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-err-ro-") as td:
            root = Path(td)
            exe, _, data_path, _ = self._make_npp_fixture(root)
            data_home = root / "xdg-ro"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)
            os.chmod(apps_dir, 0o555)
            os.chmod(data_home, 0o555)
            try:
                if os.geteuid() == 0:
                    with mock.patch("os.open", side_effect=PermissionError(13, "Permission denied")):
                        rc, ev, err = self._run_open(data_path, data_home, "register", "--json", str(exe))
                else:
                    rc, ev, err = self._run_open(data_path, data_home, "register", "--json", str(exe))
                self.assertEqual((rc, ev), (1, None))
                self.assertTrue(err.strip())
                self.assertEqual(list(apps_dir.iterdir()), [])
            finally:
                os.chmod(data_home, 0o755)
                os.chmod(apps_dir, 0o755)

            # Register while writable, then lock read-only and verify unregister fails cleanly without corrupting state
            rc_ok, _, _ = self._run_open(data_path, data_home, "register", "--json", str(exe))
            self.assertEqual(rc_ok, 0)
            os.chmod(apps_dir, 0o555)
            try:
                if os.geteuid() == 0:
                    with mock.patch("pathlib.Path.unlink", side_effect=PermissionError(13, "Permission denied")):
                        rc_un, ev_un, err_un = self._run_open(data_path, data_home, "unregister", "--json", self.npp["id"])
                else:
                    rc_un, ev_un, err_un = self._run_open(data_path, data_home, "unregister", "--json", self.npp["id"])
                self.assertEqual((rc_un, ev_un), (1, None))
                self.assertTrue(err_un.strip())
                self.assertTrue((apps_dir / f"wcos-{self.npp['id']}.desktop").exists())
            finally:
                os.chmod(apps_dir, 0o755)

    def test_duplicate_and_stale_desktop_entries_are_deduped_and_skipped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-err-dup-") as td:
            root = Path(td)
            exe, app, data_path, by_id = self._make_npp_fixture(root)
            data_home = root / "xdg"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)

            # Register twice -> idempotent, zero duplicate MIME entries
            rc1, _, _ = self._run_open(data_path, data_home, "register", "--json", str(exe))
            rc2, _, _ = self._run_open(data_path, data_home, "register", "--json", str(exe))
            self.assertEqual((rc1, rc2), (0, 0))

            # Plant stale/corrupt/oversized and duplicate-ID .desktop files beside the canonical one
            (apps_dir / "wcos-stale-empty.desktop").write_text("", encoding="utf-8")
            (apps_dir / "wcos-stale-bad-exec.desktop").write_text(
                "[Desktop Entry]\nName=Bad\nExec=/usr/bin/wine foo.exe\nX-WCOS-App=bad-app\n",
                encoding="utf-8",
            )
            (apps_dir / "wcos-oversized.desktop").write_text("[Desktop Entry]\n" + "A" * 40000, encoding="utf-8")
            (apps_dir / "wcos-aaa-dup-npp.desktop").write_text(
                dm.render_desktop_entry(app, "/opt/stale/notepad++.exe"),
                encoding="utf-8",
            )

            installed = dm.parse_installed_desktop_entries(apps_dir)
            self.assertEqual(len(installed), 1)
            self.assertEqual(installed[0]["desktop_file"], f"wcos-{app['id']}.desktop")
            self.assertEqual(installed[0]["exe_path"], str(exe))

            # Unregister twice: first removes, second is idempotent removed=False and prunes stale mimeapps
            rc3, ev3, _ = self._run_open(data_path, data_home, "unregister", "--json", app["id"])
            rc4, ev4, _ = self._run_open(data_path, data_home, "unregister", "--json", app["id"])
            self.assertEqual((rc3, ev3["removed"]), (0, True))
            self.assertEqual((rc4, ev4["removed"]), (0, False))

    def test_non_utf8_filenames_rejected_for_register_and_skipped_in_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-err-utf8-") as td:
            root = Path(td)
            exe, app, data_path, by_id = self._make_npp_fixture(root)
            data_home = root / "xdg"
            apps_dir = data_home / "applications"
            apps_dir.mkdir(parents=True)

            # Register valid app first
            rc, _, _ = self._run_open(data_path, data_home, "register", "--json", str(exe))
            self.assertEqual(rc, 0)

            # Plant a non-UTF8 filename in applications/ (bytes with invalid UTF-8 0xff)
            bad_name = os.fsdecode(b"wcos-bad-\xff.desktop")
            bad_path = os.path.join(str(apps_dir), bad_name)
            with open(bad_path, "wb") as f:
                f.write(b"[Desktop Entry]\nName=Bad\nX-WCOS-App=bad\n")

            installed = dm.parse_installed_desktop_entries(apps_dir)
            self.assertEqual(len(installed), 1)
            self.assertEqual(installed[0]["X-WCOS-App"], app["id"])

            # Non-UTF8 exe_path rejected fail-closed by render_desktop_entry and wcos-open register
            bad_exe = os.fsdecode(b"/opt/wcos/apps/bad-\xff.exe")
            with self.assertRaises(ValueError):
                dm.render_desktop_entry(app, bad_exe)

            bad_disk_exe = os.path.join(str(root), os.fsdecode(b"bad-\xff.exe"))
            with open(bad_disk_exe, "wb") as f:
                f.write(exe.read_bytes())
            rc_bad, ev_bad, err_bad = self._run_open(data_path, data_home, "register", "--json", bad_disk_exe)
            self.assertEqual((rc_bad, ev_bad), (2, None))
            self.assertTrue(err_bad.strip())



class DesktopMetadataGpuTierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(dm.COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.apps = cls.doc["apps"]
        cls.by_id = {a["id"]: a for a in cls.apps}

    def test_window_hints_and_desktop_entry_expose_gpu_tier_metadata(self) -> None:
        gui = self.by_id["qview-7.1-x64"]
        hints = dm.window_hints_for_app(gui)
        self.assertEqual(hints["min_gpu_tier"], "Desktop-only")
        self.assertEqual(hints["d3d_backend"], "wined3d")
        self.assertIn("WineD3D", hints["gpu_fallback_note"])

        gui_txt = dm.render_desktop_entry(gui, "/opt/wcos/qView.exe")
        self.assertIn("X-WCOS-Min-GPU-Tier=Desktop-only", gui_txt)
        self.assertIn("X-WCOS-D3D-Backend=wined3d", gui_txt)
        self.assertEqual(dm.validate_desktop_entry(gui_txt, self.by_id), [])

        cli = self.by_id["7zip-7zr-26.06"]
        cli_hints = dm.window_hints_for_app(cli)
        self.assertEqual(cli_hints["min_gpu_tier"], "none")
        self.assertEqual(cli_hints["d3d_backend"], "none")
        self.assertEqual(cli_hints["gpu_fallback_note"], "")
        cli_txt = dm.render_desktop_entry(cli, "/opt/wcos/7zr.exe")
        self.assertNotIn("X-WCOS-Min-GPU-Tier=", cli_txt)
        self.assertNotIn("X-WCOS-D3D-Backend=", cli_txt)
        self.assertEqual(dm.validate_desktop_entry(cli_txt, self.by_id), [])

    def test_validate_and_parse_reject_invalid_or_mismatched_gpu_fields(self) -> None:
        bad = (
            "[Desktop Entry]\nType=Application\nName=qView\n"
            "Exec=/usr/bin/wcos-open start /opt/qView.exe\n"
            "StartupWMClass=qview.exe\nX-WCOS-App=qview-7.1-x64\n"
            "X-WCOS-Min-GPU-Tier=Full\nX-WCOS-D3D-Backend=dxvk\n"
        )
        probs = dm.validate_desktop_entry(bad, self.by_id)
        self.assertTrue(any("X-WCOS-Min-GPU-Tier" in p for p in probs))
        self.assertTrue(any("X-WCOS-D3D-Backend" in p for p in probs))

        bogus = bad.replace("Full", "Turbo").replace("dxvk", "metal")
        probs2 = dm.validate_desktop_entry(bogus, self.by_id)
        self.assertTrue(any("invalid X-WCOS-Min-GPU-Tier" in p for p in probs2))
        self.assertTrue(any("invalid X-WCOS-D3D-Backend" in p for p in probs2))

        with tempfile.TemporaryDirectory(prefix="wcos-dm-gpu-") as td:
            apps_dir = Path(td)
            dm.register_desktop_entry(self.by_id["qview-7.1-x64"], "/opt/wcos/qView.exe", apps_dir, None, self.by_id)
            installed = dm.parse_installed_desktop_entries(apps_dir)
            self.assertEqual(len(installed), 1)
            self.assertEqual(installed[0]["min_gpu_tier"], "Desktop-only")
            self.assertEqual(installed[0]["d3d_backend"], "wined3d")

            # Corrupt X-WCOS-Min-GPU-Tier in an installed file is dropped fail-closed
            (apps_dir / "wcos-qview-7.1-x64.desktop").write_text(bogus, encoding="utf-8")
            installed_bad = dm.parse_installed_desktop_entries(apps_dir)
            self.assertEqual(len(installed_bad), 1)
            self.assertNotIn("min_gpu_tier", installed_bad[0])
            self.assertNotIn("d3d_backend", installed_bad[0])

    def test_audit_corpus_metadata_validates_gpu_tiers_catalog_and_counts(self) -> None:
        rep = dm.audit_corpus_metadata(dm.COMPAT_CENTER_JSON)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["gpu_tiers_checked"], 5)
        self.assertEqual(sum(rep["gpu_tier_counts"].values()), 24)
        self.assertGreater(rep["gpu_tier_counts"].get("Desktop-only", 0), 0)
        self.assertGreater(rep["gpu_tier_counts"].get("none", 0), 0)

        with tempfile.TemporaryDirectory(prefix="wcos-dm-audit-") as td:
            bad_cc = Path(td) / "compat_center.json"
            broken = dict(self.doc)
            broken["gpu_tiers"] = [{"tier": "Full", "rank": 4}]
            bad_cc.write_text(json.dumps(broken), encoding="utf-8")
            rep_bad = dm.audit_corpus_metadata(bad_cc)
            self.assertFalse(rep_bad["ok"])
            self.assertTrue(any("gpu_tiers catalog mismatch" in p for p in rep_bad["problems"]))

    def test_gpu_metadata_for_desktop_app_rejects_invalid_values(self) -> None:
        for bad_app in (
            {"id": "x1", "kind": "gui", "min_gpu_tier": "Ultra"},
            {"id": "x2", "kind": "gui", "d3d_backend": "opengl-fake"},
            {"id": "x3", "kind": "console", "min_gpu_tier": "none", "d3d_backend": "wined3d"},
            {"id": "x4", "kind": "gui", "min_gpu_tier": "Desktop-only", "d3d_backend": "dxvk"},
            {"id": "x5", "kind": "gui", "gpu_fallback_note": "bad\nline"},
        ):
            with self.assertRaises(ValueError):
                dm.gpu_metadata_for_desktop_app(bad_app)

if __name__ == "__main__":
    unittest.main()
