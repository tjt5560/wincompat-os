#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
compat/apps/{compat_profile,compat_report,compat_system_check,controller_launch,desktop_metadata,feedback_triage}.py
and compat/launcher/wcos_scan.py.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
APPS_DIR = REPO / "compat" / "apps"
LAUNCHER_DIR = REPO / "compat" / "launcher"

TARGET_MODULES = [
    "compat/apps/compat_profile.py",
    "compat/apps/compat_report.py",
    "compat/apps/compat_system_check.py",
    "compat/apps/controller_launch.py",
    "compat/apps/desktop_metadata.py",
    "compat/apps/feedback_triage.py",
    "compat/launcher/wcos_scan.py",
]

WRITER_MODULES = {
    "compat/apps/compat_profile.py",
    "compat/apps/compat_report.py",
    "compat/apps/compat_system_check.py",
    "compat/apps/controller_launch.py",
    "compat/apps/desktop_metadata.py",
    "compat/apps/feedback_triage.py",
}

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "httpx", "aiohttp", "ftplib", "socket"}


def _load(rel: str):
    p = REPO / rel
    for d in (str(APPS_DIR), str(LAUNCHER_DIR)):
        if d not in sys.path:
            sys.path.insert(0, d)
    name = "wcos_parity_" + p.stem
    spec = importlib.util.spec_from_file_location(name, p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CompatSecondWaveBareMetalParityContract(unittest.TestCase):
    def test_01_spdx_zero_network_and_static_parity_markers(self) -> None:
        for rel in TARGET_MODULES:
            p = REPO / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            text = p.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIn("0o444", text, f"{rel} missing 0o000 unreadable-file refusal")
            self.assertIn('replace("\\\\", "/")', text, f"{rel} missing backslash traversal normalization")
            self.assertIn("_scrub_user_path", text, f"{rel} missing unified PII path scrubber")
            if rel in WRITER_MODULES:
                self.assertIn("0o222", text, f"{rel} missing 0o555 read-only dir check")
                self.assertIn("ST_RDONLY", text, f"{rel} missing ST_RDONLY mount check")
            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)

    def test_02_readonly_ancestor_refusal_with_zero_residue(self) -> None:
        cp = _load("compat/apps/compat_profile.py")
        cr = _load("compat/apps/compat_report.py")
        csc = _load("compat/apps/compat_system_check.py")
        cl = _load("compat/apps/controller_launch.py")
        dm = _load("compat/apps/desktop_metadata.py")
        ft = _load("compat/apps/feedback_triage.py")

        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o700)
            os.chmod(ro, 0o555)
            try:
                nested = ro / "sub" / "nested"
                with self.assertRaises(cp.ProfileError):
                    cp.save_profile(nested, cp.default_profile("7zip"))
                payload = cr.build_report_preview(
                    app_id="7zip",
                    app_version="24.09",
                    wcos_version="0.1.0",
                    wine_version="10.0",
                    observed_status="works",
                )
                with self.assertRaises(PermissionError):
                    cr.export_opt_in_report(payload, nested / "report.json", opt_in=True)
                with self.assertRaises(PermissionError):
                    csc.write_report_atomic(nested / "syscheck.json", {"schema": "test"})
                with self.assertRaises(cl.ControllerLaunchError):
                    cl.save_controller_config(nested, cl.default_controller_config("7zip"))
                with self.assertRaises(PermissionError):
                    dm._atomic_write_text(nested / "app.desktop", "[Desktop Entry]\n")
                with self.assertRaises(PermissionError):
                    ft._atomic_write_text(nested / "triage.json", "{}\n")
                self.assertEqual(list(ro.iterdir()), [], "read-only parent must have zero residue")
            finally:
                os.chmod(ro, 0o700)

    def test_03_unreadable_0000_files_refused_fail_closed(self) -> None:
        cp = _load("compat/apps/compat_profile.py")
        cr = _load("compat/apps/compat_report.py")
        csc = _load("compat/apps/compat_system_check.py")
        cl = _load("compat/apps/controller_launch.py")
        dm = _load("compat/apps/desktop_metadata.py")
        ft = _load("compat/apps/feedback_triage.py")
        ws = _load("compat/launcher/wcos_scan.py")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f0 = root / "7zip.json"
            f0.write_text("{}\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises(cp.ProfileError):
                    cp.load_profile(root, "7zip")
                data, findings = cr.load_and_verify_report_file(f0)
                self.assertIsNone(data)
                self.assertTrue(findings)
                with self.assertRaises(csc.UnsafePathError):
                    csc._read_regular_text_capped(f0, "test")
                with self.assertRaises(cl.ControllerLaunchError):
                    cl.load_controller_config(root, "7zip")
                with self.assertRaises((OSError, ValueError)):
                    dm._read_regular_utf8_capped(f0, 4096, "test")
                with self.assertRaises(ValueError):
                    ft._check_safe_report_file(f0)
                with self.assertRaises(ws.Blocked):
                    ws.open_exe(str(f0))
            finally:
                os.chmod(f0, 0o600)

    def test_04_backslash_traversal_and_pii_scrub_parity(self) -> None:
        cp = _load("compat/apps/compat_profile.py")
        cr = _load("compat/apps/compat_report.py")
        csc = _load("compat/apps/compat_system_check.py")
        cl = _load("compat/apps/controller_launch.py")
        dm = _load("compat/apps/desktop_metadata.py")
        ft = _load("compat/apps/feedback_triage.py")
        ws = _load("compat/launcher/wcos_scan.py")

        bad = pathlib.Path("foo\\..\\bar")
        with self.assertRaises(cp.ProfileError):
            cp._assert_safe_file(bad)
        with self.assertRaises(ValueError):
            cr._check_safe_path_boundary(bad)
        with self.assertRaises(csc.UnsafePathError):
            csc._assert_safe_path(bad, "test")
        with self.assertRaises(cl.ControllerLaunchError):
            cl._assert_safe_storage_path(bad)
        with self.assertRaises(ValueError):
            dm._assert_safe_fs_path(bad)
        with self.assertRaises(ValueError):
            ft._check_not_system_path(bad, "test")
        with self.assertRaises(ws.Blocked):
            ws._check_safe_exe_path(str(bad))

        samples = [
            "/home/sampleuser/wcos/a.json",
            "/Users/sampleuser/Desktop/a.json",
            "/run/media/sampleuser/USB/a.json",
            "C:\\Users\\sampleuser\\AppData\\a.json",
        ]
        for mod in (cp, cr, csc, cl, dm, ft, ws):
            for s in samples:
                scrubbed = mod._scrub_user_path(s)
                self.assertNotIn("sampleuser", scrubbed, f"{mod.__name__} leaked user in {scrubbed!r}")


if __name__ == "__main__":
    unittest.main()
