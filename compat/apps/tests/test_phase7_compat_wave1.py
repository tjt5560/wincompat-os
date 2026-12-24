#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit & contract tests for Phase 7 Compat Wave 1:
- P7-20: Windows app install wizard & clean zero-residue uninstall engine (app_installer.py)
- P7-21 / P7-23: Per-app compatibility & graphics profile schema/CLI (compat_profile.py)
- P7-06: Windows-terms-to-WCOS mapping table (windows_terms_map.json)
"""

from __future__ import annotations

import ast
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO_ROOT / "compat" / "apps"
sys.path.insert(0, str(REPO_ROOT))

from compat.apps import app_installer, compat_profile  # noqa: E402

HELLO_PE = REPO_ROOT / "compat" / "peloader" / "fixtures" / "bin" / "hello_min.exe"
TERMS_MAP = COMPAT_APPS / "windows_terms_map.json"

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "socket", "ftplib", "smtplib"}
VALID_SHELL_DEST_PREFIXES = (
    "/compatibility-center",
    "/security-status",
    "/personalization",
    "/files-builtin",
    "/shortcuts-help",
    "/settings-section/",
)


class TestCompatProfile(unittest.TestCase):
    def test_default_save_load_list_reset_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            prof = compat_profile.load_profile(pdir, "notepadpp")
            self.assertEqual(prof["schema"], "wcos-compat-profile-v1")
            self.assertEqual(prof["d3d_backend"], "auto")
            self.assertEqual(prof["gpu_preference"], "auto")
            self.assertEqual(prof["hud_overlay"], "none")
            self.assertIsNone(prof["dpi_override"])

            prof["d3d_backend"] = "dxvk"
            prof["gpu_preference"] = "discrete"
            prof["hud_overlay"] = "full"
            prof["dpi_override"] = 144
            prof["windows_version"] = "win11"
            saved = compat_profile.save_profile(pdir, prof)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

            reloaded = compat_profile.load_profile(pdir, "notepadpp")
            self.assertEqual(reloaded, prof)
            self.assertEqual(len(compat_profile.list_profiles(pdir)), 1)
            self.assertTrue(compat_profile.delete_profile(pdir, "notepadpp"))
            self.assertFalse(compat_profile.delete_profile(pdir, "notepadpp"))

    def test_resolve_runtime_env_gpu_tiers_and_fallback(self) -> None:
        prof = compat_profile.default_profile("app-3d")
        prof["d3d_backend"] = "dxvk"
        prof["gpu_preference"] = "discrete"
        prof["hud_overlay"] = "fps"
        prof["dpi_override"] = 120

        env_full = compat_profile.resolve_runtime_env(prof, hwcheck_tier="Full")
        self.assertEqual(env_full["WCOS_D3D_BACKEND"], "dxvk")
        self.assertEqual(env_full["DRI_PRIME"], "1")
        self.assertEqual(env_full["DXVK_HUD"], "fps")
        self.assertEqual(env_full["WCOS_DPI_OVERRIDE"], "120")
        self.assertIn("mscoree", env_full["WINEDLLOVERRIDES"])

        # Non-Vulkan tier must fail-safe downgrade DXVK to WineD3D.
        env_basic = compat_profile.resolve_runtime_env(prof, hwcheck_tier="virtual-basic")
        self.assertEqual(env_basic["WCOS_D3D_BACKEND"], "wined3d")
        self.assertNotIn("DXVK_HUD", env_basic)
        self.assertEqual(env_basic["WCOS_FPS_OVERLAY"], "fps")

    def test_validation_rejects_bad_inputs_and_symlinks(self) -> None:
        bad = compat_profile.default_profile("demo")
        bad["d3d_backend"] = "opengl-hack"
        with self.assertRaises(compat_profile.ProfileError):
            compat_profile.validate_profile(bad)

        bad_dpi = compat_profile.default_profile("demo")
        bad_dpi["dpi_override"] = 48
        with self.assertRaises(compat_profile.ProfileError):
            compat_profile.validate_profile(bad_dpi)

        bad_env = compat_profile.default_profile("demo")
        bad_env["extra_env"] = {"LD_PRELOAD": "/tmp/evil.so"}
        with self.assertRaises(compat_profile.ProfileError):
            compat_profile.validate_profile(bad_env)

        bad_display = compat_profile.default_profile("demo")
        bad_display["extra_env"] = {"DISPLAY": ":0"}
        with self.assertRaises(compat_profile.ProfileError):
            compat_profile.validate_profile(bad_display)

        with self.assertRaises(compat_profile.ProfileError):
            compat_profile.validate_app_id("../escape")

        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            pdir.mkdir()
            real = Path(td) / "outside.json"
            real.write_text("{}", encoding="utf-8")
            (pdir / "sym.json").symlink_to(real)
            with self.assertRaises(compat_profile.ProfileError):
                compat_profile.load_profile(pdir, "sym")

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            cmd = [
                sys.executable,
                str(COMPAT_APPS / "compat_profile.py"),
                "--profiles-dir",
                str(pdir),
                "set",
                "7zr",
                "--d3d-backend",
                "wined3d",
                "--gpu-preference",
                "integrated",
                "--hud-overlay",
                "fps",
                "--dpi-override",
                "120",
            ]
            res = subprocess.run(cmd, check=True, capture_output=True, text=True)
            out = json.loads(res.stdout)
            self.assertEqual(out["d3d_backend"], "wined3d")
            self.assertEqual(out["gpu_preference"], "integrated")

            res_env = subprocess.run(
                [sys.executable, str(COMPAT_APPS / "compat_profile.py"), "--profiles-dir", str(pdir), "env", "7zr"],
                check=True,
                capture_output=True,
                text=True,
            )
            env = json.loads(res_env.stdout)
            self.assertEqual(env["DRI_PRIME"], "0")
            self.assertEqual(env["WCOS_DPI_OVERRIDE"], "120")


class TestAppInstaller(unittest.TestCase):
    def test_install_verify_and_zero_residue_uninstall(self) -> None:
        self.assertTrue(HELLO_PE.is_file(), f"missing clean-room PE fixture: {HELLO_PE}")
        with tempfile.TemporaryDirectory() as td:
            state_root = Path(td) / "state"
            desktop_dir = Path(td) / "apps"

            rec = app_installer.install_app(
                app_id="hello-min",
                display_name="Hello Minimal PE",
                source_exe=HELLO_PE,
                state_root=state_root,
                desktop_dir=desktop_dir,
                terminal=True,
            )
            self.assertEqual(rec["schema"], "wcos-app-install-v1")
            self.assertEqual(rec["app_id"], "hello-min")
            self.assertIn(rec["arch"], ("x86", "x86_64"))

            prefix = Path(rec["prefix_dir"])
            desktop = Path(rec["desktop_file"])
            profile = Path(rec["profile_file"])
            meta = state_root / "metadata" / "hello-min.json"

            self.assertEqual(stat.S_IMODE(prefix.stat().st_mode), 0o700)
            self.assertTrue((prefix / ".wcos-offline").is_file())
            self.assertEqual(stat.S_IMODE(meta.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(profile.stat().st_mode), 0o600)

            desktop_text = desktop.read_text(encoding="utf-8")
            self.assertIn("Exec=/usr/bin/wcos-open start ", desktop_text)
            self.assertIn("X-WCOS-App=hello-min", desktop_text)
            self.assertIn("Terminal=true", desktop_text)

            ver = app_installer.verify_app("hello-min", state_root=state_root, desktop_dir=desktop_dir)
            self.assertTrue(ver["ok"], f"verify failed: {ver}")
            self.assertEqual(len(app_installer.list_apps(state_root=state_root)), 1)

            # Duplicate install must fail-closed.
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="hello-min",
                    display_name="Duplicate",
                    source_exe=HELLO_PE,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
            self.assertEqual(ctx.exception.code, "already-installed")

            # Clean zero-residue uninstall.
            uninst = app_installer.uninstall_app(
                app_id="hello-min",
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            self.assertTrue(uninst["zero_residue"])
            self.assertEqual(uninst["remaining_paths"], [])
            for path in (prefix, desktop, profile, meta):
                self.assertFalse(path.exists())
            self.assertEqual(app_installer.list_apps(state_root=state_root), [])

    def test_fail_closed_rejections_msi_non_pe_symlink_and_scan_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_root = Path(td) / "state"
            desktop_dir = Path(td) / "apps"

            # 1) .msi rejected with msi-unsupported
            msi = Path(td) / "setup.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 128)
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="msi-app",
                    display_name="MSI App",
                    source_exe=msi,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
            self.assertEqual(ctx.exception.code, "msi-unsupported")

            # 2) Non-PE file rejected
            txt = Path(td) / "not-pe.exe"
            txt.write_text("definitely not a PE binary\n" * 8, encoding="utf-8")
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="not-pe",
                    display_name="Not PE",
                    source_exe=txt,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
            self.assertEqual(ctx.exception.code, "not-pe")

            # 3) Symlink source rejected
            sym = Path(td) / "link.exe"
            sym.symlink_to(HELLO_PE)
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="sym-app",
                    display_name="Sym App",
                    source_exe=sym,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
            self.assertEqual(ctx.exception.code, "symlink-refused")

            # 4) Scanner-blocked file leaves zero files behind
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="blocked-app",
                    display_name="Blocked App",
                    source_exe=HELLO_PE,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                    scan_hook=lambda _p: (False, "eicar-test-signature"),
                )
            self.assertEqual(ctx.exception.code, "scan-blocked")
            self.assertFalse(state_root.exists())
            self.assertFalse(desktop_dir.exists())


class TestWindowsTermsMapAndHygiene(unittest.TestCase):
    def test_windows_terms_map_schema_and_destinations(self) -> None:
        data = json.loads(TERMS_MAP.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "wcos-windows-terms-map-v1")
        self.assertEqual(data["license"], "MPL-2.0")
        entries = data["entries"]
        self.assertGreaterEqual(len(entries), 30)

        seen_ids: set[str] = set()
        seen_terms: set[str] = set()
        for entry in entries:
            eid = entry["id"]
            self.assertNotIn(eid, seen_ids, f"duplicate id: {eid}")
            seen_ids.add(eid)
            dest = entry["destination"]
            self.assertTrue(
                any(dest == p or dest.startswith(p) for p in VALID_SHELL_DEST_PREFIXES),
                f"invalid Shell destination {dest!r} in {eid}",
            )
            self.assertTrue(entry["wcos_title"].strip())
            self.assertGreaterEqual(len(entry["windows_terms"]), 2)
            for term in entry["windows_terms"]:
                self.assertEqual(term, term.lower().strip())
                seen_terms.add(term)

        # Key Windows search terms expected by P7-06
        for expected in (
            "control panel",
            "add or remove programs",
            "windows defender",
            "file explorer",
            "device manager",
            "task manager",
            "display settings",
            "graphics settings",
            "system restore",
        ):
            self.assertIn(expected, seen_terms)

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        py_files = (
            COMPAT_APPS / "compat_profile.py",
            COMPAT_APPS / "app_installer.py",
            Path(__file__).resolve(),
        )
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], f"missing SPDX in {path}")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import {top} in {path}")


if __name__ == "__main__":
    unittest.main()
