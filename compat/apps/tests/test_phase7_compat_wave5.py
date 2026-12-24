#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 7 Compat Wave 5 (P7-38 + P7-36).

Covers:
- P7-38 (`compat/apps/setup_manifest.py`): metadata-only Windows app & profile
  export/validate/restore, integrity hash enforcement, no-binaries invariant,
  reinstall-required reporting, overwrite/dry-run semantics, symlink/path safety.
- P7-36 (`compat/apps/controller_launch.py`): controller-friendly full-screen
  per-app metadata, HID driver detection, catalog builder with `profile_bridge`
  and `shader_cache` env, and `/usr/bin/wcos-open` scanner-enforced launch argv.
- `compat/apps/compat_cli.py` `manifest` & `controller` CLI wiring.
- Zero-network AST & `MPL-2.0` SPDX hygiene.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import (  # noqa: E402
    app_installer,
    compat_profile,
    controller_launch,
    setup_manifest,
)

COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)


def _write_fake_pe(path: Path, *, machine: int = 0x8664, extra: bytes = b"") -> Path:
    """Create a minimal syntactically valid MZ + PE\\0\\0 binary for unit tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18 + extra
    path.write_bytes(bytes(dos) + pe)
    return path


class TestPhase7CompatWave5(unittest.TestCase):
    def test_p7_38_setup_manifest_export_validate_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_state = root / "src-state"
            src_desktop = root / "src-desktop"
            exe1 = _write_fake_pe(root / "sample-game.exe", machine=0x8664, extra=b"GAME1")
            exe2 = _write_fake_pe(root / "sample-tool.exe", machine=0x014C, extra=b"TOOL2")

            app_installer.install_app(
                app_id="sample-game",
                display_name="Sample Game",
                source_exe=exe1,
                state_root=src_state,
                desktop_dir=src_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            app_installer.install_app(
                app_id="sample-tool",
                display_name="Sample Tool",
                source_exe=exe2,
                state_root=src_state,
                desktop_dir=src_desktop,
                scan_hook=lambda p: (True, "clean"),
            )

            # Customize one installed profile and add one standalone profile.
            prof1 = compat_profile.load_profile(src_state / "profiles", "sample-game")
            prof1["d3d_backend"] = "dxvk"
            prof1["hud_overlay"] = "fps"
            compat_profile.save_profile(src_state / "profiles", prof1)

            standalone = compat_profile.default_profile("legacy-app")
            standalone["windows_version"] = "win7"
            compat_profile.save_profile(src_state / "profiles", standalone)

            manifest = setup_manifest.export_manifest(state_root=src_state)
            self.assertEqual(manifest["schema"], setup_manifest.SCHEMA_VERSION)
            self.assertTrue(manifest["offline_only"])
            self.assertFalse(manifest["telemetry_enabled"])
            self.assertFalse(manifest["contains_binaries"])
            self.assertEqual(manifest["counts"], {"apps": 2, "standalone_profiles": 1})
            self.assertEqual(manifest["apps"][0]["source_filename"], "sample-game.exe")
            self.assertNotIn("/", manifest["apps"][0]["source_filename"])

            out_file = root / "wcos-setup-manifest.json"
            setup_manifest.write_manifest(manifest, out_file)
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

            loaded = setup_manifest.load_manifest(out_file)
            self.assertEqual(loaded["integrity_sha256"], manifest["integrity_sha256"])

            # Restore into a fresh destination PC (dry-run first, then real).
            dst_state = root / "dst-state"
            dst_desktop = root / "dst-desktop"

            dry = setup_manifest.restore_manifest(out_file, state_root=dst_state, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(sorted(dry["restored_profiles"]), ["legacy-app", "sample-game", "sample-tool"])
            self.assertEqual(len(dry["pending_reinstall"]), 2)
            self.assertFalse((dst_state / "profiles").exists())

            # Pre-install sample-tool on destination with a custom local profile and matching binary.
            app_installer.install_app(
                app_id="sample-tool",
                display_name="Sample Tool",
                source_exe=exe2,
                state_root=dst_state,
                desktop_dir=dst_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            local_tool_prof = compat_profile.load_profile(dst_state / "profiles", "sample-tool")
            local_tool_prof["windows_version"] = "win11"
            compat_profile.save_profile(dst_state / "profiles", local_tool_prof)

            res = setup_manifest.restore_manifest(out_file, state_root=dst_state, overwrite=False)
            self.assertEqual(sorted(res["restored_profiles"]), ["legacy-app", "sample-game"])
            self.assertEqual(res["skipped_existing_profiles"], ["sample-tool"])
            self.assertEqual(len(res["already_installed"]), 1)
            self.assertEqual(res["already_installed"][0]["status"], "installed")
            self.assertEqual(len(res["pending_reinstall"]), 1)
            self.assertEqual(res["pending_reinstall"][0]["app_id"], "sample-game")
            self.assertEqual(res["pending_reinstall"][0]["status"], "reinstall-required")
            # Ensure no fake binary was synthesized for missing app.
            self.assertFalse((dst_state / "prefixes" / "sample-game").exists())
            # Existing local profile preserved when overwrite=False.
            kept = compat_profile.load_profile(dst_state / "profiles", "sample-tool")
            self.assertEqual(kept["windows_version"], "win11")
            # Restored profile has 0600 permissions and expected settings.
            restored_game = compat_profile.load_profile(dst_state / "profiles", "sample-game")
            self.assertEqual(restored_game["d3d_backend"], "dxvk")
            self.assertEqual(restored_game["hud_overlay"], "fps")
            self.assertEqual(stat.S_IMODE((dst_state / "profiles" / "sample-game.json").stat().st_mode), 0o600)

            # Overwrite=True replaces existing local profile.
            res_ow = setup_manifest.restore_manifest(out_file, state_root=dst_state, overwrite=True)
            self.assertIn("sample-tool", res_ow["restored_profiles"])
            overwritten = compat_profile.load_profile(dst_state / "profiles", "sample-tool")
            self.assertEqual(overwritten["windows_version"], "win10")

    def test_p7_38_setup_manifest_fail_closed_tamper_and_security(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            manifest = setup_manifest.export_manifest(state_root=state)
            out_file = root / "manifest.json"
            setup_manifest.write_manifest(manifest, out_file)

            # Tampered integrity hash fails closed.
            tampered = dict(manifest)
            tampered["integrity_sha256"] = "0" * 64
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.validate_manifest(tampered)
            self.assertEqual(ctx.exception.code, "integrity-mismatch")

            # Embedded binary field fails closed.
            with_bin = dict(manifest)
            with_bin["exe_bytes"] = "TVqQ"
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.validate_manifest(with_bin)
            self.assertEqual(ctx.exception.code, "binary-forbidden")

            # contains_binaries=True fails closed.
            bad_flag = dict(manifest)
            bad_flag["contains_binaries"] = True
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.validate_manifest(bad_flag)
            self.assertEqual(ctx.exception.code, "binary-forbidden")

            # Symlink input refused.
            link = root / "link.json"
            link.symlink_to(out_file)
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.load_manifest(link)
            self.assertEqual(ctx.exception.code, "symlink-refused")

            # System paths refused.
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.write_manifest(manifest, Path("/dev/null"))
            self.assertEqual(ctx.exception.code, "forbidden-path")

    def test_p7_36_controller_launch_metadata_and_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            desktop = root / "desktop"
            cache_root = root / "shader-cache"
            fake_input = root / "by-id"
            fake_input.mkdir()
            (fake_input / "usb-Microsoft_Controller_Xbox-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-Sony_DualSense_Wireless-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-Nintendo_Switch_Pro_Controller-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-Logitech_Keyboard-event-kbd").write_text("", encoding="utf-8")

            exe_game = _write_fake_pe(root / "pixel-quest.exe", machine=0x8664, extra=b"QUEST")
            exe_util = _write_fake_pe(root / "archive-util.exe", machine=0x8664, extra=b"UTIL")
            app_installer.install_app(
                app_id="pixel-quest",
                display_name="Pixel Quest",
                source_exe=exe_game,
                state_root=state,
                desktop_dir=desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            app_installer.install_app(
                app_id="archive-util",
                display_name="Archive Utility",
                source_exe=exe_util,
                state_root=state,
                desktop_dir=desktop,
                scan_hook=lambda p: (True, "clean"),
            )

            cdir = state / "controller"
            cfg_game = controller_launch.load_controller_config(cdir, "pixel-quest")
            cfg_game["sort_category"] = "game"
            cfg_game["fullscreen_mode"] = "exclusive"
            cfg_game["controller_profile"] = "gamepad"
            cfg_game["hud_preset"] = "full"
            cfg_game["launch_args"] = ["--fullscreen", "--gamepad"]
            saved = controller_launch.save_controller_config(cdir, cfg_game)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

            cfg_util = controller_launch.load_controller_config(cdir, "archive-util")
            cfg_util["show_in_big_screen"] = False
            cfg_util["sort_category"] = "utility"
            controller_launch.save_controller_config(cdir, cfg_util)

            cat_all = controller_launch.build_controller_catalog(
                state_root=state,
                cache_root=cache_root,
                gpu_tier="Full",
                input_dir=fake_input,
                only_visible=False,
            )
            self.assertEqual(cat_all["schema"], controller_launch.CATALOG_SCHEMA_VERSION)
            self.assertTrue(cat_all["offline_only"])
            self.assertFalse(cat_all["telemetry_enabled"])
            self.assertEqual(cat_all["counts"], {"items": 2, "detected_controllers": 3})
            hints = [c["driver_hint"] for c in cat_all["detected_controllers"]]
            self.assertEqual(sorted(hints), ["hid-nintendo", "hid-playstation", "xpad"])
            # Games sort before utilities.
            self.assertEqual([i["app_id"] for i in cat_all["items"]], ["pixel-quest", "archive-util"])

            cat_vis = controller_launch.build_controller_catalog(
                state_root=state,
                cache_root=cache_root,
                gpu_tier="Full",
                input_dir=fake_input,
                only_visible=True,
            )
            self.assertEqual(len(cat_vis["items"]), 1)
            item = cat_vis["items"][0]
            self.assertEqual(item["app_id"], "pixel-quest")
            self.assertTrue(item["scanner_enforced"])
            self.assertEqual(item["launch_via"], "/usr/bin/wcos-open")
            self.assertEqual(
                item["launch_argv"],
                ["/usr/bin/wcos-open", "start", "pixel-quest", "--fullscreen", "--gamepad"],
            )
            self.assertEqual(item["effective_hud"], "full")
            self.assertEqual(item["env"]["MANGOHUD"], "1")
            self.assertEqual(item["env"]["WCOS_FULLSCREEN_MODE"], "exclusive")
            self.assertEqual(item["env"]["WCOS_CONTROLLER_PROFILE"], "gamepad")
            self.assertIn("DXVK_STATE_CACHE_PATH", item["env"])

            # Fail-closed validation checks.
            bad_cfg = controller_launch.default_controller_config("pixel-quest")
            bad_cfg["launch_args"] = ["ok", "bad\narg"]
            with self.assertRaises(controller_launch.ControllerLaunchError):
                controller_launch.validate_controller_config(bad_cfg)

            bad_mode = controller_launch.default_controller_config("pixel-quest")
            bad_mode["fullscreen_mode"] = "kiosk"
            with self.assertRaises(controller_launch.ControllerLaunchError):
                controller_launch.validate_controller_config(bad_mode)

            self.assertTrue(controller_launch.delete_controller_config(cdir, "pixel-quest"))
            self.assertFalse(controller_launch.delete_controller_config(cdir, "pixel-quest"))

    def test_compat_cli_manifest_and_controller_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            desktop = root / "desktop"
            exe = _write_fake_pe(root / "demo.exe", machine=0x8664, extra=b"DEMO")
            app_installer.install_app(
                app_id="demo-app",
                display_name="Demo App",
                source_exe=exe,
                state_root=state,
                desktop_dir=desktop,
                scan_hook=lambda p: (True, "clean"),
            )

            man_file = root / "exported.json"
            p_exp = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_CLI),
                    "manifest",
                    "--state-root",
                    str(state),
                    "export",
                    "--output",
                    str(man_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_exp.returncode, 0, p_exp.stderr)
            exp_data = json.loads(p_exp.stdout)
            self.assertEqual(exp_data["counts"]["apps"], 1)

            p_val = subprocess.run(
                [sys.executable, str(COMPAT_CLI), "manifest", "validate", str(man_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_val.returncode, 0, p_val.stderr)
            self.assertTrue(json.loads(p_val.stdout)["ok"])

            p_set = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_CLI),
                    "controller",
                    "--state-root",
                    str(state),
                    "set",
                    "demo-app",
                    "--sort-category",
                    "game",
                    "--hud-preset",
                    "fps",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_set.returncode, 0, p_set.stderr)
            self.assertEqual(json.loads(p_set.stdout)["sort_category"], "game")

            p_cat = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_CLI),
                    "controller",
                    "--state-root",
                    str(state),
                    "catalog",
                    "--gpu-tier",
                    "Full",
                    "--input-dir",
                    str(root / "no-such-input"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cat.returncode, 0, p_cat.stderr)
            cat_data = json.loads(p_cat.stdout)
            self.assertEqual(cat_data["schema"], controller_launch.CATALOG_SCHEMA_VERSION)
            self.assertEqual(cat_data["counts"]["items"], 1)
            self.assertEqual(cat_data["items"][0]["effective_hud"], "fps")

    def test_zero_network_and_spdx_hygiene(self) -> None:
        targets = [
            REPO_ROOT / "compat" / "apps" / "setup_manifest.py",
            REPO_ROOT / "compat" / "apps" / "controller_launch.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{path} imports {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{path} imports from {top}")


if __name__ == "__main__":
    unittest.main()
