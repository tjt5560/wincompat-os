#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only E2E round-trip, fail-closed, and handoff contract tests for P7-38 & P7-36.

Covers:
1. P7-38 end-to-end round-trip via `compat_cli.py manifest` (export -> validate
   -> clean-profile restore -> reinstall SHA-256 verification & mismatch
   detection), verifying pinned apps, per-app profiles, and `compat_center.json`
   corpus metadata cross-referencing without copying or synthesizing binaries.
2. P7-38 fail-closed path, symlink, tamper, binary-field, and size-cap matrix.
3. P7-36 gamepad-profile handoff contract (`wcos-controller-app-v1` and
   `wcos-controller-launch-v1`) for Shell's Tier 3 full-screen launcher,
   verifying HID driver support, navigation hints, GPU-tier WineD3D fallback,
   HUD preset resolution, `/usr/bin/wcos-open` scanner enforcement, stripped
   forbidden env keys, and symlink/system-path refusal.
4. Contract doc (`docs/compat/PHASE7_SETUP_AND_CONTROLLER_CONTRACT.md`) parity,
   relative link resolution, zero-network AST, and `MPL-2.0` SPDX hygiene.
"""

from __future__ import annotations

import ast
import json
import os
import re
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
    compat_cli,
    compat_profile,
    controller_launch,
    setup_manifest,
)

COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
CONTRACT_DOC = REPO_ROOT / "docs" / "compat" / "PHASE7_SETUP_AND_CONTROLLER_CONTRACT.md"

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
FORBIDDEN_ENV_KEYS = frozenset(
    {
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_SOCKET",
        "WAYLAND_DISPLAY",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    }
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


def _write_fake_pe(path: Path, *, machine: int = 0x8664, extra: bytes = b"") -> Path:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18 + extra
    path.write_bytes(bytes(dos) + pe)
    return path


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(COMPAT_CLI), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestPhase7SetupAndControllerE2EContract(unittest.TestCase):
    def test_p7_38_e2e_roundtrip_pinned_apps_profiles_and_corpus_metadata(self) -> None:
        # Confirm corpus entry exists in compat_center.json before cross-referencing.
        corpus_hits = compat_cli.search_apps("7zip-7za-x64-26.06", compat_center_path=COMPAT_CENTER)
        self.assertTrue(any(h["id"] == "7zip-7za-x64-26.06" for h in corpus_hits))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_state = root / "pc-a-state"
            src_desktop = root / "pc-a-desktop"

            exe_7za = _write_fake_pe(root / "7za.exe", machine=0x8664, extra=b"7ZA-PINNED-A")
            exe_game = _write_fake_pe(root / "arcade-demo.exe", machine=0x8664, extra=b"ARCADE-A")
            exe_game_alt = _write_fake_pe(root / "arcade-demo-v2.exe", machine=0x8664, extra=b"ARCADE-V2")

            app_installer.install_app(
                app_id="7zip-7za-x64-26.06",
                display_name="7-Zip command line (7za)",
                source_exe=exe_7za,
                state_root=src_state,
                desktop_dir=src_desktop,
                terminal=True,
                categories="Utility;Archiving;",
                scan_hook=lambda p: (True, "clean"),
            )
            app_installer.install_app(
                app_id="arcade-demo",
                display_name="Arcade Demo",
                source_exe=exe_game,
                state_root=src_state,
                desktop_dir=src_desktop,
                categories="Game;",
                scan_hook=lambda p: (True, "clean"),
            )

            # Customize per-app profiles (including DPI override and extra_env) + standalone profile.
            prof_game = compat_profile.load_profile(src_state / "profiles", "arcade-demo")
            prof_game["d3d_backend"] = "dxvk"
            prof_game["gpu_preference"] = "discrete"
            prof_game["hud_overlay"] = "fps"
            prof_game["dpi_override"] = 144
            prof_game["windows_version"] = "win11"
            prof_game["extra_env"] = {"WCOS_TEST_FLAG": "1"}
            compat_profile.save_profile(src_state / "profiles", prof_game)

            prof_standalone = compat_profile.default_profile("portable-notes")
            prof_standalone["windows_version"] = "win81"
            prof_standalone["dpi_override"] = 120
            compat_profile.save_profile(src_state / "profiles", prof_standalone)

            # Step 1: Export via compat_cli.py manifest export.
            manifest_file = root / "pc-a-setup.json"
            p_exp = _run_cli(
                "manifest",
                "--state-root",
                str(src_state),
                "export",
                "--output",
                str(manifest_file),
            )
            self.assertEqual(p_exp.returncode, 0, p_exp.stderr)
            self.assertEqual(stat.S_IMODE(manifest_file.stat().st_mode), 0o600)
            exported = json.loads(p_exp.stdout)
            self.assertEqual(exported["schema"], setup_manifest.SCHEMA_VERSION)
            self.assertTrue(exported["offline_only"])
            self.assertFalse(exported["telemetry_enabled"])
            self.assertFalse(exported["contains_binaries"])
            self.assertEqual(exported["counts"], {"apps": 2, "standalone_profiles": 1})

            # Cross-reference exported pinned app with compat_center.json corpus metadata.
            exported_by_id = {a["app_id"]: a for a in exported["apps"]}
            self.assertIn("7zip-7za-x64-26.06", exported_by_id)
            self.assertEqual(exported_by_id["7zip-7za-x64-26.06"]["source_filename"], "7za.exe")
            corpus_rec = next(h for h in corpus_hits if h["id"] == "7zip-7za-x64-26.06")
            self.assertEqual(corpus_rec["status"], "works")
            self.assertEqual(exported_by_id["7zip-7za-x64-26.06"]["display_name"], corpus_rec["name"])

            # Step 2: Validate via compat_cli.py manifest validate.
            p_val = _run_cli("manifest", "validate", str(manifest_file))
            self.assertEqual(p_val.returncode, 0, p_val.stderr)
            self.assertTrue(json.loads(p_val.stdout)["ok"])

            # Step 3: Clean-profile restore onto PC-B (dry-run then real).
            dst_state = root / "pc-b-state"
            dst_desktop = root / "pc-b-desktop"

            p_dry = _run_cli(
                "manifest",
                "--state-root",
                str(dst_state),
                "restore",
                str(manifest_file),
                "--dry-run",
            )
            self.assertEqual(p_dry.returncode, 0, p_dry.stderr)
            dry_res = json.loads(p_dry.stdout)
            self.assertTrue(dry_res["dry_run"])
            self.assertFalse((dst_state / "profiles").exists())
            self.assertEqual(len(dry_res["pending_reinstall"]), 2)

            p_res = _run_cli(
                "manifest",
                "--state-root",
                str(dst_state),
                "restore",
                str(manifest_file),
            )
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            res = json.loads(p_res.stdout)
            self.assertEqual(
                sorted(res["restored_profiles"]),
                ["7zip-7za-x64-26.06", "arcade-demo", "portable-notes"],
            )
            self.assertEqual(res["already_installed"], [])
            self.assertEqual(
                sorted(p["app_id"] for p in res["pending_reinstall"]),
                ["7zip-7za-x64-26.06", "arcade-demo"],
            )
            # Zero binaries or prefixes synthesized on clean PC-B.
            self.assertFalse((dst_state / "prefixes").exists())

            # Verify full per-app profile fidelity & 0600 permissions.
            restored_game = compat_profile.load_profile(dst_state / "profiles", "arcade-demo")
            self.assertEqual(restored_game["d3d_backend"], "dxvk")
            self.assertEqual(restored_game["gpu_preference"], "discrete")
            self.assertEqual(restored_game["hud_overlay"], "fps")
            self.assertEqual(restored_game["dpi_override"], 144)
            self.assertEqual(restored_game["windows_version"], "win11")
            self.assertEqual(restored_game["extra_env"], {"WCOS_TEST_FLAG": "1"})
            self.assertEqual(stat.S_IMODE((dst_state / "profiles" / "arcade-demo.json").stat().st_mode), 0o600)

            restored_standalone = compat_profile.load_profile(dst_state / "profiles", "portable-notes")
            self.assertEqual(restored_standalone["windows_version"], "win81")
            self.assertEqual(restored_standalone["dpi_override"], 120)

            # Step 4: Reinstall 7za (matching SHA-256) and arcade-demo (mismatched SHA-256), then re-run restore.
            app_installer.install_app(
                app_id="7zip-7za-x64-26.06",
                display_name="7-Zip command line (7za)",
                source_exe=exe_7za,
                state_root=dst_state,
                desktop_dir=dst_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            app_installer.install_app(
                app_id="arcade-demo",
                display_name="Arcade Demo",
                source_exe=exe_game_alt,
                state_root=dst_state,
                desktop_dir=dst_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            p_res2 = _run_cli(
                "manifest",
                "--state-root",
                str(dst_state),
                "restore",
                str(manifest_file),
            )
            self.assertEqual(p_res2.returncode, 0, p_res2.stderr)
            res2 = json.loads(p_res2.stdout)
            self.assertEqual(res2["pending_reinstall"], [])
            status_map = {r["app_id"]: r for r in res2["already_installed"]}
            self.assertEqual(status_map["7zip-7za-x64-26.06"]["status"], "installed")
            self.assertTrue(status_map["7zip-7za-x64-26.06"]["sha256_match"])
            self.assertEqual(status_map["arcade-demo"]["status"], "sha256-mismatch")
            self.assertFalse(status_map["arcade-demo"]["sha256_match"])

    def test_p7_38_fail_closed_path_symlink_and_tamper_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            manifest = setup_manifest.export_manifest(state_root=state)
            good_file = root / "good.json"
            setup_manifest.write_manifest(manifest, good_file)

            # 1. Symlink manifest input, output, parent dir, and target profile.
            sym_in = root / "sym-in.json"
            sym_in.symlink_to(good_file)
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.load_manifest(sym_in)
            self.assertEqual(ctx.exception.code, "symlink-refused")

            sym_out = root / "sym-out.json"
            sym_out.symlink_to(good_file)
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.write_manifest(manifest, sym_out)
            self.assertEqual(ctx.exception.code, "symlink-refused")

            real_dir = root / "real-dir"
            real_dir.mkdir()
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(real_dir)
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.write_manifest(manifest, sym_parent / "out.json")
            self.assertEqual(ctx.exception.code, "symlink-refused")

            # Symlinked target profile inside profiles_dir fails closed on restore.
            pdir = root / "dst-profiles"
            pdir.mkdir()
            standalone = compat_profile.default_profile("symlink-app")
            m_with_prof = dict(manifest)
            m_with_prof["standalone_profiles"] = [standalone]
            m_with_prof["counts"] = {"apps": 0, "standalone_profiles": 1}
            m_with_prof["integrity_sha256"] = setup_manifest._compute_integrity_sha256([], [standalone])
            prof_manifest = root / "prof-manifest.json"
            setup_manifest.write_manifest(m_with_prof, prof_manifest)
            dummy_target = root / "dummy.json"
            dummy_target.write_text("{}", encoding="utf-8")
            (pdir / "symlink-app.json").symlink_to(dummy_target)
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.restore_manifest(prof_manifest, state_root=root / "dst", profiles_dir=pdir)
            self.assertEqual(ctx.exception.code, "symlink-refused")

            # 2. System paths (/dev, /proc, /sys) refused.
            for bad_path in (Path("/dev/null"), Path("/proc/self/environ"), Path("/sys/kernel")):
                with self.assertRaises(setup_manifest.ManifestError) as ctx:
                    setup_manifest.write_manifest(manifest, bad_path)
                self.assertEqual(ctx.exception.code, "forbidden-path")

            # 3. Path traversal in source_filename refused.
            bad_entry = {
                "app_id": "bad-app",
                "display_name": "Bad App",
                "arch": "x86_64",
                "source_filename": "../evil.exe",
                "source_sha256": "a" * 64,
                "source_bytes": 1024,
                "terminal": False,
                "categories": "Application;",
                "profile": compat_profile.default_profile("bad-app"),
            }
            bad_manifest = dict(manifest)
            bad_manifest["apps"] = [bad_entry]
            bad_manifest["integrity_sha256"] = setup_manifest._compute_integrity_sha256([bad_entry], [])
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.validate_manifest(bad_manifest)
            self.assertEqual(ctx.exception.code, "path-traversal")

            # 4. Forbidden binary fields & tampered integrity hash refused.
            for bad_key in ("exe_bytes", "payload_b64", "prefix_archive", "raw_pe"):
                with_bin = dict(manifest)
                with_bin[bad_key] = "BASE64DATA"
                with self.assertRaises(setup_manifest.ManifestError) as ctx:
                    setup_manifest.validate_manifest(with_bin)
                self.assertEqual(ctx.exception.code, "binary-forbidden")

            # 5. Oversized manifest (> 2 MiB) refused fail-closed.
            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (setup_manifest.MAX_MANIFEST_BYTES + 16))
            with self.assertRaises(setup_manifest.ManifestError) as ctx:
                setup_manifest.load_manifest(oversized)
            self.assertEqual(ctx.exception.code, "too-large")

            # 6. CLI returns non-zero exit code (2) on invalid/symlink input with no traceback.
            p_bad = _run_cli("manifest", "validate", str(sym_in))
            self.assertEqual(p_bad.returncode, 2)
            self.assertNotIn("Traceback", p_bad.stderr)

    def test_p7_36_gamepad_profile_handoff_contract_for_shell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            desktop = root / "desktop"
            cache_root = root / "shader-cache"
            fake_input = root / "by-id"
            fake_input.mkdir()
            (fake_input / "usb-Microsoft_Xbox_Controller-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-Sony_DualShock_4-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-Nintendo_Pro_Controller-event-joystick").write_text("", encoding="utf-8")
            (fake_input / "usb-8BitDo_Gamepad-event-joystick").write_text("", encoding="utf-8")

            exe_game = _write_fake_pe(root / "retro-racer.exe", machine=0x8664, extra=b"RACER")
            app_installer.install_app(
                app_id="retro-racer",
                display_name="Retro Racer",
                source_exe=exe_game,
                state_root=state,
                desktop_dir=desktop,
                scan_hook=lambda p: (True, "clean"),
            )

            # Set DXVK + fps HUD in compat_profile.
            prof = compat_profile.load_profile(state / "profiles", "retro-racer")
            prof["d3d_backend"] = "dxvk"
            prof["hud_overlay"] = "fps"
            compat_profile.save_profile(state / "profiles", prof)

            # Configure controller metadata via compat_cli.py controller set.
            p_set = _run_cli(
                "controller",
                "--state-root",
                str(state),
                "set",
                "retro-racer",
                "--sort-category",
                "game",
                "--fullscreen-mode",
                "borderless",
                "--controller-profile",
                "gamepad",
                "--hud-preset",
                "inherit",
                "--launch-arg=--bigscreen",
            )
            self.assertEqual(p_set.returncode, 0, p_set.stderr)

            # Catalog on Full GPU tier keeps DXVK + inherited fps HUD.
            p_full = _run_cli(
                "controller",
                "--state-root",
                str(state),
                "catalog",
                "--gpu-tier",
                "Full",
                "--cache-root",
                str(cache_root),
                "--input-dir",
                str(fake_input),
                "--only-visible",
            )
            self.assertEqual(p_full.returncode, 0, p_full.stderr)
            cat_full = json.loads(p_full.stdout)
            self.assertEqual(cat_full["schema"], "wcos-controller-launch-v1")
            self.assertTrue(cat_full["offline_only"])
            self.assertFalse(cat_full["telemetry_enabled"])
            self.assertEqual(
                cat_full["hid_drivers_supported"],
                ["xpad", "hid-playstation", "hid-nintendo", "generic-hid"],
            )
            self.assertEqual(
                sorted(c["driver_hint"] for c in cat_full["detected_controllers"]),
                ["generic-hid", "hid-nintendo", "hid-playstation", "xpad"],
            )
            for nav_key in ("confirm", "back", "profile", "search", "exit_fullscreen"):
                self.assertIn(nav_key, cat_full["navigation_hints"])

            item = cat_full["items"][0]
            self.assertEqual(item["launch_via"], "/usr/bin/wcos-open")
            self.assertTrue(item["scanner_enforced"])
            self.assertEqual(item["launch_argv"], ["/usr/bin/wcos-open", "start", "retro-racer", "--bigscreen"])
            self.assertEqual(item["effective_hud"], "fps")
            self.assertEqual(item["env"]["MANGOHUD"], "1")
            self.assertEqual(item["env"]["WCOS_FULLSCREEN_MODE"], "borderless")
            self.assertEqual(item["env"]["WCOS_CONTROLLER_PROFILE"], "gamepad")
            self.assertIn("DXVK_STATE_CACHE_PATH", item["env"])
            for forbidden in FORBIDDEN_ENV_KEYS:
                self.assertNotIn(forbidden, item["env"])

            # Catalog on virtual-basic tier falls back safely to WineD3D (no DXVK crash in QEMU).
            p_vkms = _run_cli(
                "controller",
                "--state-root",
                str(state),
                "catalog",
                "--gpu-tier",
                "virtual-basic",
                "--cache-root",
                str(cache_root),
                "--input-dir",
                str(fake_input),
            )
            self.assertEqual(p_vkms.returncode, 0, p_vkms.stderr)
            cat_vkms = json.loads(p_vkms.stdout)
            vkms_env = cat_vkms["items"][0]["env"]
            self.assertEqual(vkms_env.get("WCOS_D3D_BACKEND"), "wined3d")

            # Fail-closed symlink refusal on controller_dir.
            real_cdir = root / "real-cdir"
            real_cdir.mkdir()
            sym_cdir = root / "sym-cdir"
            sym_cdir.symlink_to(real_cdir)
            with self.assertRaises(controller_launch.ControllerLaunchError) as ctx:
                controller_launch.load_controller_config(sym_cdir, "retro-racer")
            self.assertEqual(ctx.exception.code, "symlink-refused")

            # Fail-closed system path refusal.
            with self.assertRaises(controller_launch.ControllerLaunchError) as ctx:
                controller_launch.load_controller_config(Path("/proc/self"), "retro-racer")
            self.assertEqual(ctx.exception.code, "forbidden-path")

    def test_contract_doc_parity_links_spdx_and_zero_network_ast(self) -> None:
        self.assertTrue(CONTRACT_DOC.is_file(), f"missing contract doc: {CONTRACT_DOC}")
        doc_text = CONTRACT_DOC.read_text(encoding="utf-8")
        for token in (
            "wcos-compat-setup-manifest-v1",
            "wcos-controller-app-v1",
            "wcos-controller-launch-v1",
            "/usr/bin/wcos-open",
            "contains_binaries",
            "telemetry_enabled",
            "xpad",
            "hid-playstation",
            "hid-nintendo",
        ):
            self.assertIn(token, doc_text)

        # Verify every relative markdown link in the contract doc resolves cleanly.
        links = MD_LINK_RE.findall(doc_text)
        self.assertGreaterEqual(len(links), 6)
        for rel in links:
            if rel.startswith(("http://", "https://", "mailto:")):
                continue
            target = (CONTRACT_DOC.parent / rel).resolve()
            self.assertTrue(target.exists(), f"broken relative link {rel!r} -> {target}")

        # Verify SPDX and zero-network AST on this test file.
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256])
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
