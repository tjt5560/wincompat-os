#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only multi-app corpus conflict-handling contract tests for P7-38.

Covers deterministic preserve/overwrite merge semantics in `setup_manifest.py`
across multi-app `compat_center.json` corpus installations, `P7-21` per-app
graphics/DPI profiles (`compat_profile.py`), and `P7-22` crash-explainer
recommended local fixes (`crash_explainer.py`), with zero external dependencies
and zero network imports.
"""

from __future__ import annotations

import ast
import json
import stat
import struct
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
    crash_explainer,
    setup_manifest,
)

COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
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
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18 + extra
    path.write_bytes(bytes(dos) + pe)
    return path


class TestPhase7SetupManifestConflictsContract(unittest.TestCase):
    def test_multi_app_corpus_conflict_preserve_idempotency_and_overwrite(self) -> None:
        corpus = json.loads(COMPAT_CENTER.read_text(encoding="utf-8"))
        corpus_ids = {a["id"] for a in corpus.get("apps", [])}
        for cid in ("7zip-7za-x64-26.06", "age-1.4.0-x64", "curl-8.24.0_1"):
            self.assertIn(cid, corpus_ids)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_state = root / "src-state"
            src_desktop = root / "src-desktop"

            exe_7za = _write_fake_pe(root / "7za.exe", extra=b"7ZA-V1")
            exe_age_v1 = _write_fake_pe(root / "age.exe", extra=b"AGE-V1")
            exe_age_v2 = _write_fake_pe(root / "age-v2.exe", extra=b"AGE-V2")
            exe_curl = _write_fake_pe(root / "curl.exe", extra=b"CURL-V1")
            exe_cad = _write_fake_pe(root / "studio-cad.exe", extra=b"CAD-V1")

            specs = [
                ("7zip-7za-x64-26.06", "7-Zip command line (7za)", exe_7za, "auto", "none", 96, "win10"),
                ("age-1.4.0-x64", "age", exe_age_v1, "dxvk", "fps", 120, "win11"),
                ("curl-8.24.0_1", "curl", exe_curl, "wined3d", "none", 96, "win10"),
                ("studio-cad", "Studio CAD", exe_cad, "dxvk", "full", 144, "win11"),
            ]
            for aid, name, exe, d3d, hud, dpi, winver in specs:
                app_installer.install_app(
                    app_id=aid,
                    display_name=name,
                    source_exe=exe,
                    state_root=src_state,
                    desktop_dir=src_desktop,
                    scan_hook=lambda p: (True, "clean"),
                )
                prof = compat_profile.load_profile(src_state / "profiles", aid)
                prof["d3d_backend"] = d3d
                prof["hud_overlay"] = hud
                prof["dpi_override"] = dpi
                prof["windows_version"] = winver
                compat_profile.save_profile(src_state / "profiles", prof)

            # Add two standalone profiles (no installed app record).
            for sid, d3d, winver in (("legacy-tool", "wined3d", "win7"), ("retro-pad", "dxvk", "win81")):
                sp = compat_profile.default_profile(sid)
                sp["d3d_backend"] = d3d
                sp["windows_version"] = winver
                compat_profile.save_profile(src_state / "profiles", sp)

            # Deterministic export: repeated calls yield identical payload & integrity hash.
            m1 = setup_manifest.export_manifest(state_root=src_state)
            m2 = setup_manifest.export_manifest(state_root=src_state)
            self.assertEqual(m1, m2)
            self.assertEqual(m1["counts"], {"apps": 4, "standalone_profiles": 2})
            self.assertEqual(
                [a["app_id"] for a in m1["apps"]],
                ["7zip-7za-x64-26.06", "age-1.4.0-x64", "curl-8.24.0_1", "studio-cad"],
            )
            self.assertEqual([p["app_id"] for p in m1["standalone_profiles"]], ["legacy-tool", "retro-pad"])

            man_file = root / "multi-app-manifest.json"
            setup_manifest.write_manifest(m1, man_file)

            # Build destination PC with mixed conflict states:
            # 1) 7zip installed with matching SHA-256 + customized local P7-21 profile
            # 2) age installed with MISMATCHED SHA-256 + customized local P7-21 profile
            # 3) studio-cad NOT installed, but has pre-existing local P7-21 profile
            # 4) legacy-tool standalone profile already exists locally
            # 5) curl & retro-pad absent locally
            dst_state = root / "dst-state"
            dst_desktop = root / "dst-desktop"
            app_installer.install_app(
                app_id="7zip-7za-x64-26.06",
                display_name="7-Zip command line (7za)",
                source_exe=exe_7za,
                state_root=dst_state,
                desktop_dir=dst_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            local_7za = compat_profile.load_profile(dst_state / "profiles", "7zip-7za-x64-26.06")
            local_7za["dpi_override"] = 192
            local_7za["hud_overlay"] = "full"
            compat_profile.save_profile(dst_state / "profiles", local_7za)

            app_installer.install_app(
                app_id="age-1.4.0-x64",
                display_name="age",
                source_exe=exe_age_v2,
                state_root=dst_state,
                desktop_dir=dst_desktop,
                scan_hook=lambda p: (True, "clean"),
            )
            local_age = compat_profile.load_profile(dst_state / "profiles", "age-1.4.0-x64")
            local_age["d3d_backend"] = "wined3d"
            compat_profile.save_profile(dst_state / "profiles", local_age)

            local_cad = compat_profile.default_profile("studio-cad")
            local_cad["windows_version"] = "win7"
            compat_profile.save_profile(dst_state / "profiles", local_cad)

            local_legacy = compat_profile.default_profile("legacy-tool")
            local_legacy["d3d_backend"] = "vkd3d"
            compat_profile.save_profile(dst_state / "profiles", local_legacy)

            # Default restore (overwrite=False): preserves all 4 conflicting local profiles, restores 2 missing.
            res1 = setup_manifest.restore_manifest(man_file, state_root=dst_state, overwrite=False)
            self.assertEqual(res1["restored_profiles"], ["curl-8.24.0_1", "retro-pad"])
            self.assertEqual(
                res1["skipped_existing_profiles"],
                ["7zip-7za-x64-26.06", "age-1.4.0-x64", "studio-cad", "legacy-tool"],
            )
            installed_by_id = {r["app_id"]: r for r in res1["already_installed"]}
            self.assertEqual(installed_by_id["7zip-7za-x64-26.06"]["status"], "installed")
            self.assertTrue(installed_by_id["7zip-7za-x64-26.06"]["sha256_match"])
            self.assertEqual(installed_by_id["age-1.4.0-x64"]["status"], "sha256-mismatch")
            self.assertFalse(installed_by_id["age-1.4.0-x64"]["sha256_match"])
            self.assertEqual(
                [p["app_id"] for p in res1["pending_reinstall"]],
                ["curl-8.24.0_1", "studio-cad"],
            )
            self.assertTrue(all(p["status"] == "reinstall-required" for p in res1["pending_reinstall"]))
            self.assertFalse((dst_state / "prefixes" / "curl-8.24.0_1").exists())
            self.assertFalse((dst_state / "prefixes" / "studio-cad").exists())

            # Local P7-21 overrides remained untouched.
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "7zip-7za-x64-26.06")["dpi_override"], 192)
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "age-1.4.0-x64")["d3d_backend"], "wined3d")
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "studio-cad")["windows_version"], "win7")
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "legacy-tool")["d3d_backend"], "vkd3d")

            # Idempotent second preserve-mode restore: zero writes, all 6 skipped.
            res2 = setup_manifest.restore_manifest(man_file, state_root=dst_state, overwrite=False)
            self.assertEqual(res2["restored_profiles"], [])
            self.assertEqual(len(res2["skipped_existing_profiles"]), 6)

            # Deterministic overwrite mode (overwrite=True): replaces all 6 profiles with 0600 permissions.
            res_ow = setup_manifest.restore_manifest(man_file, state_root=dst_state, overwrite=True)
            self.assertEqual(len(res_ow["restored_profiles"]), 6)
            self.assertEqual(res_ow["skipped_existing_profiles"], [])
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "7zip-7za-x64-26.06")["dpi_override"], 96)
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "age-1.4.0-x64")["d3d_backend"], "dxvk")
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "studio-cad")["windows_version"], "win11")
            self.assertEqual(compat_profile.load_profile(dst_state / "profiles", "legacy-tool")["d3d_backend"], "wined3d")
            for aid in ("7zip-7za-x64-26.06", "age-1.4.0-x64", "curl-8.24.0_1", "studio-cad", "legacy-tool", "retro-pad"):
                pfile = dst_state / "profiles" / f"{aid}.json"
                self.assertEqual(stat.S_IMODE(pfile.stat().st_mode), 0o600)

    def test_preserve_mode_protects_p7_22_crash_guided_p7_21_profile_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_state = root / "src"
            dst_state = root / "dst"
            crashes_dir = root / "crashes"
            crashes_dir.mkdir()

            # Exported profile from old PC used dxvk.
            old_prof = compat_profile.default_profile("vk-app")
            old_prof["d3d_backend"] = "dxvk"
            compat_profile.save_profile(src_state / "profiles", old_prof)
            man_file = root / "vk-manifest.json"
            setup_manifest.write_manifest(setup_manifest.export_manifest(state_root=src_state), man_file)

            # On destination PC, P7-22 crash explainer diagnosed a Vulkan init failure and recommended wined3d.
            explanation = crash_explainer.explain_crash(
                app_id="vk-app",
                exit_code=1,
                stderr_text="vkCreateInstance failed: VK_ERROR_INCOMPATIBLE_DRIVER",
            )
            self.assertEqual(explanation["schema"], crash_explainer.SCHEMA_VERSION)
            self.assertEqual(explanation["category"], "vulkan-dxvk-fallback")
            self.assertFalse(explanation["telemetry_enabled"])
            (crashes_dir / "vk-app.json").write_text(json.dumps(explanation), encoding="utf-8")

            # Apply the P7-22 recommended P7-21 profile fix locally.
            fixed_prof = compat_profile.default_profile("vk-app")
            fixed_prof["d3d_backend"] = "wined3d"
            compat_profile.save_profile(dst_state / "profiles", fixed_prof)

            # Default restore (overwrite=False) must preserve the local P7-22-guided fix.
            res = setup_manifest.restore_manifest(man_file, state_root=dst_state, overwrite=False)
            self.assertEqual(res["skipped_existing_profiles"], ["vk-app"])
            after = compat_profile.load_profile(dst_state / "profiles", "vk-app")
            self.assertEqual(after["d3d_backend"], "wined3d")

            # Dashboard summary reflects the preserved profile + redacted P7-22 crash entry cleanly.
            dash = compat_cli.build_compat_dashboard(
                state_root=dst_state,
                profiles_dir=dst_state / "profiles",
                cache_root=root / "shader-cache",
                crashes_dir=crashes_dir,
            )
            self.assertFalse(dash["telemetry_enabled"])
            self.assertEqual(dash["counts"]["profiles"], 1)
            self.assertEqual(dash["counts"]["recent_crashes"], 1)

    def test_fail_closed_duplicate_and_mismatched_app_id_conflicts(self) -> None:
        base_entry = {
            "app_id": "dup-app",
            "display_name": "Dup App",
            "arch": "x86_64",
            "source_filename": "dup.exe",
            "source_sha256": "a" * 64,
            "source_bytes": 512,
            "terminal": False,
            "categories": "Application;",
            "profile": compat_profile.default_profile("dup-app"),
        }

        # 1. Duplicate app_id within apps[] rejected fail-closed.
        dup_apps = {
            "schema": setup_manifest.SCHEMA_VERSION,
            "offline_only": True,
            "telemetry_enabled": False,
            "contains_binaries": False,
            "apps": [base_entry, dict(base_entry)],
            "standalone_profiles": [],
            "integrity_sha256": setup_manifest._compute_integrity_sha256([base_entry, dict(base_entry)], []),
        }
        with self.assertRaises(setup_manifest.ManifestError) as ctx:
            setup_manifest.validate_manifest(dup_apps)
        self.assertEqual(ctx.exception.code, "duplicate-app")

        # 2. Collision between apps[] and standalone_profiles[] rejected fail-closed.
        cross_dup = {
            "schema": setup_manifest.SCHEMA_VERSION,
            "offline_only": True,
            "telemetry_enabled": False,
            "contains_binaries": False,
            "apps": [base_entry],
            "standalone_profiles": [compat_profile.default_profile("dup-app")],
            "integrity_sha256": setup_manifest._compute_integrity_sha256(
                [base_entry], [compat_profile.default_profile("dup-app")]
            ),
        }
        with self.assertRaises(setup_manifest.ManifestError) as ctx:
            setup_manifest.validate_manifest(cross_dup)
        self.assertEqual(ctx.exception.code, "duplicate-app")

        # 3. Embedded profile app_id mismatch rejected fail-closed.
        mismatch_entry = dict(base_entry)
        mismatch_entry["profile"] = compat_profile.default_profile("other-app")
        mismatch_manifest = {
            "schema": setup_manifest.SCHEMA_VERSION,
            "offline_only": True,
            "telemetry_enabled": False,
            "contains_binaries": False,
            "apps": [mismatch_entry],
            "standalone_profiles": [],
            "integrity_sha256": setup_manifest._compute_integrity_sha256([mismatch_entry], []),
        }
        with self.assertRaises(setup_manifest.ManifestError) as ctx:
            setup_manifest.validate_manifest(mismatch_manifest)
        self.assertEqual(ctx.exception.code, "app-id-mismatch")

    def test_zero_external_deps_zero_network_and_spdx_hygiene(self) -> None:
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256])
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                    if stdlib:
                        self.assertTrue(top in stdlib or top == "compat", f"non-stdlib import {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                if stdlib:
                    self.assertTrue(top in stdlib or top == "compat", f"non-stdlib import {top}")


if __name__ == "__main__":
    unittest.main()
