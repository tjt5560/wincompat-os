#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit & contract tests for Phase 7 Compat Wave 2:
- P7-21 / P7-23 / P7-30: Launcher profile & Mixed-DPI scaling bridge (profile_bridge.py + compat_cli.py)
- P7-22: Plain-language crash explanation engine (crash_explainer.py)
- P7-29: Per-app undo prefix snapshot & restore engine (prefix_undo.py)
"""

from __future__ import annotations

import ast
import json
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from compat.apps import compat_profile, crash_explainer, prefix_undo  # noqa: E402
from compat.launcher import profile_bridge  # noqa: E402

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "socket", "ftplib", "smtplib"}


class TestProfileBridgeAndMixedDpi(unittest.TestCase):
    def test_compute_dpi_scaling_and_apply_logpixels_reg(self) -> None:
        s150 = profile_bridge.compute_dpi_scaling(scale_factor=1.5)
        self.assertEqual(s150["log_pixels"], 144)
        self.assertEqual(s150["scale_percent"], 150)
        self.assertEqual(s150["fractional_scale"], 1.5)
        self.assertIn('"LogPixels"=dword:00000090', s150["wine_reg_patch"])

        with self.assertRaises(profile_bridge.BridgeError):
            profile_bridge.compute_dpi_scaling(scale_factor=0.5)
        with self.assertRaises(profile_bridge.BridgeError):
            profile_bridge.compute_dpi_scaling(dpi_override=120, scale_factor=1.25)

        with tempfile.TemporaryDirectory() as td:
            pfx = Path(td) / "pfx"
            pfx.mkdir(mode=0o700)
            reg_path = profile_bridge.apply_logpixels_reg(pfx, 144)
            self.assertEqual(stat.S_IMODE(reg_path.stat().st_mode), 0o600)
            self.assertIn("00000090", reg_path.read_text(encoding="utf-8"))

    def test_build_launch_plan_and_compat_cli_profile_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            cli = [sys.executable, str(REPO_ROOT / "compat" / "apps" / "compat_cli.py")]

            res_set = subprocess.run(
                cli
                + [
                    "profile",
                    "--profiles-dir",
                    str(pdir),
                    "set",
                    "notepadpp",
                    "--d3d-backend",
                    "dxvk",
                    "--gpu-preference",
                    "discrete",
                    "--hud-overlay",
                    "fps",
                    "--dpi-override",
                    "168",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            saved = json.loads(res_set.stdout)
            self.assertEqual(saved["dpi_override"], 168)

            res_plan = subprocess.run(
                cli
                + [
                    "profile",
                    "--profiles-dir",
                    str(pdir),
                    "plan",
                    "notepadpp",
                    "--gpu-tier",
                    "virtual-basic",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            plan = json.loads(res_plan.stdout)
            self.assertEqual(plan["schema"], "wcos-launcher-profile-bridge-v1")
            self.assertEqual(plan["env"]["WCOS_D3D_BACKEND"], "wined3d")
            self.assertEqual(plan["env"]["WCOS_LOGPIXELS"], "168")
            self.assertEqual(plan["env"]["WCOS_FRACTIONAL_SCALE"], "1.75")
            self.assertEqual(plan["dpi_scaling"]["scale_percent"], 175)
            self.assertNotIn("DISPLAY", plan["env"])


class TestCrashExplainer(unittest.TestCase):
    def test_clean_exit_never_counts_as_crash(self) -> None:
        res = crash_explainer.explain_crash(app_id="7zr", exit_code=0, stderr_text="")
        self.assertFalse(res["is_crash"])
        self.assertEqual(res["category"], "clean-exit")
        self.assertFalse(res["telemetry_enabled"])

    def test_all_major_failure_categories_and_pii_scrubbing(self) -> None:
        # Vulkan/DXVK -> one-click wined3d suggestion
        vk = crash_explainer.explain_crash(
            app_id="game1",
            exit_code=1,
            stderr_text="err: DXVK: VK_ERROR_INCOMPATIBLE_DRIVER for /home/alice/game.exe",
        )
        self.assertEqual(vk["category"], "vulkan-dxvk-fallback")
        self.assertEqual(vk["suggested_fixes"][0]["args"]["d3d_backend"], "wined3d")
        self.assertNotIn("alice", vk["redacted_excerpt"])

        # Missing DLL
        dll = crash_explainer.explain_crash(
            app_id="app1",
            exit_code=53,
            stderr_text="0024:err:module:import_dll Library VCRUNTIME140_1.dll not found",
        )
        self.assertEqual(dll["category"], "missing-dll")
        self.assertIn("vcruntime140_1.dll", dll["detected_dlls"])

        # MSI unsupported
        msi = crash_explainer.explain_crash(app_id="setup", exit_code=2, filename="installer.msi")
        self.assertEqual(msi["category"], "msi-unsupported")

        # Scanner blocked (must never suggest bypass)
        blk = crash_explainer.explain_crash(app_id="bad", exit_code=126, stderr_text="wcos-run: blocked by scanner")
        self.assertEqual(blk["category"], "scanner-blocked")
        self.assertEqual(blk["suggested_fixes"][0]["target"], "/security-status")

        # Desktop unavailable
        desk = crash_explainer.explain_crash(
            app_id="gui1", exit_code=126, stderr_text="wcos-run: blocked: app.exe: desktop unavailable"
        )
        self.assertEqual(desk["category"], "desktop-unavailable")

        # CPU instruction mismatch (SIGILL)
        ill = crash_explainer.explain_crash(app_id="sqlite", exit_code=132, stderr_text="SIGILL illegal instruction")
        self.assertEqual(ill["category"], "cpu-instruction-mismatch")

        # OOM
        oom = crash_explainer.explain_crash(app_id="big", exit_code=137, stderr_text="Out of memory")
        self.assertEqual(oom["category"], "out-of-memory")

        # Permission denied
        perm = crash_explainer.explain_crash(app_id="app2", exit_code=1, stderr_text="Landlock: Permission denied")
        self.assertEqual(perm["category"], "permission-denied")

        # PII + runtime-assembled synthetic token scrubbing
        synth_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
        scrubbed = crash_explainer.scrub_pii(
            f"user=bob@example.com ip=192.168.1.42 path=C:\\Users\\Bob\\AppData tok={synth_tok}"
        )
        self.assertNotIn("bob@example.com", scrubbed)
        self.assertNotIn("192.168.1.42", scrubbed)
        self.assertNotIn("Bob", scrubbed)
        self.assertNotIn(synth_tok, scrubbed)


class TestPrefixUndo(unittest.TestCase):
    def test_snapshot_prune_verify_restore_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "state"
            pfx = root / "prefixes" / "notepadpp"
            (pfx / "drive_c" / "app").mkdir(parents=True)
            cfg = pfx / "drive_c" / "app" / "config.ini"
            cfg.write_text("theme=aurora\nfont=12\n", encoding="utf-8")

            s1 = prefix_undo.create_snapshot(
                "notepadpp", label="before-plugin", snapshot_id="snap-01", state_root=root, max_snapshots=2
            )
            self.assertEqual(s1["manifest"]["file_count"], 1)

            # Mutate live prefix and create two more snapshots -> snap-01 pruned when max_snapshots=2.
            cfg.write_text("theme=broken\nfont=99\n", encoding="utf-8")
            (pfx / "drive_c" / "app" / "bad-plugin.dll").write_bytes(b"BAD")
            prefix_undo.create_snapshot("notepadpp", label="state-2", snapshot_id="snap-02", state_root=root, max_snapshots=2)
            s3 = prefix_undo.create_snapshot(
                "notepadpp", label="state-3", snapshot_id="snap-03", state_root=root, max_snapshots=2
            )
            self.assertEqual(s3["pruned"], ["snap-01"])
            listed = prefix_undo.list_snapshots("notepadpp", state_root=root)
            self.assertEqual([x["snapshot_id"] for x in listed], ["snap-02", "snap-03"])

            # Mutate live prefix further, then restore snap-02.
            cfg.write_text("CORRUPTED\n", encoding="utf-8")
            restored = prefix_undo.restore_snapshot("notepadpp", "snap-02", state_root=root)
            self.assertTrue(restored["verified"])
            self.assertEqual(cfg.read_text(encoding="utf-8"), "theme=broken\nfont=99\n")
            self.assertEqual(stat.S_IMODE(pfx.stat().st_mode), 0o700)

            # Tamper with snap-03 payload -> restore must fail-closed.
            tampered_file = root / "snapshots" / "notepadpp" / "snap-03" / "payload" / "drive_c" / "app" / "config.ini"
            tampered_file.write_text("TAMPERED", encoding="utf-8")
            ver = prefix_undo.verify_snapshot("notepadpp", "snap-03", state_root=root)
            self.assertFalse(ver["ok"])
            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo.restore_snapshot("notepadpp", "snap-03", state_root=root)

            # Symlink inside prefix must fail-closed on snapshot.
            outside = Path(td) / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            (pfx / "escape.link").symlink_to(outside)
            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo.create_snapshot("notepadpp", snapshot_id="snap-sym", state_root=root)


class TestWave2Hygiene(unittest.TestCase):
    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        files = (
            REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
            REPO_ROOT / "compat" / "apps" / "compat_cli.py",
            REPO_ROOT / "compat" / "apps" / "crash_explainer.py",
            REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
            Path(__file__).resolve(),
        )
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], f"missing SPDX in {path}")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
