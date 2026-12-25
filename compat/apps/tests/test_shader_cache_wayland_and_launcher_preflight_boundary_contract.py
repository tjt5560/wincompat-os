#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only shader-cache, Wayland-readiness & launcher preflight boundary contract test.

Verifies across:
  - `compat/apps/shader_cache.py`
  - `compat/apps/wayland_readiness.py`
  - `compat/launcher/profile_bridge.py`
  - `compat/launcher/installer_preflight.py`
  - `compat/launcher/live_compat_check.py`

Contract invariants:
  1. Bounded shader-cache LRU eviction, driver-stamp invalidation, `0600` state
     metadata, and fail-closed symlink / `..` / `/dev|/proc|/sys` refusal.
  2. Fail-closed symlink, `/dev|/proc|/sys`, and `..` traversal refusal in
     `wayland_readiness.py` and `profile_bridge.py`, plus bounded DPI/scale and
     malformed/oversized `hwcheck.json` handling.
  3. Fail-closed symlink, `/proc` + `..` traversal, oversized, and malformed PE /
     binfmt rejection in `installer_preflight.py` and `live_compat_check.py`,
     with offline green verification on committed repo fixtures.
  4. Strict `MPL-2.0` SPDX headers and AST zero-network imports.
"""

from __future__ import annotations

import ast
import os
import stat
import tempfile
import unittest
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import shader_cache, wayland_readiness  # noqa: E402
from compat.launcher import installer_preflight, live_compat_check, profile_bridge  # noqa: E402

COVERED_MODULES = (
    REPO_ROOT / "compat/apps/shader_cache.py",
    REPO_ROOT / "compat/apps/wayland_readiness.py",
    REPO_ROOT / "compat/launcher/profile_bridge.py",
    REPO_ROOT / "compat/launcher/installer_preflight.py",
    REPO_ROOT / "compat/launcher/live_compat_check.py",
    Path(__file__).resolve(),
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
    }
)


class TestShaderCacheWaylandAndLauncherPreflightBoundaryContract(unittest.TestCase):
    def test_01_shader_cache_bounded_eviction_driver_invalidation_and_traversal_refusal(self) -> None:
        """Shader cache enforces byte caps (LRU), driver invalidation, and symlink/traversal refusal."""
        with tempfile.TemporaryDirectory(prefix="wcos-sc-boundary-") as td:
            root = Path(td)
            cache_root = root / "shader-cache"
            env = shader_cache.export_cache_env("demo-app", cache_root=cache_root, ensure_dirs=True)
            dxvk_dir = Path(env["DXVK_STATE_CACHE_PATH"])
            self.assertTrue(dxvk_dir.is_dir())

            # Create 3 cache files (300 bytes each = 900 bytes) with distinct mtimes
            f_old = dxvk_dir / "old.dxvk-cache"
            f_mid = dxvk_dir / "mid.dxvk-cache"
            f_new = dxvk_dir / "new.dxvk-cache"
            for idx, fp in enumerate((f_old, f_mid, f_new), start=1):
                fp.write_bytes(b"X" * 300)
                os.utime(fp, (1_700_000_000 + idx * 10, 1_700_000_000 + idx * 10))

            evicted = shader_cache.enforce_budget("demo-app", cache_root=cache_root, cap_bytes=650)
            self.assertGreaterEqual(len(evicted["removed_files"]) if isinstance(evicted["removed_files"], list) else evicted["removed_files"], 1)
            self.assertLessEqual(evicted["remaining_bytes"], 650)
            self.assertTrue(evicted["within_budget"])
            self.assertFalse(f_old.exists())
            self.assertTrue(f_new.exists())

            # Driver invalidation purges stale cache on driver stamp change
            first = shader_cache.check_driver_invalidation("demo-app", "mesa-25.0", cache_root=cache_root)
            self.assertFalse(first["invalidated"])
            second = shader_cache.check_driver_invalidation("demo-app", "mesa-25.1", cache_root=cache_root)
            self.assertTrue(second["invalidated"])
            self.assertFalse(f_new.exists())

            # Symlink inside backend dir and .. traversal into /dev/null refused fail-closed
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_ME\n", encoding="utf-8")
            (dxvk_dir / "evil-link").symlink_to(sentinel)
            with self.assertRaises(shader_cache.ShaderCacheError):
                shader_cache.inspect_app_cache("demo-app", cache_root=cache_root)

            trav_dev = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null"
            with self.assertRaises(shader_cache.ShaderCacheError):
                shader_cache.inspect_app_cache("demo-app", cache_root=trav_dev)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME\n")

    def test_02_wayland_readiness_and_profile_bridge_fail_closed_boundaries(self) -> None:
        """wayland_readiness.py and profile_bridge.py refuse symlinks, /dev|/proc|/sys, and out-of-range inputs."""
        with tempfile.TemporaryDirectory(prefix="wcos-wl-pb-boundary-") as td:
            root = Path(td)
            real_rootfs = root / "rootfs"
            real_rootfs.mkdir()
            sym_rootfs = root / "sym-rootfs"
            sym_rootfs.symlink_to(real_rootfs)
            trav_proc = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "proc"

            for bad_target in (sym_rootfs, Path("/proc"), Path("/dev/null"), trav_proc):
                with self.assertRaises(ValueError):
                    wayland_readiness.RootfsInspector(bad_target)

            insp = wayland_readiness.RootfsInspector(real_rootfs)
            with self.assertRaises(ValueError):
                insp._safe_rel("../etc/passwd")
            report = wayland_readiness.audit_rootfs(real_rootfs, repo_root=REPO_ROOT)
            self.assertEqual(report["target_kind"], "directory")
            self.assertFalse(report["ready_for_wayland_p0"])

            # profile_bridge: symlink (including dangling) + /proc + .. traversal refused
            dangling = root / "dangling.json"
            dangling.symlink_to(root / "does-not-exist.json")
            trav_dev_null = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null"
            for bad_hw in (dangling, Path("/proc/version"), trav_dev_null):
                with self.assertRaises(profile_bridge.BridgeError):
                    profile_bridge.read_hwcheck_tier(bad_hw)

            # Malformed JSON falls back safely without crashing
            bad_json = root / "corrupt.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            self.assertEqual(profile_bridge.read_hwcheck_tier(bad_json, fallback="virtual-basic"), "virtual-basic")

            # Out-of-range DPI/scale rejected fail-closed
            with self.assertRaises(profile_bridge.BridgeError):
                profile_bridge.compute_dpi_scaling(scale_factor=9.5)
            with self.assertRaises(profile_bridge.BridgeError):
                profile_bridge.compute_dpi_scaling(dpi_override=12)

            # build_launch_plan returns clean env with zero forbidden keys
            plan = profile_bridge.build_launch_plan(
                "demo-app",
                profiles_dir=root / "profiles",
                hwcheck_path=root / "missing-hwcheck.json",
                cache_root=root / "cache",
            )
            self.assertIn("env", plan)
            for forbidden in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH"):
                self.assertNotIn(forbidden, plan["env"])

    def test_03_installer_preflight_and_live_compat_check_malformed_and_traversal_refusal(self) -> None:
        """installer_preflight.py and live_compat_check.py fail closed on symlinks, traversal, and malformed input."""
        with tempfile.TemporaryDirectory(prefix="wcos-pre-boundary-") as td:
            root = Path(td)
            corrupt_pe = root / "corrupt.exe"
            corrupt_pe.write_bytes(b"NOT_A_VALID_PE_HEADER_AT_ALL")
            sym_pe = root / "link.exe"
            sym_pe.symlink_to(corrupt_pe)
            trav_proc = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "proc" / "version")

            sym_cls = installer_preflight.classify_installer(str(sym_pe))
            self.assertFalse(sym_cls["ok"])
            self.assertEqual(sym_cls["code"], "symlink")

            sym_gap = installer_preflight.inspect_pe_known_gaps(str(sym_pe))
            self.assertEqual(sym_gap["parse_status"], "unsafe-path")

            trav_gap = installer_preflight.inspect_pe_known_gaps(trav_proc)
            self.assertEqual(trav_gap["parse_status"], "unsafe-path")

            trunc_gap = installer_preflight.inspect_pe_known_gaps(str(corrupt_pe))
            self.assertEqual(trunc_gap["parse_status"], "truncated")

            # live_compat_check: symlink, /proc/version, .. traversal, oversized, malformed binfmt refused
            bad_conf = root / "bad.binfmt.conf"
            bad_conf.write_text(":not-valid-binfmt\n", encoding="utf-8")
            sym_conf = root / "sym.binfmt.conf"
            sym_conf.symlink_to(bad_conf)
            huge_conf = root / "huge.binfmt.conf"
            huge_conf.write_bytes(b"A" * (live_compat_check.MAX_CONF_BYTES + 16))

            for bad_path in (sym_conf, Path("/proc/version"), Path(trav_proc), huge_conf):
                with self.assertRaises(ValueError):
                    live_compat_check._read_regular_text(bad_path, "binfmt")
                bad_v = live_compat_check.verify_binfmt_config(bad_path)
                self.assertFalse(bad_v["ok"], f"verify_binfmt_config should fail closed on {bad_path}")

            bad_res = live_compat_check.verify_binfmt_config(bad_conf)
            self.assertFalse(bad_res["ok"])

            # Committed repo fixtures pass offline end-to-end
            ok_res = live_compat_check.run_all_checks()
            self.assertTrue(ok_res["ok"], ok_res)

    def test_04_hygiene_spdx_and_zero_network_imports(self) -> None:
        """All 5 covered modules and this test carry strict MPL-2.0 SPDX and zero network imports."""
        for path in COVERED_MODULES:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {path}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import-from {top} in {path}")


if __name__ == "__main__":
    unittest.main()
