#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit & contract tests for Phase 7 Compat Wave 3:
- P7-35: Offline DXVK/VKD3D/Mesa shader cache care (compat/apps/shader_cache.py)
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
sys.path.insert(0, str(REPO_ROOT))

from compat.apps import shader_cache  # noqa: E402

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "socket", "ftplib", "smtplib"}


class TestShaderCacheCare(unittest.TestCase):
    def test_export_env_inspect_budget_prune_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "shader-cache"
            env = shader_cache.export_cache_env("game-demo", cache_root=root, cap_bytes=64 * 1024 * 1024)
            self.assertEqual(env["DXVK_STATE_CACHE"], "1")
            self.assertEqual(env["MESA_SHADER_CACHE_MAX_SIZE"], "64M")
            self.assertEqual(stat.S_IMODE((root / "game-demo").stat().st_mode), 0o700)

            dxvk_old = Path(env["DXVK_STATE_CACHE_PATH"]) / "old.dxvk-cache"
            vkd3d_mid = Path(env["VKD3D_SHADER_CACHE_PATH"]) / "mid.vkd3d-cache"
            mesa_new = Path(env["MESA_SHADER_CACHE_DIR"]) / "new.bin"
            dxvk_old.write_bytes(b"A" * 4000)
            vkd3d_mid.write_bytes(b"B" * 4000)
            mesa_new.write_bytes(b"C" * 4000)
            os.utime(dxvk_old, (1000, 1000))
            os.utime(vkd3d_mid, (2000, 2000))
            os.utime(mesa_new, (3000, 3000))

            info = shader_cache.inspect_app_cache("game-demo", cache_root=root, cap_bytes=8000)
            self.assertEqual(info["total_files"], 3)
            self.assertEqual(info["total_bytes"], 12000)
            self.assertTrue(info["over_cap"])
            self.assertFalse(info["telemetry_enabled"])

            # Prune down to 8000 bytes -> oldest (dxvk_old) removed first.
            pruned = shader_cache.enforce_budget("game-demo", cache_root=root, cap_bytes=8000)
            self.assertTrue(pruned["within_budget"])
            self.assertEqual(pruned["removed_files"], 1)
            self.assertEqual(pruned["remaining_bytes"], 8000)
            self.assertFalse(dxvk_old.exists())
            self.assertTrue(vkd3d_mid.exists())
            self.assertTrue(mesa_new.exists())

            # Inspect all
            summary = shader_cache.inspect_all(cache_root=root)
            self.assertEqual(summary["app_count"], 1)
            self.assertEqual(summary["total_bytes"], 8000)

            # Clear remaining caches + verify 0600 rebuild marker.
            cleared = shader_cache.clear_app_cache("game-demo", cache_root=root, backend="all", mark_rebuild=True)
            self.assertEqual(cleared["removed_files"], 2)
            self.assertEqual(cleared["remaining_files"], 0)
            marker = root / "game-demo" / ".rebuild-requested"
            self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)

    def test_driver_invalidation_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "shader-cache"
            env = shader_cache.export_cache_env("app-vk", cache_root=root)
            cache_file = Path(env["DXVK_STATE_CACHE_PATH"]) / "app.dxvk-cache"
            cache_file.write_bytes(b"SHADER" * 100)

            # First driver stamp records baseline without invalidating.
            r1 = shader_cache.check_driver_invalidation("app-vk", "mesa-24.2.0-radv", cache_root=root)
            self.assertFalse(r1["invalidated"])
            self.assertTrue(cache_file.exists())

            # Changed driver stamp automatically clears stale shader cache.
            r2 = shader_cache.check_driver_invalidation("app-vk", "mesa-24.3.0-radv", cache_root=root)
            self.assertTrue(r2["invalidated"])
            self.assertFalse(cache_file.exists())
            self.assertEqual(r2["clear_result"]["removed_files"], 1)

            # Symlink inside cache dir must fail-closed.
            outside = Path(td) / "outside.txt"
            outside.write_text("keep", encoding="utf-8")
            (Path(env["MESA_SHADER_CACHE_DIR"]) / "escape.link").symlink_to(outside)
            with self.assertRaises(shader_cache.ShaderCacheError):
                shader_cache.inspect_app_cache("app-vk", cache_root=root)

    def test_cli_roundtrip_and_spdx_zero_network(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "shader-cache"
            cli = [sys.executable, str(REPO_ROOT / "compat" / "apps" / "shader_cache.py"), "--cache-root", str(root)]
            env_res = subprocess.run(cli + ["env", "7zr"], check=True, capture_output=True, text=True)
            self.assertIn("DXVK_STATE_CACHE_PATH", json.loads(env_res.stdout))

            list_res = subprocess.run(cli + ["list"], check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(list_res.stdout)["app_count"], 1)

        for path in (REPO_ROOT / "compat" / "apps" / "shader_cache.py", Path(__file__).resolve()):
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
