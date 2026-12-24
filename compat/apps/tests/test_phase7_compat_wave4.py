#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit & contract tests for Phase 7 Compat Wave 4 (Shell integration & polish):
- Shader cache env export wired into compat/launcher/profile_bridge.py
- `compat_cli.py shader-cache` subcommand
- `compat_cli.py summary --json` (`wcos-compat-dashboard-v1`) unified offline dashboard
"""

from __future__ import annotations

import ast
import json
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from compat.apps import app_installer, compat_cli, crash_explainer, prefix_undo, shader_cache  # noqa: E402
from compat.launcher import profile_bridge  # noqa: E402

HELLO_PE = REPO_ROOT / "compat" / "peloader" / "fixtures" / "bin" / "hello_min.exe"
FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "socket", "ftplib", "smtplib"}


class TestPhase7CompatWave4(unittest.TestCase):
    def test_profile_bridge_exports_shader_cache_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "profiles"
            cdir = Path(td) / "shader-cache"

            # Default ensure_cache_dirs=False should not create directories during read-only planning.
            plan = profile_bridge.build_launch_plan(
                "notepadpp",
                profiles_dir=pdir,
                gpu_tier="Full",
                scale_factor=1.5,
                cache_root=cdir,
            )
            self.assertEqual(plan["env"]["DXVK_STATE_CACHE"], "1")
            self.assertEqual(plan["env"]["DXVK_STATE_CACHE_PATH"], str(cdir / "notepadpp" / "dxvk"))
            self.assertEqual(plan["env"]["VKD3D_SHADER_CACHE_PATH"], str(cdir / "notepadpp" / "vkd3d"))
            self.assertEqual(plan["env"]["MESA_SHADER_CACHE_DIR"], str(cdir / "notepadpp" / "mesa"))
            self.assertEqual(plan["env"]["WCOS_LOGPIXELS"], "144")
            self.assertFalse(cdir.exists())

            # ensure_cache_dirs=True creates the isolated cache subdirs.
            plan2 = profile_bridge.build_launch_plan(
                "notepadpp",
                profiles_dir=pdir,
                gpu_tier="Full",
                cache_root=cdir,
                ensure_cache_dirs=True,
            )
            self.assertTrue(Path(plan2["env"]["DXVK_STATE_CACHE_PATH"]).is_dir())
            self.assertTrue(Path(plan2["env"]["MESA_SHADER_CACHE_DIR"]).is_dir())

    def test_compat_cli_shader_cache_and_unified_summary_dashboard(self) -> None:
        self.assertTrue(HELLO_PE.is_file())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_root = root / "installed"
            desktop_dir = root / "apps"
            cache_root = root / "shader-cache"
            crashes_dir = root / "crashes"
            crashes_dir.mkdir()

            # 1) Install a real clean-room PE app
            app_installer.install_app(
                app_id="hello-min",
                display_name="Hello Minimal",
                source_exe=HELLO_PE,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )

            # 2) Create a prefix undo snapshot
            prefix_undo.create_snapshot("hello-min", label="initial", snapshot_id="snap-init", state_root=state_root)

            # 3) Populate shader cache via compat_cli shader-cache env
            cli = [sys.executable, str(REPO_ROOT / "compat" / "apps" / "compat_cli.py")]
            sc_env_res = subprocess.run(
                cli + ["shader-cache", "--cache-root", str(cache_root), "env", "hello-min"],
                check=True,
                capture_output=True,
                text=True,
            )
            sc_env = json.loads(sc_env_res.stdout)
            (Path(sc_env["DXVK_STATE_CACHE_PATH"]) / "hello.dxvk-cache").write_bytes(b"X" * 2048)

            # 4) Record one redacted crash explanation JSON
            crash_doc = crash_explainer.explain_crash(
                app_id="hello-min",
                exit_code=1,
                stderr_text="DXVK: VK_ERROR_INCOMPATIBLE_DRIVER",
            )
            (crashes_dir / "20261224-hello-min.json").write_text(json.dumps(crash_doc), encoding="utf-8")

            # 5) Run unified `compat_cli.py summary --json`
            sum_res = subprocess.run(
                cli
                + [
                    "summary",
                    "--state-root",
                    str(state_root),
                    "--cache-root",
                    str(cache_root),
                    "--crashes-dir",
                    str(crashes_dir),
                    "--json",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            dash = json.loads(sum_res.stdout)
            self.assertEqual(dash["schema"], "wcos-compat-dashboard-v1")
            self.assertTrue(dash["offline_only"])
            self.assertFalse(dash["telemetry_enabled"])
            self.assertEqual(dash["counts"]["installed_apps"], 1)
            self.assertEqual(dash["counts"]["profiles"], 1)
            self.assertEqual(dash["counts"]["undo_snapshots"], 1)
            self.assertEqual(dash["counts"]["shader_cache_apps"], 1)
            self.assertEqual(dash["counts"]["shader_cache_bytes"], 2048)
            self.assertEqual(dash["counts"]["recent_crashes"], 1)
            self.assertEqual(dash["recent_crashes"][0]["category"], "vulkan-dxvk-fallback")

            # 6) Symlink inside crashes_dir must fail-closed
            outside = root / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            (crashes_dir / "sym.json").symlink_to(outside)
            with self.assertRaises(ValueError):
                compat_cli.build_compat_dashboard(
                    state_root=state_root,
                    cache_root=cache_root,
                    crashes_dir=crashes_dir,
                )

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        files = (
            REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
            REPO_ROOT / "compat" / "apps" / "compat_cli.py",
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
