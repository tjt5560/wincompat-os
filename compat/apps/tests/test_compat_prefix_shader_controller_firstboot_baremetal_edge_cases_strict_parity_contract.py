#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB edge-case strict-parity contract for
prefix_undo, shader_cache, controller_launch, wcos_firstboot, and profile_bridge.

Verifies:
- Read-only (0555) target/cache/snapshot/prefix/XDG dirs fail closed cleanly
  (non-zero exit, zero Python traceback, zero partial temp files).
- 0444 read-only source files inside app prefixes and template dirs are handled
  cleanly without breaking snapshot/restore/delete or first-boot init.
- Corrupt/truncated/non-UTF-8 JSON metadata fails closed cleanly (or degrades
  cleanly for optional hwcheck fallback) with zero tracebacks.
- Spaced & non-ASCII paths (removable USB labels / Windows folders) work safely
  with zero FD leaks under -W error::ResourceWarning.
- Missing or inaccessible /dev/input/by-id and headless fallback GPUs degrade
  cleanly without crashing.
- Strict MPL-2.0 SPDX headers and zero network imports across all 6 files.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import controller_launch, prefix_undo, shader_cache  # noqa: E402
from compat.launcher import profile_bridge, wcos_firstboot  # noqa: E402

TARGET_FILES = (
    REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
    REPO_ROOT / "compat" / "apps" / "shader_cache.py",
    REPO_ROOT / "compat" / "apps" / "controller_launch.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py",
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    Path(__file__).resolve(),
)

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "http",
    "socket",
    "requests",
    "ftplib",
    "smtplib",
    "ssl",
    "asyncio",
    "aiohttp",
    "httpx",
    "xmlrpc",
    "websocket",
    "websockets",
}


def _run_cli(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )


class TestCompatPrefixShaderControllerFirstbootBaremetalEdgeCases(unittest.TestCase):
    def test_readonly_dirs_fail_closed_exit_2_zero_traceback_zero_partial_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-ro-") as td:
            root = Path(td)
            ro_state = root / "ro-state"
            ro_state.mkdir(mode=0o700)
            app_prefix = ro_state / "prefixes" / "demo-app"
            app_prefix.mkdir(parents=True, mode=0o700)
            (app_prefix / "app.cfg").write_text("ok=1\n", encoding="utf-8")
            snaps_parent = ro_state / "snapshots"
            snaps_parent.mkdir(mode=0o700)

            ro_cache = root / "ro-cache"
            ro_cache.mkdir(mode=0o700)

            ro_ctrl = root / "ro-ctrl"
            ro_ctrl.mkdir(mode=0o700)

            ro_prefix = root / "ro-prefix"
            ro_prefix.mkdir(mode=0o700)

            ro_xdg_parent = root / "ro-xdg"
            ro_xdg_parent.mkdir(mode=0o700)

            try:
                os.chmod(snaps_parent, 0o555)
                os.chmod(ro_cache, 0o555)
                os.chmod(ro_ctrl, 0o555)
                os.chmod(ro_prefix, 0o555)
                os.chmod(ro_xdg_parent, 0o555)

                p_undo = _run_cli(
                    REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
                    "--state-root",
                    str(ro_state),
                    "create",
                    "demo-app",
                    "--snapshot-id",
                    "snap-ro",
                )
                self.assertEqual(p_undo.returncode, 2, p_undo.stderr)
                self.assertNotIn("Traceback", p_undo.stderr)
                self.assertEqual(list(snaps_parent.iterdir()), [])

                p_sc = _run_cli(
                    REPO_ROOT / "compat" / "apps" / "shader_cache.py",
                    "--cache-root",
                    str(ro_cache),
                    "clear",
                    "demo-app",
                )
                self.assertEqual(p_sc.returncode, 2, p_sc.stderr)
                self.assertNotIn("Traceback", p_sc.stderr)
                self.assertEqual(list(ro_cache.iterdir()), [])

                p_ctrl = _run_cli(
                    REPO_ROOT / "compat" / "apps" / "controller_launch.py",
                    "--controller-dir",
                    str(ro_ctrl),
                    "set",
                    "demo-app",
                    "--fullscreen-mode",
                    "borderless",
                )
                self.assertEqual(p_ctrl.returncode, 2, p_ctrl.stderr)
                self.assertNotIn("Traceback", p_ctrl.stderr)
                self.assertEqual(list(ro_ctrl.iterdir()), [])

                p_pb = _run_cli(
                    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
                    "apply-dpi",
                    str(ro_prefix),
                    "--dpi",
                    "144",
                )
                self.assertEqual(p_pb.returncode, 2, p_pb.stderr)
                self.assertNotIn("Traceback", p_pb.stderr)
                self.assertEqual(list(ro_prefix.iterdir()), [])

                # Nested non-existent XDG_DATA_HOME under a read-only parent must fail closed as PrefixError
                with self.assertRaises(wcos_firstboot.PrefixError) as ctx:
                    wcos_firstboot.install_file_associations(ro_xdg_parent / "nested" / "share")
                self.assertIn(ctx.exception.code, ("app-data-unwritable", "app-data-readonly"))
                self.assertEqual(list(ro_xdg_parent.iterdir()), [])
            finally:
                for d in (snaps_parent, ro_cache, ro_ctrl, ro_prefix, ro_xdg_parent):
                    try:
                        os.chmod(d, 0o700)
                    except OSError:
                        pass

    def test_corrupt_truncated_and_non_utf8_json_fail_closed_zero_traceback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-corrupt-") as td:
            root = Path(td)

            # 1) prefix_undo: truncated manifest.json
            snap_dir = root / "state" / "snapshots" / "demo-app" / "snap-1"
            snap_dir.mkdir(parents=True, mode=0o700)
            (snap_dir / "manifest.json").write_bytes(b'{"schema": "wcos-prefix-undo-v1", "app_id": "demo-')
            p_undo = _run_cli(
                REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
                "--state-root",
                str(root / "state"),
                "list",
                "demo-app",
            )
            self.assertEqual(p_undo.returncode, 2, p_undo.stderr)
            self.assertNotIn("Traceback", p_undo.stderr)

            # 2) shader_cache: raw Windows-1252 / truncated driver_stamp.json
            sc_app = root / "cache" / "demo-app"
            sc_app.mkdir(parents=True, mode=0o700)
            (sc_app / "driver_stamp.json").write_bytes(b'{"driver_stamp": "mesa-\x93\x94')
            p_sc = _run_cli(
                REPO_ROOT / "compat" / "apps" / "shader_cache.py",
                "--cache-root",
                str(root / "cache"),
                "inspect",
                "demo-app",
            )
            self.assertEqual(p_sc.returncode, 2, p_sc.stderr)
            self.assertNotIn("Traceback", p_sc.stderr)

            # 3) controller_launch: raw non-UTF-8 config JSON
            cdir = root / "ctrl"
            cdir.mkdir(mode=0o700)
            (cdir / "demo-app.json").write_bytes(b'{"schema": "\xff\xfe')
            p_ctrl = _run_cli(
                REPO_ROOT / "compat" / "apps" / "controller_launch.py",
                "--controller-dir",
                str(cdir),
                "show",
                "demo-app",
            )
            self.assertEqual(p_ctrl.returncode, 2, p_ctrl.stderr)
            self.assertNotIn("Traceback", p_ctrl.stderr)

            # 4) profile_bridge: corrupt/truncated hwcheck JSON degrades cleanly to fallback tier
            bad_hw = root / "hwcheck-corrupt.json"
            bad_hw.write_bytes(b'{"tier": "Full", "broken": ')
            self.assertEqual(
                profile_bridge.read_hwcheck_tier(bad_hw, fallback="virtual-basic"),
                "virtual-basic",
            )

    def test_spaced_non_ascii_paths_0444_sources_and_headless_input_degradation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-uni-") as td:
            base = Path(td) / "USB Drive — Café 2026"
            base.mkdir(mode=0o700)

            # 1) prefix_undo with 0444 source file inside spaced/non-ASCII state_root
            state_root = base / "state root"
            prefix_dir = state_root / "prefixes" / "demo-app"
            prefix_dir.mkdir(parents=True, mode=0o700)
            ro_file = prefix_dir / "Read Only — 数据.ini"
            ro_file.write_text("mode=readonly\n", encoding="utf-8")
            os.chmod(ro_file, 0o444)
            try:
                created = prefix_undo.create_snapshot("demo-app", snapshot_id="snap-u1", state_root=state_root)
                self.assertEqual(created["manifest"]["file_count"], 1)
                ver = prefix_undo.verify_snapshot("demo-app", "snap-u1", state_root=state_root)
                self.assertTrue(ver["ok"])
                # Make file writable again so we can mutate and restore
                os.chmod(ro_file, 0o600)
                ro_file.write_text("mode=mutated\n", encoding="utf-8")
                restored = prefix_undo.restore_snapshot("demo-app", "snap-u1", state_root=state_root)
                self.assertTrue(restored["verified"])
                self.assertEqual((prefix_dir / "Read Only — 数据.ini").read_text(encoding="utf-8"), "mode=readonly\n")
                self.assertTrue(prefix_undo.delete_snapshot("demo-app", "snap-u1", state_root=state_root))
            finally:
                if ro_file.exists():
                    try:
                        os.chmod(ro_file, 0o600)
                    except OSError:
                        pass

            # 2) shader_cache with spaced/non-ASCII cache_root + driver invalidation
            cache_root = base / "shader cache"
            env_map = shader_cache.export_cache_env("demo-app", cache_root=cache_root, ensure_dirs=True)
            self.assertIn("USB Drive — Café 2026", env_map["DXVK_STATE_CACHE_PATH"])
            drv1 = shader_cache.check_driver_invalidation("demo-app", "mesa-26.0.1", cache_root=cache_root)
            self.assertFalse(drv1["invalidated"])
            drv2 = shader_cache.check_driver_invalidation("demo-app", "mesa-26.0.2", cache_root=cache_root)
            self.assertTrue(drv2["invalidated"])

            # 3) controller_launch: missing & 0000 inaccessible input_dir degrade cleanly with zero FD leaks
            self.assertEqual(controller_launch.probe_connected_controllers(base / "no-such-input-dir"), [])
            locked_input = base / "locked-input"
            locked_input.mkdir(mode=0o700)
            try:
                os.chmod(locked_input, 0o000)
                self.assertEqual(controller_launch.probe_connected_controllers(locked_input), [])
            finally:
                os.chmod(locked_input, 0o700)

            # 4) wcos_firstboot: 0444 template system.reg + spaced/non-ASCII home/prefix
            home_dir = base / "User Home — 测试"
            home_dir.mkdir(mode=0o700)
            prefix_fb = home_dir / "wine prefix"
            tpl_dir = base / "ro-template"
            tpl_dir.mkdir(mode=0o700)
            (tpl_dir / ".wcos-template-version").write_text("wine-10.0-wcos\n", encoding="utf-8")
            tpl_reg = tpl_dir / "system.reg"
            tpl_reg.write_text("WINE REGISTRY Version 2\n; template\n", encoding="utf-8")
            fake_wine = base / "fake-wine.sh"
            fake_wine.write_text("#!/bin/sh\necho wine-10.0-wcos\n", encoding="utf-8")
            os.chmod(fake_wine, 0o755)
            os.chmod(tpl_reg, 0o444)
            try:
                res = wcos_firstboot.init_offline_prefix(
                    str(home_dir),
                    str(prefix_fb),
                    template_dir=str(tpl_dir),
                    wine_bin=str(fake_wine),
                )
                self.assertEqual(res["mode"], "template")
                copied_reg = prefix_fb / "system.reg"
                self.assertTrue(copied_reg.is_file())
                self.assertEqual(stat.S_IMODE(copied_reg.stat().st_mode), 0o600)
            finally:
                os.chmod(tpl_reg, 0o600)

            # 5) profile_bridge: spaced/non-ASCII prefix apply-dpi + headless software fallback plan
            dpi_out = profile_bridge.apply_logpixels_reg(prefix_fb, 144)
            self.assertTrue(dpi_out.is_file())
            self.assertEqual(stat.S_IMODE(dpi_out.stat().st_mode), 0o600)
            plan = profile_bridge.build_launch_plan(
                "demo-app",
                profiles_dir=base / "profiles",
                hwcheck_path=base / "missing-hwcheck.json",
                gpu_tier="Unsupported",
                cache_root=cache_root,
                ensure_cache_dirs=False,
            )
            self.assertEqual(plan["gpu_tier"], "Unsupported")
            self.assertEqual(plan["schema"], profile_bridge.SCHEMA_VERSION)

    def test_spdx_mpl2_and_zero_network_imports_ast(self) -> None:
        for path in TARGET_FILES:
            text = path.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 header in {path}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"network import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"network import {top} in {path}")


if __name__ == "__main__":
    unittest.main()
