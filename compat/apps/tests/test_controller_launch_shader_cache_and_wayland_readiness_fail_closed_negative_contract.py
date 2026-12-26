#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/controller_launch.py
- compat/apps/shader_cache.py
- compat/apps/wayland_readiness.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU,
zero network, and zero host-state mutation.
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

CONTROLLER_SCRIPT = REPO_ROOT / "compat" / "apps" / "controller_launch.py"
SHADER_SCRIPT = REPO_ROOT / "compat" / "apps" / "shader_cache.py"
WAYLAND_SCRIPT = REPO_ROOT / "compat" / "apps" / "wayland_readiness.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "aiohttp",
    "httpx",
    "xmlrpc",
    "ssl",
}


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    return env


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _sample_user_paths() -> list[str]:
    win_prefix = "C:" + "\\" + "Users" + "\\" + "sampleuser" + "\\" + "AppData"
    return [
        "/" + "home" + "/sampleuser/secret.json",
        "/" + "Users" + "/sampleuser/secret.json",
        "/" + "root" + "/secret.json",
        "/" + "media" + "/sampleuser/usb",
        win_prefix,
    ]


class TestControllerLaunchShaderCacheAndWaylandReadinessFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (CONTROLLER_SCRIPT, SHADER_SCRIPT, WAYLAND_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], f"missing MPL-2.0 header: {script}")
            tree = ast.parse(text, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")

        shell_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertEqual(shell_json.read_bytes(), sec_json.read_bytes(), "json.rs parity mismatch")

    def test_02_controller_launch_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import controller_launch

        for sample in _sample_user_paths():
            scrubbed = controller_launch._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        # Invalid CLI flags / missing subcommand
        for bad_args in (["--unknown-flag"], [], ["show"]):
            proc = _run_py(CONTROLLER_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {bad_args}, got {proc.returncode}")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ctrl-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real_ctrl"
            real_dir.mkdir()
            sym_dir = root / "sym_ctrl"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "ctrl.fifo"
            os.mkfifo(str(fifo_path))

            bad_dirs = [
                "",
                "   ",
                str(root / "bad\x01dir"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo_path),
                str(reg_file / "nested"),
            ]
            for bad_d in bad_dirs:
                proc = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", bad_d, "show", "demo-app"])
                self.assertEqual(proc.returncode, 2, f"controller-dir {bad_d!r} should fail closed (rc=2): {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Broken symlink & directory config target refused on reset
            broken_cfg = real_dir / "broken-app.json"
            broken_cfg.symlink_to(root / "does-not-exist.json")
            proc = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(real_dir), "reset", "broken-app"])
            self.assertEqual(proc.returncode, 2, f"broken symlink reset must fail closed: {proc.stderr}")
            self.assertTrue(os.path.lexists(str(broken_cfg)))

            dir_cfg = real_dir / "dir-app.json"
            dir_cfg.mkdir()
            proc = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(real_dir), "reset", "dir-app"])
            self.assertEqual(proc.returncode, 2, f"directory config reset must fail closed: {proc.stderr}")
            self.assertTrue(dir_cfg.is_dir())

            # Corrupt JSON payloads & mode-0000 & oversized config
            corrupt_cases = [
                ("trunc-app", '{"schema": "wcos-controller-app-v1"'),
                ("nan-app", '{"schema": "wcos-controller-app-v1", "app_id": "nan-app", "x": NaN}'),
                ("dup-app", '{"schema": "wcos-controller-app-v1", "app_id": "dup-app", "app_id": "dup-app"}'),
                ("mismatch-app", '{"schema": "wcos-controller-app-v1", "app_id": "other-app"}'),
                ("badutf8-app", b"\xff\xfe\xfd"),
                ("big-app", "{" + (" " * (controller_launch.MAX_CONFIG_BYTES + 16)) + "}"),
            ]
            for app_id, body in corrupt_cases:
                p = real_dir / f"{app_id}.json"
                if isinstance(body, bytes):
                    p.write_bytes(body)
                else:
                    p.write_text(body, encoding="utf-8")
                proc = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(real_dir), "show", app_id])
                self.assertEqual(proc.returncode, 2, f"corrupt case {app_id} must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            unreadable = real_dir / "unreadable-app.json"
            unreadable.write_text('{"schema": "wcos-controller-app-v1", "app_id": "unreadable-app"}', encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            try:
                proc = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(real_dir), "show", "unreadable-app"])
                self.assertEqual(proc.returncode, 2, f"mode-0000 config must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(str(unreadable), 0o600)

            # Control char in --launch-arg refused
            proc = _run_py(
                CONTROLLER_SCRIPT,
                ["--controller-dir", str(real_dir), "set", "clean-app", "--launch-arg", "bad\narg"],
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

            # Read-only directory refused on set
            ro_dir = root / "ro_ctrl"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc = _run_py(
                    CONTROLLER_SCRIPT,
                    ["--controller-dir", str(ro_dir), "set", "ro-app", "--fullscreen-mode", "windowed"],
                )
                self.assertEqual(proc.returncode, 2, f"read-only controller dir must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Clean offline baseline: set -> show -> catalog -> reset
            clean_state = root / "clean_state"
            clean_ctrl = clean_state / "controller"
            proc_set = _run_py(
                CONTROLLER_SCRIPT,
                [
                    "--state-root",
                    str(clean_state),
                    "--controller-dir",
                    str(clean_ctrl),
                    "set",
                    "demo-app",
                    "--fullscreen-mode",
                    "exclusive",
                    "--controller-profile",
                    "gamepad",
                    "--hud-preset",
                    "fps",
                ],
            )
            self.assertEqual(proc_set.returncode, 0, proc_set.stderr)
            cfg_file = clean_ctrl / "demo-app.json"
            self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
            proc_show = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(clean_ctrl), "show", "demo-app"])
            self.assertEqual(proc_show.returncode, 0, proc_show.stderr)
            self.assertEqual(json.loads(proc_show.stdout)["fullscreen_mode"], "exclusive")

            proc_cat = _run_py(
                CONTROLLER_SCRIPT,
                [
                    "--state-root",
                    str(clean_state),
                    "--controller-dir",
                    str(clean_ctrl),
                    "catalog",
                    "--gpu-tier",
                    "software",
                    "--input-dir",
                    str(root / "no-controllers"),
                ],
            )
            self.assertEqual(proc_cat.returncode, 0, proc_cat.stderr)
            cat = json.loads(proc_cat.stdout)
            self.assertTrue(cat["offline_only"])
            self.assertFalse(cat["telemetry_enabled"])

            proc_rst = _run_py(CONTROLLER_SCRIPT, ["--controller-dir", str(clean_ctrl), "reset", "demo-app"])
            self.assertEqual(proc_rst.returncode, 0, proc_rst.stderr)
            self.assertFalse(cfg_file.exists())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_03_shader_cache_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import shader_cache

        for sample in _sample_user_paths():
            scrubbed = shader_cache._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        # Invalid CLI flags & negative caps
        for bad_args in (
            ["--unknown-flag"],
            [],
            ["clear", "demo-app", "--backend", "opengl"],
            ["inspect", "demo-app", "--cap-bytes", "-1"],
            ["list", "--app-cap-bytes", "-1"],
            ["list", "--total-cap-bytes", "-5"],
            ["prune", "demo-app", "--cap-bytes", "-1"],
            ["env", "demo-app", "--cap-bytes", "512"],
            ["check-driver", "demo-app", "--driver-stamp", "../evil"],
            ["check-driver", "demo-app", "--driver-stamp", "bad\x01stamp"],
        ):
            proc = _run_py(SHADER_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {bad_args}, got {proc.returncode}: {proc.stderr}")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-shader-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_cache = root / "real_cache"
            real_cache.mkdir()
            sym_cache = root / "sym_cache"
            sym_cache.symlink_to(real_cache)
            fifo_path = root / "cache.fifo"
            os.mkfifo(str(fifo_path))

            # Bool cap_bytes rejected via API
            with self.assertRaises(shader_cache.ShaderCacheError):
                shader_cache.inspect_app_cache("demo-app", cache_root=real_cache, cap_bytes=True)  # type: ignore[arg-type]
            with self.assertRaises(shader_cache.ShaderCacheError):
                shader_cache.enforce_budget("demo-app", cache_root=real_cache, cap_bytes=False)  # type: ignore[arg-type]

            bad_roots = [
                "",
                "   ",
                str(root / "bad\x01root"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_cache),
                str(sym_cache / "nested"),
                str(fifo_path),
                str(reg_file),
                str(reg_file / "nested"),
            ]
            for bad_r in bad_roots:
                proc = _run_py(SHADER_SCRIPT, ["--cache-root", bad_r, "list"])
                self.assertEqual(proc.returncode, 2, f"cache-root {bad_r!r} should fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt driver_stamp.json cases
            stamp_app = real_cache / "badstamp"
            stamp_app.mkdir()
            stamp_file = stamp_app / "driver_stamp.json"
            for label, payload in (
                ("truncated", '{"driver_stamp":'),
                ("nan", '{"driver_stamp": NaN}'),
                ("dup", '{"driver_stamp": "a", "driver_stamp": "b"}'),
                ("oversized", "{" + (" " * 9000) + "}"),
            ):
                stamp_file.write_text(payload, encoding="utf-8")
                proc = _run_py(SHADER_SCRIPT, ["--cache-root", str(real_cache), "inspect", "badstamp"])
                self.assertEqual(proc.returncode, 2, f"driver_stamp {label} must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            stamp_file.write_text('{"driver_stamp": "mesa-24.0"}', encoding="utf-8")
            os.chmod(str(stamp_file), 0o000)
            try:
                proc = _run_py(SHADER_SCRIPT, ["--cache-root", str(real_cache), "inspect", "badstamp"])
                self.assertEqual(proc.returncode, 2, f"mode-0000 driver_stamp must fail closed: {proc.stderr}")
            finally:
                os.chmod(str(stamp_file), 0o600)

            # Symlink & FIFO inside backend dir refused
            sym_app = real_cache / "symapp" / "dxvk"
            sym_app.mkdir(parents=True)
            (sym_app / "evil.bin").symlink_to(sentinel)
            proc = _run_py(SHADER_SCRIPT, ["--cache-root", str(real_cache), "clear", "symapp"])
            self.assertEqual(proc.returncode, 2, f"symlink in backend dir must fail closed: {proc.stderr}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

            fifo_app = real_cache / "fifoapp" / "mesa"
            fifo_app.mkdir(parents=True)
            os.mkfifo(str(fifo_app / "pipe.bin"))
            proc = _run_py(SHADER_SCRIPT, ["--cache-root", str(real_cache), "inspect", "fifoapp"])
            self.assertEqual(proc.returncode, 2, f"FIFO in backend dir must fail closed: {proc.stderr}")

            # Read-only cache root refused on env/clear/check-driver
            ro_root = root / "ro_cache"
            ro_root.mkdir()
            os.chmod(str(ro_root), 0o500)
            try:
                for cmd in (
                    ["--cache-root", str(ro_root), "env", "demo-app"],
                    ["--cache-root", str(ro_root), "clear", "demo-app"],
                    ["--cache-root", str(ro_root), "check-driver", "demo-app", "--driver-stamp", "mesa-24.1"],
                ):
                    proc = _run_py(SHADER_SCRIPT, cmd)
                    self.assertEqual(proc.returncode, 2, f"read-only {cmd} must fail closed: {proc.stderr}")
            finally:
                os.chmod(str(ro_root), 0o700)

            # Clean offline baseline: env -> check-driver -> invalidate -> prune -> list
            ok_root = root / "ok_cache"
            proc_env = _run_py(SHADER_SCRIPT, ["--cache-root", str(ok_root), "env", "demo-app"])
            self.assertEqual(proc_env.returncode, 0, proc_env.stderr)
            env_out = json.loads(proc_env.stdout)
            self.assertEqual(env_out["DXVK_STATE_CACHE"], "1")
            (ok_root / "demo-app" / "dxvk" / "a.bin").write_bytes(b"A" * 2048)
            (ok_root / "demo-app" / "dxvk" / "b.bin").write_bytes(b"B" * 2048)

            proc_d1 = _run_py(
                SHADER_SCRIPT,
                ["--cache-root", str(ok_root), "check-driver", "demo-app", "--driver-stamp", "mesa-24.0"],
            )
            self.assertEqual(proc_d1.returncode, 0, proc_d1.stderr)
            self.assertFalse(json.loads(proc_d1.stdout)["invalidated"])

            proc_prune = _run_py(
                SHADER_SCRIPT,
                ["--cache-root", str(ok_root), "prune", "demo-app", "--cap-bytes", "2048"],
            )
            self.assertEqual(proc_prune.returncode, 0, proc_prune.stderr)
            self.assertTrue(json.loads(proc_prune.stdout)["within_budget"])

            proc_d2 = _run_py(
                SHADER_SCRIPT,
                ["--cache-root", str(ok_root), "check-driver", "demo-app", "--driver-stamp", "mesa-24.1"],
            )
            self.assertEqual(proc_d2.returncode, 0, proc_d2.stderr)
            self.assertTrue(json.loads(proc_d2.stdout)["invalidated"])

            proc_list = _run_py(SHADER_SCRIPT, ["--cache-root", str(ok_root), "list"])
            self.assertEqual(proc_list.returncode, 0, proc_list.stderr)
            self.assertEqual(json.loads(proc_list.stdout)["app_count"], 1)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_04_wayland_readiness_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import wayland_readiness

        for sample in _sample_user_paths():
            scrubbed = wayland_readiness._scrub_user_paths(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        proc_bad = _run_py(WAYLAND_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-wl-neg-") as td:
            root = Path(td)
            real_rootfs = root / "rootfs"
            real_rootfs.mkdir()
            sym_rootfs = root / "sym_rootfs"
            sym_rootfs.symlink_to(real_rootfs)
            fifo_path = root / "rootfs.fifo"
            os.mkfifo(str(fifo_path))
            tiny_file = root / "tiny.ext4"
            tiny_file.write_bytes(b"tiny")
            bad_magic = root / "badmagic.ext4"
            bad_magic.write_bytes(b"\x00" * 4096)

            bad_targets = [
                "",
                "   ",
                str(root / "bad\x01rootfs"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_rootfs),
                str(sym_rootfs / "nested"),
                str(fifo_path),
                str(tiny_file / "nested"),
                str(root / "does-not-exist"),
                str(tiny_file),
                str(bad_magic),
            ]
            for bad_t in bad_targets:
                proc = _run_py(WAYLAND_SCRIPT, ["--rootfs", bad_t, "--json"])
                self.assertEqual(proc.returncode, 2, f"rootfs {bad_t!r} should fail closed (rc=2): {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Mode-0000 unreadable directory & file must fail closed
            unreadable_dir = root / "unreadable_dir"
            unreadable_dir.mkdir()
            os.chmod(str(unreadable_dir), 0o000)
            try:
                proc = _run_py(WAYLAND_SCRIPT, ["--rootfs", str(unreadable_dir), "--json"])
                self.assertEqual(proc.returncode, 2, f"mode-0000 dir must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(str(unreadable_dir), 0o700)

            unreadable_img = root / "unreadable.ext4"
            unreadable_img.write_bytes(b"\x00" * 4096)
            os.chmod(str(unreadable_img), 0o000)
            try:
                proc = _run_py(WAYLAND_SCRIPT, ["--rootfs", str(unreadable_img), "--json"])
                self.assertEqual(proc.returncode, 2, f"mode-0000 file must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(str(unreadable_img), 0o600)

            # probe_runtime_wayland_env negative cases
            self.assertFalse(wayland_readiness.probe_runtime_wayland_env({})["ok"])
            self.assertFalse(
                wayland_readiness.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(sym_rootfs), "WAYLAND_DISPLAY": "wayland-0"}
                )["ok"]
            )
            self.assertFalse(
                wayland_readiness.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(tiny_file), "WAYLAND_DISPLAY": "wayland-0"}
                )["ok"]
            )
            for bad_disp in ("", "a/b", "a\\b", "../sock", "bad\x01disp", "wayland-missing"):
                res = wayland_readiness.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(real_rootfs), "WAYLAND_DISPLAY": bad_disp}
                )
                self.assertFalse(res["ok"], f"display {bad_disp!r} should fail closed")

            # Clean offline baseline: empty rootfs directory
            proc_ok = _run_py(WAYLAND_SCRIPT, ["--rootfs", str(real_rootfs), "--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            report = json.loads(proc_ok.stdout)
            self.assertEqual(report["schema"], "wcos-wayland-readiness-v1")
            self.assertEqual(report["target_kind"], "directory")
            self.assertFalse(report["ready_for_wayland_p0"])

            proc_req = _run_py(WAYLAND_SCRIPT, ["--rootfs", str(real_rootfs), "--require-wayland-ready", "--json"])
            self.assertEqual(proc_req.returncode, 1, f"expected rc=1 for unready rootfs, got {proc_req.returncode}")


if __name__ == "__main__":
    unittest.main()
