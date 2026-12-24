#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only hardening tests for wcos-run-helper, wcos-run, and wcos-scan-step.

Covers symlink/O_NOFOLLOW/TOCTOU handling, atomic prefix state writes,
DN-0003 display environment scrubbing (DISPLAY/XAUTHORITY never leaking into
Wayland launches), and clean fd closure under -W error::ResourceWarning.
"""
import contextlib
import errno
import importlib.machinery
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"


def _load_script(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


HELPER = _load_script("wcos_run_helper_hardening", LAUNCHER_DIR / "wcos-run-helper")
WCOS_RUN = _load_script("wcos_run_hardening", LAUNCHER_DIR / "wcos-run")
SCAN_STEP = _load_script("wcos_scan_step_hardening", LAUNCHER_DIR / "wcos-scan-step")


class FakeScanModule:
    TEST_VARS = ("WCOS_SECURITY_BUS_ADDRESS", "WCOS_SCAN_TEST_TIMEOUT")
    SYSTEM_BUS = "unix:path=/run/dbus/system_bus_socket"
    SCAN_TIMEOUT = 30.0
    PURPOSE = "launch"

    class Blocked(Exception):
        def __init__(self, reason, detail=""):
            super().__init__(reason)
            self.reason = reason
            self.detail = detail

    @staticmethod
    def blocked_line(exe, reason):
        return f"wcos-run: blocked: {exe}: {reason}\n"

    @staticmethod
    def not_allowed_line(var):
        return f"wcos-run: blocked: {var} not allowed\n"

    @staticmethod
    def printable(s, limit=300):
        return str(s)[:limit]

    class ScanHook:
        def __init__(self, exe, ctx, bus, timeout):
            self.closed = False

        def prescan(self):
            pass

        def confirm(self):
            pass

        def recheck(self):
            pass

        def close(self):
            self.closed = True


class LauncherHardeningTests(unittest.TestCase):
    def test_load_conf_rejects_symlink_and_non_regular_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-conf-sec-") as td:
            root = Path(td)
            real = root / "real.toml"
            real.write_text('display = "none"\n', encoding="utf-8")
            link = root / "link.toml"
            link.symlink_to(real)

            with self.assertRaises(HELPER.Reject) as ctx:
                HELPER.load_conf(str(link), plan_mode=False)
            self.assertEqual(ctx.exception.code, "conf-unsafe")

            with self.assertRaises(HELPER.Reject) as ctx2:
                HELPER.load_conf(str(link), plan_mode=True)
            self.assertEqual(ctx2.exception.code, "conf-unsafe")

            with self.assertRaises(HELPER.Reject) as ctx3:
                HELPER.load_conf(str(root), plan_mode=True)
            self.assertEqual(ctx3.exception.code, "conf-unsafe")

            # Missing config falls back cleanly to defaults
            conf = HELPER.load_conf(str(root / "missing.toml"), plan_mode=True)
            self.assertEqual(conf["display"], "none")

    def test_dn0003_env_scrubbing_drops_display_and_xauthority(self) -> None:
        self.assertIn("DISPLAY", HELPER.DISPLAY_VARS)
        self.assertIn("XAUTHORITY", HELPER.DISPLAY_VARS)
        self.assertIn("WAYLAND_DISPLAY", HELPER.DISPLAY_VARS)
        self.assertIn("WAYLAND_SOCKET", HELPER.DISPLAY_VARS)
        self.assertIn("XDG_RUNTIME_DIR", HELPER.DISPLAY_VARS)

        pw = HELPER.PlaceholderUser("wcos-app")
        prefix = "/home/wcos-app/.wcos/prefix"
        env, dropped = HELPER.filter_env(
            [
                "DISPLAY=:0",
                "XAUTHORITY=/home/user/.Xauthority",
                "WAYLAND_DISPLAY=/tmp/evil",
                "WAYLAND_SOCKET=9",
                "XDG_RUNTIME_DIR=/run/user/1000",
                "LANG=en_US.UTF-8",
            ],
            dict(HELPER.DEFAULTS),
            pw,
            prefix,
        )
        self.assertEqual(env, {"LANG": "en_US.UTF-8"})
        for k in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XDG_RUNTIME_DIR"):
            self.assertIn(k, dropped)

        # clean_env scrubs DISPLAY/XAUTHORITY/relative WAYLAND_DISPLAY even if injected
        tainted_plan = {
            "env": {
                "DISPLAY": ":99",
                "XAUTHORITY": "/tmp/fake-xauth",
                "WAYLAND_DISPLAY": "/run/wcos-app-display/wayland-0",
                "WAYLAND_SOCKET": "5",
                "XDG_RUNTIME_DIR": "/run/user/1000",
                "HOME": "/home/wcos-app",
            }
        }
        cleaned = HELPER.clean_env(tainted_plan)
        self.assertEqual(
            cleaned,
            {"WAYLAND_DISPLAY": "/run/wcos-app-display/wayland-0", "HOME": "/home/wcos-app"},
        )

        # Relative WAYLAND_DISPLAY is also stripped by clean_env
        tainted_rel = {"env": {"WAYLAND_DISPLAY": "wayland-0", "HOME": "/home/wcos-app"}}
        self.assertEqual(HELPER.clean_env(tainted_rel), {"HOME": "/home/wcos-app"})

    def test_wcos_run_scrub_child_env_and_dry_run_never_forward_x11_vars(self) -> None:
        env_in = {
            "WAYLAND_DISPLAY": "/run/wcos-app-display/wayland-0",
            "DISPLAY": ":0",
            "XAUTHORITY": "/tmp/xauth",
            "WINEPREFIX": "/home/wcos-app/.wcos/prefix",
        }
        scrubbed = WCOS_RUN.scrub_child_env(env_in)
        self.assertNotIn("DISPLAY", scrubbed)
        self.assertNotIn("XAUTHORITY", scrubbed)
        self.assertEqual(scrubbed["WAYLAND_DISPLAY"], "/run/wcos-app-display/wayland-0")
        self.assertEqual(scrubbed["WINEPREFIX"], "/home/wcos-app/.wcos/prefix")
        # Original mapping untouched
        self.assertIn("DISPLAY", env_in)

        # End-to-end wcos-run --dry-run --json never leaks DISPLAY or XAUTHORITY
        with tempfile.TemporaryDirectory(prefix="wcos-run-dry-") as td:
            root = Path(td)
            os.chmod(root, 0o755)
            exe = root / "app.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(exe, 0o644)
            conf = root / "test.toml"
            conf.write_text('run_as = "invoker"\ndisplay = "none"\nallow_world_writable_dirs = true\n', encoding="utf-8")
            run_env = os.environ.copy()
            run_env.update(
                {
                    "DISPLAY": ":0",
                    "XAUTHORITY": "/tmp/xauth",
                    "WAYLAND_DISPLAY": "wayland-99",
                    "WCOS_RUN_CONFIG": str(conf),
                }
            )
            r = subprocess.run(
                [sys.executable, str(LAUNCHER_DIR / "wcos-run"), "--dry-run", "--json", str(exe)],
                env=run_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            plan = json.loads(r.stdout)
            for forbidden in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XDG_RUNTIME_DIR"):
                self.assertNotIn(forbidden, plan["env"])

    def test_template_matches_and_copy_prefix_template_atomic_and_nofollow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tpl-sec-") as td:
            root = Path(td)
            fake_wine = root / "fake-wine"
            fake_wine.write_text("#!/bin/sh\necho wine-10.0\n", encoding="utf-8")
            os.chmod(fake_wine, 0o755)

            tpl = root / "template"
            tpl.mkdir()
            (tpl / ".wcos-template-version").write_text("wine-10.0\n", encoding="utf-8")
            (tpl / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (tpl / "user.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            self.assertTrue(HELPER.template_matches(str(tpl), str(fake_wine)))

            # Symlinked template dir rejected
            tpl_link = root / "template-link"
            tpl_link.symlink_to(tpl)
            self.assertFalse(HELPER.template_matches(str(tpl_link), str(fake_wine)))

            # Symlinked stamp rejected
            bad_tpl = root / "bad-tpl"
            bad_tpl.mkdir()
            (bad_tpl / ".wcos-template-version").symlink_to(tpl / ".wcos-template-version")
            (bad_tpl / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            self.assertFalse(HELPER.template_matches(str(bad_tpl), str(fake_wine)))

            # Clean atomic copy succeeds and removes COPY_MARK and .new
            prefix = root / "prefix"
            self.assertTrue(HELPER.copy_prefix_template(str(prefix), str(tpl), str(fake_wine)))
            self.assertTrue((prefix / "system.reg").is_file())
            self.assertFalse((prefix / "system.reg.new").exists())
            self.assertFalse((prefix / HELPER.COPY_MARK).exists())
            self.assertEqual(stat.S_IMODE((prefix).stat().st_mode), 0o700)

            # Pre-planted symlink at COPY_MARK fails closed without writing victim
            prefix2 = root / "prefix2"
            prefix2.mkdir(mode=0o700)
            victim = root / "victim.txt"
            victim.write_text("untouched", encoding="utf-8")
            (prefix2 / HELPER.COPY_MARK).symlink_to(victim)
            self.assertFalse(HELPER.copy_prefix_template(str(prefix2), str(tpl), str(fake_wine)))
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")

    def test_open_lock_file_and_gate_fifo_reject_symlinks_and_wrong_types(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lock-fifo-") as td:
            root = Path(td)
            # Symlinked run_dir rejected
            real_dir = root / "real_run"
            real_dir.mkdir()
            link_dir = root / "link_run"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(HELPER.Reject) as ctx:
                HELPER._open_lock_file(str(link_dir))
            self.assertEqual(ctx.exception.code, "run-dir-unsafe")

            # Symlinked lock file rejected
            victim = root / "victim"
            victim.write_text("keep", encoding="utf-8")
            (real_dir / "lock").symlink_to(victim)
            with self.assertRaises(HELPER.Reject) as ctx2:
                HELPER._open_lock_file(str(real_dir))
            self.assertEqual(ctx2.exception.code, "lock-unsafe")

            # Valid lock file opens and closes cleanly
            (real_dir / "lock").unlink()
            with HELPER._open_lock_file(str(real_dir)) as lf:
                self.assertTrue((real_dir / "lock").is_file())

            # Regular file impersonating gate FIFO rejected
            fake_fifo = root / "fake-fifo"
            fake_fifo.write_text("not a fifo", encoding="utf-8")
            with self.assertRaises(HELPER.Reject) as ctx3:
                HELPER._open_gate_fifo(str(fake_fifo))
            self.assertEqual(ctx3.exception.code, "gate")

            # Symlinked gate FIFO rejected
            real_fifo = root / "real-fifo"
            os.mkfifo(real_fifo, 0o600)
            link_fifo = root / "link-fifo"
            link_fifo.symlink_to(real_fifo)
            with self.assertRaises(OSError) as ctx4:
                HELPER._open_gate_fifo(str(link_fifo))
            self.assertEqual(ctx4.exception.errno, errno.ELOOP)

    def test_scan_step_usage_validation_fd_close_on_exec_error_and_env_scrub(self) -> None:
        # Traversal exe or relative cmd[0] rejected with exit 2
        for bad_argv in (
            ["app1", "/tmp/../etc/passwd", "--", "/usr/bin/wine", "/tmp/a.exe"],
            ["app1", "/tmp/a.exe", "--", "wine", "/tmp/a.exe"],
            ["app1", "/tmp/a\x00.exe", "--", "/usr/bin/wine", "/tmp/a.exe"],
        ):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = SCAN_STEP.run(bad_argv, S=FakeScanModule)
            self.assertEqual(rc, 2, bad_argv)

        # On execv OSError, hook.close() is called (no leaked fd)
        with tempfile.TemporaryDirectory(prefix="wcos-step-sec-") as td:
            cg = Path(td) / "cgroup"
            cg.write_text("0::/wcos.slice/app-app1.scope\n", encoding="utf-8")
            hooks = []

            class TrackingHook(FakeScanModule.ScanHook):
                def __init__(self, *a, **kw):
                    super().__init__(*a, **kw)
                    hooks.append(self)

            class TrackingScan(FakeScanModule):
                ScanHook = TrackingHook

            def fail_exec(path, argv):
                raise OSError(errno.ENOENT, "No such file")

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = SCAN_STEP.run(
                    ["app1", "/tmp/app.exe", "--", "/usr/bin/wine", "/tmp/app.exe"],
                    execv=fail_exec,
                    cgroup_file=str(cg),
                    bus=("unix:path=/tmp/fake", 5.0),
                    environ={},
                    S=TrackingScan,
                )
            self.assertEqual(rc, 126)
            self.assertEqual(len(hooks), 1)
            self.assertTrue(hooks[0].closed)

            # When running against os.environ with WAYLAND_DISPLAY, DISPLAY & XAUTHORITY are scrubbed before execv
            seen_env = {}

            def capture_exec(path, argv):
                seen_env.update(os.environ)

            with mock.patch.dict(
                os.environ,
                {
                    "WAYLAND_DISPLAY": "/run/wcos-app-display/wayland-0",
                    "DISPLAY": ":0",
                    "XAUTHORITY": "/tmp/xauth",
                },
                clear=False,
            ):
                rc2 = SCAN_STEP.run(
                    ["app1", "/tmp/app.exe", "--", "/usr/bin/wine", "/tmp/app.exe"],
                    execv=capture_exec,
                    cgroup_file=str(cg),
                    bus=("unix:path=/tmp/fake", 5.0),
                    environ=os.environ,
                    S=TrackingScan,
                )
            self.assertEqual(rc2, 0)
            self.assertNotIn("DISPLAY", seen_env)
            self.assertNotIn("XAUTHORITY", seen_env)
            self.assertEqual(seen_env.get("WAYLAND_DISPLAY"), "/run/wcos-app-display/wayland-0")
            self.assertTrue(hooks[-1].closed)


if __name__ == "__main__":
    unittest.main()
