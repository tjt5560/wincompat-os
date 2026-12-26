#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline fail-closed negative contract tests for kernel/systemd-image
host-watch.py, stall-watch.py, set_status_gids.py, and wcos_display_caps.py."""

from __future__ import annotations

import ast
import importlib.util
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
IMG_DIR = REPO / "kernel" / "systemd-image"

HOST_WATCH = IMG_DIR / "host-watch.py"
STALL_WATCH = IMG_DIR / "stall-watch.py"
SET_STATUS_GIDS = IMG_DIR / "set_status_gids.py"
DISPLAY_CAPS = IMG_DIR / "wcos_display_caps.py"

TARGETS = (HOST_WATCH, STALL_WATCH, SET_STATUS_GIDS, DISPLAY_CAPS)
FORBIDDEN_NET_IMPORTS = {
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "xmlrpc",
}


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        timeout=15,
        check=False,
    )


class TestWatchGidsAndDisplayCapsFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_syntax_and_zero_network_imports(self) -> None:
        for path in (*TARGETS, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], msg=str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, msg=str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, msg=str(path))

    def test_host_watch_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(HOST_WATCH, "wcos_host_watch_contract_mod")
        for sample, leaked in (
            ("/root/SecretRootAcct/watch.log", "SecretRootAcct"),
            ("/Home/MixedCaseUser/watch.log", "MixedCaseUser"),
            ("C:\\Users\\WinSecretUser\\watch.log", "WinSecretUser"),
        ):
            scrubbed = mod._scrub_path(sample)
            self.assertNotIn(leaked, scrubbed)

        with tempfile.TemporaryDirectory(prefix="wcos-hw-neg-") as td:
            root = Path(td)
            real_log = root / "real.log"
            real_log.write_text("boot\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(real_log)
            sym_dir = root / "symdir"
            sym_dir.symlink_to(root)
            blocker = root / "blocker"
            blocker.write_text("not a dir", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            out_file = root / "out.txt"

            cases = [
                ("--pid", "1", "--log", str(sym_log), "--out", str(out_file)),
                ("--pid", "1", "--log", str(sym_dir / "real.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(blocker / "child.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(root / ".." / "escape.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(fifo), "--out", str(out_file)),
                ("--pid", "1", "--log", "/dev/null", "--out", str(out_file)),
                ("--pid", "1", "--log", str(real_log), "--out", str(sym_log)),
                ("--pid", "0", "--log", str(real_log), "--out", str(out_file)),
                ("--pid", "1", "--idle", "0", "--log", str(real_log), "--out", str(out_file)),
                ("--pid", "1", "--tick", "-1", "--log", str(real_log), "--out", str(out_file)),
                ("--unknown-flag",),
            ]
            for args in cases:
                res = _run_py(HOST_WATCH, *args)
                self.assertEqual(res.returncode, 2, msg=f"args={args} stderr={res.stderr!r}")
            self.assertFalse(out_file.exists())

            pii_res = _run_py(
                HOST_WATCH,
                "--pid",
                "1",
                "--log",
                "/root/SecretRootAcct/../watch.log",
                "--out",
                str(out_file),
            )
            self.assertEqual(pii_res.returncode, 2)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_stall_watch_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(STALL_WATCH, "wcos_stall_watch_contract_mod")
        for sample, leaked in (
            ("/root/SecretRootAcct/stall.log", "SecretRootAcct"),
            ("/Home/MixedCaseUser/stall.log", "MixedCaseUser"),
            ("C:\\Users\\WinSecretUser\\stall.log", "WinSecretUser"),
        ):
            scrubbed = mod._scrub_path(sample)
            self.assertNotIn(leaked, scrubbed)

        with tempfile.TemporaryDirectory(prefix="wcos-sw-neg-") as td:
            root = Path(td)
            real_log = root / "real.log"
            real_log.write_text("boot\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(real_log)
            sym_dir = root / "symdir"
            sym_dir.symlink_to(root)
            blocker = root / "blocker"
            blocker.write_text("not a dir", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            out_file = root / "out.txt"

            cases = [
                ("--pid", "1", "--log", str(sym_log), "--out", str(out_file)),
                ("--pid", "1", "--log", str(sym_dir / "real.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(blocker / "child.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(root / ".." / "escape.log"), "--out", str(out_file)),
                ("--pid", "1", "--log", str(fifo), "--out", str(out_file)),
                ("--pid", "1", "--log", "/dev/null", "--out", str(out_file)),
                ("--pid", "1", "--log", str(real_log), "--out", str(sym_log)),
                ("--pid", "-5", "--log", str(real_log), "--out", str(out_file)),
                ("--pid", "1", "--idle", "0", "--log", str(real_log), "--out", str(out_file)),
                ("--pid", "1", "--tick", "0", "--log", str(real_log), "--out", str(out_file)),
                ("--bogus-arg",),
            ]
            for args in cases:
                res = _run_py(STALL_WATCH, *args)
                self.assertEqual(res.returncode, 2, msg=f"args={args} stderr={res.stderr!r}")
            self.assertFalse(out_file.exists())

            pii_res = _run_py(
                STALL_WATCH,
                "--pid",
                "1",
                "--log",
                "/root/SecretRootAcct/../stall.log",
                "--out",
                str(out_file),
            )
            self.assertEqual(pii_res.returncode, 2)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_set_status_gids_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(SET_STATUS_GIDS, "wcos_set_status_gids_contract_mod")
        for sample, leaked in (
            ("/root/SecretRootAcct/rootfs", "SecretRootAcct"),
            ("/Home/MixedCaseUser/rootfs", "MixedCaseUser"),
            ("C:\\Users\\WinSecretUser\\rootfs", "WinSecretUser"),
        ):
            scrubbed = mod._redact_user_path(sample)
            self.assertNotIn(leaked, scrubbed)

        with self.assertRaises(ValueError) as ctx:
            mod._assert_safe_path(Path("/root/SecretRootAcct/../rootfs"), "rootfs")
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-sg-neg-") as td:
            root = Path(td)
            reg_rootfs = root / "not-a-dir"
            reg_rootfs.write_text("file\n", encoding="utf-8")
            sym_rootfs = root / "sym-rootfs"
            sym_rootfs.symlink_to(root)
            fifo_rootfs = root / "pipe.fifo"
            os.mkfifo(fifo_rootfs)

            with self.assertRaises(ValueError):
                mod._assert_safe_path(reg_rootfs, "rootfs")

            for bad_arg in (
                str(reg_rootfs),
                str(sym_rootfs),
                str(reg_rootfs / "child"),
                str(root / ".." / "escape"),
                str(fifo_rootfs),
                "/dev",
            ):
                res = _run_py(SET_STATUS_GIDS, bad_arg)
                self.assertNotEqual(res.returncode, 0, msg=f"bad_arg={bad_arg}")

            # Valid rootfs with malformed broker.json must fail closed without mutating broker.json
            rf = root / "rootfs"
            (rf / "etc" / "wcos").mkdir(parents=True)
            (rf / "etc" / "group").write_text("wcos-users:x:991:\n", encoding="utf-8")
            broker = rf / "etc" / "wcos" / "broker.json"
            bad_json = "{malformed\n"
            broker.write_text(bad_json, encoding="utf-8")
            res = _run_py(SET_STATUS_GIDS, str(rf))
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(broker.read_text(encoding="utf-8"), bad_json)

            pii_res = _run_py(SET_STATUS_GIDS, "/root/SecretRootAcct/../rootfs")
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_wcos_display_caps_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(DISPLAY_CAPS, "wcos_display_caps_contract_mod")
        for sample, leaked in (
            ("/root/SecretRootAcct/profile.json", "SecretRootAcct"),
            ("/Home/MixedCaseUser/profile.json", "MixedCaseUser"),
            ("C:\\Users\\WinSecretUser\\profile.json", "WinSecretUser"),
        ):
            scrubbed = mod._redact_user_path(sample)
            self.assertNotIn(leaked, scrubbed)

        with tempfile.TemporaryDirectory(prefix="wcos-dc-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("x\n", encoding="utf-8")
            sym_drm = root / "sym-drm"
            sym_drm.symlink_to(root)
            sym_prof = root / "sym-profile.json"
            sym_prof.symlink_to(reg_file)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            # Unsafe --drm-root rejected both directly and via CLI
            for bad_drm in (
                sym_drm,
                sym_drm / "sub",
                reg_file,
                reg_file / "sub",
                root / ".." / "drm",
                fifo,
            ):
                with self.assertRaises(ValueError, msg=str(bad_drm)):
                    mod.probe_displays(bad_drm)
                res = _run_py(DISPLAY_CAPS, "--drm-root", str(bad_drm), "probe")
                self.assertIn(res.returncode, (1, 2), msg=f"bad_drm={bad_drm} stderr={res.stderr!r}")

            # Synthetic connected DP-1 under a valid --drm-root so set-profile exercises --profile checks
            drm_ok = root / "drm-ok"
            dp1 = drm_ok / "card0-DP-1"
            dp1.mkdir(parents=True)
            (dp1 / "status").write_text("connected\n", encoding="utf-8")
            (dp1 / "modes").write_text("1920x1080\n", encoding="utf-8")
            (dp1 / "vrr_capable").write_text("1\n", encoding="utf-8")

            # Unsafe --profile and malformed/oversized JSON rejected with zero mutation
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            non_obj_json = root / "list.json"
            non_obj_json.write_text("[1, 2, 3]\n", encoding="utf-8")
            oversized = root / "huge.json"
            oversized.write_text("{" + (" " * (mod.MAX_PROFILE_BYTES + 128)) + "}", encoding="utf-8")
            untouched_out = root / "should-not-create.json"

            for args in (
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(sym_prof)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(reg_file / "sub.json")),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(root / ".." / "esc.json")),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(fifo)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(bad_json)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(non_obj_json)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "off", "--profile", str(oversized)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "invalid", "--hdr", "off", "--profile", str(untouched_out)),
                ("--drm-root", str(drm_ok), "set-profile", "--output", "DP-1", "--vrr", "auto", "--hdr", "invalid", "--profile", str(untouched_out)),
            ):
                res = _run_py(DISPLAY_CAPS, *args)
                self.assertIn(res.returncode, (1, 2), msg=f"args={args} stderr={res.stderr!r}")

            self.assertFalse(untouched_out.exists())
            self.assertEqual(bad_json.read_text(encoding="utf-8"), "{not-json")

            # Direct API PII scrubbing on symlinked/non-directory parent & drm_root
            with self.assertRaises(ValueError) as drm_ctx:
                mod._assert_safe_drm_root(Path("/root/SecretRootAcct/../drm"))
            self.assertNotIn("SecretRootAcct", str(drm_ctx.exception))

            pii_res = _run_py(
                DISPLAY_CAPS,
                "--drm-root",
                "/root/SecretRootAcct/../drm",
                "probe",
            )
            self.assertIn(pii_res.returncode, (1, 2))
            self.assertNotIn("SecretRootAcct", pii_res.stderr)


if __name__ == "__main__":
    unittest.main()
