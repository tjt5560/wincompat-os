#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for 6 compat/apps batch-3 modules:
app_installer.py, compat_cli.py, crash_explainer.py, demo_smoke_plan.py,
tester_bundle.py, and triage_bridge.py.

Zero network, zero QEMU; runs cleanly from a non-.git archive with
HOME=/nonexistent.
"""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_MODULES = (
    "app_installer.py",
    "compat_cli.py",
    "crash_explainer.py",
    "demo_smoke_plan.py",
    "tester_bundle.py",
    "triage_bridge.py",
)


def _load_from_path(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class AppsBatch3SixModulesStrictV2ParityContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wcos-apps-b3-v2-")
        self.addCleanup(self._tmp.cleanup)
        self.archive = pathlib.Path(self._tmp.name) / "archive"
        self.apps_dir = self.archive / "compat" / "apps"
        self.apps_dir.mkdir(parents=True, exist_ok=True)
        support_modules = ("compat_report.py", "feedback_triage.py")
        for name in TARGET_MODULES + support_modules:
            src = REPO_ROOT / "compat" / "apps" / name
            if src.is_file():
                shutil.copyfile(src, self.apps_dir / name)
        apps_dir_str = str(self.apps_dir)
        sys.path.insert(0, apps_dir_str)
        self.addCleanup(lambda: sys.path.remove(apps_dir_str) if apps_dir_str in sys.path else None)
        for name in TARGET_MODULES:
            self.addCleanup(sys.modules.pop, f"_wcos_b3_{name[:-3]}", None)
        self.mods = {
            name[:-3]: _load_from_path(f"_wcos_b3_{name[:-3]}", self.apps_dir / name)
            for name in TARGET_MODULES
        }

    def test_unified_pii_scrubbing_all_six_modules(self) -> None:
        bs = chr(92)
        samples = [
            "/home/alice/secret.txt",
            "/Users/Bob/Desktop/report.json",
            "/run/media/carol/USB/file.exe",
            "/media/dave/drive/out.json",
            "/mnt/eve/data/log.txt",
            "C:/Users/Frank/AppData/log.txt",
            f"c:{bs}users{bs}grace{bs}docs{bs}a.txt",
            f"D:{bs}{bs}Users{bs}{bs}Heidi{bs}{bs}file.json",
        ]
        for mod_name, mod in self.mods.items():
            scrub = getattr(mod, "_scrub_user_path")
            for sample in samples:
                out = scrub(sample)
                for token in ("alice", "Bob", "carol", "dave", "eve", "Frank", "grace", "Heidi"):
                    self.assertNotIn(token, out, f"{mod_name} leaked {token} in {out!r}")

    def test_repeated_slash_virtual_fs_and_backslash_traversal_refused(self) -> None:
        bs = chr(92)
        bad_vfs = ("//dev/null", "///proc/self/environ", "///sys/kernel")
        bad_trav = f"/tmp/safe{bs}..{bs}etc/passwd"

        ai = self.mods["app_installer"]
        for p in (*bad_vfs, bad_trav):
            with self.assertRaises(ai.InstallError):
                ai._assert_safe_path(pathlib.Path(p), allow_missing=True)

        cc = self.mods["compat_cli"]
        for p in (*bad_vfs, bad_trav):
            with self.assertRaises(ValueError):
                cc._assert_safe_path_no_symlinks(pathlib.Path(p), "test")

        dsp = self.mods["demo_smoke_plan"]
        for p in (*bad_vfs, bad_trav):
            with self.assertRaises(ValueError):
                dsp._check_not_system_path(pathlib.Path(p), "test")

        tb = self.mods["tester_bundle"]
        for p in (*bad_vfs, bad_trav):
            with self.assertRaises(ValueError):
                tb._check_safe_path_boundary(pathlib.Path(p), "test")

        tr = self.mods["triage_bridge"]
        for p in (*bad_vfs, bad_trav):
            with self.assertRaises(tr.BridgeError):
                tr._check_not_system_path(pathlib.Path(p), "test")

        env = {**os.environ, "HOME": "/nonexistent"}
        for p in (*bad_vfs, bad_trav):
            cp = subprocess.run(
                [sys.executable, str(self.apps_dir / "crash_explainer.py"), "--stderr-file", p],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(cp.returncode, 2, f"crash_explainer did not refuse {p}: {cp.stderr}")

    def test_readonly_0555_st_rdonly_and_non_int_fflag_zero_residue(self) -> None:
        ro = self.archive / "ro_parent"
        ro.mkdir(mode=0o700)
        os.chmod(ro, 0o555)
        try:
            nested_ai = ro / "sub" / "out.txt"
            with self.assertRaises(PermissionError):
                self.mods["app_installer"]._atomic_write_text(nested_ai, "hello", 0o600)
            self.assertFalse((ro / "sub").exists())

            nested_dsp = ro / "sub2" / "plan.json"
            with self.assertRaises(PermissionError):
                self.mods["demo_smoke_plan"]._atomic_write_text(nested_dsp, "{}", 0o600)
            self.assertFalse((ro / "sub2").exists())

            nested_tb = ro / "sub3" / "bundle.txt"
            with self.assertRaises(PermissionError):
                self.mods["tester_bundle"]._atomic_write_bytes(nested_tb, b"ok", 0o644)
            self.assertFalse((ro / "sub3").exists())

            nested_tr = ro / "sub4" / "bridge.json"
            with self.assertRaises(PermissionError):
                self.mods["triage_bridge"]._write_atomic_0600(nested_tr, "{}")
            self.assertFalse((ro / "sub4").exists())
        finally:
            os.chmod(ro, 0o700)

        rw = self.archive / "rw_parent"
        rw.mkdir(mode=0o700)

        class _RdOnlyStatVfs:
            f_flag = getattr(os, "ST_RDONLY", 1)

        with mock.patch("os.statvfs", return_value=_RdOnlyStatVfs()):
            with self.assertRaises(PermissionError):
                self.mods["app_installer"]._atomic_write_text(rw / "a" / "f.txt", "x", 0o600)
            with self.assertRaises(PermissionError):
                self.mods["demo_smoke_plan"]._atomic_write_text(rw / "b" / "f.txt", "x", 0o600)
            with self.assertRaises(PermissionError):
                self.mods["tester_bundle"]._atomic_write_bytes(rw / "c" / "f.txt", b"x", 0o644)
            with self.assertRaises(PermissionError):
                self.mods["triage_bridge"]._write_atomic_0600(rw / "d" / "f.json", "{}")
        for sub in ("a", "b", "c", "d"):
            self.assertFalse((rw / sub).exists())

        class _NonIntStatVfs:
            f_flag = "not-an-int"

        with mock.patch("os.statvfs", return_value=_NonIntStatVfs()):
            self.mods["app_installer"]._atomic_write_text(rw / "ok_ai.txt", "ok", 0o600)
            self.mods["demo_smoke_plan"]._atomic_write_text(rw / "ok_dsp.txt", "ok", 0o600)
            self.mods["tester_bundle"]._atomic_write_bytes(rw / "ok_tb.txt", b"ok", 0o644)
            self.mods["triage_bridge"]._write_atomic_0600(rw / "ok_tr.json", "{}")

    def test_unreadable_0000_refused_across_readers(self) -> None:
        unreadable = self.archive / "secret.bin"
        unreadable.write_bytes(b'{"hello":"world"}')
        os.chmod(unreadable, 0o000)
        try:
            with self.assertRaises(self.mods["app_installer"].InstallError):
                self.mods["app_installer"]._validate_pe_binary(unreadable)
            with self.assertRaises(ValueError):
                self.mods["compat_cli"]._check_safe_regular_file(unreadable, "test")
            with self.assertRaises(PermissionError):
                self.mods["demo_smoke_plan"]._read_regular_text_bounded(unreadable, "test")
            with self.assertRaises(ValueError):
                self.mods["tester_bundle"]._read_regular_bytes(unreadable, "test")
            with self.assertRaises(self.mods["triage_bridge"].BridgeError):
                self.mods["triage_bridge"]._read_safe_regular_json(unreadable, max_bytes=1024, label="test")

            env = {**os.environ, "HOME": "/nonexistent"}
            cp = subprocess.run(
                [sys.executable, str(self.apps_dir / "crash_explainer.py"), "--stderr-file", str(unreadable)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(cp.returncode, 2)
        finally:
            os.chmod(unreadable, 0o600)

    def test_fat32_chmod_and_fchmod_eperm_eopnotsupp_enosys_tolerated(self) -> None:
        rw = self.archive / "fat32_dir"
        rw.mkdir(mode=0o700)
        for err in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
            with mock.patch("os.fchmod", side_effect=OSError(err, "fat32")):
                self.mods["app_installer"]._atomic_write_text(rw / f"ai_{err}.txt", "ok", 0o600)
                self.mods["demo_smoke_plan"]._atomic_write_text(rw / f"dsp_{err}.txt", "ok", 0o600)
                self.mods["tester_bundle"]._atomic_write_bytes(rw / f"tb_{err}.txt", b"ok", 0o644)
                self.mods["triage_bridge"]._write_atomic_0600(rw / f"tr_{err}.json", "{}")
            with mock.patch("os.chmod", side_effect=OSError(err, "fat32")):
                self.mods["app_installer"]._safe_chmod(rw / f"ai_{err}.txt", 0o755)


if __name__ == "__main__":
    unittest.main()
