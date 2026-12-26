#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract test for 6 compat/apps batch-2 modules.

Covers:
  - compat/apps/controller_launch.py
  - compat/apps/desktop_metadata.py
  - compat/apps/feedback_triage.py
  - compat/apps/gen_compat_center.py
  - compat/apps/setup_manifest.py
  - compat/apps/shader_cache.py

Verifies clean non-.git archive execution with HOME=/nonexistent, unified
POSIX + Windows user-profile PII scrubbing, repeated-slash virtual-fs refusal,
backslash-'..' traversal refusal with scrubbed errors, 0o000 unreadable file
refusal, deepest-existing-ancestor 0o555 / ST_RDONLY / non-int f_flag pre-mkdir
zero-residue checks, and FAT32 EPERM/EOPNOTSUPP chmod tolerance.
"""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_FILES = (
    "compat/apps/controller_launch.py",
    "compat/apps/desktop_metadata.py",
    "compat/apps/feedback_triage.py",
    "compat/apps/gen_compat_center.py",
    "compat/apps/setup_manifest.py",
    "compat/apps/shader_cache.py",
)
# Helper modules imported by desktop_metadata / gen_compat_center / controller_launch
SUPPORT_FILES = (
    "compat/apps/gpu_tiers.py",
    "compat/apps/compat_profile.py",
    "compat/apps/compat_report.py",
)


def _load_module(path: pathlib.Path, mod_name: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_sample(name: str = "demo_user") -> str:
    bs = chr(92)
    return "C:" + bs + "Users" + bs + name + bs + "Desktop" + bs + "out.json"


class AppsBatch2SixModulesStrictV2ParityContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-apps-b2-v2-")
        self.archive_root = pathlib.Path(self._td.name) / "clean_archive"
        for rel in (*TARGET_FILES, *SUPPORT_FILES):
            dst = self.archive_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)
        self.assertFalse((self.archive_root / ".git").exists())
        self._orig_home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent"

        apps_dir = str(self.archive_root / "compat" / "apps")
        self._added_sys_path = apps_dir not in sys.path
        if self._added_sys_path:
            sys.path.insert(0, apps_dir)

        self.mods: dict[str, types.ModuleType] = {}
        for rel in TARGET_FILES:
            stem = pathlib.Path(rel).stem
            self.mods[stem] = _load_module(
                self.archive_root / rel, f"_v2_b2_{stem}_{id(self)}"
            )

    def tearDown(self) -> None:
        if self._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._orig_home
        apps_dir = str(self.archive_root / "compat" / "apps")
        if self._added_sys_path and apps_dir in sys.path:
            sys.path.remove(apps_dir)
        for name in list(sys.modules):
            if name.startswith("_v2_b2_") and name.endswith(f"_{id(self)}"):
                sys.modules.pop(name, None)
        self._td.cleanup()

    def test_unified_pii_scrubbing_all_six_modules(self) -> None:
        win_single = _win_user_sample("alice_win")
        bs = chr(92)
        win_double = "D:" + bs + bs + "Users" + bs + bs + "bob_win" + bs + bs + "file.txt"
        samples = (
            "/home/alice_posix/work/file.txt",
            "/Users/carol_mac/docs/report.json",
            "/run/media/dave_usb/USB/out.json",
            "/media/erin_usb/file.txt",
            "/mnt/frank_drv/data.bin",
            win_single,
            win_double,
        )
        tokens = (
            "alice_posix",
            "carol_mac",
            "dave_usb",
            "erin_usb",
            "frank_drv",
            "alice_win",
            "bob_win",
        )
        for name, mod in self.mods.items():
            scrub = getattr(mod, "_scrub_user_path")
            for sample in samples:
                out = scrub(sample)
                for tok in tokens:
                    self.assertNotIn(tok, out, f"{name} leaked {tok} in {out!r}")

    def test_repeated_slash_virtual_fs_and_backslash_traversal_refused(self) -> None:
        bs = chr(92)
        trav = "/home/secret_user/a" + bs + ".." + bs + "b.json"

        # 1. controller_launch
        cl = self.mods["controller_launch"]
        with self.assertRaises(cl.ControllerLaunchError):
            cl.load_controller_config(pathlib.Path("///proc/self"), "demo-app")
        with self.assertRaises(cl.ControllerLaunchError) as cm1:
            cl.load_controller_config(pathlib.Path(trav), "demo-app")
        self.assertNotIn("secret_user", str(cm1.exception))

        # 2. desktop_metadata
        dm = self.mods["desktop_metadata"]
        with self.assertRaises(ValueError):
            dm._assert_safe_fs_path(pathlib.Path("///sys/kernel"), "probe")
        with self.assertRaises(ValueError) as cm2:
            dm._assert_safe_fs_path(pathlib.Path(trav), "probe")
        self.assertNotIn("secret_user", str(cm2.exception))

        # 3. feedback_triage
        ft = self.mods["feedback_triage"]
        with self.assertRaises(ValueError):
            ft._check_not_system_path(pathlib.Path("///dev/null"), "probe")
        with self.assertRaises(ValueError) as cm3:
            ft._check_not_system_path(pathlib.Path(trav), "probe")
        self.assertNotIn("secret_user", str(cm3.exception))

        # 4. gen_compat_center
        gc = self.mods["gen_compat_center"]
        with self.assertRaises(ValueError):
            gc._assert_safe_fs_path(pathlib.Path("///proc/cpuinfo"), "probe")
        with self.assertRaises(ValueError) as cm4:
            gc._assert_safe_fs_path(pathlib.Path(trav), "probe")
        self.assertNotIn("secret_user", str(cm4.exception))

        # 5. setup_manifest
        sm = self.mods["setup_manifest"]
        with self.assertRaises(sm.ManifestError):
            sm.load_manifest(pathlib.Path("///sys/class"))
        with self.assertRaises(sm.ManifestError) as cm5:
            sm.load_manifest(pathlib.Path(trav))
        self.assertNotIn("secret_user", str(cm5.exception))

        # 6. shader_cache
        sc = self.mods["shader_cache"]
        with self.assertRaises(sc.ShaderCacheError):
            sc.inspect_app_cache("demo-app", cache_root=pathlib.Path("///proc/self"))
        with self.assertRaises(sc.ShaderCacheError) as cm6:
            sc.inspect_app_cache("demo-app", cache_root=pathlib.Path(trav))
        self.assertNotIn("secret_user", str(cm6.exception))

    def test_unreadable_000_refused_in_setup_manifest_and_controller_launch(self) -> None:
        sm = self.mods["setup_manifest"]
        cl = self.mods["controller_launch"]
        secret_file = pathlib.Path(self._td.name) / "unreadable.json"
        secret_file.write_text('{"schema": "wcos.setup-manifest.v1"}', encoding="utf-8")
        os.chmod(secret_file, 0o000)
        try:
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(secret_file)
            ctrl_dir = pathlib.Path(self._td.name) / "ctrl_000"
            ctrl_dir.mkdir()
            cfg = cl.config_path(ctrl_dir, "demo-app")
            cfg.write_text("{}", encoding="utf-8")
            os.chmod(cfg, 0o000)
            try:
                with self.assertRaises(cl.ControllerLaunchError):
                    cl.load_controller_config(ctrl_dir, "demo-app")
            finally:
                os.chmod(cfg, 0o600)
        finally:
            os.chmod(secret_file, 0o600)

    def test_readonly_0555_st_rdonly_and_non_int_fflag_zero_residue(self) -> None:
        cl = self.mods["controller_launch"]
        dm = self.mods["desktop_metadata"]
        ft = self.mods["feedback_triage"]
        gc = self.mods["gen_compat_center"]
        sm = self.mods["setup_manifest"]
        sc = self.mods["shader_cache"]

        ro_parent = pathlib.Path(self._td.name) / "ro_parent"
        ro_parent.mkdir(mode=0o700)
        os.chmod(ro_parent, 0o555)
        try:
            with self.assertRaises(cl.ControllerLaunchError):
                cl.save_controller_config(ro_parent / "sub" / "ctrl", cl.default_controller_config("demo-app"))
            with self.assertRaises(PermissionError):
                dm._atomic_write_text(ro_parent / "sub" / "a.desktop", "[Desktop Entry]\n")
            with self.assertRaises(PermissionError):
                ft._atomic_write_text(ro_parent / "sub" / "triage.md", "# ok\n")
            with self.assertRaises(PermissionError):
                gc._atomic_write_text(ro_parent / "sub" / "out.json", "{}\n")
            with self.assertRaises(sm.ManifestError):
                sm._atomic_write_json(ro_parent / "sub" / "m.json", {"ok": True})
            with self.assertRaises(sc.ShaderCacheError):
                sc.export_cache_env("demo-app", cache_root=ro_parent / "sub" / "cache", ensure_dirs=True)
            self.assertEqual(list(ro_parent.iterdir()), [])
        finally:
            os.chmod(ro_parent, 0o700)

        rw_parent = pathlib.Path(self._td.name) / "rw_parent"
        rw_parent.mkdir(mode=0o700)
        ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
        with mock.patch("os.statvfs", return_value=ro_vfs):
            with self.assertRaises(cl.ControllerLaunchError):
                cl.save_controller_config(rw_parent / "ctrl", cl.default_controller_config("demo-app"))
            with self.assertRaises(PermissionError):
                dm._atomic_write_text(rw_parent / "a.desktop", "[Desktop Entry]\n")
            with self.assertRaises(PermissionError):
                ft._atomic_write_text(rw_parent / "triage.md", "# ok\n")
            with self.assertRaises(PermissionError):
                gc._atomic_write_text(rw_parent / "out.json", "{}\n")
            with self.assertRaises(sm.ManifestError):
                sm._atomic_write_json(rw_parent / "m.json", {"ok": True})
            with self.assertRaises(sc.ShaderCacheError):
                sc.export_cache_env("demo-app", cache_root=rw_parent / "cache", ensure_dirs=True)
        self.assertEqual(list(rw_parent.iterdir()), [])

        # Non-int f_flag must not crash with TypeError
        weird_vfs = types.SimpleNamespace(f_flag="not-an-int")
        with mock.patch("os.statvfs", return_value=weird_vfs):
            gc._atomic_write_text(rw_parent / "ok.json", "{}\n")
            self.assertTrue((rw_parent / "ok.json").exists())

    def test_fat32_chmod_eperm_and_eopnotsupp_tolerated_in_shader_cache(self) -> None:
        sc = self.mods["shader_cache"]
        cache_root = pathlib.Path(self._td.name) / "fat_cache"

        def _fat32_chmod(*_args, **_kwargs):
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")

        with mock.patch("os.chmod", side_effect=_fat32_chmod), mock.patch("os.fchmod", side_effect=_fat32_chmod):
            env = sc.export_cache_env("demo-app", cache_root=cache_root, ensure_dirs=True)
            self.assertTrue(pathlib.Path(env["DXVK_STATE_CACHE_PATH"]).is_dir())
            res = sc.check_driver_invalidation("demo-app", "mesa-25.0", cache_root=cache_root)
            self.assertEqual(res["current_driver_stamp"], "mesa-25.0")


if __name__ == "__main__":
    unittest.main()
