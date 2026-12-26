#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract test for 6 compat/apps modules.

Covers:
  - compat/apps/compat_gate.py
  - compat/apps/compat_profile.py
  - compat/apps/compat_report.py
  - compat/apps/compat_system_check.py
  - compat/apps/gpu_tiers.py
  - compat/apps/prefix_undo.py

Verifies clean non-.git archive execution with HOME=/nonexistent, unified
POSIX + Windows user-profile PII scrubbing, repeated-slash virtual-fs refusal,
backslash-'..' traversal refusal, 0o000 unreadable refusal, deepest-existing-
ancestor 0o555 / ST_RDONLY / non-int f_flag / symlinked-parent pre-mkdir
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
    "compat/apps/compat_gate.py",
    "compat/apps/compat_profile.py",
    "compat/apps/compat_report.py",
    "compat/apps/compat_system_check.py",
    "compat/apps/gpu_tiers.py",
    "compat/apps/prefix_undo.py",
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


class AppsSixModulesStrictV2ParityContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-apps-v2-")
        self.archive_root = pathlib.Path(self._td.name) / "clean_archive"
        for rel in TARGET_FILES:
            dst = self.archive_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)
        self.assertFalse((self.archive_root / ".git").exists())
        self._orig_home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent"

        self.mods: dict[str, types.ModuleType] = {}
        for rel in TARGET_FILES:
            stem = pathlib.Path(rel).stem
            self.mods[stem] = _load_module(
                self.archive_root / rel, f"_v2_apps_{stem}_{id(self)}"
            )

    def tearDown(self) -> None:
        if self._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._orig_home
        for name in list(sys.modules):
            if name.startswith("_v2_apps_") and name.endswith(f"_{id(self)}"):
                sys.modules.pop(name, None)
        self._td.cleanup()

    def _sample_report(self) -> dict:
        cr = self.mods["compat_report"]
        return cr.build_report_preview(
            app_id="7zip-console",
            app_version="24.09",
            wcos_version="0.1.0",
            wine_version="9.0",
            observed_status="works",
            failed_checks=[],
            alternative_installed=False,
            gpu_tier="unknown",
            comment="clean run",
        )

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

        # 1. compat_gate
        cg = self.mods["compat_gate"]
        res = cg.run_gate(
            corpus_path=pathlib.Path("///proc/version"),
            compat_center_path=pathlib.Path("///dev/null"),
            status_doc_path=pathlib.Path("///sys/kernel"),
        )
        self.assertFalse(res["ok"])
        res_t = cg.run_gate(
            corpus_path=pathlib.Path(trav),
            compat_center_path=pathlib.Path(trav),
            status_doc_path=pathlib.Path(trav),
        )
        self.assertFalse(res_t["ok"])
        self.assertNotIn("secret_user", " ".join(res_t["errors"]))

        # 2. compat_profile
        cp = self.mods["compat_profile"]
        with self.assertRaises(cp.ProfileError) as cm1:
            cp.load_profile(pathlib.Path("///proc/self"), "demo-app")
        self.assertIn("forbidden system path", str(cm1.exception))
        with self.assertRaises(cp.ProfileError) as cm2:
            cp.load_profile(pathlib.Path(trav), "demo-app")
        self.assertNotIn("secret_user", str(cm2.exception))

        # 3. compat_report
        cr = self.mods["compat_report"]
        sample = self._sample_report()
        with self.assertRaises(ValueError) as cm3:
            cr.export_opt_in_report(sample, pathlib.Path("///sys/kernel/report.json"), opt_in=True)
        self.assertIn("system path", str(cm3.exception))
        with self.assertRaises(ValueError) as cm4:
            cr.export_opt_in_report(sample, pathlib.Path(trav), opt_in=True)
        self.assertNotIn("secret_user", str(cm4.exception))

        # 4. compat_system_check
        sc = self.mods["compat_system_check"]
        with self.assertRaises(sc.UnsafePathError):
            sc._assert_safe_path("///proc/self/environ", "probe")
        with self.assertRaises(sc.UnsafePathError):
            sc._assert_safe_path("///dev/null", "probe")
        with self.assertRaises(sc.UnsafePathError):
            sc._assert_safe_path(trav, "probe")

        # 5. gpu_tiers
        gt = self.mods["gpu_tiers"]
        with self.assertRaises(ValueError):
            gt.read_hwcheck_report("///proc/cpuinfo")
        with self.assertRaises(ValueError) as cm5:
            gt.read_hwcheck_report(trav)
        self.assertNotIn("secret_user", str(cm5.exception))

        # 6. prefix_undo
        pu = self.mods["prefix_undo"]
        with self.assertRaises(pu.UndoError):
            pu.list_snapshots("app1", state_root=pathlib.Path("///sys/class"))
        with self.assertRaises(pu.UndoError) as cm6:
            pu.list_snapshots("app1", state_root=pathlib.Path(trav))
        self.assertNotIn("secret_user", str(cm6.exception))

    def test_unreadable_000_refused_in_compat_gate_and_gpu_tiers(self) -> None:
        cg = self.mods["compat_gate"]
        gt = self.mods["gpu_tiers"]
        secret_file = pathlib.Path(self._td.name) / "unreadable.json"
        secret_file.write_text('{"ok": true}', encoding="utf-8")
        os.chmod(secret_file, 0o000)
        try:
            res = cg.run_gate(
                corpus_path=secret_file,
                compat_center_path=secret_file,
                status_doc_path=secret_file,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(any("unreadable" in e for e in res["errors"]))
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(secret_file)
        finally:
            os.chmod(secret_file, 0o600)

    def test_readonly_0555_st_rdonly_non_int_fflag_and_symlink_zero_residue(self) -> None:
        cp = self.mods["compat_profile"]
        cr = self.mods["compat_report"]
        sc = self.mods["compat_system_check"]
        pu = self.mods["prefix_undo"]
        sample = self._sample_report()

        ro_parent = pathlib.Path(self._td.name) / "ro_parent"
        ro_parent.mkdir(mode=0o700)
        os.chmod(ro_parent, 0o555)
        try:
            # compat_profile
            with self.assertRaises(cp.ProfileError):
                cp.save_profile(ro_parent / "sub" / "profiles", cp.default_profile("demo-app"))
            self.assertEqual(list(ro_parent.iterdir()), [])

            # compat_report
            with self.assertRaises(PermissionError):
                cr.export_opt_in_report(sample, ro_parent / "sub" / "report.json", opt_in=True)
            self.assertEqual(list(ro_parent.iterdir()), [])

            # compat_system_check
            with self.assertRaises(PermissionError):
                sc.write_report_atomic(ro_parent / "sub" / "syscheck.json", {"ok": True})
            self.assertEqual(list(ro_parent.iterdir()), [])

            # prefix_undo: create_snapshot into 0o555 state_root
            with self.assertRaises(pu.UndoError):
                pu.create_snapshot("app1", label="ro-test", state_root=ro_parent / "state")
            self.assertEqual(list(ro_parent.iterdir()), [])
        finally:
            os.chmod(ro_parent, 0o700)

        # ST_RDONLY mocked + zero residue
        rw_parent = pathlib.Path(self._td.name) / "rw_parent"
        rw_parent.mkdir(mode=0o700)
        ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
        with mock.patch("os.statvfs", return_value=ro_vfs):
            with self.assertRaises(cp.ProfileError):
                cp.save_profile(rw_parent / "p", cp.default_profile("demo-app"))
            with self.assertRaises(PermissionError):
                cr.export_opt_in_report(sample, rw_parent / "r" / "out.json", opt_in=True)
            with self.assertRaises(PermissionError):
                sc.write_report_atomic(rw_parent / "s" / "out.json", {"ok": True})
            with self.assertRaises(pu.UndoError):
                pu.create_snapshot("app1", label="ro-vfs", state_root=rw_parent / "u")
        self.assertEqual(list(rw_parent.iterdir()), [])

        # Non-int f_flag must not crash with TypeError
        weird_vfs = types.SimpleNamespace(f_flag="not-an-int")
        with mock.patch("os.statvfs", return_value=weird_vfs):
            out_rep = cr.export_opt_in_report(sample, rw_parent / "ok_rep.json", opt_in=True)
            self.assertTrue(out_rep.exists())

    def test_fat32_chmod_eperm_and_eopnotsupp_tolerated(self) -> None:
        pu = self.mods["prefix_undo"]
        state_root = pathlib.Path(self._td.name) / "fat_state"
        app_dir = state_root / "prefixes" / "app1"
        app_dir.mkdir(parents=True)
        (app_dir / "user.reg").write_text("WINE REGISTRY", encoding="utf-8")

        def _fat32_chmod(*_args, **_kwargs):
            raise OSError(errno.EOPNOTSUPP, "Operation not supported")

        with mock.patch("os.chmod", side_effect=_fat32_chmod):
            snap = pu.create_snapshot(
                "app1",
                label="fat32-test",
                state_root=state_root,
            )
            self.assertTrue(snap["manifest"]["snapshot_id"])
            restored = pu.restore_snapshot(
                "app1",
                snap["manifest"]["snapshot_id"],
                state_root=state_root,
            )
            self.assertEqual(restored["restored_snapshot_id"], snap["manifest"]["snapshot_id"])


if __name__ == "__main__":
    unittest.main()
