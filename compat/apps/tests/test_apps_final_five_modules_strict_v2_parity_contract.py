#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for the final 5 compat/apps modules:
  1. compat/apps/wayland_readiness.py
  2. compat/apps/desktop/guest_npp.py
  3. compat/apps/desktop/npp_desktop_test.py
  4. compat/apps/gate_installer/guest_installer_gate.py
  5. compat/apps/gate_installer/installer_gate_test.py

Verifies clean non-.git archive execution with HOME=/nonexistent, unified
case-insensitive POSIX + Windows user-profile PII scrubbing, repeated
leading-slash virtual-fs normalization, backslash '..' traversal refusal,
pre-open 0o000 unreadable-file refusal, isinstance(fl, int) ST_RDONLY
outside except OSError + symlinked-parent 0o555 pre-mkdir zero-residue
guards, and FAT32/exFAT ENOSYS/EPERM/EINVAL/EOPNOTSUPP chmod tolerance.
"""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_FILES = (
    "compat/apps/wayland_readiness.py",
    "compat/apps/desktop/guest_npp.py",
    "compat/apps/desktop/npp_desktop_test.py",
    "compat/apps/gate_installer/guest_installer_gate.py",
    "compat/apps/gate_installer/installer_gate_test.py",
)


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_sample() -> str:
    bs = chr(92)
    return f"C:{bs}Users{bs}AliceExample{bs}Desktop{bs}report.txt"


def _win_user_lower_fwd_sample() -> str:
    return "d:/users/bobexample/Downloads/setup.exe"


class TestFinalFiveAppsStrictV2Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_arch = tempfile.TemporaryDirectory(prefix="wcos-compat-final5-arch-")
        cls.addClassCleanup(cls._tmp_arch.cleanup)
        cls.arch_root = pathlib.Path(cls._tmp_arch.name) / "archive"
        support_files = (
            "testing/smoke/desktop_screenshot.py",
            "testing/smoke/desktop/guest_desktop.py",
            "compat/apps/corpus.toml",
        )
        for rel in TARGET_FILES + support_files:
            dst = cls.arch_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / rel, dst)
        # Ensure non-.git clean archive
        assert not (cls.arch_root / ".git").exists()

        desktop_dir = str(cls.arch_root / "testing/smoke/desktop")
        sys.path.insert(0, desktop_dir)
        cls.addClassCleanup(
            lambda d=desktop_dir: sys.path.remove(d) if d in sys.path else None
        )

        cls._orig_home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent"

        cls.wayland = _load_module(
            "wcos_final5_wayland_readiness",
            cls.arch_root / "compat/apps/wayland_readiness.py",
        )
        cls.guest_npp = _load_module(
            "wcos_final5_guest_npp",
            cls.arch_root / "compat/apps/desktop/guest_npp.py",
        )
        cls.npp_test = _load_module(
            "wcos_final5_npp_desktop_test",
            cls.arch_root / "compat/apps/desktop/npp_desktop_test.py",
        )
        cls.guest_gate = _load_module(
            "wcos_final5_guest_installer_gate",
            cls.arch_root / "compat/apps/gate_installer/guest_installer_gate.py",
        )
        cls.gate_test = _load_module(
            "wcos_final5_installer_gate_test",
            cls.arch_root / "compat/apps/gate_installer/installer_gate_test.py",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = cls._orig_home

    def test_spdx_headers_preserved(self) -> None:
        expected = {
            "compat/apps/wayland_readiness.py": "MPL-2.0",
            "compat/apps/desktop/guest_npp.py": "MIT",
            "compat/apps/desktop/npp_desktop_test.py": "MIT",
            "compat/apps/gate_installer/guest_installer_gate.py": "MIT",
            "compat/apps/gate_installer/installer_gate_test.py": "MIT",
        }
        for rel, lic in expected.items():
            head = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(
                any(f"SPDX-License-Identifier: {lic}" in ln for ln in head),
                f"{rel} missing SPDX {lic}",
            )

    def test_unified_case_insensitive_pii_scrubbing_all_five(self) -> None:
        samples = (
            "/home/alice/secret.txt",
            "/Users/Bob/secret.txt",
            "/run/media/charlie/USB/log.txt",
            "/media/dana/disk/a.txt",
            "/mnt/erin/share/b.txt",
            _win_user_sample(),
            _win_user_lower_fwd_sample(),
        )
        mods = (
            self.wayland,
            self.guest_npp,
            self.npp_test,
            self.guest_gate,
            self.gate_test,
        )
        for mod in mods:
            fn = getattr(mod, "_scrub_user_path")
            for raw in samples:
                out = fn(raw)
                self.assertIn("/<user-dir>", out, f"{mod.__name__} failed to scrub {raw}")
                for leak in ("alice", "Bob", "charlie", "dana", "erin", "AliceExample", "bobexample"):
                    self.assertNotIn(leak, out, f"{mod.__name__} leaked {leak} in {out}")

    def test_repeated_slash_virtual_fs_and_backslash_traversal_refused(self) -> None:
        bs = chr(92)
        bad_paths = (
            "///proc/1/environ",
            "//dev/null",
            "///sys/kernel/notes",
            f"foo{bs}..{bs}bar",
            "/home/alice/../../etc/passwd",
        )
        guards = (
            ("wayland", self.wayland._assert_safe_host_path),
            ("guest_npp", self.guest_npp._assert_safe_path),
            ("npp_test", self.npp_test._assert_safe_path),
            ("guest_gate", self.guest_gate._assert_safe_path),
            ("gate_test", self.gate_test._assert_safe_path),
        )
        for name, guard in guards:
            for bad in bad_paths:
                with self.assertRaises(ValueError, msg=f"{name} allowed {bad}") as cm:
                    guard(bad)
                self.assertNotIn("alice", str(cm.exception))

    def test_pre_open_mode_0000_unreadable_file_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-final5-0000-") as td:
            f = pathlib.Path(td) / "unreadable.bin"
            f.write_bytes(b"hello world")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(ValueError):
                    self.wayland._read_regular_bytes_bounded(f, "test")
                with self.assertRaises(ValueError):
                    self.wayland._check_ext4_magic(f)
                with self.assertRaises(PermissionError):
                    self.guest_npp._read_regular_bytes(f, "test")
                with self.assertRaises(PermissionError):
                    self.guest_npp._sha256_regular_file(f, "test")
                with self.assertRaises(PermissionError):
                    self.npp_test._read_regular_bytes(f, "test")
                with self.assertRaises(PermissionError):
                    self.guest_gate._read_bounded_text(f, label="test")
                with self.assertRaises(PermissionError):
                    self.guest_gate.sha256_file(f)
                with self.assertRaises(PermissionError):
                    self.gate_test._read_bounded_text(f, max_bytes=1024, label="test")
            finally:
                os.chmod(f, 0o600)

    def test_st_rdonly_and_readonly_0555_and_symlink_parent_zero_residue(self) -> None:
        class _FakeRO:
            f_flag = getattr(os, "ST_RDONLY", 1)

        class _FakeNonInt:
            f_flag = "not-an-int"

        with tempfile.TemporaryDirectory(prefix="wcos-final5-ro-") as td:
            base = pathlib.Path(td)
            # 1. ST_RDONLY must NOT be swallowed by except OSError
            with mock.patch("os.statvfs", return_value=_FakeRO()):
                with self.assertRaises(PermissionError):
                    self.npp_test._ensure_dir_writable(base / "sub" / "out")
                with self.assertRaises(PermissionError):
                    self.guest_gate._ensure_dir_writable(base / "sub" / "out")
                res = self.wayland.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(base), "WAYLAND_DISPLAY": "wayland-0"}
                )
                self.assertFalse(res["ok"])
                self.assertEqual(res["reason"], "xdg_runtime_dir_readonly")
                self.assertFalse((base / "sub").exists())

            # 2. Non-int f_flag must not crash
            with mock.patch("os.statvfs", return_value=_FakeNonInt()):
                self.npp_test._ensure_dir_writable(base / "ok_dir")
                self.guest_gate._ensure_dir_writable(base / "ok_dir")

            # 3. 0o555 deepest ancestor blocks atomic writes with zero residue
            ro_dir = base / "ro_parent"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                nested = ro_dir / "nested" / "file.txt"
                with self.assertRaises(PermissionError):
                    self.npp_test._atomic_write_bytes(nested, b"data")
                with self.assertRaises(PermissionError):
                    self.guest_gate._atomic_write_text(nested, "data")
                with self.assertRaises(PermissionError):
                    self.gate_test._atomic_write_text(nested, "data")
                self.assertFalse((ro_dir / "nested").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            # 4. Symlinked parent refused with zero residue
            real_dir = base / "real_dir"
            real_dir.mkdir()
            sym_dir = base / "sym_dir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                self.npp_test._atomic_write_bytes(sym_dir / "x.txt", b"x")
            with self.assertRaises(ValueError):
                self.guest_gate._atomic_write_text(sym_dir / "x.txt", "x")
            self.assertFalse((real_dir / "x.txt").exists())

    def test_fat32_exfat_chmod_and_fchmod_enosys_tolerance(self) -> None:
        fat_errnos = (errno.EPERM, errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP)
        for mod in (self.npp_test, self.guest_gate):
            for err in fat_errnos:
                with mock.patch("os.fchmod", side_effect=OSError(err, "fat32")):
                    mod._best_effort_fchmod(3, 0o600)
                with mock.patch("os.chmod", side_effect=OSError(err, "fat32")):
                    mod._safe_chmod("/tmp/nonexistent-fat-probe", 0o644)
            # Non-FAT32 errors (e.g. EIO) must still propagate
            with mock.patch("os.fchmod", side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(OSError):
                    mod._best_effort_fchmod(3, 0o600)
            with mock.patch("os.chmod", side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(OSError):
                    mod._safe_chmod("/tmp/nonexistent-fat-probe", 0o644)

    def test_clean_archive_cli_help_home_nonexistent(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "HOME"}
        env["HOME"] = "/nonexistent"
        for rel in (
            "compat/apps/wayland_readiness.py",
            "compat/apps/gate_installer/installer_gate_test.py",
        ):
            proc = subprocess.run(
                [sys.executable, str(self.arch_root / rel), "--help"],
                cwd=str(self.arch_root),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{rel} --help failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
