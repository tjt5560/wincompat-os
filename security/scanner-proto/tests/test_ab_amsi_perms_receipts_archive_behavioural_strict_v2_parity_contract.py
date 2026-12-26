#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - security/scanner-proto/ab_slot_policy.py
  - security/scanner-proto/amsi_stub.py
  - security/scanner-proto/app_permissions.py
  - security/scanner-proto/app_receipts.py
  - security/scanner-proto/archive_scan_hook.py
  - security/scanner-proto/behavioural_cli.py
  - security/scanner-proto/behavioural_rules.py
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SP = Path(__file__).resolve().parent.parent
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import ab_slot_policy  # noqa: E402
import amsi_stub  # noqa: E402
import app_permissions  # noqa: E402
import app_receipts  # noqa: E402
import archive_scan_hook  # noqa: E402
import behavioural_cli  # noqa: E402
import behavioural_rules  # noqa: E402


def _pii_samples() -> list[tuple[str, str]]:
    win_drive = "C:"
    win_users = "Users"
    u = "alice99"
    return [
        (f"/home/{u}/work/file.txt", u),
        (f"/HOME/{u}/work/file.txt", u),
        (f"/Users/{u}/Desktop/file.txt", u),
        (f"/run/media/{u}/USB/file.txt", u),
        (f"/media/{u}/USB/file.txt", u),
        (f"/mnt/{u}/drive/file.txt", u),
        (f"{win_drive}\\{win_users}\\{u}\\AppData\\a.txt", u),
        (f"{win_drive}\\\\{win_users}\\\\{u}\\\\AppData\\\\a.txt", u),
        (f"{win_drive}/{win_users}/{u}/AppData/a.txt", u),
        (f"c:/users/{u}/AppData/a.txt", u),
    ]


class StrictV2SevenModulesParityContractTest(unittest.TestCase):
    def test_unified_case_insensitive_pii_scrubbing_all_seven(self) -> None:
        modules = [
            ("ab_slot_policy", ab_slot_policy._scrub_user_path),
            ("amsi_stub", amsi_stub._scrub_user_path),
            ("app_permissions", app_permissions._scrub_user_path),
            ("app_receipts", app_receipts._scrub_user_path),
            ("archive_scan_hook", archive_scan_hook._scrub_user_path),
            ("behavioural_cli", behavioural_cli._scrub_user_path),
            ("behavioural_rules", behavioural_rules._scrub_user_path),
        ]
        for name, fn in modules:
            for sample, token in _pii_samples():
                out = fn(f"err: {sample}")
                self.assertNotIn(token, out, f"{name} leaked {token!r} in {out!r}")
                self.assertIn("/<user-dir>", out, f"{name} did not scrub {sample!r}")

        # amsi_stub._sanitize_label scrubs forward-slash Windows paths too
        lbl = amsi_stub._sanitize_label("C:/" + "Users/alice99/script.ps1")
        self.assertNotIn("alice99", lbl)
        self.assertIn("/<user-dir>", lbl)

    def test_repeated_slash_vfs_and_backslash_traversal_refused(self) -> None:
        bad_paths = [
            "///proc/self/environ",
            "//dev/null",
            "///sys/kernel/notes",
            "/home/alice99/a\\..\\b",
        ]
        for bad in bad_paths:
            with self.assertRaises(ab_slot_policy.ABSlotPolicyError) as ctx1:
                ab_slot_policy._check_safe_path(bad, "state path")
            self.assertNotIn("alice99", str(ctx1.exception))

            with self.assertRaises(ValueError) as ctx2:
                app_permissions._check_safe_path(bad, "store_path")
            self.assertNotIn("alice99", str(ctx2.exception))

            with self.assertRaises(ValueError) as ctx3:
                app_receipts._reject_system_path(Path(bad))
            self.assertNotIn("alice99", str(ctx3.exception))

            with self.assertRaises(ValueError) as ctx4:
                archive_scan_hook._reject_system_path(Path(bad))
            self.assertNotIn("alice99", str(ctx4.exception))

            with self.assertRaises(ValueError) as ctx5:
                behavioural_cli._assert_safe_path(bad, label="events_path")
            self.assertNotIn("alice99", str(ctx5.exception))

    def test_readonly_555_symlink_st_rdonly_and_non_int_f_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-7m-ro-") as td:
            ro_dir = Path(td) / "ro"
            ro_dir.mkdir(mode=0o755)
            nested = ro_dir / "sub" / "file.json"
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                    ab_slot_policy._assert_writable_dir(str(nested.parent), "state directory")
                with self.assertRaises(PermissionError):
                    app_permissions._assert_writable_dir(nested.parent, "store_dir")
                with self.assertRaises(PermissionError):
                    app_receipts._assert_writable_dir(nested.parent, "receipts_dir")
                self.assertTrue(archive_scan_hook._is_readonly_dir(nested.parent))
                self.assertTrue(behavioural_cli._is_readonly_dir(str(nested.parent)))
                self.assertFalse((ro_dir / "sub").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                ab_slot_policy._assert_writable_dir(str(link_dir), "state directory")
            with self.assertRaises(ValueError):
                app_permissions._assert_writable_dir(link_dir, "store_dir")
            with self.assertRaises(ValueError):
                app_receipts._assert_writable_dir(link_dir, "receipts_dir")
            self.assertTrue(archive_scan_hook._is_readonly_dir(link_dir))
            self.assertTrue(behavioural_cli._is_readonly_dir(str(link_dir)))

            rw_dir = Path(td) / "rw"
            rw_dir.mkdir()
            ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                    ab_slot_policy._assert_writable_dir(str(rw_dir), "state directory")
                with self.assertRaises(PermissionError):
                    app_permissions._assert_writable_dir(rw_dir, "store_dir")
                with self.assertRaises(PermissionError):
                    app_receipts._assert_writable_dir(rw_dir, "receipts_dir")
                self.assertTrue(archive_scan_hook._is_readonly_dir(rw_dir))
                self.assertTrue(behavioural_cli._is_readonly_dir(str(rw_dir)))

            bad_vfs = types.SimpleNamespace(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=bad_vfs):
                ab_slot_policy._assert_writable_dir(str(rw_dir), "state directory")
                app_permissions._assert_writable_dir(rw_dir, "store_dir")
                app_receipts._assert_writable_dir(rw_dir, "receipts_dir")
                self.assertFalse(archive_scan_hook._is_readonly_dir(rw_dir))
                self.assertFalse(behavioural_cli._is_readonly_dir(str(rw_dir)))

    def test_unreadable_0000_fat32_chmod_and_clean_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-7m-000-") as td:
            f0 = Path(td) / "unreadable.json"
            f0.write_text("{}\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                    ab_slot_policy.load_state_file(str(f0))
                with self.assertRaises(PermissionError):
                    app_permissions._read_regular_no_follow(f0, 1024)
                with self.assertRaises(PermissionError):
                    app_receipts._read_lines_no_follow(f0, 1024)
                with self.assertRaises(PermissionError):
                    archive_scan_hook._open_regular_archive(f0)
            finally:
                os.chmod(f0, 0o600)

            # FAT32-tolerant fchmod/chmod
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                amsi_stub._best_effort_fchmod(1, 0o600)
                archive_scan_hook._best_effort_fchmod(1, 0o400)
                behavioural_cli._best_effort_fchmod(1, 0o600)

            # Clean non-.git archive + HOME=/nonexistent CLI checks
            arch = Path(td) / "archive"
            arch_sp = arch / "security" / "scanner-proto"
            arch_sp.mkdir(parents=True)
            for fname in (
                "app_permissions.py",
                "app_receipts.py",
                "archive_scan_hook.py",
                "behavioural_cli.py",
                "behavioural_rules.py",
            ):
                shutil.copy2(SP / fname, arch_sp / fname)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            cp_perm = subprocess.run(
                [sys.executable, str(arch_sp / "app_permissions.py"), "--store", "///proc/self/environ", "list"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_perm.returncode, 0)

            zpath = Path(td) / "sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("hello.txt", "clean content")
            cp_arch = subprocess.run(
                [sys.executable, str(arch_sp / "archive_scan_hook.py"), "--archive", str(zpath), "--staging-root", "//dev/null"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_arch.returncode, 0)


if __name__ == "__main__":
    unittest.main()
