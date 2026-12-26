#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - security/scanner-proto/archive_scan.py
  - security/scanner-proto/crash_rollback.py
  - security/scanner-proto/disposable_sandbox.py
  - security/scanner-proto/engine_worker.py
  - security/scanner-proto/event_consumer.py
  - security/scanner-proto/guest_session.py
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
from pathlib import Path
from unittest import mock

SP = Path(__file__).resolve().parent.parent
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import archive_scan  # noqa: E402
import crash_rollback  # noqa: E402
import disposable_sandbox  # noqa: E402
import engine_worker  # noqa: E402
import event_consumer  # noqa: E402
import guest_session  # noqa: E402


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


class StrictV2SixModulesParityContractTest(unittest.TestCase):
    def test_unified_case_insensitive_pii_scrubbing_all_six(self) -> None:
        modules = [
            ("archive_scan", archive_scan._scrub_user_path),
            ("crash_rollback", crash_rollback._scrub_user_path),
            ("disposable_sandbox", disposable_sandbox._scrub_user_path),
            ("engine_worker", engine_worker._scrub_user_path),
            ("event_consumer", event_consumer._scrub_user_path),
            ("guest_session", guest_session._scrub_user_path),
        ]
        for name, fn in modules:
            for sample, token in _pii_samples():
                out = fn(f"err: {sample}")
                self.assertNotIn(token, out, f"{name} leaked {token!r} in {out!r}")

    def test_repeated_slash_vfs_and_backslash_traversal_refused(self) -> None:
        bad_paths = [
            "///proc/self/environ",
            "//dev/null",
            "///sys/kernel/notes",
            "/home/alice99/a\\..\\b",
        ]
        for bad in bad_paths:
            with self.assertRaises(ValueError) as ctx1:
                archive_scan._check_safe_archive_path(bad)
            self.assertNotIn("alice99", str(ctx1.exception))

            with self.assertRaises(ValueError) as ctx2:
                crash_rollback._check_safe_path(bad, "state path")
            self.assertNotIn("alice99", str(ctx2.exception))

            with self.assertRaises(ValueError) as ctx3:
                disposable_sandbox._assert_safe_path(Path(bad), label="target")
            self.assertNotIn("alice99", str(ctx3.exception))

            with self.assertRaises(ValueError) as ctx4:
                engine_worker._validate_worker_path(bad, "rules")
            self.assertNotIn("alice99", str(ctx4.exception))

            with self.assertRaises(ValueError) as ctx5:
                guest_session._assert_safe_path(Path(bad), label="sessions_root")
            self.assertNotIn("alice99", str(ctx5.exception))

    def test_readonly_555_symlink_st_rdonly_and_non_int_f_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-6m-ro-") as td:
            ro_dir = Path(td) / "ro"
            ro_dir.mkdir(mode=0o755)
            nested = ro_dir / "sub" / "out.json"
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(OSError):
                    crash_rollback._assert_writable_dir(str(nested.parent), "state directory")
                with self.assertRaises(PermissionError):
                    disposable_sandbox._assert_writable_dir(nested.parent, label="stage")
                with self.assertRaises(PermissionError):
                    event_consumer._assert_writable_parent(str(nested))
                with self.assertRaises(PermissionError):
                    guest_session._assert_writable_dir(nested.parent, label="sessions_root")
                self.assertFalse((ro_dir / "sub").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(OSError):
                crash_rollback._assert_writable_dir(str(link_dir), "state directory")
            with self.assertRaises(ValueError):
                disposable_sandbox._assert_writable_dir(link_dir, label="stage")
            with self.assertRaises(PermissionError):
                event_consumer._assert_writable_parent(str(link_dir / "alerts.jsonl"))
            with self.assertRaises(PermissionError):
                guest_session._assert_writable_dir(link_dir, label="sessions_root")

            rw_dir = Path(td) / "rw"
            rw_dir.mkdir()
            ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(OSError):
                    crash_rollback._assert_writable_dir(str(rw_dir), "state directory")
                with self.assertRaises(PermissionError):
                    disposable_sandbox._assert_writable_dir(rw_dir, label="stage")
                with self.assertRaises(PermissionError):
                    event_consumer._assert_writable_parent(str(rw_dir / "alerts.jsonl"))
                with self.assertRaises(PermissionError):
                    guest_session._assert_writable_dir(rw_dir, label="sessions_root")

            bad_vfs = types.SimpleNamespace(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=bad_vfs):
                crash_rollback._assert_writable_dir(str(rw_dir), "state directory")
                disposable_sandbox._assert_writable_dir(rw_dir, label="stage")
                event_consumer._assert_writable_parent(str(rw_dir / "alerts.jsonl"))
                guest_session._assert_writable_dir(rw_dir, label="sessions_root")

    def test_unreadable_0000_fat32_chmod_and_clean_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-6m-000-") as td:
            f0 = Path(td) / "unreadable.bin"
            f0.write_bytes(b"hello")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    archive_scan.scan_archive_file(str(f0), lambda *_a, **_k: None)
                # engine_worker.read_fd rejects mode-000 fd fail-closed
                with mock.patch("os.fstat", return_value=types.SimpleNamespace(st_mode=0o100000, st_size=5)):
                    data, err = engine_worker.read_fd(0, 1024)
                    self.assertIsNone(data)
                    self.assertIn("not readable", err)
            finally:
                os.chmod(f0, 0o600)

            with mock.patch("os.chmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                disposable_sandbox._best_effort_chmod(f0, 0o600)
                guest_session._best_effort_chmod(f0, 0o600)
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                disposable_sandbox._best_effort_fchmod(1, 0o600)
                guest_session._best_effort_fchmod(1, 0o600)

            # Clean non-.git archive + HOME=/nonexistent CLI check
            arch = Path(td) / "archive"
            arch_sp = arch / "security" / "scanner-proto"
            arch_sp.mkdir(parents=True)
            for fname in ("disposable_sandbox.py", "guest_session.py"):
                shutil.copy2(SP / fname, arch_sp / fname)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            cp_gs = subprocess.run(
                [sys.executable, str(arch_sp / "guest_session.py"), "create", "--sessions-root", "///proc/self/environ"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_gs.returncode, 0)

            cp_ds = subprocess.run(
                [sys.executable, str(arch_sp / "disposable_sandbox.py"), "plan", "--target", "//dev/null"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_ds.returncode, 0)


if __name__ == "__main__":
    unittest.main()
