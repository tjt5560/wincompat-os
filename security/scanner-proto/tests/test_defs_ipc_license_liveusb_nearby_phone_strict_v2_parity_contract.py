#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - security/scanner-proto/definitions.py
  - security/scanner-proto/ipc.py
  - security/scanner-proto/license_inventory.py
  - security/scanner-proto/live_usb_trust.py
  - security/scanner-proto/nearby_drop.py
  - security/scanner-proto/phone_link.py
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

import definitions  # noqa: E402
import ipc  # noqa: E402
import license_inventory  # noqa: E402
import live_usb_trust  # noqa: E402
import nearby_drop  # noqa: E402
import phone_link  # noqa: E402


def _pii_samples() -> list[tuple[str, str]]:
    win_drive = "C:"
    win_users = "Users"
    u = "bob42"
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


class StrictV2DefsIpcLicenseLiveUsbNearbyPhoneContractTest(unittest.TestCase):
    def test_unified_case_insensitive_pii_scrubbing_all_six(self) -> None:
        modules = [
            ("definitions", definitions._scrub_user_path),
            ("ipc", ipc._scrub_user_path),
            ("license_inventory", license_inventory._scrub_user_path),
            ("live_usb_trust", live_usb_trust._scrub_user_path),
            ("nearby_drop", nearby_drop._scrub_user_path),
            ("phone_link", phone_link._scrub_user_path),
        ]
        for name, fn in modules:
            for sample, token in _pii_samples():
                out = fn(f"err: {sample}")
                self.assertNotIn(token, out, f"{name} leaked {token!r} in {out!r}")

        # Also check live_usb_trust.redact_usb_log_text handles case-insensitive POSIX & Windows paths.
        for sample, token in _pii_samples():
            redacted, _counts = live_usb_trust.redact_usb_log_text(f"log: {sample}\n")
            self.assertNotIn(token, redacted, f"redact_usb_log_text leaked {token!r} in {redacted!r}")

    def test_repeated_slash_vfs_and_backslash_traversal_refused(self) -> None:
        bad_paths = [
            "///proc/self/environ",
            "//dev/null",
            "///sys/kernel/notes",
            "/home/bob42/a\\..\\b",
        ]
        for bad in bad_paths:
            with self.assertRaises(definitions.DefinitionsError) as ctx1:
                definitions._check_safe_path(bad, "bundle")
            self.assertNotIn("bob42", str(ctx1.exception))

            with self.assertRaises(ValueError) as ctx2:
                license_inventory._check_safe_path(Path(bad), "out_path")
            self.assertNotIn("bob42", str(ctx2.exception))

            with self.assertRaises(live_usb_trust.LiveUsbTrustError) as ctx3:
                live_usb_trust._reject_forbidden_system_path(bad)
            self.assertNotIn("bob42", str(ctx3.exception))

            with self.assertRaises(ValueError) as ctx4:
                nearby_drop._assert_safe_path(Path(bad), label="dest")
            self.assertNotIn("bob42", str(ctx4.exception))

            with self.assertRaises(ValueError) as ctx5:
                phone_link._assert_safe_path(Path(bad), label="state")
            self.assertNotIn("bob42", str(ctx5.exception))

    def test_readonly_555_symlink_st_rdonly_and_non_int_f_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-dilnp-ro-") as td:
            ro_dir = Path(td) / "ro"
            ro_dir.mkdir(mode=0o755)
            nested = ro_dir / "sub" / "out.json"
            os.chmod(ro_dir, 0o555)
            try:
                self.assertTrue(definitions._is_readonly_dir(str(nested.parent)))
                with self.assertRaises(PermissionError):
                    license_inventory._assert_writable_dir(nested.parent)
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust._assert_writable_dir(str(nested.parent))
                with self.assertRaises(PermissionError):
                    nearby_drop._assert_writable_dir(nested.parent)
                with self.assertRaises(PermissionError):
                    phone_link._assert_writable_dir(nested.parent)
                self.assertFalse((ro_dir / "sub").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            self.assertTrue(definitions._is_readonly_dir(str(link_dir)))
            with self.assertRaises(PermissionError):
                license_inventory._assert_writable_dir(link_dir)
            with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                live_usb_trust._assert_writable_dir(str(link_dir))
            with self.assertRaises(PermissionError):
                nearby_drop._assert_writable_dir(link_dir)
            with self.assertRaises(PermissionError):
                phone_link._assert_writable_dir(link_dir)

            rw_dir = Path(td) / "rw"
            rw_dir.mkdir()
            ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_vfs):
                self.assertTrue(definitions._is_readonly_dir(str(rw_dir)))
                with self.assertRaises(PermissionError):
                    license_inventory._assert_writable_dir(rw_dir)
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust._assert_writable_dir(str(rw_dir))
                with self.assertRaises(PermissionError):
                    nearby_drop._assert_writable_dir(rw_dir)
                with self.assertRaises(PermissionError):
                    phone_link._assert_writable_dir(rw_dir)

            bad_vfs = types.SimpleNamespace(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=bad_vfs):
                self.assertFalse(definitions._is_readonly_dir(str(rw_dir)))
                license_inventory._assert_writable_dir(rw_dir)
                live_usb_trust._assert_writable_dir(str(rw_dir))
                nearby_drop._assert_writable_dir(rw_dir)
                phone_link._assert_writable_dir(rw_dir)

    def test_unreadable_0000_fat32_chmod_and_clean_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-dilnp-000-") as td:
            f0 = Path(td) / "unreadable.json"
            f0.write_text("{}", encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    license_inventory._read_regular_bytes(f0, "test_file")
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust._read_regular_text_nofollow(str(f0), "log")
            finally:
                os.chmod(f0, 0o600)

            with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "Function not implemented")):
                definitions._best_effort_fchmod(1, 0o600)
                license_inventory._best_effort_fchmod(1, 0o600)
                nearby_drop._best_effort_chmod(1, 0o600)
                phone_link._best_effort_fchmod(1, 0o600)
            with mock.patch("os.chmod", side_effect=OSError(errno.ENOSYS, "Function not implemented")):
                live_usb_trust._best_effort_chmod(str(f0), 0o600)
                nearby_drop._best_effort_chmod(f0, 0o600)

            # Clean non-.git archive + HOME=/nonexistent CLI check
            arch = Path(td) / "archive"
            arch_sp = arch / "security" / "scanner-proto"
            arch_sp.mkdir(parents=True)
            for fname in ("nearby_drop.py", "phone_link.py"):
                shutil.copy2(SP / fname, arch_sp / fname)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            cp_nd = subprocess.run(
                [sys.executable, str(arch_sp / "nearby_drop.py"), "status", "--state", "///proc/self/environ"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_nd.returncode, 0)

            cp_pl = subprocess.run(
                [sys.executable, str(arch_sp / "phone_link.py"), "status", "--state", "//dev/null"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_pl.returncode, 0)


if __name__ == "__main__":
    unittest.main()
