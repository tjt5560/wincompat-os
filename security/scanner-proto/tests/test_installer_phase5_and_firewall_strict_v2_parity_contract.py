#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - security/scanner-proto/installer_image_verify.py
  - security/scanner-proto/installer_security_gate.py
  - security/scanner-proto/phase5_security_verify.py
  - security/firewall/fw_policy.py
  - security/firewall/wcos_fw.py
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
FW = SP.parent / "firewall"
for d in (str(SP), str(FW)):
    if d not in sys.path:
        sys.path.insert(0, d)

import fw_policy  # noqa: E402
import installer_image_verify  # noqa: E402
import installer_security_gate  # noqa: E402
import phase5_security_verify  # noqa: E402
import wcos_fw  # noqa: E402


def _pii_samples() -> list[tuple[str, str]]:
    win_drive = "C:"
    win_users = "Users"
    u = "carol77"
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


class StrictV2InstallerPhase5FirewallContractTest(unittest.TestCase):
    def test_unified_case_insensitive_pii_scrubbing_all_five(self) -> None:
        modules = [
            ("installer_image_verify", installer_image_verify._scrub_user_path),
            ("installer_security_gate", installer_security_gate._scrub_user_path),
            ("phase5_security_verify", phase5_security_verify._scrub_user_path),
            ("fw_policy", fw_policy._scrub_user_path),
            ("wcos_fw", wcos_fw._scrub_user_path),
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
            "/home/carol77/a\\..\\b",
        ]
        for bad in bad_paths:
            with self.assertRaises(installer_image_verify.InstallerTrustError) as ctx1:
                installer_image_verify._check_safe_path(bad, "bundle")
            self.assertNotIn("carol77", str(ctx1.exception))

            with self.assertRaises(installer_security_gate.InstallerSecurityGateError) as ctx2:
                installer_security_gate._assert_safe_path(bad, label="policy")
            self.assertNotIn("carol77", str(ctx2.exception))

            with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError) as ctx3:
                phase5_security_verify._reject_unsafe_path(bad, "iso_path")
            self.assertNotIn("carol77", str(ctx3.exception))

            with self.assertRaises(fw_policy.PolicyError) as ctx4:
                fw_policy._check_safe_path(bad)
            self.assertNotIn("carol77", str(ctx4.exception))

    def test_readonly_555_symlink_st_rdonly_and_non_int_f_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-ip5fw-ro-") as td:
            ro_dir = Path(td) / "ro"
            ro_dir.mkdir(mode=0o755)
            nested = ro_dir / "sub" / "out.json"
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(installer_image_verify.InstallerTrustError):
                    installer_image_verify._assert_writable_dir(str(nested.parent))
                with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                    installer_security_gate._assert_writable_dir(str(nested.parent))
                with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError):
                    phase5_security_verify._assert_writable_dir(str(nested.parent))
                self.assertTrue(wcos_fw._is_readonly_dir(str(nested.parent)))
                self.assertFalse((ro_dir / "sub").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(installer_image_verify.InstallerTrustError):
                installer_image_verify._assert_writable_dir(str(link_dir))
            with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                installer_security_gate._assert_writable_dir(str(link_dir))
            with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError):
                phase5_security_verify._assert_writable_dir(str(link_dir))
            self.assertTrue(wcos_fw._is_readonly_dir(str(link_dir)))

            rw_dir = Path(td) / "rw"
            rw_dir.mkdir()
            ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(installer_image_verify.InstallerTrustError):
                    installer_image_verify._assert_writable_dir(str(rw_dir))
                with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                    installer_security_gate._assert_writable_dir(str(rw_dir))
                with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError):
                    phase5_security_verify._assert_writable_dir(str(rw_dir))
                self.assertTrue(wcos_fw._is_readonly_dir(str(rw_dir)))

            bad_vfs = types.SimpleNamespace(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=bad_vfs):
                installer_image_verify._assert_writable_dir(str(rw_dir))
                installer_security_gate._assert_writable_dir(str(rw_dir))
                phase5_security_verify._assert_writable_dir(str(rw_dir))
                self.assertFalse(wcos_fw._is_readonly_dir(str(rw_dir)))

    def test_unreadable_0000_fat32_chmod_and_clean_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-ip5fw-000-") as td:
            f0 = Path(td) / "policy.toml"
            f0.write_text("version = 1\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises(fw_policy.PolicyError):
                    fw_policy.load_policy(str(f0))
                with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError):
                    phase5_security_verify._open_regular_nofollow(str(f0), "iso_path")
            finally:
                os.chmod(f0, 0o600)

            with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "Function not implemented")):
                wcos_fw._best_effort_fchmod(1, 0o600)
                installer_image_verify._atomic_write_nofollow(td, "ok.txt", b"ok\n", 0o644)
                self.assertTrue((Path(td) / "ok.txt").is_file())

            # Clean non-.git archive + HOME=/nonexistent CLI check for wcos_fw
            arch = Path(td) / "archive"
            arch_fw = arch / "security" / "firewall"
            arch_fw.mkdir(parents=True)
            for fname in ("fw_policy.py", "wcos_fw.py"):
                shutil.copy2(FW / fname, arch_fw / fname)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            cp_fw = subprocess.run(
                [sys.executable, str(arch_fw / "wcos_fw.py"), "--policy", "///proc/self/environ", "validate"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cp_fw.returncode, 0)


if __name__ == "__main__":
    unittest.main()
