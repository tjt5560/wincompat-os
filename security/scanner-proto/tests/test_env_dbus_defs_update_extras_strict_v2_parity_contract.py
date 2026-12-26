#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - security/scanner-proto/security_env_preflight.py
  - security/scanner-proto/security_system_check.py
  - security/scanner-proto/wcos_dbus.py
  - security/scanner-proto/wcos_defs.py
  - security/scanner-proto/wcos_update_check.py
  - security/scanner-proto/wcos_update_install.py
  - security/scanner-proto/install-extras.sh
"""

from __future__ import annotations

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

import security_env_preflight as env_pre  # noqa: E402
import security_system_check as sys_chk  # noqa: E402
import wcos_dbus  # noqa: E402
import wcos_defs  # noqa: E402
import wcos_update_check as upd_chk  # noqa: E402
import wcos_update_install as upd_ins  # noqa: E402


def _pii_samples() -> list[tuple[str, str]]:
    """Build synthetic POSIX and Windows user-profile paths at runtime."""
    win_drive = "C:"
    win_users = "Users"
    u = "alice99"
    return [
        (f"/home/{u}/work/file.txt", u),
        (f"/Users/{u}/Desktop/file.txt", u),
        (f"/run/media/{u}/USB/file.txt", u),
        (f"/media/{u}/USB/file.txt", u),
        (f"/mnt/{u}/drive/file.txt", u),
        (f"{win_drive}\\{win_users}\\{u}\\AppData\\a.txt", u),
        (f"{win_drive}\\\\{win_users}\\\\{u}\\\\AppData\\\\a.txt", u),
        (f"{win_drive}/{win_users}/{u}/AppData/a.txt", u),
    ]


class StrictV2ParityContractTest(unittest.TestCase):
    def test_unified_pii_scrubbing_python_and_shell(self) -> None:
        scrubbers = [
            ("security_env_preflight", env_pre._scrub_user_path),
            ("security_system_check", sys_chk._scrub_user_path),
            ("wcos_dbus", wcos_dbus._scrub_user_path),
            ("wcos_defs", wcos_defs._scrub_user_path),
            ("wcos_update_check", upd_chk._scrub_user_path),
        ]
        for name, fn in scrubbers:
            for sample, token in _pii_samples():
                out = fn(f"err: {sample}")
                self.assertNotIn(token, out, f"{name} leaked {token!r} in {out!r}")
                self.assertIn("/<user-dir>", out, f"{name} did not scrub {sample!r}")

        # install-extras.sh _scrub_path under stripped PATH="" + /root boundary preservation
        script = SP / "install-extras.sh"
        body = script.read_text(encoding="utf-8")
        # Source only helper definitions before SP="$(cd ...)"
        helper_src = body.split('SP="$(cd "$(dirname "$0")" && pwd)"', 1)[0]
        for sample, token in _pii_samples():
            cp = subprocess.run(
                ["/bin/bash", "-c", helper_src + '\n_scrub_path "$1"\n', "_", sample],
                env={"PATH": "", "HOME": "/nonexistent"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertNotIn(token, cp.stdout, f"install-extras.sh leaked {token!r} in {cp.stdout!r}")
            self.assertIn("/<user-dir>", cp.stdout)

        # Boundary check: /rootfs-wine must NOT be clobbered while /root/secret is scrubbed
        cp_root = subprocess.run(
            ["/bin/bash", "-c", helper_src + '\n_scrub_path "$1"\n', "_", "/rootfs-wine/bin and /root/secret"],
            env={"PATH": "", "HOME": "/nonexistent"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp_root.returncode, 0, cp_root.stderr)
        self.assertIn("/rootfs-wine/bin", cp_root.stdout)
        self.assertNotIn("/root/", cp_root.stdout)

    def test_repeated_slash_vfs_and_backslash_traversal_refused(self) -> None:
        bad_paths = [
            "///proc/self/environ",
            "//dev/null",
            "///sys/kernel/notes",
            "/tmp/a\\..\\b",
        ]
        for bad in bad_paths:
            with self.assertRaises(env_pre.EnvPreflightError):
                env_pre._check_safe_path(bad, "test")
            with self.assertRaises(sys_chk.SecuritySystemCheckError):
                sys_chk._validate_safe_path(bad, label="test")
            with self.assertRaises(ValueError):
                wcos_dbus._check_safe_path(bad, "test")
            with self.assertRaises(wcos_defs.d.DefinitionsError):
                wcos_defs._check_safe_path(bad, "test")
            with self.assertRaises(OSError):
                upd_chk._check_safe_path(bad, "test")

            cp = subprocess.run(
                ["/bin/bash", str(SP / "install-extras.sh"), bad],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 2, f"install-extras.sh accepted {bad!r}: {cp.stdout} {cp.stderr}")

    def test_readonly_555_st_rdonly_and_non_int_f_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-ro-") as td:
            ro_dir = Path(td) / "ro"
            ro_dir.mkdir(mode=0o755)
            nested = ro_dir / "sub" / "out.json"
            os.chmod(ro_dir, 0o555)
            try:
                # 0o555 pre-mkdir / zero-residue refusal
                with self.assertRaises(env_pre.EnvPreflightError):
                    env_pre._assert_writable_dir(nested.parent, "output_dir")
                self.assertTrue(wcos_dbus._is_readonly_dir(str(nested.parent)))
                with self.assertRaises(OSError):
                    upd_chk._write_json(str(nested), {"ok": True})
                self.assertFalse((ro_dir / "sub").exists())

                # install-extras.sh refuses 0o555 target with zero residue
                cp = subprocess.run(
                    ["/bin/bash", str(SP / "install-extras.sh"), str(ro_dir / "rootfs")],
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2)
                self.assertFalse((ro_dir / "rootfs").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            # Symlinked directory refusal
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(env_pre.EnvPreflightError):
                env_pre._assert_writable_dir(link_dir, "output_dir")
            self.assertTrue(wcos_dbus._is_readonly_dir(str(link_dir)))
            with self.assertRaises(OSError):
                upd_chk._assert_writable_dir(str(link_dir), "directory")

            # ST_RDONLY + non-int f_flag resilience
            rw_dir = Path(td) / "rw"
            rw_dir.mkdir()
            ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(env_pre.EnvPreflightError):
                    env_pre._assert_writable_dir(rw_dir, "output_dir")
                self.assertTrue(wcos_dbus._is_readonly_dir(str(rw_dir)))
                with self.assertRaises(OSError):
                    upd_chk._assert_writable_dir(str(rw_dir), "directory")

            bad_vfs = types.SimpleNamespace(f_flag="not-an-int")
            with mock.patch("os.statvfs", return_value=bad_vfs):
                env_pre._assert_writable_dir(rw_dir, "output_dir")
                self.assertFalse(wcos_dbus._is_readonly_dir(str(rw_dir)))
                upd_chk._assert_writable_dir(str(rw_dir), "directory")

    def test_unreadable_0000_files_and_clean_non_git_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-000-") as td:
            f0 = Path(td) / "secret.json"
            f0.write_text('{"mode": "automatic", "mirror": null}\n', encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                self.assertFalse(env_pre._elf_is_static(str(f0)))
                with self.assertRaises(sys_chk.SecuritySystemCheckError):
                    sys_chk._read_regular_bytes_nofollow(f0, label="test")
                with self.assertRaises((OSError, ValueError)):
                    wcos_dbus.read_config(str(f0))
            finally:
                os.chmod(f0, 0o600)

            sdir = Path(td) / "setting"
            sdir.mkdir()
            sf = sdir / "setting.json"
            sf.write_text('{"mode": "automatic", "mirror": null}\n', encoding="utf-8")
            os.chmod(sf, 0o000)
            try:
                with self.assertRaises(upd_chk.CheckError):
                    upd_chk.read_setting(str(sdir))
            finally:
                os.chmod(sf, 0o600)

            # Clean non-.git archive + HOME=/nonexistent CLI checks
            arch = Path(td) / "archive"
            arch_sp = arch / "security" / "scanner-proto"
            arch_sp.mkdir(parents=True)
            for fname in (
                "definitions.py",
                "wcos_defs.py",
                "wcos_update_check.py",
                "wcos_update_install.py",
                "install-extras.sh",
                "wcos_open_gate.py",
            ):
                shutil.copy2(SP / fname, arch_sp / fname)
            shutil.copytree(SP / "systemd", arch_sp / "systemd")
            shutil.copytree(SP / "dbus", arch_sp / "dbus")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            # wcos_defs.py rejects ///proc and scrubs PII
            cp_defs = subprocess.run(
                [sys.executable, str(arch_sp / "wcos_defs.py"), "verify", "--source", "/home/alice99/x/../y", "--keys", str(arch_sp)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_defs.returncode, 2)
            self.assertNotIn("alice99", cp_defs.stderr)

            # wcos_update_install.py returns nothing_to_install cleanly on empty dir
            dl_dir = Path(td) / "dl"
            dl_dir.mkdir()
            cp_ins = subprocess.run(
                [sys.executable, str(arch_sp / "wcos_update_install.py"), "--download-dir", str(dl_dir), "--store", str(Path(td) / "store"), "--keys", str(Path(td) / "keys")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_ins.returncode, 0, cp_ins.stderr)
            self.assertIn("nothing_to_install", cp_ins.stdout)

            # install-extras.sh succeeds cleanly from non-.git archive + HOME=/nonexistent
            rootfs = Path(td) / "rootfs"
            cp_ext = subprocess.run(
                ["/bin/bash", str(arch_sp / "install-extras.sh"), str(rootfs), "--with-open-gate"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_ext.returncode, 0, cp_ext.stderr)
            self.assertTrue((rootfs / "usr/lib/wcos/security/wcos_update_install.py").is_file())
            self.assertTrue((rootfs / "etc/wcos/security/open-gate.json").is_file())


if __name__ == "__main__":
    unittest.main()
