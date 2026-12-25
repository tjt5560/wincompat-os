#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for:
- security/scanner-proto/disposable_sandbox.py
- security/scanner-proto/guest_desktop_status/guest_desktop_status.py
- security/scanner-proto/guest_phase4_exits/guest_phase4_exits.py
- security/scanner-proto/guest_phase4_exits/guest_phase4_exit3.py
- security/scanner-proto/guest_update_check/guest_update_privacy.py
- security/rust-verifier/src/{b64,error,manifest}.rs (with json.rs byte-parity)
"""

from __future__ import annotations

import errno
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
RUST_DIR = REPO / "security" / "rust-verifier"


def _load(name: str, rel: str):
    path = PROTO / rel
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


DS = _load("wcos_bm_disposable_sandbox", "disposable_sandbox.py")
GDS = _load("wcos_bm_guest_desktop_status", "guest_desktop_status/guest_desktop_status.py")
GP4 = _load("wcos_bm_guest_phase4_exits", "guest_phase4_exits/guest_phase4_exits.py")
GP4E3 = _load("wcos_bm_guest_phase4_exit3", "guest_phase4_exits/guest_phase4_exit3.py")
GUP = _load("wcos_bm_guest_update_privacy", "guest_update_check/guest_update_privacy.py")


class DisposableSandboxBaremetalParityTests(unittest.TestCase):
    def test_stage_refuses_nested_0555_and_st_rdonly_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "sample.exe"
            target.write_bytes(b"MZ" + b"\x00" * 64)
            ro_dir = root / "ro_live_usb"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                nested = ro_dir / "a" / "b" / "stage"
                with self.assertRaises(PermissionError):
                    DS.stage_disposable_sandbox(target, stage_root=nested)
                self.assertFalse((ro_dir / "a").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            rw_dir = root / "rw_stage"
            rw_dir.mkdir(mode=0o755)
            fake_stv = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=fake_stv):
                with self.assertRaises(PermissionError):
                    DS.stage_disposable_sandbox(target, stage_root=rw_dir / "nested")
            self.assertFalse((rw_dir / "nested").exists())

    def test_unreadable_000_target_and_sysctl_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "locked.exe"
            target.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(target, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    DS.validate_target_file(target)
                self.assertIsNone(DS._read_sysctl_int(target))
            finally:
                os.chmod(target, 0o600)

    def test_fat32_chmod_and_pii_scrubbing(self) -> None:
        with mock.patch.object(os, "chmod", side_effect=OSError(errno.EPERM, "FAT32")):
            DS._best_effort_chmod("/tmp/x", 0o600)
        with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
            DS._best_effort_fchmod(999, 0o600)
        win = "C:" + "\\Users\\" + "alice_demo" + "\\bin\\x.exe"
        win_esc = "C:" + "\\\\Users\\\\" + "bob_demo" + "\\\\x.exe"
        posix = "/home/" + "carol_demo" + "/x /Users/" + "dave_demo" + "/y /run/media/" + "erin_demo" + "/usb /mnt/" + "frank_demo" + "/d"
        scrubbed = DS._scrub_user_path(f"{win} {win_esc} {posix}")
        for tok in ("alice_demo", "bob_demo", "carol_demo", "dave_demo", "erin_demo", "frank_demo"):
            self.assertNotIn(tok, scrubbed)


class GuestToolsBaremetalParityTests(unittest.TestCase):
    def test_all_four_guest_modules_enforce_path_fifo_0555_and_pii_scrubbing(self) -> None:
        for mod in (GDS, GP4, GP4E3, GUP):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                fifo = root / "pipe"
                os.mkfifo(fifo)
                with self.assertRaises(ValueError):
                    mod._check_safe_path(fifo, "fifo")
                with self.assertRaises(ValueError):
                    mod._check_safe_path("foo\\..\\bar", "traversal")
                with self.assertRaises(ValueError):
                    mod._check_safe_path("   ", "blank")
                with self.assertRaises(ValueError):
                    mod._check_safe_path("/tmp/bad\x07path", "ctrl")

                ro_dir = root / "ro"
                ro_dir.mkdir(mode=0o755)
                os.chmod(ro_dir, 0o555)
                try:
                    with self.assertRaises(PermissionError):
                        mod._assert_writable_dir(ro_dir / "sub" / "leaf", "out")
                    self.assertFalse((ro_dir / "sub").exists())
                finally:
                    os.chmod(ro_dir, 0o755)

                win = "C:" + "\\Users\\" + "guest_user" + "\\file.txt"
                out = mod._scrub_user_path(f"/home/guest_user/a {win}")
                self.assertNotIn("guest_user", out)

    def test_guest_exit3_and_update_privacy_refuse_000_files_and_ro_dest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f000 = root / "secret.py"
            f000.write_text("x = 1\n", encoding="utf-8")
            os.chmod(f000, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    GP4E3.load_archive_fixtures(f000)
                with self.assertRaises(PermissionError):
                    GUP._read_regular_bytes(f000, "fixture")
            finally:
                os.chmod(f000, 0o600)

            ro_dir = root / "ro_dest"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    GP4E3.build_eicar_samples(ro_dir / "nested", SimpleNamespace(eicar=lambda: b"x"))
                self.assertFalse((ro_dir / "nested").exists())
            finally:
                os.chmod(ro_dir, 0o755)

    def test_guest_desktop_and_phase4_os_open_use_nofollow_nonblock_cloexec(self) -> None:
        for rel in (
            "guest_desktop_status/guest_desktop_status.py",
            "guest_phase4_exits/guest_phase4_exits.py",
        ):
            src = (PROTO / rel).read_text(encoding="utf-8")
            self.assertNotIn("os.open(p, os.O_RDONLY)", src)
            self.assertIn("O_NOFOLLOW", src)
            self.assertIn("O_NONBLOCK", src)
            self.assertIn("O_CLOEXEC", src)


class RustVerifierCoreBaremetalParityTests(unittest.TestCase):
    def test_spdx_clean_ascii_no_unsafe_and_json_byte_parity(self) -> None:
        self.assertEqual(
            (RUST_DIR / "src" / "json.rs").read_bytes(),
            (REPO / "shell" / "native" / "src" / "json.rs").read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        for name in ("b64.rs", "error.rs", "manifest.rs"):
            raw = (RUST_DIR / "src" / name).read_bytes()
            for bad in (b"\x00", b"\x07", b"\x1b", b"\x7f"):
                self.assertNotIn(bad, raw, f"raw control byte {bad!r} found in {name}")
            txt = raw.decode("utf-8")
            self.assertTrue(txt.startswith("// SPDX-License-Identifier: MPL-2.0\n"), name)
            self.assertIsNone(re.search(r"\bunsafe\b", txt), f"forbidden unsafe token in {name}")
        err_txt = (RUST_DIR / "src" / "error.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn scrub_user_paths(", err_txt)
        self.assertIn("scrubs_posix_and_windows_user_paths", err_txt)

    def test_cargo_fmt_and_core_unit_tests_pass_offline(self) -> None:
        if shutil.which("cargo") is None:
            self.skipTest("cargo not installed")
        for cmd in (
            ["cargo", "fmt", "--", "--check"],
            ["cargo", "test", "--offline", "--locked", "--lib", "-j2", "--", "b64::tests"],
            ["cargo", "test", "--offline", "--locked", "--lib", "-j2", "--", "error::tests"],
            ["cargo", "test", "--offline", "--locked", "--lib", "-j2", "--", "manifest::tests"],
        ):
            res = subprocess.run(cmd, cwd=str(RUST_DIR), capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{cmd} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
