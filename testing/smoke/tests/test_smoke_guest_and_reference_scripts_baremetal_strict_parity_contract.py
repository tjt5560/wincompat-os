#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / clean-archive fail-closed parity contract for the 8
testing/smoke guest and desktop-reference scripts:

- testing/smoke/corpus/guest_corpus.py
- testing/smoke/data_partition_guest.py
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_desktop.py
- testing/smoke/desktop/guest_shell_live.py
- testing/smoke/desktop/guest_window.py
- testing/smoke/network/guest_network.py
- testing/smoke/desktop_reference.sh
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
PY_SCRIPTS = (
    "testing/smoke/corpus/guest_corpus.py",
    "testing/smoke/data_partition_guest.py",
    "testing/smoke/desktop/guest_data_partition.py",
    "testing/smoke/desktop/guest_desktop.py",
    "testing/smoke/desktop/guest_shell_live.py",
    "testing/smoke/desktop/guest_window.py",
    "testing/smoke/network/guest_network.py",
)
SH_SCRIPT = REPO / "testing/smoke/desktop_reference.sh"


def _load_module(rel: str, name: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    smoke_dir = str(REPO / "testing" / "smoke")
    if smoke_dir not in sys.path:
        sys.path.insert(0, smoke_dir)
    spec.loader.exec_module(mod)
    return mod


class SmokeGuestAndReferenceScriptsBaremetalParityContractTest(unittest.TestCase):
    def test_01_unified_pii_scrubbing_all_python_scripts(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "img.raw"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "img.raw"
        samples = (
            "/home/alice/img.raw",
            "/Users/alice/img.raw",
            "/run/media/alice/USB/img.raw",
            "/media/alice/USB/img.raw",
            "/mnt/alice/img.raw",
            win_single,
            win_double,
            "D:/Users/alice/img.raw",
        )
        for idx, rel in enumerate(PY_SCRIPTS):
            mod = _load_module(rel, f"_guest_parity_pii_{idx}")
            self.assertTrue(hasattr(mod, "_scrub_pii"), rel)
            for s in samples:
                out = mod._scrub_pii(f"failed ({s})")
                self.assertNotIn("alice", out, (rel, s, out))
                self.assertIn("/<user-dir>", out, (rel, s, out))

    def test_02_backslash_traversal_and_repeated_slash_vfs_refused(self) -> None:
        bad_dotdot = "sub" + chr(92) + ".." + chr(92) + "escape"
        vfs_cases = ("//proc/self/status", "///dev/null", "///sys/class/net")
        for idx, rel in enumerate(PY_SCRIPTS):
            mod = _load_module(rel, f"_guest_parity_path_{idx}")
            fn = (
                getattr(mod, "_assert_safe_path", None)
                or getattr(mod, "_validate_safe_path", None)
                or getattr(mod, "_assert_safe_npp_path", None)
                or getattr(mod, "_assert_safe_cli_path", None)
            )
            self.assertIsNotNone(fn, rel)
            with self.assertRaises(ValueError, msg=(rel, bad_dotdot)):
                fn(bad_dotdot, "arg") if rel == "testing/smoke/data_partition_guest.py" else fn(bad_dotdot)
            for vp in vfs_cases:
                with self.assertRaises(ValueError, msg=(rel, vp)):
                    fn(vp, "arg") if rel == "testing/smoke/data_partition_guest.py" else fn(vp)

    def test_03_readonly_0555_and_st_rdonly_pre_mkdir_zero_residue(self) -> None:
        mods = [_load_module(rel, f"_guest_parity_ro_{i}") for i, rel in enumerate(PY_SCRIPTS)]
        with tempfile.TemporaryDirectory(prefix="wcos-guest-ro-") as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=mod.__name__):
                        mod._assert_writable_dir(ro / "nested" / "out", label="out")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

            rw = pathlib.Path(td) / "rw_usb"
            rw.mkdir(mode=0o755)
            fake_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=f"{mod.__name__} swallowed ST_RDONLY"):
                        mod._assert_writable_dir(rw / "sub", label="out")
            self.assertEqual(list(rw.iterdir()), [])

    def test_04_zero_mode_unreadable_file_and_fat32_chmod(self) -> None:
        gc = _load_module("testing/smoke/corpus/guest_corpus.py", "_guest_parity_gc000")
        gw = _load_module("testing/smoke/desktop/guest_window.py", "_guest_parity_gw000")
        with tempfile.TemporaryDirectory(prefix="wcos-guest-000-") as td:
            f = pathlib.Path(td) / "file.bin"
            f.write_bytes(b"hello")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    gc._read_regular_bytes(f, 1024, label="file.bin")
                with self.assertRaises(PermissionError):
                    gw._read_safe_npp_source(f)
            finally:
                os.chmod(f, 0o600)
            with mock.patch("os.chmod", side_effect=PermissionError("FAT32")):
                gc._safe_chmod(f, 0o600)
                gw._safe_chmod(f, 0o600)

    def test_05_clean_archive_cli_and_desktop_reference_sh_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ref-archive-") as td:
            root = pathlib.Path(td)
            smoke_dst = root / "testing" / "smoke"
            smoke_dst.mkdir(parents=True, exist_ok=True)
            for f in (
                "desktop_reference.sh",
                "data_partition_guest.py",
                "data_partition_layout.py",
                "desktop_screenshot.py",
            ):
                shutil.copy2(REPO / "testing" / "smoke" / f, smoke_dst / f)
            shutil.copytree(REPO / "testing" / "smoke" / "desktop", smoke_dst / "desktop", dirs_exist_ok=True)
            assert not (root / ".git").exists()

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            sh_copy = smoke_dst / "desktop_reference.sh"
            sha = "a" * 64

            # 1. Backslash traversal refused
            r = subprocess.run(
                ["bash", str(sh_copy), "foo" + chr(92) + ".." + chr(92) + "bar.img", sha],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("..", r.stderr)

            # 2. Repeated-slash virtual-fs refused
            r = subprocess.run(
                ["bash", str(sh_copy), "///proc/self/exe", sha],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("virtual filesystem", r.stderr)

            # 3. 0o000 unreadable image refused
            img = root / "disk.img"
            img.write_bytes(b"img")
            os.chmod(img, 0o000)
            try:
                r = subprocess.run(
                    ["bash", str(sh_copy), str(img), sha],
                    cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 4. 0o555 read-only --stage-only refused with zero residue in data_partition_guest.py
            ro = root / "ro_stage"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                r = subprocess.run(
                    [sys.executable, str(smoke_dst / "data_partition_guest.py"), "--stage-only", str(ro / "sub")],
                    cwd=str(root), env=env, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, (r.stdout, r.stderr))
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)


if __name__ == "__main__":
    unittest.main()
