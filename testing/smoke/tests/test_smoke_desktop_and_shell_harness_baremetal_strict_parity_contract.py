#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / clean-archive fail-closed parity contract for the 7
remaining testing/smoke desktop & shell harness scripts:

- testing/smoke/desktop_screenshot.py
- testing/smoke/desktop_window.py
- testing/smoke/explorer_desktop.py
- testing/smoke/shell_live.py
- testing/smoke/shell_scroll.py
- testing/smoke/shell_session.py
- testing/smoke/shell_themes.py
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
SCRIPTS = (
    "desktop_screenshot.py",
    "desktop_window.py",
    "explorer_desktop.py",
    "shell_live.py",
    "shell_scroll.py",
    "shell_session.py",
    "shell_themes.py",
)
CLI_SCRIPTS = (
    "desktop_screenshot.py",
    "desktop_window.py",
    "explorer_desktop.py",
    "shell_live.py",
    "shell_scroll.py",
    "shell_themes.py",
)


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    smoke_dir = str(path.parent)
    if smoke_dir not in sys.path:
        sys.path.insert(0, smoke_dir)
    spec.loader.exec_module(mod)
    return mod


def _copy_clean_archive(dst_root: pathlib.Path) -> pathlib.Path:
    smoke_dst = dst_root / "testing" / "smoke"
    smoke_dst.mkdir(parents=True, exist_ok=True)
    for rel in SCRIPTS:
        shutil.copy2(REPO / "testing" / "smoke" / rel, smoke_dst / rel)
    shutil.copytree(REPO / "testing" / "smoke" / "desktop", smoke_dst / "desktop", dirs_exist_ok=True)
    # Minimal sibling stubs if imported by desktop_window.py
    npp_dir = dst_root / "compat" / "apps" / "desktop"
    npp_dir.mkdir(parents=True, exist_ok=True)
    for f in ("npp_desktop_test.py", "guest_npp.py"):
        src = REPO / "compat" / "apps" / "desktop" / f
        if src.exists():
            shutil.copy2(src, npp_dir / f)
    assert not (dst_root / ".git").exists()
    return smoke_dst


class SmokeDesktopAndShellHarnessBaremetalParityContractTest(unittest.TestCase):
    def test_01_unified_pii_scrubbing_all_seven_scripts(self) -> None:
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "shot.ppm"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "shot.ppm"
        samples = (
            "/home/alice/shot.ppm",
            "/Users/alice/shot.ppm",
            "/run/media/alice/USB/shot.ppm",
            "/media/alice/USB/shot.ppm",
            "/mnt/alice/shot.ppm",
            win_single,
            win_double,
            "D:/Users/alice/shot.ppm",
        )
        for rel in SCRIPTS:
            mod = _load_module(REPO / "testing" / "smoke" / rel, f"_parity_{rel[:-3]}")
            self.assertTrue(hasattr(mod, "_scrub_pii"), rel)
            for s in samples:
                out = mod._scrub_pii(f"failed reading ({s})")
                self.assertNotIn("alice", out, (rel, s, out))
                self.assertIn("/<user-dir>", out, (rel, s, out))

    def test_02_backslash_traversal_refused_in_clean_archive_with_nonexistent_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-smoke-harness-parity-") as td:
            root = pathlib.Path(td)
            smoke_dst = _copy_clean_archive(root)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            bad_path = "subdir" + chr(92) + ".." + chr(92) + "escape"
            for rel in CLI_SCRIPTS:
                r = subprocess.run(
                    [sys.executable, str(smoke_dst / rel), "--verdict-only", bad_path],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertNotEqual(r.returncode, 0, (rel, r.stdout, r.stderr))
                combined = r.stdout + r.stderr
                self.assertIn("..", combined, (rel, combined))

    def test_03_zero_mode_unreadable_file_refused_even_as_root(self) -> None:
        shot = _load_module(REPO / "testing" / "smoke" / "desktop_screenshot.py", "_parity_shot_000")
        ed = _load_module(REPO / "testing" / "smoke" / "explorer_desktop.py", "_parity_ed_000")
        sl = _load_module(REPO / "testing" / "smoke" / "shell_live.py", "_parity_sl_000")
        ss = _load_module(REPO / "testing" / "smoke" / "shell_scroll.py", "_parity_ss_000")
        ses = _load_module(REPO / "testing" / "smoke" / "shell_session.py", "_parity_ses_000")
        st = _load_module(REPO / "testing" / "smoke" / "shell_themes.py", "_parity_st_000")

        with tempfile.TemporaryDirectory(prefix="wcos-smoke-000-") as td:
            f = pathlib.Path(td) / "serial.log"
            f.write_bytes(b"secret")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    shot._read_regular_bytes(f, 1024, label="serial.log")
                for mod in (ed, sl, ss, ses, st):
                    with self.assertRaises(PermissionError, msg=mod.__name__):
                        mod._read_regular_bytes_strict(f, 1024, label="serial.log")
            finally:
                os.chmod(f, 0o600)

    def test_04_readonly_0555_and_st_rdonly_pre_mkdir_zero_residue(self) -> None:
        mods = [
            _load_module(REPO / "testing" / "smoke" / rel, f"_parity_ro_{rel[:-3]}")
            for rel in SCRIPTS
        ]
        shot = mods[0]
        with tempfile.TemporaryDirectory(prefix="wcos-smoke-ro-") as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                nested = ro / "nested" / "sub" / "out.png"
                with self.assertRaises(PermissionError):
                    shot._write_bytes_atomic_0600(nested, b"data", label="out.png")
                self.assertEqual(list(ro.iterdir()), [])
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=mod.__name__):
                        mod._assert_writable_dir(ro / "new_dir", label="out")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

            # Verify ST_RDONLY PermissionError is NEVER swallowed by except OSError.
            rw = pathlib.Path(td) / "rw_usb"
            rw.mkdir(mode=0o755)
            fake_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                for mod in mods:
                    with self.assertRaises(PermissionError, msg=f"{mod.__name__} swallowed ST_RDONLY"):
                        mod._assert_writable_dir(rw / "sub", label="out")
            self.assertEqual(list(rw.iterdir()), [])

    def test_05_fat32_tolerant_chmod_and_atomic_write(self) -> None:
        shot = _load_module(REPO / "testing" / "smoke" / "desktop_screenshot.py", "_parity_fat32")
        with tempfile.TemporaryDirectory(prefix="wcos-smoke-fat32-") as td:
            target = pathlib.Path(td) / "out.bin"
            with mock.patch("os.fchmod", side_effect=PermissionError("Operation not permitted")):
                shot._write_bytes_atomic_0600(target, b"hello", label="out.bin")
            self.assertEqual(target.read_bytes(), b"hello")
            with mock.patch("os.chmod", side_effect=PermissionError("Operation not permitted")):
                shot._safe_chmod(target, 0o600)


if __name__ == "__main__":
    unittest.main()
