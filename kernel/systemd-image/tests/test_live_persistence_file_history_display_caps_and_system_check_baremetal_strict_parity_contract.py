#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
kernel/systemd-image/{wcos_live_persistence,wcos_file_history,wcos_display_caps,wcos_system_check}.py.

Zero network, zero QEMU, zero sudo.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
LIVE_PERSIST = IMG_DIR / "wcos_live_persistence.py"
FILE_HISTORY = IMG_DIR / "wcos_file_history.py"
DISPLAY_CAPS = IMG_DIR / "wcos_display_caps.py"
SYSTEM_CHECK = IMG_DIR / "wcos_system_check.py"

ALL_FOUR = (LIVE_PERSIST, FILE_HISTORY, DISPLAY_CAPS, SYSTEM_CHECK)


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=30)


class TestStaticSpdxAndSyntax(unittest.TestCase):
    def test_all_four_modules_have_mpl2_spdx_and_clean_syntax(self) -> None:
        for mod in ALL_FOUR:
            self.assertTrue(mod.is_file(), f"missing {mod}")
            head = "\n".join(mod.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {mod.name}")
            res = _run([sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(mod)])
            self.assertEqual(res.returncode, 0, f"py_compile failed for {mod.name}: {res.stderr}")


class TestLivePersistenceFailClosed(unittest.TestCase):
    def test_readonly_ancestor_unreadable_meta_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lp-parity-") as td:
            root = Path(td)
            ro_parent = root / "ro-parent"
            ro_parent.mkdir(mode=0o755)
            os.chmod(ro_parent, 0o555)
            p_dir = root / "persist"
            p_dir.mkdir(mode=0o700)
            meta = p_dir / "PERSISTENCE.json"
            meta.write_text("{}\n", encoding="utf-8")
            os.chmod(meta, 0o000)
            try:
                res_ro = _run([
                    sys.executable, str(LIVE_PERSIST),
                    "--persist-root", str(ro_parent / "sub"),
                    "init",
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stderr)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_parent.iterdir()), [])

                res_unr = _run([
                    sys.executable, str(LIVE_PERSIST),
                    "--persist-root", str(p_dir),
                    "--json", "status",
                ])
                self.assertEqual(res_unr.returncode, 1, res_unr.stdout + res_unr.stderr)
                self.assertNotIn("Traceback", res_unr.stderr)
                self.assertIn("corrupted", res_unr.stdout.lower())

                for bad, secret in (
                    (r"/Users/alice_lp\..\escape", "alice_lp"),
                    (r"C:\Users\bob_lp\..\escape", "bob_lp"),
                ):
                    res_t = _run([
                        sys.executable, str(LIVE_PERSIST),
                        "--persist-root", bad,
                        "status",
                    ])
                    self.assertNotEqual(res_t.returncode, 0, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED]", res_t.stderr)
            finally:
                os.chmod(ro_parent, 0o755)
                os.chmod(meta, 0o644)


class TestFileHistoryFailClosed(unittest.TestCase):
    def test_readonly_backup_unreadable_source_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fh-parity-") as td:
            root = Path(td)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "note.txt").write_text("hello\n", encoding="utf-8")
            ro_backup = root / "ro-backup"
            ro_backup.mkdir(mode=0o755)
            os.chmod(ro_backup, 0o555)
            try:
                res_ro = _run([
                    sys.executable, str(FILE_HISTORY),
                    "--data-root", str(data_dir),
                    "--backup-root", str(ro_backup / "sub"),
                    "snapshot",
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stderr)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_backup.iterdir()), [])

                for bad, secret in (
                    (r"/Users/carol_fh\..\escape", "carol_fh"),
                    (r"C:\Users\dave_fh\..\escape", "dave_fh"),
                ):
                    res_t = _run([
                        sys.executable, str(FILE_HISTORY),
                        "--data-root", bad,
                        "--backup-root", str(root / "bk"),
                        "snapshot",
                    ])
                    self.assertNotEqual(res_t.returncode, 0, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED]", res_t.stderr)
            finally:
                os.chmod(ro_backup, 0o755)


class TestDisplayCapsFailClosed(unittest.TestCase):
    def test_readonly_profile_dir_unreadable_profile_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dc-parity-") as td:
            root = Path(td)
            drm = root / "drm"
            conn = drm / "card0-DP-1"
            conn.mkdir(parents=True)
            (conn / "status").write_text("connected\n", encoding="utf-8")
            (conn / "modes").write_text("1920x1080\n", encoding="utf-8")
            (conn / "vrr_capable").write_text("1\n", encoding="utf-8")

            ro_dir = root / "ro-prof"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            unr_prof = root / "unreadable.json"
            unr_prof.write_text("{}\n", encoding="utf-8")
            os.chmod(unr_prof, 0o000)
            try:
                res_ro = _run([
                    sys.executable, str(DISPLAY_CAPS),
                    "--drm-root", str(drm),
                    "set-profile", "--profile", str(ro_dir / "sub" / "disp.json"),
                    "--output", "DP-1", "--vrr", "auto", "--hdr", "off",
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stderr)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])

                res_unr = _run([
                    sys.executable, str(DISPLAY_CAPS),
                    "--drm-root", str(drm),
                    "get-profile", "--profile", str(unr_prof),
                ])
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stderr)
                self.assertNotIn("Traceback", res_unr.stderr)
                self.assertTrue(
                    "unreadable" in res_unr.stderr.lower() or "permission denied" in res_unr.stderr.lower(),
                    res_unr.stderr,
                )

                for bad, secret in (
                    (r"/Users/eve_dc\..\escape", "eve_dc"),
                    (r"C:\Users\frank_dc\..\escape", "frank_dc"),
                ):
                    res_t = _run([
                        sys.executable, str(DISPLAY_CAPS),
                        "--drm-root", str(drm),
                        "get-profile", "--profile", bad,
                    ])
                    self.assertNotEqual(res_t.returncode, 0, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED]", res_t.stderr)
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(unr_prof, 0o644)


class TestSystemCheckFailClosed(unittest.TestCase):
    def test_readonly_outdir_unreadable_dmesg_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sc-parity-") as td:
            root = Path(td)
            ro_out = root / "ro-out"
            ro_out.mkdir(mode=0o755)
            os.chmod(ro_out, 0o555)
            unr_dmesg = root / "unreadable.dmesg"
            unr_dmesg.write_text("err\n", encoding="utf-8")
            os.chmod(unr_dmesg, 0o000)
            fake_sys = root / "sys"
            fake_proc = root / "proc"
            fake_dev = root / "dev"
            for d in (fake_sys, fake_proc, fake_dev):
                d.mkdir()
            try:
                res_ro = _run([
                    sys.executable, str(SYSTEM_CHECK),
                    "--out-dir", str(ro_out / "sub"),
                    "--sysfs-root", str(fake_sys),
                    "--proc-root", str(fake_proc),
                    "--dev-root", str(fake_dev),
                    "--no-live-dmesg",
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stderr)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_out.iterdir()), [])

                res_unr = _run([
                    sys.executable, str(SYSTEM_CHECK),
                    "--out-dir", str(root / "ok-out"),
                    "--sysfs-root", str(fake_sys),
                    "--proc-root", str(fake_proc),
                    "--dev-root", str(fake_dev),
                    "--dmesg-file", str(unr_dmesg),
                    "--no-live-dmesg",
                ])
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stderr)
                self.assertNotIn("Traceback", res_unr.stderr)
                self.assertTrue(
                    "unreadable" in res_unr.stderr.lower() or "permission denied" in res_unr.stderr.lower(),
                    res_unr.stderr,
                )

                for bad, secret in (
                    (r"/Users/grace_sc\..\escape", "grace_sc"),
                    (r"C:\Users\henry_sc\..\escape", "henry_sc"),
                ):
                    res_t = _run([
                        sys.executable, str(SYSTEM_CHECK),
                        "--out-dir", bad,
                        "--no-live-dmesg",
                    ])
                    self.assertNotEqual(res_t.returncode, 0, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED:USER]", res_t.stderr)
            finally:
                os.chmod(ro_out, 0o755)
                os.chmod(unr_dmesg, 0o644)


if __name__ == "__main__":
    unittest.main()
