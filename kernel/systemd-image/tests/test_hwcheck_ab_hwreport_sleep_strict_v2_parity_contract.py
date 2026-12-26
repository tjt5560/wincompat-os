#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
wcos-hwcheck.py, wcos_ab_rollback.py, wcos_hw_report.py, and wcos_sleep_check.py.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
TARGETS = (
    "wcos-hwcheck.py",
    "wcos_ab_rollback.py",
    "wcos_hw_report.py",
    "wcos_sleep_check.py",
)
SIBLINGS_FOR_ARCHIVE = TARGETS + (
    "wcos_display_caps.py",
    "wcos_file_history.py",
    "wcos_live_persistence.py",
    "wcos_system_check.py",
)


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


class TestHwcheckAbHwreportSleepStrictV2Parity(unittest.TestCase):
    def test_spdx_and_static_strict_v2_guards(self) -> None:
        for fname in TARGETS:
            text = (IMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], fname)
            self.assertNotIn("urllib.request", text, fname)
            self.assertNotIn("http.client", text, fname)
            self.assertIn("0o444", text, fname)

        for fname in ("wcos_ab_rollback.py", "wcos_hw_report.py"):
            text = (IMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("isinstance(flag, int)", text, fname)
            self.assertIn("os.path.lexists", text, fname)
            self.assertIn("_best_effort_fchmod", text, fname)

    def test_unified_pii_scrubbing_all_four_modules(self) -> None:
        samples = (
            ("/home/alice_v2/x", "alice_v2"),
            ("/Users/bob_v2/x", "bob_v2"),
            ("/run/media/carol_v2/usb", "carol_v2"),
            ("/media/dave_v2/usb", "dave_v2"),
            ("/mnt/erin_v2/usb", "erin_v2"),
            ("C:\\Users\\frank_v2\\Desktop\\f.json", "frank_v2"),
            ("C:\\\\Users\\\\grace_v2\\\\Desktop\\\\f.json", "grace_v2"),
            ("D:/Users/heidi_v2/Desktop/f.json", "heidi_v2"),
        )
        for idx, fname in enumerate(TARGETS):
            mod = _load_mod(IMG_DIR / fname, f"_v2_parity_{idx}")
            scrub = getattr(mod, "_redact_user_path", None) or getattr(mod, "scrub_text", None)
            self.assertIsNotNone(scrub, f"missing scrub helper in {fname}")
            for raw, token in samples:
                cleaned = scrub(raw)
                self.assertNotIn(token, cleaned, f"{fname} leaked {token!r} in {cleaned!r}")

    def test_statvfs_non_int_and_st_rdonly_guards(self) -> None:
        ab = _load_mod(IMG_DIR / "wcos_ab_rollback.py", "_v2_ab")
        hr = _load_mod(IMG_DIR / "wcos_hw_report.py", "_v2_hr")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            non_int_vfs = types.SimpleNamespace(f_flag="not-an-int")
            rdonly_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            rw_vfs = types.SimpleNamespace(f_flag=0)
            with mock.patch.object(os, "statvfs", return_value=non_int_vfs):
                self.assertFalse(ab._is_readonly_fs(d))
                self.assertFalse(hr._is_readonly_target(d))
            with mock.patch.object(os, "statvfs", return_value=rdonly_vfs):
                self.assertTrue(ab._is_readonly_fs(d))
                self.assertTrue(hr._is_readonly_target(d))
            with mock.patch.object(os, "statvfs", return_value=rw_vfs):
                self.assertFalse(ab._is_readonly_fs(d))
                self.assertFalse(hr._is_readonly_target(d))

    def test_clean_non_git_archive_fail_closed_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            arch.mkdir()
            for fname in SIBLINGS_FOR_ARCHIVE:
                shutil.copy2(IMG_DIR / fname, arch / fname)
            self.assertFalse((arch / ".git").exists())

            env = _clean_env()

            # 1. wcos-hwcheck.py: backslash traversal PII scrub + 0o000 unreadable dir refusal
            r1 = subprocess.run(
                [sys.executable, str(arch / "wcos-hwcheck.py"), "--sysfs", "/mnt/alice_hw\\..\\sys"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r1.returncode, 2, r1.stderr)
            self.assertNotIn("alice_hw", r1.stdout + r1.stderr)

            unreadable_dir = root / "no_read_sysfs"
            unreadable_dir.mkdir()
            os.chmod(unreadable_dir, 0o000)
            try:
                r1b = subprocess.run(
                    [sys.executable, str(arch / "wcos-hwcheck.py"), "--sysfs", str(unreadable_dir)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r1b.returncode, 2, r1b.stderr)
            finally:
                os.chmod(unreadable_dir, 0o700)

            # 2. wcos_sleep_check.py: forward-slash Windows PII scrub + 0o000 unreadable dir refusal
            r2 = subprocess.run(
                [sys.executable, str(arch / "wcos_sleep_check.py"), "--sysfs-root", "D:/Users/bob_sl\\..\\sys", "probe"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(r2.returncode, 2, r2.stderr)
            self.assertNotIn("bob_sl", r2.stdout + r2.stderr)

            os.chmod(unreadable_dir, 0o000)
            try:
                r2b = subprocess.run(
                    [sys.executable, str(arch / "wcos_sleep_check.py"), "--sysfs-root", str(unreadable_dir), "probe"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r2b.returncode, 2, r2b.stderr)
            finally:
                os.chmod(unreadable_dir, 0o700)

            # 3. wcos_ab_rollback.py: repeated-slash virtual-fs refusal + 0o555 zero-residue refusal
            r3 = subprocess.run(
                [sys.executable, str(arch / "wcos_ab_rollback.py"), "status", "--esp-dir", "///proc/self"],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertNotEqual(r3.returncode, 0, r3.stdout + r3.stderr)

            ro_parent = root / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            try:
                # 4. wcos_hw_report.py: repeated-slash virtual-fs + 0o555 pre-mkdir zero-residue refusal
                r4 = subprocess.run(
                    [sys.executable, str(arch / "wcos_hw_report.py"), "--out", "///dev/null"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertNotEqual(r4.returncode, 0, r4.stdout + r4.stderr)

                r4b = subprocess.run(
                    [sys.executable, str(arch / "wcos_hw_report.py"), "--out", str(ro_parent / "sub" / "rep.json")],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertNotEqual(r4b.returncode, 0, r4b.stdout + r4b.stderr)
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                os.chmod(ro_parent, 0o700)


if __name__ == "__main__":
    unittest.main()
