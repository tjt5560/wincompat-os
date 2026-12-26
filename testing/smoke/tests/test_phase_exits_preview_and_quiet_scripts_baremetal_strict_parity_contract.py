#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean archive fail-closed parity contract for:
  - testing/phase5/check_phase5_exits.py
  - testing/phase6/check_phase6_exits.py
  - testing/phase7/check_phase7_exits.py
  - testing/preview/check_image_contents.py
  - testing/smoke/network_quiet.py
  - testing/smoke/shell_quiet.py
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

TARGET_MODULES = {
    "phase5": REPO_ROOT / "testing/phase5/check_phase5_exits.py",
    "phase6": REPO_ROOT / "testing/phase6/check_phase6_exits.py",
    "phase7": REPO_ROOT / "testing/phase7/check_phase7_exits.py",
    "preview": REPO_ROOT / "testing/preview/check_image_contents.py",
    "network_quiet": REPO_ROOT / "testing/smoke/network_quiet.py",
    "shell_quiet": REPO_ROOT / "testing/smoke/shell_quiet.py",
}


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(f"_wcos_parity_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PhaseExitsPreviewAndQuietBaremetalParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mods = {k: _load(k, p) for k, p in TARGET_MODULES.items()}

    def test_backslash_normalized_dotdot_refusal_across_all_six_scripts(self) -> None:
        bad = r"subdir\..\secret.json"
        for key in ("phase5", "network_quiet", "shell_quiet"):
            with self.assertRaises(ValueError, msg=key):
                self.mods[key]._assert_safe_path(bad)
        with self.assertRaises(self.mods["preview"].CheckError):
            self.mods["preview"]._assert_safe_raw_path(bad)
        for key in ("phase6", "phase7"):
            with self.assertRaises(ValueError, msg=key):
                self.mods[key]._reject_special_or_symlink(bad)

    def test_unified_posix_and_windows_pii_scrubbing(self) -> None:
        samples = [
            "/home/alice/project/file.txt",
            "/Users/bob/Desktop/report.json",
            "/run/media/carol/USB/log.txt",
            "/media/dave/LIVE/out.json",
            "/mnt/erin/data/state.json",
            r"C:\Users\frank\Documents\a.txt",
            r"D:\\Users\\grace\\a.txt",
            "E:/Users/heidi/Desktop/b.txt",
        ]
        for key, mod in self.mods.items():
            for sample in samples:
                scrubbed = mod._scrub_pii(f"err: {sample}")
                self.assertIn("/<user-dir>", scrubbed, msg=f"{key} did not scrub {sample!r} -> {scrubbed!r}")
                for token in ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"):
                    self.assertNotIn(token, scrubbed, msg=f"{key} leaked {token} in {scrubbed!r}")

    def test_unreadable_0o000_file_refusal_across_all_six_scripts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p000-") as td:
            f = pathlib.Path(td) / "locked.json"
            f.write_text('{"ok": true}\n', encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                # phase5: _read_regular_text & verify_live_iso_artifact
                with self.assertRaises((PermissionError, ValueError)):
                    self.mods["phase5"]._read_regular_text(f)
                ok, reason, _ = self.mods["phase5"].verify_live_iso_artifact(f)
                self.assertFalse(ok)
                self.assertTrue("permission" in reason.lower() or "cannot open" in reason.lower())

                # phase6 & phase7
                with self.assertRaises(PermissionError):
                    self.mods["phase6"]._read_regular_bytes(f)
                with self.assertRaises(PermissionError):
                    self.mods["phase7"]._read_regular_text(f)

                # preview
                with self.assertRaises(self.mods["preview"].CheckError):
                    self.mods["preview"]._read_regular_text(f, 1024)

                # network_quiet & shell_quiet
                with self.assertRaises(PermissionError):
                    self.mods["network_quiet"]._read_regular_bytes(f, 1024)
                with self.assertRaises(PermissionError):
                    self.mods["shell_quiet"]._read_regular_text(f, 1024)
            finally:
                os.chmod(f, 0o600)

    def test_readonly_0o555_deepest_ancestor_pre_mkdir_zero_residue_and_fat32_chmod(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ro555-") as td:
            ro_root = pathlib.Path(td) / "ro_usb"
            ro_root.mkdir(mode=0o700)
            os.chmod(ro_root, 0o555)
            try:
                nested_dir = ro_root / "nested" / "sub"
                nested_file = nested_dir / "evidence.json"

                # phase7 write_evidence_bundle must fail BEFORE mkdir with zero residue
                fake_report = {
                    "dry_run": True,
                    "strict_spdx": True,
                    "passed": True,
                    "passed_count": 5,
                    "total_count": 5,
                    "exits": [],
                }
                with self.assertRaises(PermissionError):
                    self.mods["phase7"].write_evidence_bundle(
                        nested_file,
                        fake_report,
                        plan_path=REPO_ROOT / "docs/roadmap/PHASE7_PLAN.md",
                        repo_root=REPO_ROOT,
                    )
                self.assertEqual(list(ro_root.iterdir()), [], "phase7 left subdir/.tmp residue under 0o555")

                # preview, network_quiet, shell_quiet _assert_writable_dir prechecks
                for key in ("preview", "network_quiet", "shell_quiet"):
                    with self.assertRaises(PermissionError, msg=key):
                        self.mods[key]._assert_writable_dir(nested_dir, label=key)
                self.assertEqual(list(ro_root.iterdir()), [], "precheck left residue under 0o555")

                # ST_RDONLY simulated check
                if hasattr(os, "ST_RDONLY"):
                    rw_dir = pathlib.Path(td) / "rw_sim"
                    rw_dir.mkdir(mode=0o700)
                    fake_vfs = mock.Mock(f_flag=os.ST_RDONLY)
                    for key in ("phase7", "preview", "network_quiet", "shell_quiet"):
                        with mock.patch("os.statvfs", return_value=fake_vfs):
                            with self.assertRaises(PermissionError, msg=f"{key} ST_RDONLY"):
                                self.mods[key]._assert_writable_dir(rw_dir / "child", label=key)
                    self.assertEqual(list(rw_dir.iterdir()), [])

                # FAT32-tolerant _safe_chmod swallows OSError (EPERM/EOPNOTSUPP)
                sample = pathlib.Path(td) / "fat32_file"
                sample.write_text("ok", encoding="utf-8")
                with mock.patch("os.chmod", side_effect=PermissionError("Operation not permitted")):
                    for key in ("preview", "network_quiet", "shell_quiet"):
                        self.mods[key]._safe_chmod(sample, 0o600)
            finally:
                os.chmod(ro_root, 0o700)

    def test_clean_non_git_archive_fallback_for_phase6_and_phase7(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-nogit-") as td:
            root = pathlib.Path(td)
            src = root / "sample.py"
            src.write_text("# SPDX-License-Identifier: MPL-2.0\nprint('ok')\n", encoding="utf-8")
            p6_files = self.mods["phase6"]._list_tracked_source_files(root)
            self.assertIn(src, p6_files)
            p7_ok, p7_total, p7_missing = self.mods["phase7"].check_repo_spdx(root)
            self.assertEqual((p7_ok, p7_total, p7_missing), (1, 1, []))
            self.assertEqual(self.mods["phase7"]._git_head_short(root), "unknown")


if __name__ == "__main__":
    unittest.main()
