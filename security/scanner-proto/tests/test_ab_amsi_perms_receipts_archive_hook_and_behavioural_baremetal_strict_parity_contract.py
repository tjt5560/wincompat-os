#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for:
- security/scanner-proto/ab_slot_policy.py
- security/scanner-proto/amsi_stub.py
- security/scanner-proto/app_permissions.py
- security/scanner-proto/app_receipts.py
- security/scanner-proto/archive_scan_hook.py
- security/scanner-proto/behavioural_cli.py
- security/scanner-proto/behavioural_rules.py
"""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))


def _load(name: str, filename: str):
    path = PROTO / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


AB = _load("wcos_bm_ab_slot_policy", "ab_slot_policy.py")
AMSI = _load("wcos_bm_amsi_stub", "amsi_stub.py")
PERMS = _load("wcos_bm_app_permissions", "app_permissions.py")
REC = _load("wcos_bm_app_receipts", "app_receipts.py")
ARC = _load("wcos_bm_archive_scan_hook", "archive_scan_hook.py")
BCLI = _load("wcos_bm_behavioural_cli", "behavioural_cli.py")
BRUL = _load("wcos_bm_behavioural_rules", "behavioural_rules.py")

ALL_MODS = (AB, AMSI, PERMS, REC, ARC, BCLI, BRUL)
ALL_FILES = (
    "ab_slot_policy.py",
    "amsi_stub.py",
    "app_permissions.py",
    "app_receipts.py",
    "archive_scan_hook.py",
    "behavioural_cli.py",
    "behavioural_rules.py",
)


class BaremetalSevenModulesParityTests(unittest.TestCase):
    def test_spdx_mpl2_and_json_rs_untouched(self) -> None:
        for fn in ALL_FILES:
            head = "\n".join((PROTO / fn).read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, fn)
        self.assertEqual(
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            (REPO / "shell" / "native" / "src" / "json.rs").read_bytes(),
        )

    def test_all_seven_scrub_posix_mnt_and_windows_user_paths(self) -> None:
        win1 = "C:" + "\\Users\\" + "alice_demo" + "\\AppData\\x.exe"
        win2 = "c:" + "\\\\Users\\\\" + "bob_demo" + "\\\\y.exe"
        sample = (
            "/home/carol_demo/a /Users/dave_demo/b /run/media/erin_demo/usb "
            f"/media/frank_demo/iso /mnt/grace_demo/d {win1} {win2}"
        )
        for mod in ALL_MODS:
            out = mod._scrub_user_path(sample)
            for tok in ("alice_demo", "bob_demo", "carol_demo", "dave_demo", "erin_demo", "frank_demo", "grace_demo"):
                self.assertNotIn(tok, out, f"{mod.__name__} leaked {tok}")

        # Exercise AMSI label and behavioural Alert.to_redacted_dict() scrubbing directly
        lbl = AMSI._sanitize_label(f"script {win1}")
        self.assertNotIn("alice_demo", lbl)
        alert = BRUL.BehaviouralAlert(
            rule_id="B001",
            rule_name="persistence",
            severity="high",
            pid=123,
            uid=1000,
            app_id="demo-app",
            exe=win1,
            ts=1700000000.0,
            reason=f"suspicious path {win2}",
            evidence={"path": "/mnt/grace_demo/payload.exe"},
        ).to_redacted_dict()
        for tok in ("alice_demo", "bob_demo", "grace_demo"):
            self.assertNotIn(tok, str(alert))

    def test_ab_slot_policy_nested_0555_st_rdonly_000_and_traversal(self) -> None:
        state = AB.initial_state_from_verified_manifest(
            {
                "format": AB.iiv.IMAGE_MANIFEST_FORMAT,
                "type": AB.iiv.IMAGE_MANIFEST_TYPE,
                "security_epoch": 1,
                "image_sha256": "a" * 64,
                "image_version": "0.1.0-preview",
                "privacy_defaults": {**{k: False for k in AB.iiv.REQUIRED_PRIVACY_KEYS}, **AB.iiv.REQUIRED_PRIVACY_EXACT},
            },
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_ab"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(AB.ABSlotPolicyError):
                    AB.save_state_file(str(ro_dir / "a" / "b" / "state.json"), state)
                self.assertFalse((ro_dir / "a").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            rw_dir = root / "rw_ab"
            rw_dir.mkdir(mode=0o755)
            fake_stv = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=fake_stv):
                with self.assertRaises(AB.ABSlotPolicyError):
                    AB.save_state_file(str(rw_dir / "sub" / "state.json"), state)
            self.assertFalse((rw_dir / "sub").exists())

            f000 = root / "locked.json"
            f000.write_text("{}", encoding="utf-8")
            os.chmod(f000, 0o000)
            try:
                with self.assertRaises(AB.ABSlotPolicyError):
                    AB.load_state_file(str(f000))
            finally:
                os.chmod(f000, 0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(AB.ABSlotPolicyError):
                AB._check_safe_path(str(fifo))
            with self.assertRaises(AB.ABSlotPolicyError):
                AB._check_safe_path("foo\\..\\state.json")

    def test_app_permissions_and_receipts_nested_0555_st_rdonly_000_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_live"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    PERMS.save_store_atomic(ro_dir / "a" / "perms.json", PERMS.empty_store())
                self.assertFalse((ro_dir / "a").exists())
                with self.assertRaises(PermissionError):
                    REC._write_lines_atomic(ro_dir / "b" / "receipts.jsonl", [b"{}"])
                self.assertFalse((ro_dir / "b").exists())
            finally:
                os.chmod(ro_dir, 0o755)

            rw_dir = root / "rw_live"
            rw_dir.mkdir(mode=0o755)
            fake_stv = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=fake_stv):
                with self.assertRaises(PermissionError):
                    PERMS.save_store_atomic(rw_dir / "p" / "perms.json", PERMS.empty_store())
                with self.assertRaises(PermissionError):
                    REC._write_lines_atomic(rw_dir / "r" / "receipts.jsonl", [b"{}"])
            self.assertFalse((rw_dir / "p").exists())
            self.assertFalse((rw_dir / "r").exists())

            f000 = root / "unreadable.json"
            f000.write_text("{}", encoding="utf-8")
            os.chmod(f000, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    PERMS._read_regular_no_follow(f000, 4096)
                with self.assertRaises(PermissionError):
                    REC._read_lines_no_follow(f000, 4096)
            finally:
                os.chmod(f000, 0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                PERMS._check_safe_path(fifo)
            with self.assertRaises(ValueError):
                REC._reject_system_path(fifo)
            with self.assertRaises(ValueError):
                PERMS._check_safe_path("foo\\..\\perms.json")
            with self.assertRaises(ValueError):
                REC._reject_system_path(Path("foo\\..\\receipts.jsonl"))

    def test_archive_hook_and_behavioural_cli_readonly_dir_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_stage"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                self.assertTrue(ARC._is_readonly_dir(ro_dir / "nested"))
                self.assertTrue(BCLI._is_readonly_dir(str(ro_dir / "nested")))
            finally:
                os.chmod(ro_dir, 0o755)

            fake_stv = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=fake_stv):
                self.assertTrue(ARC._is_readonly_dir(root / "sub"))
                self.assertTrue(BCLI._is_readonly_dir(str(root / "sub")))


if __name__ == "__main__":
    unittest.main()
