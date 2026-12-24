#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 Exit 5 power-loss recovery & live-USB layout prep.

Run with:
  python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
SEC_PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
SEC_TESTS_DIR = SEC_PROTO_DIR / "tests"

for _p in (str(INSTALLER_DIR), str(SEC_PROTO_DIR), str(SEC_TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import answer_file as af  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import definitions as sec_defs  # noqa: E402
import install_plan as ip  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import recovery_verify as rcv  # noqa: E402
import repart_validate as rv  # noqa: E402

ALONGSIDE_ANSWER = """\
[meta]
schema_version = 1

[install]
install_type = "alongside"
offline_mode = true
theme = "aurora"

[account]
account_type = "local"
username = "wcosuser"
"""


class TestRecoveryAndLiveUsb(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-recovery-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = self.tmp / "keys"
        self.keys_dir.mkdir()
        self.sk = fx.TestKey(use_openssl=True)
        self.addCleanup(self.sk.cleanup)
        self.sk.write_pub(str(self.keys_dir))
        self.keys = sec_defs.load_keys(str(self.keys_dir))

        self.bundle_dir = self.tmp / "bundle"
        self.bundle_dir.mkdir()
        self.img_name = "wcos-root-slot.img"
        self.img_bytes = b"WCOS-RECOVERY-TEST-PAYLOAD-9876543210\n" * 4096
        (self.bundle_dir / self.img_name).write_bytes(self.img_bytes)
        iiv.build_signed_image_manifest(
            str(self.bundle_dir),
            self.img_name,
            image_version="0.1.0-preview",
            key_id=self.sk.key_id,
            sign_fn=self.sk.sign,
            security_epoch=1,
        )

        self.answer_path = self.tmp / "alongside.toml"
        self.answer_path.write_text(ALONGSIDE_ANSWER, encoding="utf-8")
        self.build_pkgs = af.extract_build_image_packages(
            REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
            REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
        )
        self.win_fixture = ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=32 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture("Windows-ESP", "vfat", 260 * 1024**2, windows_boot=True),
                ip.DiskPartitionFixture("Windows-C", "ntfs", 95 * 1024**3, bitlocker=False),
            ),
        )

    def test_fault_before_partition_commit_leaves_disk_unchanged_and_no_fd_leak(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))
        res = rcv.run_power_loss_fault_injection(
            fault_point=rcv.FAULT_BEFORE_PARTITION_COMMIT,
            answer_path=self.answer_path,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_dir,
            keys=self.keys,
            disk_fixture=self.win_fixture,
            target_image=self.tmp / "before-commit.img",
            metadata_dir=self.tmp / "meta-before-commit",
        )
        self.assertEqual(fds_before, set(os.listdir("/proc/self/fd")))
        self.assertTrue(res.ok)
        self.assertEqual(res.state, "disk_unchanged")
        self.assertTrue(res.disk_unchanged)
        self.assertTrue(res.previous_boot_intact)
        self.assertTrue(res.no_dangling_tmp_files)
        self.assertIn("No changes were written", res.recovery_step)

    def test_fault_mid_slot_a_write_preserves_windows_boot_and_slot_b(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))
        res = rcv.run_power_loss_fault_injection(
            fault_point=rcv.FAULT_MID_SLOT_A_WRITE,
            answer_path=self.answer_path,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_dir,
            keys=self.keys,
            disk_fixture=self.win_fixture,
            target_image=self.tmp / "mid-slot-a.img",
            metadata_dir=self.tmp / "meta-mid-slot-a",
        )
        self.assertEqual(fds_before, set(os.listdir("/proc/self/fd")))
        self.assertTrue(res.ok)
        self.assertEqual(res.state, "previous_bootable")
        self.assertEqual(res.bootable_target, "windows")
        self.assertTrue(res.previous_boot_intact)
        self.assertFalse(res.slot_a_intact)
        self.assertTrue(res.slot_b_untouched)
        self.assertTrue(res.data_untouched)
        self.assertIn("Windows boot entry was not changed", res.recovery_step)

    def test_fault_pre_esp_entry_switch_keeps_windows_active_with_intact_slot_a(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))
        res = rcv.run_power_loss_fault_injection(
            fault_point=rcv.FAULT_PRE_ESP_ENTRY_SWITCH,
            answer_path=self.answer_path,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_dir,
            keys=self.keys,
            disk_fixture=self.win_fixture,
            target_image=self.tmp / "pre-esp.img",
            metadata_dir=self.tmp / "meta-pre-esp",
        )
        self.assertEqual(fds_before, set(os.listdir("/proc/self/fd")))
        self.assertTrue(res.ok)
        self.assertEqual(res.state, "previous_bootable")
        self.assertTrue(res.previous_boot_intact)
        self.assertTrue(res.slot_a_intact)
        self.assertTrue(res.slot_b_untouched)
        self.assertTrue(res.data_untouched)
        self.assertIn("Windows boot entry is still active", res.recovery_step)

    def test_live_usb_layout_materialize_verify_and_safety(self) -> None:
        usb_img = self.tmp / "wcos-live-usb.img"
        manifest_path = self.tmp / "live_usb_manifest.json"
        desc = rcv.materialize_live_usb_image(usb_img, manifest_out=manifest_path)

        self.assertTrue(desc["gpt_verified"])
        self.assertEqual(desc["save_log_partition"], "WCOS-LIVE-LOGS")
        labels = [p["label"] for p in desc["partitions"]]
        self.assertEqual(labels, ["WCOS-LIVE-ESP", "WCOS-LIVE-ROOT", "WCOS-LIVE-LOGS"])
        self.assertEqual(usb_img.stat().st_size, rcv.DEFAULT_LIVE_USB_BYTES)
        # Sparse allocation check (< 1 MiB actual host blocks for 4 GiB image)
        self.assertLess(usb_img.stat().st_blocks * 512, 1024 * 1024)
        self.assertEqual(json.loads(manifest_path.read_text(encoding="utf-8"))["schema"], "wcos-live-usb-layout-v1")

        # Undersized USB stick rejected
        with self.assertRaises(ValueError):
            rcv.plan_live_usb_layout(512 * 1024 * 1024)

        # /dev path hard-refused
        with self.assertRaises(rv.UnsafeTargetError):
            rcv.materialize_live_usb_image(Path("/dev/sdb"))

    def test_zero_network_imports_static_ast(self) -> None:
        forbidden = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
        tree = ast.parse((INSTALLER_DIR / "recovery_verify.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_cli_fault_matrix_and_live_usb(self) -> None:
        fixture_path = self.tmp / "win-fixture.json"
        fixture_path.write_text(
            json.dumps(
                {
                    "total_bytes": 128 * 1024**3,
                    "free_bytes": 32 * 1024**3,
                    "partitions": [
                        {"name": "ESP", "fs_type": "vfat", "size_bytes": 260 * 1024**2, "windows_boot": True},
                        {"name": "Windows", "fs_type": "ntfs", "size_bytes": 95 * 1024**3, "bitlocker": False},
                    ],
                }
            ),
            encoding="utf-8",
        )
        p1 = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "recovery_verify.py"),
                "fault-matrix",
                "--answer",
                str(self.answer_path),
                "--fixture",
                str(fixture_path),
                "--bundle-dir",
                str(self.bundle_dir),
                "--keys-dir",
                str(self.keys_dir),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        data = json.loads(p1.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["fault_points"]), 3)

        p2 = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "recovery_verify.py"),
                "plan-live-usb",
                "--output-image",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p2.returncode, 2)


if __name__ == "__main__":
    unittest.main()
