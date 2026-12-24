#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for WCOS Phase 5 dry-run installer pipeline & dual-boot preflight.

Wires together repart_validate.py, answer_file.py, and installer_image_verify.py
(TOCTOU-safe FD handoff) on sparse temporary files only (never touches real disks).

Run with:
  python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
"""

from __future__ import annotations

import ast
import hashlib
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

[privacy]
diagnostic_reports = false
security_cloud_lookups = false
security_sample_upload = false
location_services = false
ads_and_promotions = false
bundled_third_party_apps = false
anonymous_update_checks = true

[search]
choice = "none"
"""

REPLACE_ANSWER = """\
[meta]
schema_version = 1

[install]
install_type = "replace_disk"
confirm_erase_disk = true
offline_mode = true
theme = "dusk-ridges"

[account]
account_type = "local"
username = "tester"
"""


class TestInstallPlan(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-install-plan-"))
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
        self.img_bytes = b"WCOS-VERIFIED-SLOT-A-PAYLOAD-0123456789\n" * 4096
        (self.bundle_dir / self.img_name).write_bytes(self.img_bytes)
        self.manifest = iiv.build_signed_image_manifest(
            str(self.bundle_dir),
            self.img_name,
            image_version="0.1.0-preview",
            key_id=self.sk.key_id,
            sign_fn=self.sk.sign,
            security_epoch=1,
        )

        self.answer_alongside = self.tmp / "alongside.toml"
        self.answer_alongside.write_text(ALONGSIDE_ANSWER, encoding="utf-8")
        self.answer_replace = self.tmp / "replace.toml"
        self.answer_replace.write_text(REPLACE_ANSWER, encoding="utf-8")

        self.build_pkgs = af.extract_build_image_packages(
            REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
            REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
        )

    def _windows_clean_fixture(self) -> ip.DiskFixture:
        return ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=32 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture("Windows-ESP", "vfat", 260 * 1024**2, windows_boot=True),
                ip.DiskPartitionFixture("Windows-C", "ntfs", 95 * 1024**3, bitlocker=False),
            ),
        )

    def _windows_bitlocker_fixture(self) -> ip.DiskFixture:
        return ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=32 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture("Windows-ESP", "vfat", 260 * 1024**2, windows_boot=True),
                ip.DiskPartitionFixture("Windows-C", "ntfs", 95 * 1024**3, bitlocker=True),
            ),
        )

    def test_e2e_dual_boot_alongside_dry_run_no_fd_leak(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))
        target = self.tmp / "target-alongside.img"
        meta_dir = self.tmp / "meta-alongside"

        res = ip.run_dry_run_install(
            answer_path=self.answer_alongside,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_dir,
            keys=self.keys,
            disk_fixture=self._windows_clean_fixture(),
            target_image=target,
            metadata_dir=meta_dir,
        )

        fds_after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(fds_before, fds_after)

        self.assertTrue(res["ok"])
        self.assertTrue(res["gpt_verified"])
        self.assertTrue(res["slot_a_verified"])
        self.assertTrue(res["slot_b_untouched"])
        self.assertTrue(res["preflight"]["windows_detected"])
        self.assertFalse(res["preflight"]["bitlocker_detected"])
        self.assertTrue(res["preflight"]["windows_boot_preserved"])
        self.assertEqual(res["image_sha256"], hashlib.sha256(self.img_bytes).hexdigest())

        # Verify sparse file allocation (32 GiB logical, < 2 MiB allocated on host disk).
        st = target.stat()
        self.assertEqual(st.st_size, 32 * 1024**3)
        self.assertLess(st.st_blocks * 512, 2 * 1024 * 1024)

        boot_meta = json.loads((meta_dir / "boot_entries.json").read_text(encoding="utf-8"))
        self.assertEqual(boot_meta["active_slot"], "a")
        self.assertEqual(boot_meta["tries_left"], 3)
        self.assertEqual(boot_meta["security_epoch"], 1)
        self.assertTrue(boot_meta["windows_boot_preserved"])

        oobe = json.loads((meta_dir / "firstboot_oobe.json").read_text(encoding="utf-8"))
        self.assertTrue(oobe["oobe_pending"])
        self.assertTrue(oobe["offline_mode"])
        self.assertEqual(oobe["account_type"], "local")
        self.assertEqual(oobe["username"], "wcosuser")
        self.assertFalse(oobe["privacy"]["diagnostic_reports"])
        self.assertTrue(oobe["privacy"]["anonymous_update_checks"])
        self.assertEqual(oobe["search"]["choice"], "none")

    def test_e2e_replace_disk_dry_run(self) -> None:
        target = self.tmp / "target-replace.img"
        meta_dir = self.tmp / "meta-replace"
        clean_disk = ip.DiskFixture(total_bytes=40 * 1024**3, free_bytes=40 * 1024**3, partitions=())

        res = ip.run_dry_run_install(
            answer_path=self.answer_replace,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_dir,
            keys=self.keys,
            disk_fixture=clean_disk,
            target_image=target,
            metadata_dir=meta_dir,
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["preflight"]["windows_boot_preserved"])
        self.assertEqual(target.stat().st_size, 40 * 1024**3)

    def test_bitlocker_blocks_alongside_and_unconfirmed_replace_without_writing_target(self) -> None:
        target = self.tmp / "must-not-exist.img"
        meta_dir = self.tmp / "meta-blocked"

        # 1) Alongside with BitLocker -> blocked
        with self.assertRaises(ip.PreflightBlockedError) as ctx:
            ip.run_dry_run_install(
                answer_path=self.answer_alongside,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=self._windows_bitlocker_fixture(),
                target_image=target,
                metadata_dir=meta_dir,
            )
        self.assertEqual(ctx.exception.code, "dual_boot_preflight")
        self.assertIn("BitLocker", ctx.exception.detail)
        self.assertFalse(target.exists())

        # 2) replace_disk with BitLocker and allow_bitlocker_erase=False -> blocked
        with self.assertRaises(ip.PreflightBlockedError) as ctx2:
            ip.run_dry_run_install(
                answer_path=self.answer_replace,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=self._windows_bitlocker_fixture(),
                target_image=target,
                metadata_dir=meta_dir,
                allow_bitlocker_erase=False,
            )
        self.assertEqual(ctx2.exception.code, "dual_boot_preflight")
        self.assertFalse(target.exists())

        # 3) Insufficient free space for alongside -> blocked
        tight_disk = ip.DiskFixture(
            total_bytes=64 * 1024**3,
            free_bytes=8 * 1024**3,
            partitions=(ip.DiskPartitionFixture("Windows-C", "ntfs", 56 * 1024**3),),
        )
        with self.assertRaises(ip.PreflightBlockedError) as ctx3:
            ip.run_dry_run_install(
                answer_path=self.answer_alongside,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=tight_disk,
                target_image=target,
                metadata_dir=meta_dir,
            )
        self.assertEqual(ctx3.exception.code, "dual_boot_preflight")
        self.assertFalse(target.exists())

    def test_prewrite_gates_block_tampered_image_dirty_pkgs_and_dev_paths(self) -> None:
        target = self.tmp / "never-written.img"
        meta_dir = self.tmp / "meta-gates"

        # 1) Dirty package list -> blocked before write
        with self.assertRaises(ip.PreflightBlockedError) as ctx:
            ip.run_dry_run_install(
                answer_path=self.answer_alongside,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=[*self.build_pkgs, "popularity-contest"],
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=self._windows_clean_fixture(),
                target_image=target,
                metadata_dir=meta_dir,
            )
        self.assertEqual(ctx.exception.code, "package_allowlist")
        self.assertFalse(target.exists())

        # 2) Unsafe /dev target -> UnsafeTargetError
        with self.assertRaises(rv.UnsafeTargetError):
            ip.run_dry_run_install(
                answer_path=self.answer_alongside,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=self._windows_clean_fixture(),
                target_image=Path("/dev/sda"),
                metadata_dir=meta_dir,
            )

        # 3) Tampered signed image bytes -> InstallerTrustError, target never written
        tampered = bytearray(self.img_bytes)
        tampered[128] ^= 0xFF
        (self.bundle_dir / self.img_name).write_bytes(bytes(tampered))
        with self.assertRaises(iiv.InstallerTrustError):
            ip.run_dry_run_install(
                answer_path=self.answer_alongside,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_dir,
                keys=self.keys,
                disk_fixture=self._windows_clean_fixture(),
                target_image=target,
                metadata_dir=meta_dir,
            )
        self.assertFalse(target.exists())

    def test_probe_boot_sector_signatures_ntfs_and_bitlocker(self) -> None:
        probe_img = self.tmp / "probe.img"
        with probe_img.open("wb") as fh:
            fh.truncate(4 * 1024 * 1024)
            fh.seek(1024 * 1024)
            fh.write(b"\xeb\x52\x90" + ip.NTFS_OEM_ID + b"\x00" * 5)
            fh.seek(2 * 1024 * 1024)
            fh.write(b"\xeb\x58\x90" + ip.BITLOCKER_OEM_ID + b"\x00" * 5)

        sigs = ip.probe_boot_sector_signatures(
            probe_img, [1024 * 1024, 2 * 1024 * 1024, 3 * 1024 * 1024]
        )
        self.assertEqual(sigs[1024 * 1024], "ntfs")
        self.assertEqual(sigs[2 * 1024 * 1024], "bitlocker")
        self.assertEqual(sigs[3 * 1024 * 1024], "unknown")

        with self.assertRaises(rv.UnsafeTargetError):
            ip.probe_boot_sector_signatures(Path("/dev/null"), [0])

    def test_zero_network_imports_static_ast(self) -> None:
        forbidden = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
        tree = ast.parse((INSTALLER_DIR / "install_plan.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_cli_exit_codes(self) -> None:
        fixture_ok = self.tmp / "fixture-ok.json"
        fixture_ok.write_text(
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
        target_cli = self.tmp / "cli-target.img"
        meta_cli = self.tmp / "cli-meta"

        p_ok = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "install_plan.py"),
                "--answer",
                str(self.answer_alongside),
                "--fixture",
                str(fixture_ok),
                "--bundle-dir",
                str(self.bundle_dir),
                "--keys-dir",
                str(self.keys_dir),
                "--target-image",
                str(target_cli),
                "--metadata-dir",
                str(meta_cli),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertTrue(json.loads(p_ok.stdout)["ok"])

        # BitLocker fixture -> exit 1
        fixture_bl = self.tmp / "fixture-bl.json"
        fixture_bl.write_text(
            json.dumps(
                {
                    "total_bytes": 128 * 1024**3,
                    "free_bytes": 32 * 1024**3,
                    "partitions": [
                        {"name": "Windows", "fs_type": "ntfs", "size_bytes": 95 * 1024**3, "bitlocker": True},
                    ],
                }
            ),
            encoding="utf-8",
        )
        p_bl = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "install_plan.py"),
                "--answer",
                str(self.answer_alongside),
                "--fixture",
                str(fixture_bl),
                "--bundle-dir",
                str(self.bundle_dir),
                "--keys-dir",
                str(self.keys_dir),
                "--target-image",
                str(self.tmp / "bl-target.img"),
                "--metadata-dir",
                str(self.tmp / "bl-meta"),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bl.returncode, 1)
        self.assertEqual(json.loads(p_bl.stdout)["code"], "dual_boot_preflight")

        # /dev/null target -> exit 2
        p_dev = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "install_plan.py"),
                "--answer",
                str(self.answer_alongside),
                "--fixture",
                str(fixture_ok),
                "--bundle-dir",
                str(self.bundle_dir),
                "--keys-dir",
                str(self.keys_dir),
                "--target-image",
                "/dev/null",
                "--metadata-dir",
                str(self.tmp / "dev-meta"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_dev.returncode, 2)


if __name__ == "__main__":
    unittest.main()
