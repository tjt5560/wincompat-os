#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 offline Live-USB builder, unattended install & A/B rollback.

Run with:
  python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import struct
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

import ab_slot_policy as asp  # noqa: E402
import answer_file as af  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import install_plan as ip  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import live_usb_builder as lub  # noqa: E402
import live_usb_trust as lut  # noqa: E402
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


def _make_signed_pe32plus(body: bytes = b"WCOS-EFI") -> bytes:
    pe_off = 0x80
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 20, 240)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    buf[0x1D0 : 0x1D0 + len(body)] = body
    cert_off = len(buf)
    cert_payload = b"SYNTHETIC-PKCS7-BLOB" * 4
    cert_hdr = struct.pack("<IHH", 8 + len(cert_payload), 0x0200, 0x0002)
    cert_blob = cert_hdr + cert_payload
    struct.pack_into("<II", buf, opt_off + 112 + (4 * 8), cert_off, len(cert_blob))
    buf.extend(cert_blob)
    return bytes(buf)


class TestLiveUsbBuilderAndABRollback(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-live-builder-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = self.tmp / "keys"
        self.keys_dir.mkdir()
        self.sk = fx.TestKey(use_openssl=True)
        self.addCleanup(self.sk.cleanup)
        self.sk.write_pub(str(self.keys_dir))
        self.db_cert_sha = hashlib.sha256(b"wcos-test-uefi-db-cert").hexdigest()

        # Build a valid signed Live-USB tree
        self.usb_tree = self.tmp / "usb-tree"
        (self.usb_tree / "EFI" / "BOOT").mkdir(parents=True)
        (self.usb_tree / "EFI" / "Linux").mkdir(parents=True)
        (self.usb_tree / "live").mkdir(parents=True)
        (self.usb_tree / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(_make_signed_pe32plus(b"SHIM"))
        (self.usb_tree / "EFI" / "Linux" / "wcos-live.efi").write_bytes(_make_signed_pe32plus(b"UKI"))
        (self.usb_tree / "live" / "rootfs.squashfs").write_bytes(b"WCOS-SQUASHFS" * 512)
        lut.build_signed_live_usb_manifest(
            str(self.usb_tree),
            release_version="0.1.0-preview",
            security_epoch=2,
            key_id=self.sk.key_id,
            sign_fn=self.sk.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=[
                {"rel_path": "EFI/BOOT/BOOTX64.EFI", "role": "efi_shim", "pe_signed": True, "signer_cert_sha256": self.db_cert_sha},
                {"rel_path": "EFI/Linux/wcos-live.efi", "role": "uki_kernel", "pe_signed": True, "signer_cert_sha256": self.db_cert_sha},
                {"rel_path": "live/rootfs.squashfs", "role": "live_rootfs", "pe_signed": False},
            ],
        )

        # Build signed image bundles for epochs 1, 2 (install), and 3 (update)
        self.bundle_e1 = self._make_bundle("bundle-e1", b"WCOS-EPOCH-1\n" * 4096, epoch=1, version="0.0.9")
        self.bundle_e2 = self._make_bundle("bundle-e2", b"WCOS-EPOCH-2\n" * 4096, epoch=2, version="0.1.0-preview")
        self.bundle_e3 = self._make_bundle("bundle-e3", b"WCOS-EPOCH-3\n" * 4096, epoch=3, version="0.1.1-preview")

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

    def _make_bundle(self, name: str, payload: bytes, *, epoch: int, version: str) -> Path:
        bdir = self.tmp / name
        bdir.mkdir()
        (bdir / "wcos-root.img").write_bytes(payload)
        iiv.build_signed_image_manifest(
            str(bdir),
            "wcos-root.img",
            image_version=version,
            key_id=self.sk.key_id,
            sign_fn=self.sk.sign,
            security_epoch=epoch,
        )
        return bdir

    def _install_epoch2(self, suffix: str) -> tuple[Path, Path, dict]:
        target = self.tmp / f"disk-{suffix}.img"
        meta = self.tmp / f"meta-{suffix}"
        res = lub.run_unattended_live_install(
            usb_tree_dir=self.usb_tree,
            answer_path=self.answer_path,
            repart_dir=INSTALLER_DIR / "repart.d",
            allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
            installed_packages=self.build_pkgs,
            bundle_dir=self.bundle_e2,
            keys_dir=self.keys_dir,
            disk_fixture=self.win_fixture,
            target_image=target,
            metadata_dir=meta,
        )
        return target, meta, res

    def test_live_usb_build_verify_and_redacted_log_export(self) -> None:
        usb_img = self.tmp / "wcos-live.img"
        manifest = self.tmp / "live_build.json"
        res = lub.verify_and_build_live_usb(
            usb_tree_dir=self.usb_tree,
            keys_dir=self.keys_dir,
            output_image=usb_img,
            manifest_out=manifest,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["secure_boot_required"])
        self.assertEqual(res["security_epoch"], 2)
        self.assertTrue(res["usb_layout"]["gpt_verified"])

        # Criterion 7: Save redacted diagnostic log to USB logs dir
        log_res = lub.export_install_error_log(
            "Install failed for user alice@example.com on 192.168.1.42 path /home/alice/secret.key\n",
            self.tmp / "usb-logs",
        )
        saved = Path(log_res["dest"]).read_text(encoding="utf-8")
        self.assertNotIn("alice@example.com", saved)
        self.assertNotIn("192.168.1.42", saved)
        self.assertNotIn("/home/alice/", saved)

        # Tampered live-USB tree fails closed
        (self.usb_tree / "live" / "rootfs.squashfs").write_bytes(b"TAMPERED")
        with self.assertRaises(lut.LiveUsbTrustError):
            lub.verify_and_build_live_usb(
                usb_tree_dir=self.usb_tree,
                keys_dir=self.keys_dir,
                output_image=self.tmp / "should-not-exist.img",
            )

    def test_unattended_install_timed_budget_and_healthy_ab_epoch_ratchet(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))
        target, meta, inst = self._install_epoch2("healthy")
        self.assertTrue(inst["ok"])
        self.assertTrue(inst["within_budget"])
        self.assertEqual(inst["ab_active_slot"], "a")
        self.assertEqual(inst["ab_min_security_epoch"], 2)

        # Stage epoch 3 into Slot B and commit healthy -> ratchets min_security_epoch to 3
        upd = lub.run_offline_ab_update_and_rollback_check(
            repart_dir=INSTALLER_DIR / "repart.d",
            target_image=target,
            metadata_dir=meta,
            update_bundle_dir=self.bundle_e3,
            keys_dir=self.keys_dir,
            mode="commit_healthy",
        )
        self.assertEqual(fds_before, set(os.listdir("/proc/self/fd")))
        self.assertTrue(upd["ok"])
        self.assertEqual(upd["final_active_slot"], "b")
        self.assertEqual(upd["final_min_security_epoch"], 3)
        self.assertTrue(upd["active_slot_untouched"])
        self.assertTrue(upd["target_slot_sha256_verified"])

        # Anti-downgrade: attempting to stage epoch 1 after epoch 3 must fail closed
        with self.assertRaises(asp.ABSlotPolicyError):
            lub.run_offline_ab_update_and_rollback_check(
                repart_dir=INSTALLER_DIR / "repart.d",
                target_image=target,
                metadata_dir=meta,
                update_bundle_dir=self.bundle_e1,
                keys_dir=self.keys_dir,
                mode="commit_healthy",
            )

    def test_ab_rollback_on_early_boot_failure_and_exhausted_tries(self) -> None:
        fds_before = set(os.listdir("/proc/self/fd"))

        # 1) Immediate early-boot health failure rollback
        t1, m1, _ = self._install_epoch2("fail-early")
        r1 = lub.run_offline_ab_update_and_rollback_check(
            repart_dir=INSTALLER_DIR / "repart.d",
            target_image=t1,
            metadata_dir=m1,
            update_bundle_dir=self.bundle_e3,
            keys_dir=self.keys_dir,
            mode="fail_early",
        )
        self.assertEqual(r1["outcome"], "rollback_to_fallback")
        self.assertEqual(r1["final_active_slot"], "a")
        self.assertEqual(r1["target_slot_state"], "bad")
        self.assertEqual(r1["final_min_security_epoch"], 2)

        # 2) Exhausted boot counter (tries_left: 3 -> 0) automatic rollback
        t2, m2, _ = self._install_epoch2("exhaust")
        r2 = lub.run_offline_ab_update_and_rollback_check(
            repart_dir=INSTALLER_DIR / "repart.d",
            target_image=t2,
            metadata_dir=m2,
            update_bundle_dir=self.bundle_e3,
            keys_dir=self.keys_dir,
            mode="exhaust_tries",
        )
        self.assertEqual(fds_before, set(os.listdir("/proc/self/fd")))
        self.assertEqual(r2["outcome"], "rollback_to_fallback")
        self.assertEqual(r2["final_active_slot"], "a")
        self.assertEqual(r2["target_slot_state"], "bad")
        self.assertEqual(r2["final_min_security_epoch"], 2)

    def test_timed_install_budget_exceeded_fails_closed(self) -> None:
        with self.assertRaises(lub.InstallBudgetExceededError):
            lub.run_unattended_live_install(
                usb_tree_dir=self.usb_tree,
                answer_path=self.answer_path,
                repart_dir=INSTALLER_DIR / "repart.d",
                allowlist_path=INSTALLER_DIR / "package_allowlist.toml",
                installed_packages=self.build_pkgs,
                bundle_dir=self.bundle_e2,
                keys_dir=self.keys_dir,
                disk_fixture=self.win_fixture,
                target_image=self.tmp / "slow.img",
                metadata_dir=self.tmp / "meta-slow",
                max_budget_seconds=900.0,
                simulated_elapsed_seconds=901.5,
            )

    def test_zero_network_imports_static_ast(self) -> None:
        forbidden = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
        tree = ast.parse((INSTALLER_DIR / "live_usb_builder.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_cli_build_usb_and_dev_refusal(self) -> None:
        p_ok = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "live_usb_builder.py"),
                "build-usb",
                "--usb-tree",
                str(self.usb_tree),
                "--keys-dir",
                str(self.keys_dir),
                "--output-image",
                str(self.tmp / "cli-live.img"),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertTrue(json.loads(p_ok.stdout)["ok"])

        p_dev = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(INSTALLER_DIR / "live_usb_builder.py"),
                "build-usb",
                "--usb-tree",
                str(self.usb_tree),
                "--keys-dir",
                str(self.keys_dir),
                "--output-image",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_dev.returncode, 2)


if __name__ == "__main__":
    unittest.main()
