#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for WCOS Phase 5 systemd-repart A/B layout & validator.

Run with:
  python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
REPART_DIR = INSTALLER_DIR / "repart.d"
VALIDATOR_SCRIPT = INSTALLER_DIR / "repart_validate.py"

sys.path.insert(0, str(INSTALLER_DIR))
import repart_validate as rv  # noqa: E402


class TestRepartLayout(unittest.TestCase):
    def test_shipped_repart_dir_passes_all_invariants(self) -> None:
        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [])
        self.assertEqual(len(defs), 4)
        self.assertEqual(rv.validate_wcos_ab_invariants(defs), [])

        names = [d.filename for d in defs]
        self.assertEqual(
            names,
            ["10-esp.conf", "20-root-a.conf", "30-root-b.conf", "40-data.conf"],
        )
        self.assertEqual([d.part_type for d in defs], ["esp", "root-x86-64", "root-x86-64", "linux-generic"])
        self.assertEqual(defs[1].size_min_bytes, defs[2].size_min_bytes)
        self.assertEqual(defs[1].size_max_bytes, defs[2].size_max_bytes)
        self.assertIs(defs[3].factory_reset, False)

    def test_uuids_match_systemd_image_build_script(self) -> None:
        build_sh = (REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh").read_text(
            encoding="utf-8"
        )
        esp_m = re.search(r'^ESP_UUID="([^"]+)"', build_sh, re.M)
        root_m = re.search(r'^ROOT_UUID="([^"]+)"', build_sh, re.M)
        data_m = re.search(r'^DATA_UUID="([^"]+)"', build_sh, re.M)
        self.assertIsNotNone(esp_m)
        self.assertIsNotNone(root_m)
        self.assertIsNotNone(data_m)

        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [])
        by_label = {d.label: d for d in defs}
        self.assertEqual(by_label["WCOS-ESP"].part_uuid, esp_m.group(1))
        self.assertEqual(by_label["wcos-root-a"].part_uuid, root_m.group(1))
        self.assertEqual(by_label["wcos-data"].part_uuid, data_m.group(1))
        self.assertNotEqual(
            by_label["wcos-root-a"].part_uuid, by_label["wcos-root-b"].part_uuid
        )

    def test_plan_layout_32g_and_64g_alignment_and_growth(self) -> None:
        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [])

        plan32 = rv.plan_layout(defs, 32 * 1024**3)
        plan64 = rv.plan_layout(defs, 64 * 1024**3)

        for plan in (plan32, plan64):
            self.assertEqual(len(plan.partitions), 4)
            prev_end = plan.first_usable_lba - 1
            for p in plan.partitions:
                self.assertEqual((p.first_lba * rv.SECTOR_SIZE) % rv.ALIGN_BYTES, 0)
                self.assertEqual(p.size_bytes % rv.ALIGN_BYTES, 0)
                self.assertGreater(p.first_lba, prev_end)
                self.assertLessEqual(p.last_lba, plan.last_usable_lba)
                prev_end = p.last_lba

            # ESP=512 MiB, Slot A=8 GiB, Slot B=8 GiB
            self.assertEqual(plan.partitions[0].size_bytes, 512 * 1024**2)
            self.assertEqual(plan.partitions[1].size_bytes, 8 * 1024**3)
            self.assertEqual(plan.partitions[2].size_bytes, 8 * 1024**3)

        # Data partition grows by exactly +32 GiB on the 64 GiB disk.
        self.assertEqual(
            plan64.partitions[3].size_bytes - plan32.partitions[3].size_bytes,
            32 * 1024**3,
        )

    def test_plan_layout_rejects_too_small_disk(self) -> None:
        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [])
        with self.assertRaises(rv.LayoutValidationError):
            rv.plan_layout(defs, 16 * 1024**3)

    def test_sparse_temp_gpt_write_verify_and_slot_isolation(self) -> None:
        defs, findings = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(findings, [])
        plan = rv.plan_layout(defs, 32 * 1024**3)

        with tempfile.TemporaryDirectory(prefix="wcos-repart-test-") as tmpdir:
            img = Path(tmpdir) / "virtual-disk.img"
            rv.write_dry_run_gpt(plan, img)
            # Sparse file: logical size is 32 GiB, actual allocated blocks are tiny (< 1 MiB).
            st = img.stat()
            self.assertEqual(st.st_size, 32 * 1024**3)
            self.assertLess(st.st_blocks * 512, 1024 * 1024)

            parsed = rv.verify_gpt_image(img, expected_plan=plan)
            self.assertEqual(len(parsed), 4)
            self.assertEqual(
                [p["label"] for p in parsed],
                ["WCOS-ESP", "wcos-root-a", "wcos-root-b", "wcos-data"],
            )

            # Prove Installer M1 criterion 16: re-imaging Slot B never touches Slot A or data.
            rv.verify_slot_reimage_isolation(plan, img)

            # Also verify re-imaging Slot A never touches Slot B or data.
            slot_a, slot_b, data_p = plan.partitions[1], plan.partitions[2], plan.partitions[3]
            marker_b = b"SLOT-B-KEEP-ALIVE-1234"
            marker_data = b"USER-DATA-PRESERVED-5678"
            with img.open("r+b") as fh:
                fh.seek(slot_b.start_byte)
                fh.write(marker_b)
                fh.seek(data_p.start_byte)
                fh.write(marker_data)
                fh.seek(slot_a.start_byte)
                fh.write(b"SLOT-A-NEW-IMAGE-9999")
                fh.seek(slot_a.end_byte_exclusive - 21)
                fh.write(b"SLOT-A-NEW-IMAGE-9999")

                fh.seek(slot_b.start_byte)
                self.assertEqual(fh.read(len(marker_b)), marker_b)
                fh.seek(data_p.start_byte)
                self.assertEqual(fh.read(len(marker_data)), marker_data)

            rv.verify_gpt_image(img, expected_plan=plan)

    def test_corrupted_gpt_crc_and_backup_mismatch_detected(self) -> None:
        defs, _ = rv.load_repart_dir(REPART_DIR)
        plan = rv.plan_layout(defs, 32 * 1024**3)

        with tempfile.TemporaryDirectory(prefix="wcos-repart-corrupt-") as tmpdir:
            img = Path(tmpdir) / "corrupt.img"
            rv.write_dry_run_gpt(plan, img)

            # Corrupt a byte in primary GPT header (invalidates header CRC32).
            with img.open("r+b") as fh:
                fh.seek(rv.SECTOR_SIZE + 56)
                orig = fh.read(1)
                fh.seek(rv.SECTOR_SIZE + 56)
                fh.write(bytes([orig[0] ^ 0xFF]))

            with self.assertRaises(rv.GptVerificationError):
                rv.verify_gpt_image(img, expected_plan=plan)

            # Rewrite cleanly, then corrupt backup partition array.
            rv.write_dry_run_gpt(plan, img)
            backup_table_off = (plan.total_lbas - 1 - rv.GPT_TABLE_SECTORS) * rv.SECTOR_SIZE
            with img.open("r+b") as fh:
                fh.seek(backup_table_off + 64)
                orig = fh.read(1)
                fh.seek(backup_table_off + 64)
                fh.write(bytes([orig[0] ^ 0x01]))

            with self.assertRaises(rv.GptVerificationError):
                rv.verify_gpt_image(img, expected_plan=plan)

    def test_safety_guard_refuses_devices_and_symlinks_to_dev(self) -> None:
        for bad in ("/dev/sda", "/dev/null", "/dev/loop0", "/proc/self/mem", "/sys/block"):
            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(Path(bad))

        with tempfile.TemporaryDirectory(prefix="wcos-repart-sym-") as tmpdir:
            sym = Path(tmpdir) / "sneaky.img"
            os.symlink("/dev/null", sym)
            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(sym)

    def _copy_repart_to(self, dst: Path) -> None:
        shutil.copytree(REPART_DIR, dst)

    def test_negative_invariants(self) -> None:
        # 1) Missing Slot B
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "repart.d"
            self._copy_repart_to(d)
            (d / "30-root-b.conf").unlink()
            defs, parse_findings = rv.load_repart_dir(d)
            self.assertEqual(parse_findings, [])
            inv = rv.validate_wcos_ab_invariants(defs)
            self.assertTrue(any("2 root-x86-64" in f for f in inv), inv)

        # 2) Mismatched Slot A vs Slot B size
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "repart.d"
            self._copy_repart_to(d)
            p = d / "30-root-b.conf"
            p.write_text(p.read_text(encoding="utf-8").replace("8G", "10G"), encoding="utf-8")
            defs, parse_findings = rv.load_repart_dir(d)
            self.assertEqual(parse_findings, [])
            inv = rv.validate_wcos_ab_invariants(defs)
            self.assertTrue(any("sizes must match" in f for f in inv), inv)

        # 3) Duplicate UUID between Slot A and Slot B
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "repart.d"
            self._copy_repart_to(d)
            p = d / "30-root-b.conf"
            p.write_text(
                p.read_text(encoding="utf-8").replace("0000000000b2", "0000000000a1"),
                encoding="utf-8",
            )
            defs, parse_findings = rv.load_repart_dir(d)
            self.assertEqual(parse_findings, [])
            inv = rv.validate_wcos_ab_invariants(defs)
            self.assertTrue(any("duplicate partition UUID" in f for f in inv), inv)

        # 4) FactoryReset=yes on persistent data partition
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "repart.d"
            self._copy_repart_to(d)
            p = d / "40-data.conf"
            p.write_text(
                p.read_text(encoding="utf-8").replace("FactoryReset=no", "FactoryReset=yes"),
                encoding="utf-8",
            )
            defs, parse_findings = rv.load_repart_dir(d)
            self.assertEqual(parse_findings, [])
            inv = rv.validate_wcos_ab_invariants(defs)
            self.assertTrue(any("FactoryReset=no" in f for f in inv), inv)

        # 5) Unknown key + oversized label + SizeMinBytes > SizeMaxBytes
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir) / "repart.d"
            self._copy_repart_to(d)
            bad = d / "10-esp.conf"
            bad.write_text(
                "[Partition]\n"
                "Type=esp\n"
                f"Label={'A' * 37}\n"
                "UUID=not-a-uuid\n"
                "Format=vfat\n"
                "SizeMinBytes=2G\n"
                "SizeMaxBytes=1G\n"
                "UnknownDirective=foo\n",
                encoding="utf-8",
            )
            _, parse_findings = rv.load_repart_dir(d)
            self.assertTrue(any("unsupported repart.d key" in f for f in parse_findings), parse_findings)
            self.assertTrue(any("36 UTF-16" in f for f in parse_findings), parse_findings)
            self.assertTrue(any("invalid UUID" in f for f in parse_findings), parse_findings)
            self.assertTrue(any("exceeds SizeMaxBytes" in f for f in parse_findings), parse_findings)

    def test_cli_exit_codes_and_json_output(self) -> None:
        # Exit 0 on valid shipped layout with --verify-temp-gpt --json
        ok_proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(VALIDATOR_SCRIPT),
                "--verify-temp-gpt",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        payload = json.loads(ok_proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["gpt_verified"])
        self.assertTrue(payload["slot_reimage_isolation_verified"])
        self.assertEqual(len(payload["plan"]["partitions"]), 4)

        # Exit 1 when target virtual disk is too small
        small_proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(VALIDATOR_SCRIPT),
                "--disk-size",
                "16G",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(small_proc.returncode, 1, small_proc.stderr)
        self.assertFalse(json.loads(small_proc.stdout)["ok"])

        # Exit 2 when safety guard blocks /dev/null
        dev_proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(VALIDATOR_SCRIPT),
                "--dry-run-image",
                "/dev/null",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dev_proc.returncode, 2, dev_proc.stderr)
        self.assertIn("refusing", dev_proc.stderr)


if __name__ == "__main__":
    unittest.main()
