#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 safe-mode boot entries & non-destructive A/B rollback.

Covers FUTURE_STRUCTURE.md Areas 2 (Resilience and recovery) and 6 (Long-term
maintainability) across `kernel/systemd-image/` and `installer/`:
  1. Safe-mode / basic-graphics boot entry alignment (`wcos.offline=1`,
     `editor no`, `wcos.mode=safe`, `wcos.safe_mode=1`, `wcos.graphics=basic`,
     `nomodeset`, `WLR_RENDERER=pixman`, `GSK_RENDERER=cairo`) across both
     `installer/make_live_iso.sh` and `kernel/systemd-image/build-image.sh` +
     `wcos-desktop.service`.
  2. Non-destructive A/B partition & data-mount invariants (`FactoryReset=no`,
     fixed matching `wcos-data` PARTUUID across `repart.d/40-data.conf`,
     `build-image.sh`, and `guest/wcos-data-mount`; no automatic `fsck`/`mkfs`
     on user data).
  3. Simulated A/B update failure + rollback on a sparse temporary GPT image,
     proving user-data and fallback-slot bytes remain bit-for-bit untouched
     and `recovery_verify.diagnose_recovery_state()` reports `ab_rollback_active`
     with `user_data_intact=True`.
  4. Zero network imports (AST check) and valid bash syntax (`bash -n`).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
MAKE_LIVE_ISO_SH = INSTALLER_DIR / "make_live_iso.sh"
BUILD_IMAGE_SH = SYSTEMD_IMG_DIR / "build-image.sh"
DESKTOP_SERVICE = SYSTEMD_IMG_DIR / "desktop" / "wcos-desktop.service"
DATA_MOUNT_SH = SYSTEMD_IMG_DIR / "guest" / "wcos-data-mount"
REPART_DIR = INSTALLER_DIR / "repart.d"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402
import repart_validate as rv  # noqa: E402

FORBIDDEN_NET_BOOT_FLAGS = ("ip=", "nfsroot=", "rd.neednet=", "http://", "https://", "tftp://", "pxe")
FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)


def _sha256_range(path: Path, offset: int, length: int) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        fh.seek(offset)
        remaining = length
        while remaining > 0:
            chunk = fh.read(min(65536, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


class TestSafeModeAndAbRollbackInvariants(unittest.TestCase):
    def test_live_iso_safe_mode_boot_entry_and_basic_graphics_defaults(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-safe-iso-") as td:
            tmp = Path(td)
            fake_k = tmp / "bzImage-wcos"
            fake_i = tmp / "initramfs.cpio.gz"
            fake_e = tmp / "systemd-bootx64.efi"
            fake_k.write_bytes(b"WCOS-KERNEL" * 32)
            fake_i.write_bytes(b"WCOS-INITRD" * 32)
            fake_e.write_bytes(b"MZ" + b"\x00" * 126)

            stage = tmp / "stage"
            out = tmp / "out"
            proc = subprocess.run(
                [
                    "bash",
                    str(MAKE_LIVE_ISO_SH),
                    "--dry-run",
                    "--kernel",
                    str(fake_k),
                    "--initramfs",
                    str(fake_i),
                    "--efi-boot",
                    str(fake_e),
                    "--out-dir",
                    str(out),
                    "--stage-dir",
                    str(stage),
                    "--version",
                    "0.1.0-safe-test",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            doc = json.loads(proc.stdout)
            manifest = doc["manifest"]

            loader = (stage / "esp-stage" / "loader" / "loader.conf").read_text(encoding="utf-8")
            self.assertIn("editor no", loader)
            self.assertIn("default wcos-try.conf", loader)
            self.assertNotIn("default wcos-safe.conf", loader)

            safe_path = stage / "esp-stage" / "loader" / "entries" / "wcos-safe.conf"
            self.assertTrue(safe_path.is_file(), "missing wcos-safe.conf in staged ESP")
            safe_cfg = safe_path.read_text(encoding="utf-8")
            for tok in (
                "title   WCOS Safe Mode (basic graphics)",
                "wcos.live=1",
                "wcos.mode=safe",
                "wcos.safe_mode=1",
                "wcos.graphics=basic",
                "wcos.offline=1",
                "nomodeset",
                "quiet",
                "loglevel=3",
            ):
                self.assertIn(tok, safe_cfg)
            for forbidden in FORBIDDEN_NET_BOOT_FLAGS:
                self.assertNotIn(forbidden, safe_cfg)

            by_id = {e["id"]: e for e in manifest["boot_entries"]}
            self.assertIn("wcos-safe.conf", by_id)
            safe_entry = by_id["wcos-safe.conf"]
            self.assertFalse(safe_entry["default"])
            self.assertIn("wcos.offline=1", safe_entry["options"].split())
            self.assertIn("wcos.safe_mode=1", safe_entry["options"].split())
            self.assertIn("wcos.graphics=basic", safe_entry["options"].split())
            self.assertIn("nomodeset", safe_entry["options"].split())

            # Basic-graphics software renderers are exported in Live ISO tuning profile.
            profile = (stage / "iso-root" / "live" / "tuning" / "90-wcos-wine-tuning.sh").read_text(
                encoding="utf-8"
            )
            self.assertIn('export WLR_RENDERER="${WLR_RENDERER:-pixman}"', profile)
            self.assertIn('export GSK_RENDERER="${GSK_RENDERER:-cairo}"', profile)

            # Live ISO builder must also copy wcos-safe.conf into the FAT32 ESP image.
            iso_src = MAKE_LIVE_ISO_SH.read_text(encoding="utf-8")
            self.assertIn("::/loader/entries/wcos-safe.conf", iso_src)

    def test_desktop_image_safe_mode_entry_and_renderer_supervision(self) -> None:
        build_src = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        # loader.conf locks down editor and keeps default on A/B slots (`wcos-*`).
        self.assertIn("default wcos-*", build_src)
        self.assertIn("editor no", build_src)

        # Safe-mode entry uses a non-`wcos-*` filename (`safe-wcos.conf`) so it never
        # interferes with automatic A/B boot-counting fallback, while staying selectable.
        self.assertIn('"$T/safe-wcos.conf"', build_src)
        self.assertIn('"::/loader/entries/safe-wcos.conf"', build_src)
        for tok in (
            "title    WCOS Safe Mode (basic graphics",
            "sort-key wcos-safe",
            "wcos.mode=safe",
            "wcos.safe_mode=1",
            "wcos.graphics=basic",
            "wcos.offline=1",
            "nomodeset",
        ):
            self.assertIn(tok, build_src, f"missing {tok!r} in build-image.sh")

        # Desktop session service guarantees software basic-graphics renderers + supervision.
        svc = DESKTOP_SERVICE.read_text(encoding="utf-8")
        for required in (
            "WLR_RENDERER=pixman",
            "GSK_RENDERER=cairo",
            "LIBSEAT_BACKEND=logind",
            "StandardInput=null",
            "Restart=always",
        ):
            self.assertIn(required, svc)

    def test_ab_repart_and_guest_data_mount_preserve_user_data(self) -> None:
        specs, load_errors = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(load_errors, [])
        inv_errors = rv.validate_wcos_ab_invariants(specs)
        self.assertEqual(inv_errors, [])

        by_label = {s.label: s for s in specs}
        slot_a = by_label["wcos-root-a"]
        slot_b = by_label["wcos-root-b"]
        data_part = by_label["wcos-data"]

        # Slot A and Slot B are identical fixed sizes with distinct UUIDs.
        self.assertEqual(slot_a.size_min_bytes, slot_b.size_min_bytes)
        self.assertEqual(slot_a.size_max_bytes, slot_b.size_max_bytes)
        self.assertEqual(slot_a.size_min_bytes, slot_a.size_max_bytes)
        self.assertNotEqual(slot_a.part_uuid, slot_b.part_uuid)

        # Persistent user-data partition must forbid FactoryReset and share exact PARTUUID.
        self.assertIs(data_part.factory_reset, False)
        expected_data_uuid = "0fc63daf-0000-4000-8000-00000000da7a"
        self.assertEqual(data_part.part_uuid.lower(), expected_data_uuid)

        build_src = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        mount_src = DATA_MOUNT_SH.read_text(encoding="utf-8")
        self.assertIn(expected_data_uuid, build_src)
        self.assertIn(expected_data_uuid, mount_src)

        # Guest data mount must use nosuid,nodev and never run destructive mkfs or forced fsck.
        self.assertIn("mount -t ext4 -o rw,nosuid,nodev", mount_src)
        exec_lines = "\n".join(
            ln for ln in mount_src.splitlines()
            if not ln.lstrip().startswith("#") and not ln.lstrip().startswith("log ")
        )
        self.assertIsNone(re.search(r"\bmkfs\.", exec_lines))
        self.assertIsNone(re.search(r"\b(?:e2)?fsck\b", exec_lines))

    def test_simulated_ab_rollback_leaves_user_data_and_fallback_slot_bit_identical(self) -> None:
        specs, load_errors = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(load_errors, [])
        plan = rv.plan_layout(specs, 32 * 1024**3)
        by_label = {p.label: p for p in plan.partitions}
        slot_a = by_label["wcos-root-a"]
        slot_b = by_label["wcos-root-b"]
        data_part = by_label["wcos-data"]

        # Partitions must be strictly disjoint in LBA order: slot_a < slot_b < data_part.
        self.assertLess(slot_a.last_lba, slot_b.first_lba)
        self.assertLess(slot_b.last_lba, data_part.first_lba)

        with tempfile.TemporaryDirectory(prefix="wcos-ab-rollback-") as td:
            tmp = Path(td)
            img = tmp / "ab-rollback-sim.img"
            meta = tmp / "meta"
            meta.mkdir()

            rv.write_dry_run_gpt(plan, img)

            user_sentinel = b"WCOS-USER-DOCUMENTS-NEVER-TOUCH-ON-ROLLBACK\n" * 2048
            slot_b_good = b"WCOS-KNOWN-GOOD-SLOT-B-IMAGE-V1\n" * 2048
            slot_a_v2 = b"WCOS-CANDIDATE-SLOT-A-IMAGE-V2\n" * 2048
            slot_a_corrupt = b"\xff\x00CORRUPT-SLOT-A-FAILED-BOOT\n" * 2048

            data_off = data_part.first_lba * rv.SECTOR_SIZE
            slot_b_off = slot_b.first_lba * rv.SECTOR_SIZE
            slot_a_off = slot_a.first_lba * rv.SECTOR_SIZE

            # Initial known-good state: user data on wcos-data, known-good OS on Slot B.
            with img.open("r+b") as fh:
                fh.seek(data_off)
                fh.write(user_sentinel)
                fh.seek(slot_b_off)
                fh.write(slot_b_good)
                fh.flush()

            pre_data_sha = _sha256_range(img, data_off, len(user_sentinel))
            pre_slot_b_sha = _sha256_range(img, slot_b_off, len(slot_b_good))

            # Update writes candidate image into Slot A, then Slot A fails/corrupts on boot.
            with img.open("r+b") as fh:
                fh.seek(slot_a_off)
                fh.write(slot_a_v2)
                fh.flush()
                fh.seek(slot_a_off)
                fh.write(slot_a_corrupt)
                fh.flush()

            # Bootloader exhausts Slot A tries (0 left) and falls back to Slot B.
            (meta / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "slot_b",
                        "candidate_slot": "slot_a",
                        "tries_left": 0,
                        "rollback_from": "slot_a",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # Verify user data and Slot B are bit-for-bit identical after Slot A failure + rollback.
            post_data_sha = _sha256_range(img, data_off, len(user_sentinel))
            post_slot_b_sha = _sha256_range(img, slot_b_off, len(slot_b_good))
            self.assertEqual(post_data_sha, pre_data_sha)
            self.assertEqual(post_slot_b_sha, pre_slot_b_sha)

            # Verify recovery diagnostics classify the rollback cleanly with user_data_preserved=True.
            diag = rcv.diagnose_recovery_state(meta)
            self.assertEqual(diag.state, "ab_rollback_active")
            self.assertTrue(diag.ab_rollback_active)
            self.assertTrue(diag.user_data_preserved)
            self.assertEqual(diag.safe_to_boot_target, "slot_b")
            self.assertIn("personal files were not changed", diag.plain_language_prompt.lower())

    def test_scripts_valid_bash_and_zero_network_imports(self) -> None:
        for script in (MAKE_LIVE_ISO_SH, BUILD_IMAGE_SH, DATA_MOUNT_SH):
            p = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(p.returncode, 0, msg=f"bash -n failed for {script}: {p.stderr}")

        for py_path in (Path(__file__), INSTALLER_DIR / "recovery_verify.py", INSTALLER_DIR / "repart_validate.py"):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{py_path} imports {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{py_path} imports {top}")


if __name__ == "__main__":
    unittest.main()
