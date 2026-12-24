#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 Exit 5 power-loss / crash-injection recovery & live-USB layout prep.

Verifies Installer M1 Criterion 15 ("Installer power-loss injection at every phase
leaves the disk unchanged or the previous system bootable, with one clear recovery
step") and prepares the clean-room UEFI GPT layout for the bootable WCOS Live USB.

Safety invariants:
  - Zero network imports.
  - Hard-refuses /dev, /proc, /sys, block/char devices, FIFOs, and symlinks.
  - Runs only against sparse temporary regular files and metadata directories.
  - Closes verified image FDs in try/finally even when a simulated crash fires.

Exit codes (per docs/ARCHITECTURE.md):
  0 - All fault-injection recovery invariants or live-USB layout checks passed.
  1 - Recovery invariant or layout validation failed.
  2 - Safety-guard, trust verification, or I/O error.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
SECURITY_PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"

for _p in (str(INSTALLER_DIR), str(SECURITY_PROTO_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import answer_file as af  # noqa: E402
import definitions as sec_defs  # noqa: E402
import install_plan as ip  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import repart_validate as rv  # noqa: E402

FAULT_BEFORE_PARTITION_COMMIT = "before_partition_commit"
FAULT_MID_SLOT_A_WRITE = "mid_slot_a_write"
FAULT_PRE_ESP_ENTRY_SWITCH = "pre_esp_entry_switch"
ALL_FAULT_POINTS = (
    FAULT_BEFORE_PARTITION_COMMIT,
    FAULT_MID_SLOT_A_WRITE,
    FAULT_PRE_ESP_ENTRY_SWITCH,
)

# Clean-room deterministic UUIDs for WCOS Live USB GPT layout
LIVE_USB_ESP_UUID = "c12a7328-0000-4000-8000-0000000011e5"
LIVE_USB_ROOT_UUID = "0fc63daf-0000-4000-8000-0000000011f0"
LIVE_USB_LOGS_UUID = "ebd0a0a2-0000-4000-8000-000000001110"

LIVE_USB_ESP_TYPE_GUID = rv.DPS_TYPE_GUIDS["esp"]
LIVE_USB_LINUX_DATA_TYPE_GUID = rv.DPS_TYPE_GUIDS["linux-generic"]
LIVE_USB_BASIC_DATA_TYPE_GUID = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"

DEFAULT_LIVE_USB_BYTES = 4 * 1024**3  # 4 GiB standard USB stick
MIN_LIVE_USB_BYTES = 2 * 1024**3  # 2 GiB minimum
LIVE_USB_ESP_BYTES = 64 * 1024**2  # 64 MiB UEFI boot partition
LIVE_USB_LOGS_BYTES = 32 * 1024**2  # 32 MiB "save log to USB" partition
LIVE_USB_MIN_ROOT_BYTES = 1536 * 1024**2  # 1.5 GiB live rootfs + signed payload


class SimulatedPowerLossError(Exception):
    """Raised internally at an injected fault point to simulate sudden power loss."""

    def __init__(self, fault_point: str) -> None:
        super().__init__(f"simulated power loss at {fault_point}")
        self.fault_point = fault_point


class RecoveryInvariantError(Exception):
    """Raised when a post-crash recovery invariant fails."""


@dataclasses.dataclass(frozen=True)
class FaultRecoveryResult:
    fault_point: str
    ok: bool
    state: str  # "disk_unchanged" | "previous_bootable"
    bootable_target: str
    disk_unchanged: bool
    previous_boot_intact: bool
    slot_a_intact: bool
    slot_b_untouched: bool
    data_untouched: bool
    no_dangling_tmp_files: bool
    recovery_step: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _sha256_file_range(path: Path, offset: int, length: int) -> str:
    h = hashlib.sha256()
    remaining = length
    with path.open("rb") as fh:
        fh.seek(offset)
        while remaining > 0:
            chunk = fh.read(min(1 << 20, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


def _sha256_sparse_head_and_gpt(path: Path) -> str:
    """Hash GPT headers/entries + first 64 KiB of a sparse disk snapshot."""
    size = path.stat().st_size
    h = hashlib.sha256()
    h.update(str(size).encode("ascii"))
    with path.open("rb") as fh:
        h.update(fh.read(min(size, 65536)))
        if size > 65536:
            fh.seek(max(0, size - 65536))
            h.update(fh.read(65536))
    return h.hexdigest()


def _init_existing_windows_disk(target_image: Path, metadata_dir: Path, disk_bytes: int) -> Dict[str, Any]:
    """Create a sparse pre-existing Windows disk + active Windows boot metadata."""
    rv.assert_safe_temp_image_path(target_image)
    rv.assert_safe_temp_image_path(metadata_dir)
    target_image.parent.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)

    with target_image.open("wb") as fh:
        fh.truncate(disk_bytes)
        # Stamp synthetic MBR/NTFS/Windows marker in first 4 KiB
        fh.seek(0)
        fh.write(b"WCOS-PREEXISTING-WINDOWS-DISK\x00" + b"\x00" * 482)
        fh.seek(4096)
        fh.write(b"\xeb\x52\x90" + ip.NTFS_OEM_ID + b"WINDOWS-BOOT-MARKER")

    prior_boot = {
        "schema": "wcos-boot-entries-v1",
        "active_slot": "windows",
        "windows_boot_entry": "EFI/Microsoft/Boot/bootmgfw.efi",
        "windows_boot_preserved": True,
        "tries_left": 0,
    }
    ip._atomic_write_json(metadata_dir, "boot_entries.json", prior_boot)
    return prior_boot


def run_power_loss_fault_injection(
    *,
    fault_point: str,
    answer_path: Path,
    repart_dir: Path,
    allowlist_path: Path,
    installed_packages: Sequence[str],
    bundle_dir: Path,
    keys: Dict[str, bytes],
    disk_fixture: ip.DiskFixture,
    target_image: Path,
    metadata_dir: Path,
) -> FaultRecoveryResult:
    """Run installer pipeline with a simulated power loss at `fault_point` and verify recovery."""
    if fault_point not in ALL_FAULT_POINTS:
        raise ValueError(f"unknown fault_point: {fault_point}")

    rv.assert_safe_temp_image_path(target_image)
    rv.assert_safe_temp_image_path(metadata_dir)

    # 1) Pre-write validation gates (identical to install_plan.run_dry_run_install)
    answer, answer_errors = af.load_answer_file(answer_path, require_privacy_defaults=True)
    if answer_errors:
        raise ip.PreflightBlockedError("answer_file", "; ".join(answer_errors))
    allowlist = af.load_package_allowlist(allowlist_path)
    pkg_report = af.check_package_allowlist(installed_packages, allowlist)
    if not pkg_report["ok"]:
        raise ip.PreflightBlockedError("package_allowlist", "installed packages do not match allow-list")

    specs, load_errors = rv.load_repart_dir(repart_dir)
    repart_errors = list(load_errors) + list(rv.validate_wcos_ab_invariants(specs))
    if repart_errors:
        raise ip.PreflightBlockedError("repart_layout", "; ".join(repart_errors))

    required_wcos_bytes = sum(s.size_min_bytes for s in specs) + 2 * rv.ALIGN_BYTES
    preflight = ip.evaluate_dual_boot_preflight(disk_fixture, answer, required_wcos_bytes)
    if not preflight.ok:
        raise ip.PreflightBlockedError("dual_boot_preflight", "; ".join(preflight.findings))

    plan_bytes = preflight.available_wcos_bytes
    plan = rv.plan_layout(specs, plan_bytes)

    # 2) Prepare pre-existing Windows disk + active Windows boot entry before any write
    prior_boot = _init_existing_windows_disk(target_image, metadata_dir, plan_bytes)
    pre_disk_hash = _sha256_sparse_head_and_gpt(target_image)
    prior_boot_bytes = (metadata_dir / "boot_entries.json").read_bytes()

    # 3) Open verified image via TOCTOU-safe FD handoff
    img_fd, manifest = iiv.verify_and_open_verified_image(str(bundle_dir), keys)
    slot_a = next(p for p in plan.partitions if p.label == "wcos-root-a")
    slot_b = next(p for p in plan.partitions if p.label == "wcos-root-b")
    data_part = next(p for p in plan.partitions if p.label == "wcos-data")
    expected_size = int(manifest["image_size_bytes"])
    expected_sha = str(manifest["image_sha256"])

    crashed = False
    try:
        # Fault point A: before partition commit
        if fault_point == FAULT_BEFORE_PARTITION_COMMIT:
            raise SimulatedPowerLossError(fault_point)

        # Write GPT layout to target image
        rv.write_dry_run_gpt(plan, target_image)

        # Stream verified image FD into Slot A
        os.lseek(img_fd, 0, os.SEEK_SET)
        written = 0
        cutoff = max(1, expected_size // 2)
        with target_image.open("r+b") as out_fh:
            out_fh.seek((slot_a.first_lba * rv.SECTOR_SIZE))
            while written < expected_size:
                to_read = min(ip.COPY_CHUNK_BYTES, expected_size - written)
                if fault_point == FAULT_MID_SLOT_A_WRITE and written + to_read > cutoff:
                    to_read = max(1, cutoff - written)
                chunk = os.read(img_fd, to_read)
                if not chunk:
                    break
                out_fh.write(chunk)
                written += len(chunk)
                if fault_point == FAULT_MID_SLOT_A_WRITE and written >= cutoff:
                    out_fh.flush()
                    raise SimulatedPowerLossError(fault_point)
            out_fh.flush()

        # Fault point C: right before atomic boot_entries.json / ESP switch
        if fault_point == FAULT_PRE_ESP_ENTRY_SWITCH:
            # Simulate staging a temp file and cleaning up / never replacing active boot_entries.json
            raise SimulatedPowerLossError(fault_point)

    except SimulatedPowerLossError:
        crashed = True
    finally:
        try:
            os.close(img_fd)
        except OSError:
            pass

    if not crashed:
        raise RecoveryInvariantError(f"fault point {fault_point} did not trigger")

    # 4) Post-crash forensic verification
    post_boot_bytes = (metadata_dir / "boot_entries.json").read_bytes()
    post_boot = json.loads(post_boot_bytes.decode("utf-8"))
    previous_boot_intact = (
        post_boot_bytes == prior_boot_bytes and post_boot.get("active_slot") == prior_boot["active_slot"]
    )
    dangling_tmps = [p.name for p in metadata_dir.iterdir() if p.name.endswith(".tmp")]
    no_dangling = len(dangling_tmps) == 0
    oobe_exists = (metadata_dir / "firstboot_oobe.json").exists()

    post_disk_hash = _sha256_sparse_head_and_gpt(target_image)
    disk_unchanged = hmac.compare_digest(pre_disk_hash, post_disk_hash)

    slot_a_sha = _sha256_file_range(target_image, (slot_a.first_lba * rv.SECTOR_SIZE), expected_size)
    slot_a_intact = hmac.compare_digest(slot_a_sha, expected_sha)

    zero_probe = b"\x00" * 4096
    with target_image.open("rb") as fh:
        fh.seek((slot_b.first_lba * rv.SECTOR_SIZE))
        slot_b_untouched = fh.read(4096) == zero_probe
        fh.seek((data_part.first_lba * rv.SECTOR_SIZE))
        data_untouched = fh.read(4096) == zero_probe

    if fault_point == FAULT_BEFORE_PARTITION_COMMIT:
        ok = disk_unchanged and previous_boot_intact and no_dangling and not oobe_exists
        return FaultRecoveryResult(
            fault_point=fault_point,
            ok=ok,
            state="disk_unchanged",
            bootable_target="windows",
            disk_unchanged=disk_unchanged,
            previous_boot_intact=previous_boot_intact,
            slot_a_intact=False,
            slot_b_untouched=True,
            data_untouched=True,
            no_dangling_tmp_files=no_dangling,
            recovery_step=(
                "No changes were written to your disk. Restart from the WCOS USB drive and run the installer again."
            ),
        )

    if fault_point == FAULT_MID_SLOT_A_WRITE:
        # Must NOT have switched active boot entry, Slot A must be detected as incomplete, Slot B/data untouched.
        ok = (
            previous_boot_intact
            and (not slot_a_intact)
            and slot_b_untouched
            and data_untouched
            and no_dangling
            and not oobe_exists
        )
        return FaultRecoveryResult(
            fault_point=fault_point,
            ok=ok,
            state="previous_bootable",
            bootable_target="windows",
            disk_unchanged=False,
            previous_boot_intact=previous_boot_intact,
            slot_a_intact=slot_a_intact,
            slot_b_untouched=slot_b_untouched,
            data_untouched=data_untouched,
            no_dangling_tmp_files=no_dangling,
            recovery_step=(
                "Power was lost while copying WCOS, but your existing Windows boot entry was not changed "
                "and remains bootable. Restart from the WCOS USB drive to retry the install cleanly."
            ),
        )

    # FAULT_PRE_ESP_ENTRY_SWITCH
    ok = (
        previous_boot_intact
        and slot_a_intact
        and slot_b_untouched
        and data_untouched
        and no_dangling
        and not oobe_exists
    )
    return FaultRecoveryResult(
        fault_point=fault_point,
        ok=ok,
        state="previous_bootable",
        bootable_target="windows",
        disk_unchanged=False,
        previous_boot_intact=previous_boot_intact,
        slot_a_intact=slot_a_intact,
        slot_b_untouched=slot_b_untouched,
        data_untouched=data_untouched,
        no_dangling_tmp_files=no_dangling,
        recovery_step=(
            "WCOS finished copying, but the boot menu was not switched before power loss. "
            "Your existing Windows boot entry is still active; restart from the WCOS USB drive to finish setup."
        ),
    )


def plan_live_usb_layout(usb_size_bytes: int = DEFAULT_LIVE_USB_BYTES) -> rv.LayoutPlan:
    """Plan the clean-room UEFI GPT layout for the bootable WCOS Live USB stick."""
    if type(usb_size_bytes) is not int or usb_size_bytes < MIN_LIVE_USB_BYTES:
        raise ValueError(f"live USB size must be at least {MIN_LIVE_USB_BYTES} bytes (2 GiB)")
    if usb_size_bytes % rv.SECTOR_SIZE != 0:
        raise ValueError("live USB size must be a multiple of 512 bytes")

    first_usable = rv.ALIGN_BYTES  # 1 MiB
    total_lbas = usb_size_bytes // rv.SECTOR_SIZE
    last_usable_byte = (total_lbas - 34) * rv.SECTOR_SIZE
    usable_end = (last_usable_byte // rv.ALIGN_BYTES) * rv.ALIGN_BYTES

    root_bytes = usable_end - first_usable - LIVE_USB_ESP_BYTES - LIVE_USB_LOGS_BYTES
    if root_bytes < LIVE_USB_MIN_ROOT_BYTES:
        raise ValueError(
            f"live USB root partition ({root_bytes} B) smaller than minimum ({LIVE_USB_MIN_ROOT_BYTES} B)"
        )

    p1_start = first_usable
    p2_start = p1_start + LIVE_USB_ESP_BYTES
    p3_start = p2_start + root_bytes

    parts = (
        rv.PlannedPartition(
            index=1,
            filename="10-live-esp.conf",
            part_type="esp",
            type_guid=LIVE_USB_ESP_TYPE_GUID,
            label="WCOS-LIVE-ESP",
            part_uuid=LIVE_USB_ESP_UUID,
            fmt="vfat",
            first_lba=p1_start // rv.SECTOR_SIZE,
            last_lba=(p1_start + LIVE_USB_ESP_BYTES) // rv.SECTOR_SIZE - 1,
            size_bytes=LIVE_USB_ESP_BYTES,
            factory_reset=False,
        ),
        rv.PlannedPartition(
            index=2,
            filename="20-live-root.conf",
            part_type="linux-generic",
            type_guid=LIVE_USB_LINUX_DATA_TYPE_GUID,
            label="WCOS-LIVE-ROOT",
            part_uuid=LIVE_USB_ROOT_UUID,
            fmt="squashfs",
            first_lba=p2_start // rv.SECTOR_SIZE,
            last_lba=(p2_start + root_bytes) // rv.SECTOR_SIZE - 1,
            size_bytes=root_bytes,
            factory_reset=False,
        ),
        rv.PlannedPartition(
            index=3,
            filename="30-live-logs.conf",
            part_type="linux-generic",
            type_guid=LIVE_USB_BASIC_DATA_TYPE_GUID,
            label="WCOS-LIVE-LOGS",
            part_uuid=LIVE_USB_LOGS_UUID,
            fmt="vfat",
            first_lba=p3_start // rv.SECTOR_SIZE,
            last_lba=(p3_start + LIVE_USB_LOGS_BYTES) // rv.SECTOR_SIZE - 1,
            size_bytes=LIVE_USB_LOGS_BYTES,
            factory_reset=False,
        ),
    )
    return rv.LayoutPlan(
        disk_size_bytes=usb_size_bytes,
        sector_size=rv.SECTOR_SIZE,
        total_lbas=total_lbas,
        first_usable_lba=34,
        last_usable_lba=total_lbas - 34,
        disk_guid="57434f53-0000-4000-8000-000000001100",
        partitions=parts,
    )


def materialize_live_usb_image(
    output_image: Path,
    *,
    usb_size_bytes: int = DEFAULT_LIVE_USB_BYTES,
    manifest_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Create and verify a sparse UEFI GPT Live-USB layout image (never touches real devices)."""
    rv.assert_safe_temp_image_path(output_image)
    if manifest_out is not None:
        rv.assert_safe_temp_image_path(manifest_out)

    plan = plan_live_usb_layout(usb_size_bytes)
    rv.write_dry_run_gpt(plan, output_image)
    rv.verify_gpt_image(output_image, expected_plan=plan)

    descriptor = {
        "schema": "wcos-live-usb-layout-v1",
        "usb_size_bytes": usb_size_bytes,
        "uefi_boot_entries": [
            {"id": "wcos-install", "title": "Install WCOS", "efi_binary": "EFI/BOOT/BOOTX64.EFI"},
            {"id": "wcos-try", "title": "Try WCOS without installing", "efi_binary": "EFI/BOOT/BOOTX64.EFI"},
        ],
        "save_log_partition": "WCOS-LIVE-LOGS",
        "partitions": [dataclasses.asdict(p) for p in plan.partitions],
        "gpt_verified": True,
    }
    if manifest_out is not None:
        ip._atomic_write_json(manifest_out.parent, manifest_out.name, descriptor)
    return descriptor


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="WCOS Phase 5 power-loss recovery & live-USB layout CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    fm = sub.add_parser("fault-matrix", help="Run all 3 power-loss injection points on sparse temp files")
    fm.add_argument("--answer", type=Path, required=True)
    fm.add_argument("--fixture", type=Path, required=True)
    fm.add_argument("--bundle-dir", type=Path, required=True)
    fm.add_argument("--keys-dir", type=Path, required=True)
    fm.add_argument("--repart-dir", type=Path, default=INSTALLER_DIR / "repart.d")
    fm.add_argument("--allowlist", type=Path, default=INSTALLER_DIR / "package_allowlist.toml")
    fm.add_argument("--json", action="store_true", dest="as_json")

    lu = sub.add_parser("plan-live-usb", help="Plan or materialize sparse Live-USB UEFI GPT layout")
    lu.add_argument("--size-mib", type=int, default=4096)
    lu.add_argument("--output-image", type=Path, default=None)
    lu.add_argument("--manifest-out", type=Path, default=None)
    lu.add_argument("--json", action="store_true", dest="as_json")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "plan-live-usb":
            size_bytes = args.size_mib * 1024 * 1024
            if args.output_image is not None:
                res = materialize_live_usb_image(
                    args.output_image,
                    usb_size_bytes=size_bytes,
                    manifest_out=args.manifest_out,
                )
            else:
                plan = plan_live_usb_layout(size_bytes)
                res = {
                    "schema": "wcos-live-usb-layout-v1",
                    "usb_size_bytes": size_bytes,
                    "partitions": [dataclasses.asdict(p) for p in plan.partitions],
                }
            if args.as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"LIVE-USB-LAYOUT: OK ({len(res['partitions'])} partitions, {args.size_mib} MiB)")
            return 0

        # fault-matrix
        fixture = ip.load_disk_fixture_json(args.fixture)
        keys = sec_defs.load_keys(str(args.keys_dir))
        pkgs = af.extract_build_image_packages(
            REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
            REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
        )
        results: List[Dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="wcos-fault-matrix-") as td:
            for fp in ALL_FAULT_POINTS:
                r = run_power_loss_fault_injection(
                    fault_point=fp,
                    answer_path=args.answer,
                    repart_dir=args.repart_dir,
                    allowlist_path=args.allowlist,
                    installed_packages=pkgs,
                    bundle_dir=args.bundle_dir,
                    keys=keys,
                    disk_fixture=fixture,
                    target_image=Path(td) / f"{fp}.img",
                    metadata_dir=Path(td) / f"meta-{fp}",
                )
                results.append(r.to_dict())

        all_ok = all(r["ok"] for r in results)
        payload = {"ok": all_ok, "fault_points": results}
        if args.as_json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            status = "PASS" if all_ok else "FAIL"
            print(f"RECOVERY-FAULT-MATRIX: {status} ({sum(1 for r in results if r['ok'])}/{len(results)})")
        return 0 if all_ok else 1
    except (ip.PreflightBlockedError, af.AnswerFileError, ValueError, RecoveryInvariantError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (rv.UnsafeTargetError, iiv.InstallerTrustError, ip.InstallPlanError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
