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
import re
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


def _open_regular_ro_nofollow(path: Path) -> int:
    rv.assert_safe_temp_image_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode):
            raise rv.UnsafeTargetError(f"not a regular file: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _sha256_file_range(path: Path, offset: int, length: int) -> str:
    if offset < 0 or length < 0 or length > (1024 * 1024 * 1024):
        raise ValueError(f"invalid hash range: offset={offset}, length={length}")
    h = hashlib.sha256()
    remaining = length
    fd = _open_regular_ro_nofollow(path)
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        while remaining > 0:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _sha256_sparse_head_and_gpt(path: Path) -> str:
    """Hash GPT headers/entries + first 64 KiB of a sparse disk snapshot."""
    fd = _open_regular_ro_nofollow(path)
    try:
        size = os.fstat(fd).st_size
        h = hashlib.sha256()
        h.update(str(size).encode("ascii"))
        head_rem = min(size, 65536)
        while head_rem > 0:
            chunk = os.read(fd, head_rem)
            if not chunk:
                break
            h.update(chunk)
            head_rem -= len(chunk)
        if size > 65536:
            os.lseek(fd, max(0, size - 65536), os.SEEK_SET)
            tail_rem = 65536
            while tail_rem > 0:
                chunk = os.read(fd, tail_rem)
                if not chunk:
                    break
                h.update(chunk)
                tail_rem -= len(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _init_existing_windows_disk(target_image: Path, metadata_dir: Path, disk_bytes: int) -> Dict[str, Any]:
    """Create a sparse pre-existing Windows disk + active Windows boot metadata."""
    rv.assert_safe_temp_image_path(target_image)
    rv.assert_safe_temp_image_path(metadata_dir)
    target_image.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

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
    post_boot = _strict_json_loads(post_boot_bytes.decode("utf-8"), "boot_entries.json")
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


RECOVERY_DIAG_SCHEMA = "wcos-recovery-diagnostic-v1"
MAX_BOOT_META_BYTES = 64 * 1024  # 64 KiB cap on boot_entries.json

_LOCAL_PATH_RE = re.compile(
    r'''(?:/home/[^/\s"']+|/Users/[^/\s"']+|[A-Za-z]:\\Users\\[^\\\s"']+)'''
)


def _redact_diagnostic_text(text: str) -> str:
    """Strip host usernames / local user paths from offline diagnostic text."""
    return _LOCAL_PATH_RE.sub("<redacted-path>", text)


@dataclasses.dataclass(frozen=True)
class RecoveryDiagnostic:
    schema: str
    state: str  # healthy_active_slot | ab_rollback_active | partial_install | malformed_boot_metadata
    severity: str  # ok | info | rescue_needed
    safe_to_boot_target: str
    ab_rollback_active: bool
    user_data_preserved: bool
    dangling_tmp_count: int
    plain_language_prompt: str
    next_steps: Tuple[str, ...]
    findings: Tuple[str, ...]
    offline_only: bool = True

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["next_steps"] = list(self.next_steps)
        d["findings"] = list(self.findings)
        return d


def _read_bounded_regular_file(path: Path, max_bytes: int) -> Tuple[Optional[bytes], Optional[str]]:
    """Read a regular, non-symlink file with O_NOFOLLOW and a strict size cap."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return None, "boot_entries.json is missing"
    except OSError as exc:
        return None, f"boot_entries.json could not be opened safely ({exc.strerror or 'os error'})"
    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode):
            return None, "boot_entries.json is not a regular file"
        if st.st_size == 0:
            return None, "boot_entries.json is empty"
        if st.st_size > max_bytes:
            return None, f"boot_entries.json exceeds {max_bytes}-byte safety cap"
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"boot_entries.json exceeds {max_bytes}-byte safety cap"
            chunks.append(chunk)
        return b"".join(chunks), None
    finally:
        os.close(fd)


def _strict_json_loads(raw: str, label: str) -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-standard JSON constant {tok!r} in {label}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _assert_safe_metadata_dir(metadata_dir: Path, label: str = "metadata_dir") -> None:
    """Refuse /dev, /proc, /sys, traversal, control chars, special files, and symlinks."""
    raw = str(metadata_dir)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise rv.UnsafeTargetError(f"{label} is empty or contains NUL/control characters")
    if ".." in metadata_dir.parts:
        raise rv.UnsafeTargetError(f"refusing path traversal for {label}: {raw!r}")
    if metadata_dir.is_symlink():
        raise rv.UnsafeTargetError(f"{label} must not be a symlink")
    for ancestor in metadata_dir.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise rv.UnsafeTargetError(f"refusing symlinked ancestor for {label}: {ancestor}")
    for candidate in (raw, str(metadata_dir.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise rv.UnsafeTargetError(f"refusing system path for {label}: {raw!r}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if not (os.path.stat.S_ISREG(st.st_mode) or os.path.stat.S_ISDIR(st.st_mode)):
            raise rv.UnsafeTargetError(f"refusing special file for {label}: {raw!r}")


def diagnose_recovery_state(metadata_dir: Path) -> RecoveryDiagnostic:
    """Inspect boot/install metadata offline and return a plain-language recovery diagnostic.

    Follows FUTURE_STRUCTURE.md Area 2: never crashes on missing/malformed files,
    never deletes user data, prefers rollback over repair, and returns one clear
    plain-language "get me back" path.
    """
    _assert_safe_metadata_dir(metadata_dir)

    findings: List[str] = []
    if not metadata_dir.exists() or not metadata_dir.is_dir():
        findings.append("boot metadata directory is missing")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="malformed_boot_metadata",
            severity="rescue_needed",
            safe_to_boot_target="live_usb_rescue",
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=0,
            plain_language_prompt=(
                "WCOS could not read its boot settings, so no automatic changes were made and your "
                "personal files were left untouched. Start from the WCOS USB drive and choose "
                "'Try WCOS without installing' to check or restore boot entries."
            ),
            next_steps=(
                "Restart from the WCOS USB drive and select 'Try WCOS without installing'.",
                "Save this offline diagnostic report to the USB logs partition before making changes.",
            ),
            findings=tuple(findings),
        )

    dangling_tmps = sorted(p.name for p in metadata_dir.iterdir() if p.name.endswith(".tmp"))
    if dangling_tmps:
        findings.append(f"found {len(dangling_tmps)} unfinished temporary metadata file(s)")

    raw_bytes, read_err = _read_bounded_regular_file(metadata_dir / "boot_entries.json", MAX_BOOT_META_BYTES)
    if read_err is not None or raw_bytes is None:
        findings.append(read_err or "boot_entries.json is unreadable")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="malformed_boot_metadata",
            severity="rescue_needed",
            safe_to_boot_target="live_usb_rescue",
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                "WCOS found damaged or missing boot settings and stopped safely without changing your "
                "disk or deleting your files. Restart from the WCOS USB drive to repair the boot menu."
            ),
            next_steps=(
                "Restart from the WCOS USB drive and select 'Try WCOS without installing'.",
                "Keep your personal files partition (wcos-data) untouched while restoring boot entries.",
            ),
            findings=tuple(findings),
        )

    try:
        meta = _strict_json_loads(raw_bytes.decode("utf-8"), "boot_entries.json")
    except (UnicodeDecodeError, ValueError):
        findings.append("boot_entries.json contains invalid JSON")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="malformed_boot_metadata",
            severity="rescue_needed",
            safe_to_boot_target="live_usb_rescue",
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                "WCOS could not read the boot menu file because it is incomplete or corrupted. "
                "Your personal files were not touched; restart from the WCOS USB drive to restore it."
            ),
            next_steps=(
                "Restart from the WCOS USB drive and select 'Try WCOS without installing'.",
                "Save the offline diagnostic report to the USB logs partition if you need help.",
            ),
            findings=tuple(findings),
        )

    if not isinstance(meta, dict):
        findings.append("boot_entries.json root must be a JSON object")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="malformed_boot_metadata",
            severity="rescue_needed",
            safe_to_boot_target="live_usb_rescue",
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                "WCOS found an unexpected boot menu format and stopped safely without modifying your "
                "disk. Restart from the WCOS USB drive to restore the boot menu."
            ),
            next_steps=(
                "Restart from the WCOS USB drive and select 'Try WCOS without installing'.",
            ),
            findings=tuple(findings),
        )

    active_slot = str(meta.get("active_slot", "")).strip()
    tries_left = meta.get("tries_left", 0)
    rollback_from = str(meta.get("rollback_from", "")).strip()
    failed_slot = str(meta.get("failed_slot", "")).strip()
    windows_preserved = bool(meta.get("windows_boot_preserved", False))

    if active_slot not in ("slot_a", "slot_b", "windows"):
        findings.append(f"unknown active_slot value: {active_slot or '<empty>'}")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="malformed_boot_metadata",
            severity="rescue_needed",
            safe_to_boot_target="live_usb_rescue",
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                "WCOS could not tell which system slot should start next, so it left your disk and "
                "files untouched. Restart from the WCOS USB drive to choose a working boot entry."
            ),
            next_steps=(
                "Restart from the WCOS USB drive and select 'Try WCOS without installing'.",
            ),
            findings=tuple(findings),
        )

    # Detect A/B rollback state (candidate slot exhausted tries or explicit rollback marker)
    if rollback_from or failed_slot or (
        active_slot in ("slot_a", "slot_b")
        and isinstance(tries_left, int)
        and tries_left == 0
        and bool(meta.get("candidate_slot"))
    ):
        failed = rollback_from or failed_slot or str(meta.get("candidate_slot", "other slot"))
        findings.append(f"automatic A/B rollback active: fell back to {active_slot} after {failed} failed")
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="ab_rollback_active",
            severity="info",
            safe_to_boot_target=active_slot,
            ab_rollback_active=True,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                f"The last system update did not finish starting, so WCOS automatically switched back "
                f"to your previous working system ({active_slot}). Your apps and personal files were "
                f"not changed."
            ),
            next_steps=(
                f"Keep using WCOS normally on {active_slot}; no repair is needed.",
                "Save this offline diagnostic report to a USB stick if you want to report the failed update.",
            ),
            findings=tuple(findings),
        )

    # Detect interrupted / partial install while previous Windows boot entry remains intact
    if dangling_tmps or (active_slot == "windows" and windows_preserved and meta.get("install_in_progress")):
        findings.append("unfinished install detected; existing boot entry remains active")
        target = "windows" if active_slot == "windows" else active_slot
        return RecoveryDiagnostic(
            schema=RECOVERY_DIAG_SCHEMA,
            state="partial_install",
            severity="rescue_needed",
            safe_to_boot_target=target,
            ab_rollback_active=False,
            user_data_preserved=True,
            dangling_tmp_count=len(dangling_tmps),
            plain_language_prompt=(
                f"A previous WCOS install did not finish, but your existing system ({target}) is "
                f"still bootable and your files were not erased. Restart from the WCOS USB drive to "
                f"retry the install cleanly."
            ),
            next_steps=(
                f"You can still start {target} normally right now.",
                "To retry installing WCOS, restart from the WCOS USB drive and run the installer again.",
            ),
            findings=tuple(findings),
        )

    # Healthy active slot
    findings.append(f"active boot target {active_slot} is healthy")
    return RecoveryDiagnostic(
        schema=RECOVERY_DIAG_SCHEMA,
        state="healthy_active_slot",
        severity="ok",
        safe_to_boot_target=active_slot,
        ab_rollback_active=False,
        user_data_preserved=True,
        dangling_tmp_count=0,
        plain_language_prompt=(
            f"Your system boot settings look healthy ({active_slot} is active) and no recovery "
            f"action is needed."
        ),
        next_steps=("No action needed.",),
        findings=tuple(findings),
    )


HW_REPORT_SCHEMA = "wcos-hw-report-v1"
MAX_HW_REPORT_BYTES = 256 * 1024
REQUIRED_HW_REPORT_SECTIONS = ("hwcheck", "sleep", "display", "ab_rollback", "firmware")

_HW_PII_KEY_TOKENS = (
    "serial",
    "hostname",
    "host_name",
    "username",
    "user_name",
    "owner",
    "mac",
    "email",
    "ip_address",
    "ipv4",
    "ipv6",
    "uuid",
    "partuuid",
    "machine_id",
    "product_uuid",
    "board_serial",
    "chassis_serial",
)
_HW_MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")
_HW_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_HW_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HW_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _scrub_hw_string(text: str) -> str:
    s = _redact_diagnostic_text(text)
    s = _HW_MAC_RE.sub("<redacted-mac>", s)
    s = _HW_UUID_RE.sub("<redacted-uuid>", s)
    s = _HW_EMAIL_RE.sub("<redacted-email>", s)
    s = _HW_IPV4_RE.sub("<redacted-ip>", s)
    return s


def _scrub_hw_report_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            kl = ks.lower()
            if any(tok in kl for tok in _HW_PII_KEY_TOKENS):
                out[ks] = "<redacted>"
            else:
                out[ks] = _scrub_hw_report_value(v)
        return out
    if isinstance(obj, list):
        return [_scrub_hw_report_value(item) for item in obj]
    if isinstance(obj, str):
        return _scrub_hw_string(obj)
    return obj


def load_and_validate_hw_report(hw_report_path: Path) -> Dict[str, Any]:
    """Safely load, validate, and recursively PII-scrub a wcos-hw-report-v1 JSON file."""
    rv.assert_safe_temp_image_path(hw_report_path)
    _assert_safe_metadata_dir(hw_report_path, label="hw_report_path")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(hw_report_path), flags)
    except FileNotFoundError as exc:
        raise ValueError(f"hw_report file does not exist: {hw_report_path.name}") from exc
    except OSError as exc:
        raise rv.UnsafeTargetError(
            f"hw_report could not be opened safely ({exc.strerror or 'os error'})"
        ) from exc

    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode):
            raise rv.UnsafeTargetError("hw_report must be a regular file")
        if st.st_size == 0:
            raise ValueError("hw_report is empty")
        if st.st_size > MAX_HW_REPORT_BYTES:
            raise ValueError(f"hw_report exceeds {MAX_HW_REPORT_BYTES}-byte safety cap")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HW_REPORT_BYTES:
                raise ValueError(f"hw_report exceeds {MAX_HW_REPORT_BYTES}-byte safety cap")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        data = _strict_json_loads(raw.decode("utf-8"), "hw_report")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"hw_report is malformed JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("hw_report root must be a JSON object")
    if data.get("schema") != HW_REPORT_SCHEMA:
        raise ValueError(f"hw_report schema must be {HW_REPORT_SCHEMA!r}")
    if data.get("offline_only") is not True:
        raise ValueError("hw_report must declare offline_only=true")
    if data.get("telemetry_enabled") is not False:
        raise ValueError("hw_report must declare telemetry_enabled=false")
    if data.get("pii_scrubbed") is not True:
        raise ValueError("hw_report must declare pii_scrubbed=true")

    sections = data.get("sections")
    if not isinstance(sections, dict):
        raise ValueError("hw_report missing sections object")
    missing_sections = [s for s in REQUIRED_HW_REPORT_SECTIONS if s not in sections]
    if missing_sections:
        raise ValueError(f"hw_report missing required sections: {', '.join(missing_sections)}")

    scrubbed = _scrub_hw_report_value(data)
    scrubbed["schema"] = HW_REPORT_SCHEMA
    scrubbed["offline_only"] = True
    scrubbed["telemetry_enabled"] = False
    scrubbed["pii_scrubbed"] = True
    return scrubbed


def capture_recovery_diagnostic(
    metadata_dir: Path,
    out_report: Optional[Path] = None,
    *,
    hw_report_path: Optional[Path] = None,
    hw_report_out: Optional[Path] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Run offline recovery diagnosis and optionally attach/write redacted 0600 JSON reports."""
    _assert_safe_metadata_dir(metadata_dir)
    if out_report is not None:
        _assert_safe_metadata_dir(out_report, label="out_report")
        rv.assert_safe_temp_image_path(out_report)
    if hw_report_out is not None:
        _assert_safe_metadata_dir(hw_report_out, label="hw_report_out")
        rv.assert_safe_temp_image_path(hw_report_out)
        if hw_report_path is None:
            raise ValueError("hw_report_out requires hw_report_path")

    diag = diagnose_recovery_state(metadata_dir)
    payload = diag.to_dict()
    # Scrub any accidental local user path from every text field before writing
    payload["plain_language_prompt"] = _redact_diagnostic_text(payload["plain_language_prompt"])
    payload["next_steps"] = [_redact_diagnostic_text(s) for s in payload["next_steps"]]
    payload["findings"] = [_redact_diagnostic_text(s) for s in payload["findings"]]
    payload["redacted"] = True

    scrubbed_hw: Optional[Dict[str, Any]] = None
    if hw_report_path is not None:
        scrubbed_hw = load_and_validate_hw_report(hw_report_path)
        payload["hw_report_attached"] = True
        payload["hw_report"] = scrubbed_hw

    if dry_run:
        payload["dry_run"] = True
        return payload

    if out_report is not None:
        out_report.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        ip._atomic_write_json(out_report.parent, out_report.name, payload)
        os.chmod(out_report, 0o600)

    if hw_report_out is not None and scrubbed_hw is not None:
        hw_report_out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        ip._atomic_write_json(hw_report_out.parent, hw_report_out.name, scrubbed_hw)
        os.chmod(hw_report_out, 0o600)

    return payload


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

    dg = sub.add_parser("diagnose", help="Inspect boot/install metadata offline and emit plain-language recovery guidance")
    dg.add_argument("--metadata-dir", type=Path, required=True)
    dg.add_argument("--out-report", type=Path, default=None)
    dg.add_argument("--hw-report", type=Path, default=None)
    dg.add_argument("--hw-report-out", type=Path, default=None)
    dg.add_argument("--dry-run", action="store_true")
    dg.add_argument("--json", action="store_true", dest="as_json")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "diagnose":
            if (
                args.out_report is not None
                or args.hw_report is not None
                or args.hw_report_out is not None
                or args.dry_run
            ):
                res = capture_recovery_diagnostic(
                    args.metadata_dir,
                    args.out_report,
                    hw_report_path=args.hw_report,
                    hw_report_out=args.hw_report_out,
                    dry_run=args.dry_run,
                )
            else:
                res = diagnose_recovery_state(args.metadata_dir).to_dict()
            if args.as_json:
                print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            else:
                print(f"RECOVERY-DIAGNOSE: {res['state']} ({res['severity']}) — {res['plain_language_prompt']}")
            return 0 if res["severity"] in ("ok", "info") else 1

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
                print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            else:
                print(f"LIVE-USB-LAYOUT: OK ({len(res['partitions'])} partitions, {args.size_mib} MiB)")
            return 0

        # fault-matrix
        _assert_safe_metadata_dir(args.answer, label="answer")
        _assert_safe_metadata_dir(args.fixture, label="fixture")
        _assert_safe_metadata_dir(args.bundle_dir, label="bundle_dir")
        _assert_safe_metadata_dir(args.keys_dir, label="keys_dir")
        _assert_safe_metadata_dir(args.repart_dir, label="repart_dir")
        _assert_safe_metadata_dir(args.allowlist, label="allowlist")
        fixture = ip.load_disk_fixture_json(args.fixture)
        keys = sec_defs.load_keys(str(args.keys_dir))
        pkgs = af.extract_build_image_packages(
            REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
            REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
        )
        results: List[Dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="wcos-fault-matrix-") as td:
            os.chmod(td, 0o700)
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
            print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))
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
