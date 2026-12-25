#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Clean-room systemd-repart A/B partition layout validator and dry-run GPT simulator.

Validates WCOS Phase 5 systemd-repart drop-in definitions (ESP + System Slot A +
System Slot B + persistent data partition) and can write/verify a spec-compliant
UEFI GPT table into a sparse temporary regular file.

Safety invariant: this tool NEVER opens or writes to real block devices or paths
under /dev, /proc, or /sys.

Exit codes (per docs/ARCHITECTURE.md):
  0 - Layout and optional dry-run GPT image are valid.
  1 - One or more layout or GPT validation findings were detected.
  2 - Invocation, I/O, or safety-guard error.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import stat
import struct
import sys
import tempfile
import uuid
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# Discoverable Partitions Specification (DPS) Type GUIDs used by systemd-repart.
DPS_TYPE_GUIDS: Dict[str, str] = {
    "esp": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    "xbootldr": "bc13c2ff-59e6-4262-a352-b275fd6f7172",
    "root-x86-64": "4f68bce3-e8cd-4db1-96e7-fbcaf984b709",
    "usr-x86-64": "8484680c-9521-48c6-9c11-b0720656f69e",
    "home": "933ac7e1-2eb4-4f13-b844-0e14e2aef915",
    "srv": "3b8f8425-20e0-4f3b-907f-1a25a76f98e8",
    "var": "4d21b016-b534-45c2-a9fb-5c16e091fd2d",
    "tmp": "7ec6f557-3bc5-4aca-b293-16ef5df639d1",
    "swap": "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",
    "linux-generic": "0fc63daf-8483-4772-8e79-3d69d8477de4",
}

ALLOWED_REPART_KEYS = frozenset(
    {
        "Type",
        "Label",
        "UUID",
        "Priority",
        "Weight",
        "PaddingWeight",
        "SizeMinBytes",
        "SizeMaxBytes",
        "PaddingMinBytes",
        "PaddingMaxBytes",
        "Format",
        "Minimize",
        "FactoryReset",
        "GrowFileSystem",
        "ReadOnly",
        "Encrypt",
    }
)

ALLOWED_FORMATS = frozenset(
    {"vfat", "ext4", "btrfs", "xfs", "squashfs", "erofs", "swap"}
)

ALLOWED_BOOLEANS = frozenset({"yes", "no", "true", "false", "1", "0", "on", "off"})

# IEC 1024-based units matching systemd.syntax(7) / repart.d(5).
_SIZE_MULTIPLIERS: Dict[str, int] = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KI": 1024,
    "KIB": 1024,
    "M": 1024**2,
    "MI": 1024**2,
    "MIB": 1024**2,
    "G": 1024**3,
    "GI": 1024**3,
    "GIB": 1024**3,
    "T": 1024**4,
    "TI": 1024**4,
    "TIB": 1024**4,
}

_SIZE_RE = re.compile(r"^\s*([0-9]+)\s*([A-Za-z]*)\s*$")

SECTOR_SIZE = 512
ALIGN_BYTES = 1024 * 1024  # 1 MiB (2048 512-byte sectors)
GPT_HEADER_SIGNATURE = b"EFI PART"
GPT_REVISION = 0x00010000
GPT_HEADER_SIZE = 92
GPT_ENTRY_COUNT = 128
GPT_ENTRY_SIZE = 128
GPT_TABLE_SECTORS = (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) // SECTOR_SIZE  # 32 sectors
GPT_MAX_LABEL_UTF16_UNITS = 36

MIN_ESP_BYTES = 256 * 1024 * 1024
MIN_ROOT_SLOT_BYTES = 4 * 1024**3
MIN_DATA_BYTES = 1 * 1024**3


class RepartError(Exception):
    """Base error for repart validation and dry-run simulation."""


class UnsafeTargetError(RepartError):
    """Raised when a target path points to a real device or forbidden system tree."""


class LayoutValidationError(RepartError):
    """Raised when repart.d definitions violate syntax or WCOS A/B invariants."""


class GptVerificationError(RepartError):
    """Raised when a dry-run GPT image fails structural or CRC verification."""


@dataclasses.dataclass(frozen=True)
class PartitionDefinition:
    filename: str
    part_type: str
    type_guid: str
    label: str
    part_uuid: str
    fmt: Optional[str]
    size_min_bytes: Optional[int]
    size_max_bytes: Optional[int]
    weight: Optional[int]
    priority: int
    minimize: Optional[str]
    factory_reset: Optional[bool]
    raw_keys: Dict[str, str]


@dataclasses.dataclass(frozen=True)
class PlannedPartition:
    index: int
    filename: str
    part_type: str
    type_guid: str
    label: str
    part_uuid: str
    fmt: Optional[str]
    first_lba: int
    last_lba: int
    size_bytes: int
    factory_reset: Optional[bool]

    @property
    def start_byte(self) -> int:
        return self.first_lba * SECTOR_SIZE

    @property
    def end_byte_exclusive(self) -> int:
        return (self.last_lba + 1) * SECTOR_SIZE


@dataclasses.dataclass(frozen=True)
class LayoutPlan:
    disk_size_bytes: int
    sector_size: int
    total_lbas: int
    first_usable_lba: int
    last_usable_lba: int
    disk_guid: str
    partitions: Tuple[PlannedPartition, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "disk_size_bytes": self.disk_size_bytes,
            "sector_size": self.sector_size,
            "total_lbas": self.total_lbas,
            "first_usable_lba": self.first_usable_lba,
            "last_usable_lba": self.last_usable_lba,
            "disk_guid": self.disk_guid,
            "partitions": [
                {
                    "index": p.index,
                    "filename": p.filename,
                    "type": p.part_type,
                    "type_guid": p.type_guid,
                    "label": p.label,
                    "uuid": p.part_uuid,
                    "format": p.fmt,
                    "first_lba": p.first_lba,
                    "last_lba": p.last_lba,
                    "size_bytes": p.size_bytes,
                    "factory_reset": p.factory_reset,
                }
                for p in self.partitions
            ],
        }


def parse_size_bytes(raw: str) -> int:
    match = _SIZE_RE.match(raw)
    if not match:
        raise ValueError(f"invalid size value: {raw!r}")
    num = int(match.group(1))
    suffix = match.group(2).upper()
    if suffix not in _SIZE_MULTIPLIERS:
        raise ValueError(f"unsupported size suffix {suffix!r} in {raw!r}")
    value = num * _SIZE_MULTIPLIERS[suffix]
    if value <= 0:
        raise ValueError(f"size must be positive, got {raw!r}")
    return value


def parse_bool(raw: str) -> bool:
    norm = raw.strip().lower()
    if norm not in ALLOWED_BOOLEANS:
        raise ValueError(f"invalid boolean value: {raw!r}")
    return norm in {"yes", "true", "1", "on"}


def resolve_type_guid(part_type: str) -> str:
    norm = part_type.strip().lower()
    if norm in DPS_TYPE_GUIDS:
        return DPS_TYPE_GUIDS[norm]
    try:
        return str(uuid.UUID(norm))
    except ValueError as exc:
        raise ValueError(f"unknown partition Type {part_type!r}") from exc


def parse_repart_file(path: Path) -> Tuple[Optional[PartitionDefinition], List[str]]:
    findings: List[str] = []
    section: Optional[str] = None
    kv: Dict[str, str] = {}

    raw_path = str(path)
    if (
        not raw_path.strip()
        or "\x00" in raw_path
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path)
        or ".." in path.parts
        or path.is_symlink()
    ):
        raise ValueError(f"refusing unsafe repart file path: {path}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"refusing symlinked ancestor for repart file: {ancestor}")
    for candidate in (raw_path, str(path.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise ValueError(f"refusing system path for repart file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(raw_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"repart file is not a regular file: {path}")
        if st.st_size > 1024 * 1024:
            raise ValueError(f"repart file exceeds 1 MiB cap: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            text_lines = fh.read(1024 * 1024 + 1)
            if len(text_lines.encode("utf-8")) > 1024 * 1024:
                raise ValueError(f"repart file exceeded 1 MiB cap: {path}")
    finally:
        if fd >= 0:
            os.close(fd)
    if True:
        for lineno, raw_line in enumerate(text_lines.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("[") and line.endswith("]"):
                sec_name = line[1:-1].strip()
                if sec_name != "Partition":
                    findings.append(
                        f"{path.name}:{lineno}: unexpected section [{sec_name}] (expected [Partition])"
                    )
                section = sec_name
                continue
            if section != "Partition":
                findings.append(
                    f"{path.name}:{lineno}: key outside [Partition] section: {line!r}"
                )
                continue
            if "=" not in line:
                findings.append(f"{path.name}:{lineno}: malformed line (missing '='): {line!r}")
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key not in ALLOWED_REPART_KEYS:
                findings.append(f"{path.name}:{lineno}: unsupported repart.d key {key!r}")
                continue
            if key in kv:
                findings.append(f"{path.name}:{lineno}: duplicate key {key!r}")
                continue
            kv[key] = val

    if section != "Partition":
        findings.append(f"{path.name}: missing [Partition] section")

    part_type = kv.get("Type", "")
    type_guid = ""
    if not part_type:
        findings.append(f"{path.name}: missing required key 'Type'")
    else:
        try:
            type_guid = resolve_type_guid(part_type)
        except ValueError as exc:
            findings.append(f"{path.name}: {exc}")

    label = kv.get("Label", "")
    if not label:
        findings.append(f"{path.name}: missing required key 'Label'")
    else:
        utf16_units = len(label.encode("utf-16-le")) // 2
        if utf16_units > GPT_MAX_LABEL_UTF16_UNITS:
            findings.append(
                f"{path.name}: Label {label!r} exceeds GPT 36 UTF-16 code unit limit ({utf16_units})"
            )

    part_uuid = kv.get("UUID", "")
    if not part_uuid:
        findings.append(f"{path.name}: missing required key 'UUID'")
    else:
        try:
            part_uuid = str(uuid.UUID(part_uuid))
        except ValueError:
            findings.append(f"{path.name}: invalid UUID {part_uuid!r}")

    fmt = kv.get("Format")
    if fmt is not None and fmt not in ALLOWED_FORMATS:
        findings.append(f"{path.name}: unsupported Format {fmt!r}")

    size_min: Optional[int] = None
    if "SizeMinBytes" in kv:
        try:
            size_min = parse_size_bytes(kv["SizeMinBytes"])
            if size_min % 4096 != 0:
                findings.append(f"{path.name}: SizeMinBytes ({size_min}) must be 4096-byte aligned")
        except ValueError as exc:
            findings.append(f"{path.name}: SizeMinBytes: {exc}")

    size_max: Optional[int] = None
    if "SizeMaxBytes" in kv:
        try:
            size_max = parse_size_bytes(kv["SizeMaxBytes"])
            if size_max % 4096 != 0:
                findings.append(f"{path.name}: SizeMaxBytes ({size_max}) must be 4096-byte aligned")
        except ValueError as exc:
            findings.append(f"{path.name}: SizeMaxBytes: {exc}")

    if size_min is not None and size_max is not None and size_min > size_max:
        findings.append(
            f"{path.name}: SizeMinBytes ({size_min}) exceeds SizeMaxBytes ({size_max})"
        )

    weight: Optional[int] = None
    if "Weight" in kv:
        try:
            weight = int(kv["Weight"])
            if weight < 0 or weight > 1_000_000:
                findings.append(f"{path.name}: Weight ({weight}) out of valid range 0..1000000")
        except ValueError:
            findings.append(f"{path.name}: invalid Weight {kv['Weight']!r}")

    priority = 0
    if "Priority" in kv:
        try:
            priority = int(kv["Priority"])
        except ValueError:
            findings.append(f"{path.name}: invalid Priority {kv['Priority']!r}")

    factory_reset: Optional[bool] = None
    if "FactoryReset" in kv:
        try:
            factory_reset = parse_bool(kv["FactoryReset"])
        except ValueError as exc:
            findings.append(f"{path.name}: FactoryReset: {exc}")

    minimize = kv.get("Minimize")
    if minimize is not None and minimize not in {"off", "best", "guess"}:
        findings.append(f"{path.name}: unsupported Minimize value {minimize!r}")

    if findings:
        return None, findings

    return (
        PartitionDefinition(
            filename=path.name,
            part_type=part_type.lower(),
            type_guid=type_guid,
            label=label,
            part_uuid=part_uuid,
            fmt=fmt,
            size_min_bytes=size_min,
            size_max_bytes=size_max,
            weight=weight,
            priority=priority,
            minimize=minimize,
            factory_reset=factory_reset,
            raw_keys=dict(kv),
        ),
        [],
    )


def load_repart_dir(repart_dir: Path) -> Tuple[List[PartitionDefinition], List[str]]:
    raw_dir = str(repart_dir)
    if (
        not raw_dir.strip()
        or "\x00" in raw_dir
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_dir)
        or ".." in repart_dir.parts
        or repart_dir.is_symlink()
    ):
        raise RepartError(f"refusing unsafe repart_dir path: {repart_dir}")
    for ancestor in repart_dir.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise RepartError(f"refusing symlinked ancestor for repart_dir: {ancestor}")
    for candidate in (raw_dir, str(repart_dir.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise RepartError(f"refusing system path for repart_dir: {repart_dir}")
    if not repart_dir.is_dir():
        raise RepartError(f"repart definitions directory not found: {repart_dir}")

    conf_files = sorted(p for p in repart_dir.iterdir() if p.is_file() and p.suffix == ".conf")
    if not conf_files:
        return [], [f"no *.conf files found in {repart_dir}"]

    defs: List[PartitionDefinition] = []
    findings: List[str] = []
    for conf in conf_files:
        defn, file_findings = parse_repart_file(conf)
        findings.extend(file_findings)
        if defn is not None:
            defs.append(defn)
    return defs, findings


def validate_wcos_ab_invariants(defs: Sequence[PartitionDefinition]) -> List[str]:
    """Validate WCOS Phase 5 A/B layout invariants (Installer M1 criterion 16 + DN-0006)."""
    findings: List[str] = []
    if not defs:
        return ["no valid partition definitions loaded"]

    # Unique UUIDs and Labels across all partitions.
    seen_uuids: Dict[str, str] = {}
    seen_labels: Dict[str, str] = {}
    for d in defs:
        if d.part_uuid in seen_uuids:
            findings.append(
                f"duplicate partition UUID {d.part_uuid} in {seen_uuids[d.part_uuid]} and {d.filename}"
            )
        else:
            seen_uuids[d.part_uuid] = d.filename

        if d.label in seen_labels:
            findings.append(
                f"duplicate partition Label {d.label!r} in {seen_labels[d.label]} and {d.filename}"
            )
        else:
            seen_labels[d.label] = d.filename

    # 1) Exactly one ESP, first in order, vfat, >= 256 MiB.
    esps = [d for d in defs if d.part_type == "esp"]
    if len(esps) != 1:
        findings.append(f"expected exactly 1 ESP partition, found {len(esps)}")
    else:
        esp = esps[0]
        if defs[0].filename != esp.filename:
            findings.append(
                f"ESP partition ({esp.filename}) must be first in creation order, found {defs[0].filename}"
            )
        if esp.fmt != "vfat":
            findings.append(f"ESP partition ({esp.filename}) must use Format=vfat, got {esp.fmt!r}")
        if esp.size_min_bytes is None or esp.size_min_bytes < MIN_ESP_BYTES:
            findings.append(
                f"ESP partition ({esp.filename}) SizeMinBytes must be >= {MIN_ESP_BYTES} bytes"
            )

    # 2) Exactly two root-x86-64 slots (A and B), equal fixed sizes, >= 4 GiB each.
    roots = [d for d in defs if d.part_type == "root-x86-64"]
    if len(roots) != 2:
        findings.append(f"expected exactly 2 root-x86-64 A/B slots, found {len(roots)}")
    else:
        slot_a, slot_b = roots[0], roots[1]
        for slot in (slot_a, slot_b):
            if slot.size_min_bytes is None or slot.size_max_bytes is None:
                findings.append(
                    f"root slot {slot.filename} must set both SizeMinBytes and SizeMaxBytes"
                )
            elif slot.size_min_bytes != slot.size_max_bytes:
                findings.append(
                    f"root slot {slot.filename} must be fixed-size (SizeMinBytes == SizeMaxBytes)"
                )
            elif slot.size_min_bytes < MIN_ROOT_SLOT_BYTES:
                findings.append(
                    f"root slot {slot.filename} size ({slot.size_min_bytes}) must be >= {MIN_ROOT_SLOT_BYTES}"
                )
            if slot.fmt not in {"ext4", "btrfs"}:
                findings.append(
                    f"root slot {slot.filename} must use ext4 or btrfs, got {slot.fmt!r}"
                )
        if (
            slot_a.size_min_bytes is not None
            and slot_b.size_min_bytes is not None
            and slot_a.size_min_bytes != slot_b.size_min_bytes
        ):
            findings.append(
                f"Slot A ({slot_a.size_min_bytes} B) and Slot B ({slot_b.size_min_bytes} B) sizes must match"
            )

    # 3) At least one persistent data partition, FactoryReset=no, growable, last in order.
    data_parts = [d for d in defs if d.part_type in {"linux-generic", "home", "var"}]
    if len(data_parts) < 1:
        findings.append("expected at least 1 persistent data partition (linux-generic/home/var)")
    else:
        for dp in data_parts:
            if dp.factory_reset is not False:
                findings.append(
                    f"persistent data partition {dp.filename} must explicitly set FactoryReset=no"
                )
            if dp.size_min_bytes is None or dp.size_min_bytes < MIN_DATA_BYTES:
                findings.append(
                    f"persistent data partition {dp.filename} SizeMinBytes must be >= {MIN_DATA_BYTES}"
                )
            if dp.weight is None or dp.weight <= 0:
                findings.append(
                    f"persistent data partition {dp.filename} must set positive Weight to grow with disk"
                )
            if dp.size_max_bytes is not None:
                findings.append(
                    f"persistent data partition {dp.filename} should not cap SizeMaxBytes"
                )
        if defs[-1].filename != data_parts[-1].filename:
            findings.append(
                f"persistent data partition ({data_parts[-1].filename}) must be last to allow growth"
            )

    return findings


def _align_up(value: int, align: int) -> int:
    return ((value + align - 1) // align) * align


def _align_down(value: int, align: int) -> int:
    return (value // align) * align


def plan_layout(
    defs: Sequence[PartitionDefinition],
    disk_size_bytes: int,
    *,
    disk_guid: Optional[str] = None,
) -> LayoutPlan:
    """Compute a 1 MiB-aligned dry-run GPT partition layout for a virtual disk size."""
    if disk_size_bytes < 4 * ALIGN_BYTES:
        raise LayoutValidationError(f"disk_size_bytes ({disk_size_bytes}) is too small for GPT")
    if disk_size_bytes % SECTOR_SIZE != 0:
        raise LayoutValidationError(
            f"disk_size_bytes ({disk_size_bytes}) must be a multiple of {SECTOR_SIZE}"
        )

    total_lbas = disk_size_bytes // SECTOR_SIZE
    first_usable_lba = ALIGN_BYTES // SECTOR_SIZE  # LBA 2048 (1 MiB)
    # Reserve backup GPT table (32 sectors) + backup GPT header (1 sector), aligned down to 1 MiB.
    raw_last_usable_lba = total_lbas - 1 - GPT_TABLE_SECTORS - 1
    usable_end_bytes = _align_down((raw_last_usable_lba + 1) * SECTOR_SIZE, ALIGN_BYTES)
    last_usable_lba = (usable_end_bytes // SECTOR_SIZE) - 1
    if last_usable_lba <= first_usable_lba:
        raise LayoutValidationError("no usable LBA space after GPT header reservation")

    usable_bytes = (last_usable_lba - first_usable_lba + 1) * SECTOR_SIZE

    # Pass 1: allocate minimum aligned sizes.
    base_sizes: List[int] = []
    for d in defs:
        min_b = d.size_min_bytes if d.size_min_bytes is not None else ALIGN_BYTES
        aligned = _align_up(min_b, ALIGN_BYTES)
        if d.size_max_bytes is not None and aligned > d.size_max_bytes:
            raise LayoutValidationError(
                f"{d.filename}: aligned min size ({aligned}) exceeds SizeMaxBytes ({d.size_max_bytes})"
            )
        base_sizes.append(aligned)

    total_min = sum(base_sizes)
    if total_min > usable_bytes:
        raise LayoutValidationError(
            f"target disk too small: required >= {total_min} bytes usable, "
            f"but disk has {usable_bytes} bytes usable (total {disk_size_bytes} bytes)"
        )

    remaining = usable_bytes - total_min
    # Pass 2: distribute remaining space proportionally to growable partitions with Weight > 0.
    grow_indices = [
        i
        for i, d in enumerate(defs)
        if (d.weight or 0) > 0 and (d.size_max_bytes is None or base_sizes[i] < d.size_max_bytes)
    ]
    total_weight = sum(defs[i].weight or 0 for i in grow_indices)
    final_sizes = list(base_sizes)

    if remaining > 0 and total_weight > 0:
        allocated_extra = 0
        for pos, idx in enumerate(grow_indices):
            d = defs[idx]
            if pos == len(grow_indices) - 1:
                share = _align_down(remaining - allocated_extra, ALIGN_BYTES)
            else:
                raw_share = (remaining * (d.weight or 0)) // total_weight
                share = _align_down(raw_share, ALIGN_BYTES)
            if d.size_max_bytes is not None:
                max_extra = _align_down(d.size_max_bytes - final_sizes[idx], ALIGN_BYTES)
                share = min(share, max(0, max_extra))
            final_sizes[idx] += share
            allocated_extra += share

    planned: List[PlannedPartition] = []
    cur_lba = first_usable_lba
    for idx, (d, size_b) in enumerate(zip(defs, final_sizes), start=1):
        sectors = size_b // SECTOR_SIZE
        first_lba = cur_lba
        last_lba = cur_lba + sectors - 1
        if last_lba > last_usable_lba:
            raise LayoutValidationError(
                f"{d.filename}: partition end LBA {last_lba} exceeds last_usable_lba {last_usable_lba}"
            )
        planned.append(
            PlannedPartition(
                index=idx,
                filename=d.filename,
                part_type=d.part_type,
                type_guid=d.type_guid,
                label=d.label,
                part_uuid=d.part_uuid,
                fmt=d.fmt,
                first_lba=first_lba,
                last_lba=last_lba,
                size_bytes=size_b,
                factory_reset=d.factory_reset,
            )
        )
        cur_lba = last_lba + 1

    resolved_disk_guid = (
        str(uuid.UUID(disk_guid))
        if disk_guid
        else "57434f53-0000-4000-8000-000000000001"
    )

    return LayoutPlan(
        disk_size_bytes=disk_size_bytes,
        sector_size=SECTOR_SIZE,
        total_lbas=total_lbas,
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        disk_guid=resolved_disk_guid,
        partitions=tuple(planned),
    )


def assert_safe_temp_image_path(path: Path) -> Path:
    """Refuse block/char devices, symlinks, symlinked ancestors, '..', or /dev, /proc, /sys paths."""
    raw_str = str(path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise UnsafeTargetError("refusing empty or NUL target path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        raise UnsafeTargetError("refusing control characters in target path")
    if ".." in path.parts:
        raise UnsafeTargetError(f"refusing path traversal target: {raw_str!r}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise UnsafeTargetError(f"refusing symlinked ancestor directory: {str(ancestor)!r}")
    resolved = Path(os.path.realpath(path))
    for candidate in (path, resolved):
        s = str(candidate)
        for forbidden in ("/dev", "/proc", "/sys"):
            if s == forbidden or s.startswith(forbidden + "/"):
                raise UnsafeTargetError(
                    f"refusing forbidden target path {raw_str!r} (resolved: {str(resolved)!r})"
                )
    if path.exists() or path.is_symlink():
        st_l = os.lstat(path)
        if stat.S_ISLNK(st_l.st_mode):
            raise UnsafeTargetError(f"refusing symlink target: {raw_str!r}")
        else:
            if not stat.S_ISREG(st_l.st_mode):
                raise UnsafeTargetError(
                    f"refusing non-regular file target (mode {oct(st_l.st_mode)}): {raw_str!r}"
                )
    return resolved


def _build_protective_mbr(total_lbas: int) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    # Protective GPT partition entry at offset 446:
    # boot=0x00, start_chs=0x00,0x02,0x00, type=0xEE, end_chs=0xFF,0xFF,0xFF,
    # start_lba=1, size_lba=min(total_lbas - 1, 0xFFFFFFFF)
    size_lba = min(total_lbas - 1, 0xFFFFFFFF)
    entry = struct.pack(
        "<B3sB3sII",
        0x00,
        b"\x00\x02\x00",
        0xEE,
        b"\xff\xff\xff",
        1,
        size_lba,
    )
    mbr[446 : 446 + 16] = entry
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _build_partition_array(partitions: Sequence[PlannedPartition]) -> bytes:
    if len(partitions) > GPT_ENTRY_COUNT:
        raise GptVerificationError(f"too many partitions ({len(partitions)} > {GPT_ENTRY_COUNT})")
    table = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    for i, p in enumerate(partitions):
        type_le = uuid.UUID(p.type_guid).bytes_le
        part_le = uuid.UUID(p.part_uuid).bytes_le
        name_utf16 = p.label.encode("utf-16-le")
        if len(name_utf16) > 72:
            raise GptVerificationError(f"label {p.label!r} exceeds 72 bytes UTF-16LE")
        name_padded = name_utf16.ljust(72, b"\x00")
        entry = struct.pack(
            "<16s16sQQQ72s",
            type_le,
            part_le,
            p.first_lba,
            p.last_lba,
            0,  # attributes
            name_padded,
        )
        offset = i * GPT_ENTRY_SIZE
        table[offset : offset + GPT_ENTRY_SIZE] = entry
    return bytes(table)


def _build_gpt_header(
    *,
    current_lba: int,
    backup_lba: int,
    first_usable_lba: int,
    last_usable_lba: int,
    disk_guid: str,
    part_entry_lba: int,
    part_array_crc: int,
) -> bytes:
    disk_le = uuid.UUID(disk_guid).bytes_le
    header_wo_crc = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        GPT_HEADER_SIGNATURE,
        GPT_REVISION,
        GPT_HEADER_SIZE,
        0,  # header CRC32 placeholder
        0,  # reserved
        current_lba,
        backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_le,
        part_entry_lba,
        GPT_ENTRY_COUNT,
        GPT_ENTRY_SIZE,
        part_array_crc,
    )
    crc = zlib.crc32(header_wo_crc) & 0xFFFFFFFF
    header = header_wo_crc[:16] + struct.pack("<I", crc) + header_wo_crc[20:]
    return header.ljust(SECTOR_SIZE, b"\x00")


def write_dry_run_gpt(plan: LayoutPlan, image_path: Path) -> None:
    """Write a spec-compliant UEFI GPT layout into a sparse regular file (never a real disk)."""
    safe_path = assert_safe_temp_image_path(image_path)
    part_array = _build_partition_array(plan.partitions)
    part_crc = zlib.crc32(part_array) & 0xFFFFFFFF

    backup_header_lba = plan.total_lbas - 1
    backup_table_lba = backup_header_lba - GPT_TABLE_SECTORS

    mbr = _build_protective_mbr(plan.total_lbas)
    primary_hdr = _build_gpt_header(
        current_lba=1,
        backup_lba=backup_header_lba,
        first_usable_lba=plan.first_usable_lba,
        last_usable_lba=plan.last_usable_lba,
        disk_guid=plan.disk_guid,
        part_entry_lba=2,
        part_array_crc=part_crc,
    )
    backup_hdr = _build_gpt_header(
        current_lba=backup_header_lba,
        backup_lba=1,
        first_usable_lba=plan.first_usable_lba,
        last_usable_lba=plan.last_usable_lba,
        disk_guid=plan.disk_guid,
        part_entry_lba=backup_table_lba,
        part_array_crc=part_crc,
    )

    with safe_path.open("wb") as fh:
        fh.truncate(plan.disk_size_bytes)
        fh.seek(0)
        fh.write(mbr)
        fh.seek(1 * SECTOR_SIZE)
        fh.write(primary_hdr)
        fh.seek(2 * SECTOR_SIZE)
        fh.write(part_array)
        fh.seek(backup_table_lba * SECTOR_SIZE)
        fh.write(part_array)
        fh.seek(backup_header_lba * SECTOR_SIZE)
        fh.write(backup_hdr)


def _parse_gpt_header(sector: bytes, label: str) -> Dict[str, object]:
    if len(sector) != SECTOR_SIZE:
        raise GptVerificationError(f"{label}: expected {SECTOR_SIZE} bytes, got {len(sector)}")
    (
        sig,
        rev,
        hdr_size,
        stored_crc,
        reserved,
        current_lba,
        backup_lba,
        first_usable,
        last_usable,
        disk_le,
        part_lba,
        num_entries,
        entry_size,
        part_crc,
    ) = struct.unpack("<8sIIIIQQQQ16sQIII", sector[:GPT_HEADER_SIZE])

    if sig != GPT_HEADER_SIGNATURE:
        raise GptVerificationError(f"{label}: invalid GPT signature {sig!r}")
    if rev != GPT_REVISION:
        raise GptVerificationError(f"{label}: unexpected GPT revision {rev:#x}")
    if hdr_size != GPT_HEADER_SIZE:
        raise GptVerificationError(f"{label}: unexpected header size {hdr_size}")
    if reserved != 0:
        raise GptVerificationError(f"{label}: non-zero reserved field {reserved}")

    zeroed = sector[:16] + b"\x00\x00\x00\x00" + sector[20:hdr_size]
    calc_crc = zlib.crc32(zeroed) & 0xFFFFFFFF
    if calc_crc != stored_crc:
        raise GptVerificationError(
            f"{label}: header CRC32 mismatch (stored {stored_crc:#x}, calc {calc_crc:#x})"
        )

    return {
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": str(uuid.UUID(bytes_le=disk_le)),
        "part_entry_lba": part_lba,
        "num_entries": num_entries,
        "entry_size": entry_size,
        "part_array_crc": part_crc,
    }


def verify_gpt_image(image_path: Path, expected_plan: Optional[LayoutPlan] = None) -> List[Dict[str, object]]:
    """Read back and verify a dry-run GPT image (MBR, primary & backup headers, CRCs, entries)."""
    safe_path = assert_safe_temp_image_path(image_path)
    if not safe_path.is_file():
        raise GptVerificationError(f"GPT image does not exist: {safe_path}")

    file_size = safe_path.stat().st_size
    if file_size < 4 * ALIGN_BYTES or file_size % SECTOR_SIZE != 0:
        raise GptVerificationError(f"unexpected GPT image size: {file_size}")
    total_lbas = file_size // SECTOR_SIZE

    with safe_path.open("rb") as fh:
        mbr = fh.read(SECTOR_SIZE)
        if mbr[510:512] != b"\x55\xaa" or mbr[446 + 4] != 0xEE:
            raise GptVerificationError("invalid Protective MBR (missing 0x55AA or 0xEE type)")

        fh.seek(1 * SECTOR_SIZE)
        prim = _parse_gpt_header(fh.read(SECTOR_SIZE), "primary GPT")

        backup_lba = total_lbas - 1
        if prim["current_lba"] != 1 or prim["backup_lba"] != backup_lba:
            raise GptVerificationError("primary GPT CurrentLBA/BackupLBA mismatch")

        fh.seek(backup_lba * SECTOR_SIZE)
        back = _parse_gpt_header(fh.read(SECTOR_SIZE), "backup GPT")
        if back["current_lba"] != backup_lba or back["backup_lba"] != 1:
            raise GptVerificationError("backup GPT CurrentLBA/BackupLBA mismatch")
        if prim["disk_guid"] != back["disk_guid"]:
            raise GptVerificationError("primary and backup GPT DiskGUID differ")

        table_len = int(prim["num_entries"]) * int(prim["entry_size"])
        fh.seek(int(prim["part_entry_lba"]) * SECTOR_SIZE)
        prim_table = fh.read(table_len)
        fh.seek(int(back["part_entry_lba"]) * SECTOR_SIZE)
        back_table = fh.read(table_len)

        if prim_table != back_table:
            raise GptVerificationError("primary and backup GPT partition tables differ")

        calc_table_crc = zlib.crc32(prim_table) & 0xFFFFFFFF
        if calc_table_crc != prim["part_array_crc"] or calc_table_crc != back["part_array_crc"]:
            raise GptVerificationError("GPT partition table CRC32 mismatch")

    parsed: List[Dict[str, object]] = []
    prev_end = int(prim["first_usable_lba"]) - 1
    for i in range(int(prim["num_entries"])):
        off = i * int(prim["entry_size"])
        type_le, part_le, first_lba, last_lba, attrs, name_raw = struct.unpack(
            "<16s16sQQQ72s", prim_table[off : off + 128]
        )
        if type_le == b"\x00" * 16:
            continue
        if first_lba < int(prim["first_usable_lba"]) or last_lba > int(prim["last_usable_lba"]):
            raise GptVerificationError(f"partition {i + 1} outside usable LBA bounds")
        if first_lba > last_lba:
            raise GptVerificationError(f"partition {i + 1} has FirstLBA > LastLBA")
        if first_lba <= prev_end:
            raise GptVerificationError(f"partition {i + 1} overlaps previous partition")
        prev_end = last_lba

        name = name_raw.decode("utf-16-le").rstrip("\x00")
        parsed.append(
            {
                "type_guid": str(uuid.UUID(bytes_le=type_le)),
                "uuid": str(uuid.UUID(bytes_le=part_le)),
                "first_lba": first_lba,
                "last_lba": last_lba,
                "attributes": attrs,
                "label": name,
            }
        )

    if expected_plan is not None:
        if len(parsed) != len(expected_plan.partitions):
            raise GptVerificationError(
                f"partition count mismatch: image has {len(parsed)}, plan has {len(expected_plan.partitions)}"
            )
        for got, exp in zip(parsed, expected_plan.partitions):
            if (
                got["type_guid"] != exp.type_guid
                or got["uuid"] != exp.part_uuid
                or got["label"] != exp.label
                or got["first_lba"] != exp.first_lba
                or got["last_lba"] != exp.last_lba
            ):
                raise GptVerificationError(
                    f"partition mismatch for {exp.label!r}: got {got}, expected {exp}"
                )

    return parsed


def verify_slot_reimage_isolation(plan: LayoutPlan, image_path: Path) -> None:
    """Prove Installer M1 criterion 16 in a temp file: re-imaging Slot A or B never touches data."""
    safe_path = assert_safe_temp_image_path(image_path)
    roots = [p for p in plan.partitions if p.part_type == "root-x86-64"]
    data_parts = [p for p in plan.partitions if p.part_type in {"linux-generic", "home", "var"}]
    if len(roots) != 2 or not data_parts:
        raise LayoutValidationError("plan does not have 2 root slots and a data partition")

    slot_a, slot_b = roots[0], roots[1]
    data_part = data_parts[0]

    marker_a = b"WCOS-SLOT-A-MARKER-0001"
    marker_b = b"WCOS-SLOT-B-MARKER-0002"
    marker_data = b"WCOS-PERSISTENT-USER-DATA-9999"
    new_slot_b = b"WCOS-SLOT-B-REIMAGED-0003"

    with safe_path.open("r+b") as fh:
        # Seed markers at start and end of each partition's byte range.
        for part, marker in (
            (slot_a, marker_a),
            (slot_b, marker_b),
            (data_part, marker_data),
        ):
            fh.seek(part.start_byte)
            fh.write(marker)
            fh.seek(part.end_byte_exclusive - len(marker))
            fh.write(marker)

        # Simulate re-imaging Slot B (write head + tail of Slot B).
        fh.seek(slot_b.start_byte)
        fh.write(new_slot_b)
        fh.seek(slot_b.end_byte_exclusive - len(new_slot_b))
        fh.write(new_slot_b)

        # Verify Slot A and persistent data are byte-for-byte untouched.
        for part, expected in ((slot_a, marker_a), (data_part, marker_data)):
            fh.seek(part.start_byte)
            head = fh.read(len(expected))
            fh.seek(part.end_byte_exclusive - len(expected))
            tail = fh.read(len(expected))
            if head != expected or tail != expected:
                raise GptVerificationError(
                    f"re-imaging Slot B corrupted partition {part.label!r}"
                )

    # Verify GPT headers and tables are still intact after slot re-imaging.
    verify_gpt_image(safe_path, expected_plan=plan)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate WCOS systemd-repart A/B layout definitions (host-only dry run)."
    )
    parser.add_argument(
        "--repart-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "repart.d",
        help="Path to repart.d directory (default: installer/repart.d).",
    )
    parser.add_argument(
        "--disk-size",
        default="32G",
        help="Virtual disk size for dry-run layout planning (default: 32G).",
    )
    parser.add_argument(
        "--dry-run-image",
        type=Path,
        default=None,
        help="Optional regular file path to write and verify a sparse dry-run GPT image.",
    )
    parser.add_argument(
        "--verify-temp-gpt",
        action="store_true",
        help="Write and verify a sparse GPT image + slot re-image isolation in a temp dir.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_out",
        help="Emit machine-readable JSON output.",
    )
    args = parser.parse_args(argv)

    try:
        disk_size_bytes = parse_size_bytes(args.disk_size)
        defs, findings = load_repart_dir(args.repart_dir)
        if not findings:
            findings.extend(validate_wcos_ab_invariants(defs))
    except RepartError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if findings:
        if args.json_out:
            print(json.dumps({"ok": False, "findings": findings}, indent=2, allow_nan=False))
        else:
            for item in findings:
                print(f"FAIL: {item}", file=sys.stderr)
        return 1

    try:
        plan = plan_layout(defs, disk_size_bytes)
    except LayoutValidationError as exc:
        if args.json_out:
            print(json.dumps({"ok": False, "findings": [str(exc)]}, indent=2, allow_nan=False))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    gpt_verified = False
    isolation_verified = False
    try:
        if args.dry_run_image is not None:
            write_dry_run_gpt(plan, args.dry_run_image)
            verify_gpt_image(args.dry_run_image, expected_plan=plan)
            verify_slot_reimage_isolation(plan, args.dry_run_image)
            gpt_verified = True
            isolation_verified = True
        elif args.verify_temp_gpt:
            with tempfile.TemporaryDirectory(prefix="wcos-repart-dryrun-") as tmpdir:
                os.chmod(tmpdir, 0o700)
                tmp_img = Path(tmpdir) / "dryrun-gpt.img"
                write_dry_run_gpt(plan, tmp_img)
                verify_gpt_image(tmp_img, expected_plan=plan)
                verify_slot_reimage_isolation(plan, tmp_img)
            gpt_verified = True
            isolation_verified = True
    except UnsafeTargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (GptVerificationError, LayoutValidationError) as exc:
        if args.json_out:
            print(json.dumps({"ok": False, "findings": [str(exc)]}, indent=2, allow_nan=False))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    if args.json_out:
        payload = {
            "ok": True,
            "gpt_verified": gpt_verified,
            "slot_reimage_isolation_verified": isolation_verified,
            "plan": plan.to_dict(),
        }
        print(json.dumps(payload, indent=2, allow_nan=False))
    else:
        print(
            f"OK: {len(plan.partitions)} partitions planned on {args.disk_size} "
            f"({plan.disk_size_bytes} bytes)"
        )
        for p in plan.partitions:
            mib = p.size_bytes / (1024 * 1024)
            print(
                f"  {p.index}. {p.label:<14} type={p.part_type:<13} "
                f"uuid={p.part_uuid} size={mib:.0f} MiB "
                f"lba={p.first_lba}..{p.last_lba}"
            )
        if gpt_verified:
            print("OK: sparse temp GPT headers/CRCs and A/B slot re-image isolation verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
