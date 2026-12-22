#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DN-0006 host layout checks for WCOS_DATA=1 images. No QEMU, no root, no host partitioning tools.

    python3 testing/smoke/data_partition_layout.py --image IMAGE [--data-uuid UUID] [--min-free-mib 200]

Checks GPT partition positions, sizes, fixed IDs, ext4 superblocks on root and app-data, total size <= 3072 MiB,
and at least 200 MiB free on the system partition (/). Exit 0 pass, 1 fail, 77 skipped (no image).
"""
import argparse
import os
import pathlib
import struct
import sys
import uuid

SECTOR = 512
MIB = 1024 * 1024
SECTORS_PER_MIB = MIB // SECTOR
MAX_IMAGE_MIB = 3072
EXPECTED_ESP_START_MIB = 1
EXPECTED_ESP_MIB = 128
EXPECTED_ROOT_START_MIB = 1 + EXPECTED_ESP_MIB
EXPECTED_ROOT_MIB = 1920
EXPECTED_DATA_START_MIB = EXPECTED_ROOT_START_MIB + EXPECTED_ROOT_MIB
EXPECTED_DATA_MIB = 896
DEFAULT_MIN_FREE_MIB = 200

ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
ROOT_TYPE = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
LINUX_FS_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"
ESP_UUID = "c12a7328-0000-4000-8000-00000000e5b0"
ROOT_UUID = "4f68bce3-0000-4000-8000-0000000000a1"
DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def _gpt_guid(raw):
    return str(uuid.UUID(bytes_le=raw)).lower()


def read_gpt(path):
    """Return (image_bytes, [partition dicts]) from a raw GPT image."""
    path = pathlib.Path(path)
    size = path.stat().st_size
    if size < 34 * SECTOR:
        raise ValueError(f"image too small for GPT ({size} bytes)")
    with open(path, "rb") as f:
        f.seek(SECTOR)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            raise ValueError("missing GPT header signature at LBA 1")
        _rev, hdr_size, _crc, _res, _cur_lba, _bak_lba, first_usable, last_usable, _disk_guid, \
            part_lba, num_parts, entry_size, _part_crc = struct.unpack("<4sIIIQQQQ16sQIII", hdr[8:92])
        if hdr_size < 92 or entry_size < 128 or num_parts == 0:
            raise ValueError(f"invalid GPT header (hdr_size={hdr_size}, num_parts={num_parts}, entry_size={entry_size})")
        f.seek(part_lba * SECTOR)
        raw_entries = f.read(num_parts * entry_size)
    parts = []
    for i in range(num_parts):
        ent = raw_entries[i * entry_size:(i + 1) * entry_size]
        if len(ent) < 128:
            break
        type_guid = _gpt_guid(ent[0:16])
        if type_guid == ZERO_UUID:
            continue
        part_uuid = _gpt_guid(ent[16:32])
        first_lba, last_lba, attrs = struct.unpack("<QQQ", ent[32:56])
        name = ent[56:128].decode("utf-16le", errors="replace").rstrip("\x00")
        sectors = (last_lba - first_lba + 1) if last_lba >= first_lba else 0
        parts.append({
            "index": len(parts) + 1,
            "type_guid": type_guid,
            "part_uuid": part_uuid,
            "first_lba": first_lba,
            "last_lba": last_lba,
            "sectors": sectors,
            "start_mib": first_lba / SECTORS_PER_MIB,
            "size_mib": sectors / SECTORS_PER_MIB,
            "attrs": attrs,
            "name": name,
        })
    return size, first_usable, last_usable, parts


def read_ext4_superblock(path, byte_offset):
    """Parse an ext4 superblock at byte_offset + 1024."""
    with open(path, "rb") as f:
        f.seek(byte_offset + 1024)
        sb = f.read(1024)
    if len(sb) < 512:
        raise ValueError(f"partition at offset {byte_offset} too small for ext4 superblock")
    magic = struct.unpack_from("<H", sb, 0x38)[0]
    if magic != 0xEF53:
        raise ValueError(f"not ext4 at offset {byte_offset} (magic=0x{magic:04x}, expected 0xef53)")
    blocks_lo, r_blocks_lo, free_blocks_lo = struct.unpack_from("<III", sb, 0x04)
    log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
    block_size = 1024 << log_block_size
    incompat = struct.unpack_from("<I", sb, 0x60)[0]
    is_64bit = bool(incompat & 0x80)
    blocks_hi, r_blocks_hi, free_blocks_hi = struct.unpack_from("<III", sb, 0x150) if is_64bit else (0, 0, 0)
    total_blocks = blocks_lo | (blocks_hi << 32)
    reserved_blocks = r_blocks_lo | (r_blocks_hi << 32)
    free_blocks = free_blocks_lo | (free_blocks_hi << 32)
    fs_uuid = str(uuid.UUID(bytes=sb[0x68:0x78])).lower()
    label = sb[0x78:0x88].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    usable_free_bytes = max(0, free_blocks - reserved_blocks) * block_size
    return {
        "block_size": block_size,
        "total_blocks": total_blocks,
        "reserved_blocks": reserved_blocks,
        "free_blocks": free_blocks,
        "total_bytes": total_blocks * block_size,
        "free_bytes": free_blocks * block_size,
        "usable_free_bytes": usable_free_bytes,
        "usable_free_mib": usable_free_bytes / MIB,
        "fs_uuid": fs_uuid,
        "label": label,
    }


def check_layout(path, data_uuid=DATA_UUID, min_free_mib=DEFAULT_MIN_FREE_MIB):
    """Validate DN-0006 layout. Returns (problems, summary_dict)."""
    problems = []
    info = {}
    try:
        size, _first_usable, last_usable, parts = read_gpt(path)
    except (OSError, ValueError) as e:
        return [f"GPT: {e}"], info

    image_mib = size / MIB
    info["image_mib"] = round(image_mib, 2)
    info["partitions"] = parts
    if image_mib > MAX_IMAGE_MIB:
        problems.append(f"image is {image_mib:.1f} MiB, exceeds {MAX_IMAGE_MIB} MiB limit")

    if len(parts) != 3:
        problems.append(f"expected 3 GPT partitions (EFI, system, app data), found {len(parts)}")
        return problems, info

    esp, root, data = parts
    # Non-overlapping and strictly ordered
    if esp["last_lba"] >= root["first_lba"] or root["last_lba"] >= data["first_lba"]:
        problems.append("partitions overlap or are out of disk order")
    if data["last_lba"] > last_usable:
        problems.append(f"app data partition ends past GPT last_usable LBA ({data['last_lba']} > {last_usable})")

    # 1) EFI
    if esp["first_lba"] != EXPECTED_ESP_START_MIB * SECTORS_PER_MIB:
        problems.append(f"EFI start is {esp['start_mib']:.2f} MiB, expected {EXPECTED_ESP_START_MIB} MiB")
    if esp["sectors"] != EXPECTED_ESP_MIB * SECTORS_PER_MIB:
        problems.append(f"EFI size is {esp['size_mib']:.2f} MiB, expected {EXPECTED_ESP_MIB} MiB")
    if esp["type_guid"] != ESP_TYPE:
        problems.append(f"EFI type GUID is {esp['type_guid']}, expected {ESP_TYPE}")
    if esp["part_uuid"] != ESP_UUID:
        problems.append(f"EFI PARTUUID is {esp['part_uuid']}, expected {ESP_UUID}")

    # 2) System (/) — must keep start position and fixed ID, resized to 1920 MiB
    if root["first_lba"] != EXPECTED_ROOT_START_MIB * SECTORS_PER_MIB:
        problems.append(f"system partition start moved to {root['start_mib']:.2f} MiB, expected {EXPECTED_ROOT_START_MIB} MiB")
    if root["sectors"] != EXPECTED_ROOT_MIB * SECTORS_PER_MIB:
        problems.append(f"system partition size is {root['size_mib']:.2f} MiB, expected {EXPECTED_ROOT_MIB} MiB")
    if root["type_guid"] != ROOT_TYPE:
        problems.append(f"system partition type GUID is {root['type_guid']}, expected {ROOT_TYPE}")
    if root["part_uuid"] != ROOT_UUID:
        problems.append(f"system partition PARTUUID is {root['part_uuid']}, expected {ROOT_UUID}")

    # 3) App data — last on disk, 896 MiB, fixed non-zero PARTUUID, ext4
    if data["first_lba"] != EXPECTED_DATA_START_MIB * SECTORS_PER_MIB:
        problems.append(f"app data start is {data['start_mib']:.2f} MiB, expected {EXPECTED_DATA_START_MIB} MiB")
    if data["sectors"] != EXPECTED_DATA_MIB * SECTORS_PER_MIB:
        problems.append(f"app data size is {data['size_mib']:.2f} MiB, expected {EXPECTED_DATA_MIB} MiB")
    if data["part_uuid"] in (ZERO_UUID, ESP_UUID, ROOT_UUID):
        problems.append(f"app data PARTUUID is invalid or collides with EFI/root: {data['part_uuid']}")
    if data_uuid and data["part_uuid"] != data_uuid.lower():
        problems.append(f"app data PARTUUID is {data['part_uuid']}, expected {data_uuid.lower()}")

    # Ext4 superblocks + 200 MiB free-space check on /
    try:
        root_sb = read_ext4_superblock(path, root["first_lba"] * SECTOR)
        info["root_ext4"] = root_sb
        if root_sb["usable_free_mib"] < min_free_mib:
            problems.append(
                f"system partition has only {root_sb['usable_free_mib']:.1f} MiB usable free (< {min_free_mib} MiB)")
    except (OSError, ValueError) as e:
        problems.append(f"system partition ext4: {e}")

    try:
        data_sb = read_ext4_superblock(path, data["first_lba"] * SECTOR)
        info["data_ext4"] = data_sb
    except (OSError, ValueError) as e:
        problems.append(f"app data partition ext4: {e}")

    return problems, info


def main(argv=None):
    ap = argparse.ArgumentParser(description="DN-0006 host layout check for WCOS_DATA=1 images.")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DATA_IMAGE"))
    ap.add_argument("--data-uuid", default=os.environ.get("WCOS_DATA_PARTUUID", DATA_UUID),
                    help="expected fixed PARTUUID for the app-data partition")
    ap.add_argument("--min-free-mib", type=float, default=DEFAULT_MIN_FREE_MIB)
    args = ap.parse_args(argv)
    if not args.image:
        print("SKIP: no WCOS_DATA=1 image given (set --image or WCOS_DATA_IMAGE)")
        return 77
    if not args.image.is_file():
        print(f"  problem: image not found: {args.image}\nDATA-LAYOUT: FAIL")
        return 1
    problems, info = check_layout(args.image, data_uuid=args.data_uuid, min_free_mib=args.min_free_mib)
    if "root_ext4" in info:
        print(f"  image: {info['image_mib']} MiB, root usable free: {info['root_ext4']['usable_free_mib']:.1f} MiB")
    for p in problems:
        print(f"  problem: {p}")
    print(f"DATA-LAYOUT: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
