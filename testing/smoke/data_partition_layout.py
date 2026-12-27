#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DN-0006 host layout checks for WCOS_DATA=1 images. No QEMU, no root, no host partitioning tools.

    python3 testing/smoke/data_partition_layout.py --image IMAGE [--data-uuid UUID] [--min-free-mib 200]

Checks GPT partition positions, sizes, fixed IDs, ext4 superblocks on root and app-data, total size <= 3072 MiB,
and at least 200 MiB free on the system partition (/). Exit 0 pass, 1 fail, 77 skipped (no image).
"""
import argparse
import errno
import math
import os
import pathlib
import re
import stat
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


MAX_GPT_PARTS = 4096
MAX_GPT_ENTRY_SIZE = 4096
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path refused")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: '..' traversal refused ({_scrub_pii(repr(raw))})")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if _is_forbidden_sys_path(cand):
            raise ValueError(f"{label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(repr(raw))})")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    _USR_MERGE_LINKS = (pathlib.Path("/bin"), pathlib.Path("/sbin"), pathlib.Path("/lib"), pathlib.Path("/lib64"))
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) and anc not in _USR_MERGE_LINKS:
            raise ValueError(f"{label}: symlinked ancestor directory refused ({_scrub_pii(str(anc))})")
        if not stat.S_ISLNK(ast.st_mode) and not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(repr(raw))})")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(repr(raw))})")
    return p


def _open_regular_ro(path, label: str = "image"):
    p = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"{label}: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError(f"{label}: non-regular file refused ({_scrub_pii(str(p))})")
    if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
        os.close(fd)
        raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(p))})")
    return os.fdopen(fd, "rb"), st.st_size


def _gpt_guid(raw):
    return str(uuid.UUID(bytes_le=raw)).lower()


def read_gpt(path):
    """Return (image_bytes, [partition dicts]) from a raw GPT image."""
    fh, size = _open_regular_ro(path, label="image")
    with fh as f:
        if size < 34 * SECTOR:
            raise ValueError(f"image too small for GPT ({size} bytes)")
        f.seek(SECTOR)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            raise ValueError("missing GPT header signature at LBA 1")
        _rev, hdr_size, _crc, _res, _cur_lba, _bak_lba, first_usable, last_usable, _disk_guid, \
            part_lba, num_parts, entry_size, _part_crc = struct.unpack("<4sIIIQQQQ16sQIII", hdr[8:92])
        if (
            hdr_size < 92
            or entry_size < 128
            or entry_size > MAX_GPT_ENTRY_SIZE
            or num_parts == 0
            or num_parts > MAX_GPT_PARTS
        ):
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
    if isinstance(byte_offset, bool) or not isinstance(byte_offset, int) or byte_offset < 0:
        raise ValueError(f"invalid partition offset: {byte_offset!r}")
    fh, _ = _open_regular_ro(path, label="image")
    with fh as f:
        f.seek(byte_offset + 1024)
        sb = f.read(1024)
    if len(sb) < 512:
        raise ValueError(f"partition at offset {byte_offset} too small for ext4 superblock")
    magic = struct.unpack_from("<H", sb, 0x38)[0]
    if magic != 0xEF53:
        raise ValueError(f"not ext4 at offset {byte_offset} (magic=0x{magic:04x}, expected 0xef53)")
    blocks_lo, r_blocks_lo, free_blocks_lo = struct.unpack_from("<III", sb, 0x04)
    log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
    if log_block_size > 16:
        raise ValueError(f"invalid ext4 log_block_size={log_block_size}")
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
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="DN-0006 host layout check for WCOS_DATA=1 images.")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DATA_IMAGE"))
    ap.add_argument("--data-uuid", default=os.environ.get("WCOS_DATA_PARTUUID", DATA_UUID),
                    help="expected fixed PARTUUID for the app-data partition")
    ap.add_argument("--min-free-mib", type=float, default=DEFAULT_MIN_FREE_MIB)
    args = ap.parse_args(argv)
    try:
        if not math.isfinite(args.min_free_mib) or args.min_free_mib < 0:
            raise ValueError(f"--min-free-mib must be a finite number >= 0 (got {args.min_free_mib!r})")
        if not isinstance(args.data_uuid, str) or _has_control_chars(args.data_uuid):
            raise ValueError(f"--data-uuid: invalid UUID ({args.data_uuid!r})")
        uuid.UUID(args.data_uuid)
        if args.image is None:
            print("SKIP: no WCOS_DATA=1 image given (set --image or WCOS_DATA_IMAGE)")
            return 77
        img = _assert_safe_path(args.image, label="image")
        if img.exists() and not img.is_file():
            raise ValueError(f"image: not a regular file ({_scrub_pii(str(img))})")
        if not img.is_file():
            print(f"  problem: image not found: {_scrub_pii(str(img))}\nDATA-LAYOUT: FAIL")
            return 1
        problems, info = check_layout(img, data_uuid=args.data_uuid, min_free_mib=args.min_free_mib)
    except (ValueError, OSError) as exc:
        print(f"data_partition_layout: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2
    if "root_ext4" in info:
        print(f"  image: {info['image_mib']} MiB, root usable free: {info['root_ext4']['usable_free_mib']:.1f} MiB")
    for p in problems:
        print(f"  problem: {_scrub_pii(str(p))}")
    print(f"DATA-LAYOUT: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
