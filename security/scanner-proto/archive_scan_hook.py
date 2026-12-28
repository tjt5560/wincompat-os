#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-18) — Read-Only Archive Browsing & Scan-Before-Open Hook.

Clean-room, offline-only, fail-closed archive inspection and single-member
extraction hook for `.zip` and `.tar` archives (schema ``wcos-archive-hook-v1``).

Design invariants:
- Read-only listing without extraction: enforces zip-slip / path-traversal
  rejection, symlink/device rejection, bounded entry count (``<= 4096``),
  bounded total uncompressed size (``<= 512 MiB``), and max compression ratio
  (``<= 100:1``) to block zip-bombs.
- Scan-before-open extraction: extracts a single requested regular member into
  an isolated ``0700`` staging dir, runs a fail-closed scanner callback (only
  ``clean`` verdict is returned; any other verdict immediately purges the
  extracted file).
- Zero network I/O, zero telemetry, standalone (not imported by ``wcos_dbus``
  or ``engine_worker``).
"""

from __future__ import annotations

import argparse
import bz2
import errno
import hashlib
import json
import lzma
import os
import posixpath
import re
import signal
import shutil
import struct
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

SCHEMA_ID = "wcos-archive-hook-v1"
SCHEMA_VERSION = 1
MAX_ENTRIES = 4096
MAX_TOTAL_UNCOMPRESSED = 512 * 1024 * 1024  # 512 MiB
MAX_MEMBER_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_COMPRESSION_RATIO = 100.0
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB cap on raw archive file size
_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+", re.IGNORECASE)
_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _is_readonly_dir(path: Path) -> bool:
    cur = os.path.abspath(str(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        if (st.st_mode & 0o222) == 0:
            return True
        try:
            sv = os.statvfs(cur)
            if isinstance(getattr(sv, "f_flag", None), int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)
    return False


def _best_effort_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(str(path), mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _FAT_CHMOD_ERRNOS:
            raise


def validate_member_name(name: str) -> str:
    if not isinstance(name, str) or not name or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise ValueError(f"invalid archive member name: {_scrub_user_path(name)!r}")
    norm = name.replace("\\", "/")
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        raise ValueError(f"drive-prefixed path rejected in archive member: {_scrub_user_path(name)!r}")
    if norm.startswith("/") or norm.startswith("../") or "/../" in norm or norm == "..":
        raise ValueError(f"path traversal rejected in archive member: {_scrub_user_path(name)!r}")
    cleaned = posixpath.normpath(norm)
    if cleaned.startswith("/") or cleaned == ".." or cleaned.startswith("../"):
        raise ValueError(f"normalized path traversal rejected: {_scrub_user_path(name)!r}")
    return cleaned


def _parse_cli_path(raw: str | Path) -> Path:
    if isinstance(raw, Path):
        raw_s = str(raw)
    elif isinstance(raw, str):
        raw_s = raw
    else:
        raise ValueError("invalid archive path")
    if not raw_s.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("archive path must be non-empty and free of control characters")
    return Path(raw_s)


def _reject_system_path(path: Path) -> None:
    raw = str(path)
    if not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"invalid path: {_scrub_user_path(path)!r}")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal path: {_scrub_user_path(path)}")
    raw_norm = raw.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for candidate in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise ValueError(f"refusing system path: {_scrub_user_path(path)}")
    try:
        st_self = os.lstat(raw)
    except FileNotFoundError:
        st_self = None
    if st_self is not None:
        if stat.S_ISLNK(st_self.st_mode):
            raise ValueError(f"refusing symlinked path: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(st_self.st_mode) or stat.S_ISSOCK(st_self.st_mode) or stat.S_ISBLK(st_self.st_mode) or stat.S_ISCHR(st_self.st_mode):
            raise ValueError(f"refusing special file path: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(raw)).parent
    seen: set[str] = set()
    while str(cur) not in seen:
        seen.add(str(cur))
        try:
            st_cur = os.lstat(str(cur))
        except FileNotFoundError:
            st_cur = None
        if st_cur is not None:
            if stat.S_ISLNK(st_cur.st_mode):
                raise ValueError(f"refusing symlinked ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st_cur.st_mode):
                raise ValueError(f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
        if cur.parent == cur:
            break
        cur = cur.parent


def _open_regular_archive(archive_path: str | Path):
    p = _parse_cli_path(archive_path)
    _reject_system_path(p)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"archive must be a regular file: {_scrub_user_path(p)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"archive is not readable: {_scrub_user_path(p)}")
        if st.st_size > MAX_ARCHIVE_BYTES:
            raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
        fobj = os.fdopen(fd, "rb")
        fd = -1
        return p, fobj
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _check_archive_path(archive_path: str | Path) -> None:
    _p, fobj = _open_regular_archive(archive_path)
    fobj.close()


def inspect_archive_readonly(archive_path: str | Path) -> dict[str, Any]:
    """Inspect .zip or .tar archive metadata read-only with zip-slip and zip-bomb checks."""
    p, fobj = _open_regular_archive(archive_path)
    entries: list[dict[str, Any]] = []
    total_uncompressed = 0

    with fobj:
        # A tar archive can contain a ZIP file near its end. Prefer the outer
        # tar format so that the embedded ZIP is not mistaken for the archive.
        is_tar_outer = tarfile.is_tarfile(fobj)
        fobj.seek(0)
        is_zip = False if is_tar_outer else zipfile.is_zipfile(fobj)
        fobj.seek(0)
        if is_zip:
            fmt = "zip"
            with zipfile.ZipFile(fobj, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ENTRIES:
                    raise ValueError(f"archive exceeds {MAX_ENTRIES} entries")
                for info in infos:
                    if info.is_dir():
                        continue
                    # Reject symlinks encoded in Unix external_attr
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == stat.S_IFLNK:
                        raise ValueError(f"symlink member rejected: {info.filename!r}")
                    clean_name = validate_member_name(info.filename)
                    if info.file_size > MAX_MEMBER_BYTES:
                        raise ValueError(f"member exceeds size cap: {clean_name}")
                    if info.compress_size > 0:
                        ratio = info.file_size / info.compress_size
                        if ratio > MAX_COMPRESSION_RATIO:
                            raise ValueError(f"compression ratio bomb rejected ({ratio:.1f}x): {clean_name}")
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
                        raise ValueError("archive total uncompressed size exceeds cap")
                    entries.append(
                        {
                            "name": clean_name,
                            "size": info.file_size,
                            "compressed_size": info.compress_size,
                        }
                    )
        else:
            is_tar = False
            try:
                with tarfile.open(fileobj=fobj, mode="r:*") as tf:
                    is_tar = True
                    fmt = "tar"
                    members = tf.getmembers()
                    if len(members) > MAX_ENTRIES:
                        raise ValueError(f"archive exceeds {MAX_ENTRIES} entries")
                    for m in members:
                        if m.isdir():
                            continue
                        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                            raise ValueError(f"special/symlink member rejected: {m.name!r}")
                        clean_name = validate_member_name(m.name)
                        if m.size > MAX_MEMBER_BYTES:
                            raise ValueError(f"member exceeds size cap: {clean_name}")
                        total_uncompressed += m.size
                        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED:
                            raise ValueError("archive total uncompressed size exceeds cap")
                        entries.append({"name": clean_name, "size": m.size, "compressed_size": m.size})
            except tarfile.TarError:
                if is_tar:
                    raise
                raise ValueError(f"unsupported archive format: {p.name}") from None

    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "format": fmt,
        "entry_count": len(entries),
        "total_uncompressed_bytes": total_uncompressed,
        "entries": entries,
    }


LISTING_MAX_MEMORY = 64 * 1024 * 1024
LISTING_MAX_HEADER_BYTES = 16 * 1024 * 1024
LISTING_MAX_SECONDS = 60.0
LISTING_RATIO_FLOOR = 8 * 1024 * 1024
LISTING_MAX_NAME_LEN = 1024
_LISTING_CHUNK = 64 * 1024
_LISTING_XZ_MAGIC = b"\xfd7zXZ\x00"


def _listing_xz_memory(data: bytes, pos: int) -> int:
    """Estimate decoder memory from the first xz block; liblzma enforces this cap."""
    at = pos + 12
    if at >= len(data):
        raise ValueError("xz: truncated header")
    if data[at] == 0:
        return 128 * 1024
    size = (data[at] + 1) * 4
    if at + size > len(data):
        raise ValueError("xz: truncated block header")
    end = at + size - 4
    if zlib.crc32(data[at:end]) != int.from_bytes(data[end:at + size], "little"):
        raise ValueError("xz: block header checksum mismatch")
    flags = data[at + 1]
    if flags & 0x3C:
        raise ValueError("xz: reserved block header flags")

    p = at + 2

    def varint() -> int:
        nonlocal p
        value = 0
        for i in range(9):
            if p >= end:
                raise ValueError("xz: truncated block header integer")
            b = data[p]
            p += 1
            value |= (b & 0x7F) << (7 * i)
            if not b & 0x80:
                return value
        raise ValueError("xz: invalid block header integer")

    for flag in (0x40, 0x80):
        if flags & flag:
            varint()
    dictionary = 0
    for _ in range((flags & 3) + 1):
        fid = varint()
        length = varint()
        if p + length > end:
            raise ValueError("xz: truncated filter properties")
        if fid == lzma.FILTER_LZMA2:
            if length != 1 or data[p] > 40:
                raise ValueError("xz: invalid LZMA2 dictionary")
            bits = data[p]
            dictionary = 0xFFFFFFFF if bits == 40 else (2 | (bits & 1)) << (bits // 2 + 11)
        p += length
    return dictionary + 128 * 1024


def _listing_decompress(data: bytes, tick: Callable[[], None]) -> bytearray:
    is_gzip = data[:2] == b"\x1f\x8b"
    is_bzip2 = data[:3] == b"BZh"
    out = bytearray()
    pos = 0
    compressed = 0
    streams = 0

    def check_ratio(size: int, source: int) -> None:
        if size > LISTING_RATIO_FLOOR and size > MAX_COMPRESSION_RATIO * max(source, 1):
            raise ValueError("compression ratio bomb rejected in compressed tar archive")

    try:
        while pos < len(data):
            tick()
            if not is_gzip and not is_bzip2 and pos and data[pos] == 0:
                end = pos
                while end < len(data) and data[end] == 0:
                    end += 1
                    if (end - pos) % _LISTING_CHUNK == 0:
                        tick()
                if (end - pos) % 4:
                    raise ValueError("xz: invalid stream padding")
                pos = end
                continue

            if is_gzip:
                if data[pos:pos + 2] != b"\x1f\x8b":
                    raise ValueError("gzip: unexpected trailing data")
                decoder_memory = 32 * 1024
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif is_bzip2:
                if data[pos:pos + 3] != b"BZh":
                    raise ValueError("bzip2: unexpected trailing data")
                if len(data) - pos < 4:
                    raise ValueError("bzip2: truncated header")
                if not ord("1") <= data[pos + 3] <= ord("9"):
                    raise ValueError("bzip2: invalid block size")
                level = data[pos + 3] - ord("0")
                decoder_memory = level * 400 * 1024 + 256 * 1024
            else:
                if data[pos:pos + 6] != _LISTING_XZ_MAGIC:
                    raise ValueError("xz: unexpected trailing data")
                decoder_memory = _listing_xz_memory(data, pos)
                # Allow some space for the xz index, which liblzma also stores.
                decoder_memory += 128 * 1024

            streams += 1
            if streams > MAX_ENTRIES:
                raise ValueError(f"archive exceeds {MAX_ENTRIES} compressed streams")
            if len(out) + decoder_memory > LISTING_MAX_MEMORY:
                raise ValueError("compressed tar listing exceeds memory limit")
            if is_bzip2:
                dec = bz2.BZ2Decompressor()
            elif not is_gzip:
                dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=decoder_memory)

            start = pos
            tail = b""
            while not dec.eof:
                tick()
                inp = b""
                if is_gzip:
                    if tail:
                        inp = tail
                    elif pos < len(data):
                        inp = data[pos:pos + _LISTING_CHUNK]
                        pos += len(inp)
                elif dec.needs_input:
                    if pos >= len(data):
                        codec = "bzip2" if is_bzip2 else "xz"
                        raise ValueError(f"{codec}: truncated data")
                    inp = data[pos:pos + _LISTING_CHUNK]
                    pos += len(inp)

                remaining = min(
                    MAX_TOTAL_UNCOMPRESSED - len(out),
                    LISTING_MAX_MEMORY - decoder_memory - len(out),
                )
                try:
                    chunk = dec.decompress(inp, max_length=min(_LISTING_CHUNK, max(0, remaining) + 1))
                except OSError as exc:
                    if not is_bzip2:
                        raise
                    raise ValueError(f"corrupt or truncated bzip2 archive: {exc}") from None
                if is_gzip:
                    tail = dec.unconsumed_tail
                if len(out) + len(chunk) > MAX_TOTAL_UNCOMPRESSED:
                    raise ValueError("archive total uncompressed size exceeds cap")
                if len(out) + len(chunk) + decoder_memory > LISTING_MAX_MEMORY:
                    raise ValueError("compressed tar listing exceeds memory limit")
                out.extend(chunk)
                check_ratio(len(out), len(data))
                if is_gzip and not inp and not chunk and not tail and not dec.eof:
                    raise ValueError("gzip: truncated data")

            pos -= len(dec.unused_data)
            if pos <= start:
                raise ValueError("compressed archive made no progress")
            compressed += pos - start
            check_ratio(len(out), compressed)
            del dec
    except lzma.LZMAError as exc:
        if "memory" in str(exc).lower():
            raise ValueError(f"compressed tar listing exceeds memory limit: {exc}") from None
        raise ValueError(f"corrupt or unsupported xz archive: {exc}") from None
    except (zlib.error, EOFError) as exc:
        raise ValueError(f"corrupt or truncated compressed archive: {exc}") from None
    except MemoryError:
        raise ValueError("compressed tar listing exceeds memory limit") from None
    return out


def _listing_tar(data: bytearray, tick: Callable[[], None],
                 locations: dict[str, tuple[int, int]] | None = None) -> tuple[list[dict[str, Any]], int]:
    pos = 0
    entries: list[dict[str, Any]] = []
    total = 0
    count = 0
    metadata = 0
    extensions = 0
    global_pax: dict[str, str] = {}
    local_pax: dict[str, str] = {}
    pending_local = False
    gnu_name: str | None = None
    seen: dict[str, str] = {}
    zero = bytes(512)
    allowed_pax = {
        "path", "linkpath", "size", "uid", "gid", "uname", "gname",
        "mtime", "atime", "ctime", "comment", "charset", "hdrcharset",
    }

    def text(raw: bytes) -> str:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("tar: invalid text encoding") from None

    def string(field: bytes) -> str:
        raw, _, rest = field.partition(b"\x00")
        if rest.strip(b"\x00"):
            raise ValueError("tar: unexpected data after a text field")
        return text(raw)

    def octal(field: bytes, allow_empty: bool = False) -> int:
        value = field.strip(b"\x00 ")
        if not value and allow_empty:
            return 0
        if not value or any(c < 48 or c > 55 for c in value):
            raise ValueError("tar: invalid numeric field")
        return int(value, 8)

    def charge_metadata(n: int) -> None:
        nonlocal metadata
        metadata += n
        if metadata > LISTING_MAX_HEADER_BYTES:
            raise ValueError("tar metadata exceeds listing limit")

    def member_name(name: str, directory: bool) -> str:
        if "\\" in name:
            raise ValueError("tar: backslash in member path rejected")
        if any(0x80 <= ord(ch) <= 0x9F for ch in name):
            raise ValueError("tar: control character in member path rejected")
        if len(name.encode("utf-8")) > LISTING_MAX_NAME_LEN:
            raise ValueError("tar: member name exceeds length limit")
        clean = validate_member_name(name)
        if clean == "." and not directory:
            raise ValueError("tar: invalid file name")
        return clean

    def pax(blob: bytes) -> dict[str, str]:
        result: dict[str, str] = {}
        at = 0
        while at < len(blob):
            tick()
            space = blob.find(b" ", at, min(len(blob), at + 12))
            if space < 0:
                raise ValueError("tar: invalid pax record length")
            length_raw = blob[at:space]
            if not length_raw or any(c < 48 or c > 57 for c in length_raw):
                raise ValueError("tar: invalid pax record length")
            length = int(length_raw)
            end = at + length
            if length <= space - at + 1 or end > len(blob) or blob[end - 1:end] != b"\n":
                raise ValueError("tar: invalid pax record")
            key_raw, sep, value_raw = blob[space + 1:end - 1].partition(b"=")
            if not sep or not key_raw:
                raise ValueError("tar: invalid pax record")
            key, value = text(key_raw), text(value_raw)
            if key in result or "\x00" in key or "\x00" in value:
                raise ValueError("tar: duplicate or invalid pax field")
            if key not in allowed_pax:
                raise ValueError("tar: unsupported pax field")
            if key == "size" and value and (len(value) > 20 or any(c < "0" or c > "9" for c in value)):
                raise ValueError("tar: invalid pax size")
            if key == "linkpath" and value:
                raise ValueError("tar: link metadata rejected")
            result[key] = value
            at = end
        return result

    while True:
        tick()
        if pos + 512 > len(data):
            raise ValueError("tar: truncated archive or missing end marker")
        header = bytes(data[pos:pos + 512])
        if header == zero:
            if data[pos + 512:pos + 1024] != zero:
                raise ValueError("tar: truncated or invalid end marker")
            if pending_local or gnu_name is not None:
                raise ValueError("tar: extended header without a following member")
            for at in range(pos + 1024, len(data), _LISTING_CHUNK):
                tick()
                if data[at:at + _LISTING_CHUNK].strip(b"\x00"):
                    raise ValueError("tar: unexpected data after the end marker")
            break

        charge_metadata(512)
        checksum = octal(header[148:156])
        if checksum != sum(header[:148]) + 8 * 32 + sum(header[156:]):
            raise ValueError("tar: header checksum mismatch")
        magic = header[257:265]
        if magic not in (b"ustar\x0000", b"ustar  \x00"):
            raise ValueError("tar: unsupported header format")
        is_gnu = magic == b"ustar  \x00"
        kind = header[156:157]
        start = pos + 512

        if kind in (b"x", b"g", b"L"):
            if kind == b"L" and not is_gnu:
                raise ValueError("tar: unsupported long-name header")
            extensions += 1
            if extensions > max(2, MAX_ENTRIES * 2):
                raise ValueError("tar: too many extended headers")
            if (kind == b"x" and pending_local) or (kind == b"L" and gnu_name is not None):
                raise ValueError("tar: repeated local extended header")
            size = octal(header[124:136])
            charge_metadata(size)
            padded = (size + 511) // 512 * 512
            if start + padded > len(data):
                raise ValueError("tar: truncated extended header")
            if data[start + size:start + padded].strip(b"\x00"):
                raise ValueError("tar: nonzero padding in extended header")
            blob = bytes(data[start:start + size])
            if kind == b"L":
                gnu_name = string(blob)
                if not gnu_name:
                    raise ValueError("tar: empty long name")
            else:
                records = pax(blob)
                if kind == b"g":
                    for key, value in records.items():
                        if value:
                            global_pax[key] = value
                        else:
                            global_pax.pop(key, None)
                else:
                    local_pax = records
                    pending_local = True
            pos = start + padded
            continue

        effective = dict(global_pax)
        for key, value in local_pax.items():
            if value:
                effective[key] = value
            else:
                effective.pop(key, None)
        local_pax = {}
        pending_local = False

        if kind not in (b"0", b"\x00", b"7", b"5"):
            raise ValueError("tar: link, special, or unsupported member rejected")
        if string(header[157:257]):
            raise ValueError("tar: link metadata rejected")

        name = string(header[:100])
        if not is_gnu:
            prefix = string(header[345:500])
            if prefix:
                name = prefix + "/" + name
        if gnu_name is not None:
            name = gnu_name
            gnu_name = None
        if "path" in effective:
            name = effective["path"]

        directory = kind == b"5"
        clean = member_name(name, directory)
        if "size" in effective:
            size = int(effective["size"])
        else:
            size = octal(header[124:136], allow_empty=directory)
        if directory and size:
            raise ValueError("tar: directory contains data")
        if size > MAX_MEMBER_BYTES:
            raise ValueError(f"member exceeds size cap: {_scrub_user_path(clean)}")

        count += 1
        if count > MAX_ENTRIES:
            raise ValueError(f"archive exceeds {MAX_ENTRIES} entries")
        if clean in seen:
            raise ValueError(f"tar: duplicate member rejected: {_scrub_user_path(clean)}")
        seen[clean] = "dir" if directory else "file"

        padded = (size + 511) // 512 * 512
        if start + padded > len(data):
            raise ValueError("tar: truncated member")
        if data[start + size:start + padded].strip(b"\x00"):
            raise ValueError("tar: nonzero padding after member")
        if not directory:
            total += size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("archive total uncompressed size exceeds cap")
            # Tar has no per-member compressed size; retain the existing tar listing convention.
            entries.append({"name": clean, "size": size, "compressed_size": size})
            if locations is not None:
                locations[clean] = (start, size)
        pos = start + padded

    for name in seen:
        tick()
        parent = posixpath.dirname(name)
        while parent and parent != ".":
            if seen.get(parent) == "file":
                raise ValueError("tar: member is nested under a regular file")
            parent = posixpath.dirname(parent)
    return entries, total


_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_7z_reader_module = None


def _7z_reader_path() -> Path:
    here = Path(__file__).resolve().parent
    return (INSTALLED_SCANNER.parent if here == INSTALLED_HOOK_DIR else here) / "archive_scan.py"


def _load_7z_reader():
    global _7z_reader_module
    if _7z_reader_module is not None:
        return _7z_reader_module
    import importlib.util

    path = _7z_reader_path()
    name = "_wcos_archive_hook_reader"
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None:
            raise ImportError("cannot load 7z reader")
        mod = importlib.util.module_from_spec(spec)
        with open(path, "rb") as f:
            source = f.read()
        previous = sys.modules.get(name)
        sys.modules[name] = mod
        try:
            exec(compile(source, str(path), "exec"), mod.__dict__)
        except BaseException:
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous
            raise
    except _ExtractionCancelled:
        raise
    except (OSError, ImportError, SyntaxError) as exc:
        raise ValueError(f"7z: archive reader is unavailable: {_scrub_user_path(exc)}") from None
    _7z_reader_module = mod
    return mod


def _7z_member_name(name: str, directory: bool = False) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("7z: invalid archive member name")
    if "\\" in name:
        raise ValueError("7z: backslash in member path rejected")
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in name):
        raise ValueError("7z: control character in member path rejected")
    try:
        encoded = name.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("7z: invalid member name encoding") from None
    if len(encoded) > LISTING_MAX_NAME_LEN:
        raise ValueError("7z: member name exceeds length limit")
    if ".." in name.split("/"):
        raise ValueError(f"7z: path traversal rejected in archive member: {_scrub_user_path(name)!r}")
    clean = validate_member_name(name)
    if clean == ".":
        raise ValueError("7z: invalid member name")
    if not directory and name.endswith("/"):
        raise ValueError("7z: file name ends with a directory separator")
    return clean


def _read_7z_listing(fobj: Any, selection: dict[str, Any] | None) -> dict[str, Any]:
    reader = _load_7z_reader()
    limits = reader.Limits(
        max_members=MAX_ENTRIES,
        max_total_expanded=MAX_TOTAL_UNCOMPRESSED,
        max_member_size=MAX_MEMBER_BYTES,
        max_ratio=int(MAX_COMPRESSION_RATIO),
        ratio_floor=LISTING_RATIO_FLOOR,
        max_seconds=LISTING_MAX_SECONDS,
        max_name_len=LISTING_MAX_NAME_LEN,
        max_header_bytes=LISTING_MAX_HEADER_BYTES,
        max_dict_size=LISTING_MAX_MEMORY,
    )
    ctx = reader._Strict7zContext(
        limits=limits,
        scan_blob=lambda _blob: [],
        deadline=time.monotonic() + LISTING_MAX_SECONDS,
        memory_limit=LISTING_MAX_MEMORY,
    )
    normalized: list[str] = []

    def validate(names: list[str], directories: list[bool]) -> None:
        seen: dict[str, str] = {}
        for name, directory in zip(names, directories):
            ctx.tick()
            clean = _7z_member_name(name, directory)
            if clean in seen:
                raise ValueError(f"7z: duplicate member rejected: {_scrub_user_path(clean)}")
            seen[clean] = "dir" if directory else "file"
            normalized.append(clean)
        for name in seen:
            ctx.tick()
            parent = posixpath.dirname(name)
            while parent and parent != ".":
                if seen.get(parent) == "file":
                    raise ValueError("7z: member is nested under a regular file")
                parent = posixpath.dirname(parent)

    ctx.validate_metadata = validate
    try:
        fobj.seek(0)
        data = fobj.read(MAX_ARCHIVE_BYTES + 1)
        if len(data) > MAX_ARCHIVE_BYTES:
            raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
        wanted = None
        if selection is not None:
            wanted = _7z_member_name(selection["name"])
        contents: dict[str, bytes] = {}
        sizes: dict[str, int] = {}
        for name, blob in reader._7z_members(ctx, data):
            ctx.tick()
            if ctx.problems:
                break
            clean = _7z_member_name(name)
            if clean in sizes:
                raise ValueError("7z: duplicate member rejected")
            if len(blob) > MAX_MEMBER_BYTES:
                raise ValueError("member exceeds size cap")
            sizes[clean] = len(blob)
            if selection is not None and clean == wanted:
                contents[clean] = blob
            del blob
        if ctx.problems:
            problem = ctx.problems[0]
            raise ValueError(f"7z: {problem['code']}: {problem['reason']}")
        entries = []
        total = 0
        for clean, directory in zip(normalized, ctx.directories):
            ctx.tick()
            if directory:
                continue
            if clean not in sizes:
                raise ValueError("7z: member data missing")
            size = sizes[clean]
            total += size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("archive total uncompressed size exceeds cap")
            # Solid 7z archives share compressed data between members.
            entries.append({"name": clean, "size": size, "compressed_size": size})
        if len(entries) != len(sizes):
            raise ValueError("7z: member list does not match decoded data")
        ctx.tick()
        if selection is not None:
            selection["compressed"] = True
            if wanted in contents:
                selection["data"] = contents[wanted]
    except _ExtractionCancelled:
        raise
    except reader.ArchiveProblem as exc:
        raise ValueError(f"7z: {exc.code}: {_scrub_user_path(exc.reason)}") from None
    except MemoryError:
        raise ValueError("7z: archive exceeds memory limit") from None
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"7z: invalid archive ({type(exc).__name__})") from None
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "format": "7z",
        "entry_count": len(entries),
        "total_uncompressed_bytes": total,
        "entries": entries,
    }


_CAB_MAGIC = b"MSCF"


def _cab_member_name(name: str) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("cab: invalid archive member name")
    # Cabinet files conventionally use backslashes to separate directories.
    norm = name.replace("\\", "/")
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in norm) or not norm.isprintable():
        raise ValueError("cab: control or nonprintable character in member path rejected")
    try:
        encoded = norm.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("cab: invalid member name encoding") from None
    if len(encoded) > min(256, LISTING_MAX_NAME_LEN):
        raise ValueError("cab: member name exceeds length limit")
    parts = norm.split("/")
    if norm.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"cab: unsafe archive member path rejected: {_scrub_user_path(name)!r}")
    # Drive prefixes and alternate data streams are not valid member paths.
    if ":" in norm:
        raise ValueError(f"cab: colon in archive member path rejected: {_scrub_user_path(name)!r}")
    return validate_member_name(norm)


def _cab_checksum(data: bytes) -> int:
    result = 0
    whole = len(data) - len(data) % 4
    for (word,) in struct.iter_unpack("<I", memoryview(data)[:whole]):
        result ^= word
    tail = 0
    for byte in data[whole:]:
        tail = (tail << 8) | byte
    return result ^ tail


def _read_cab_listing(fobj: Any, selection: dict[str, Any] | None) -> dict[str, Any]:
    try:
        reader = _load_7z_reader()
    except _ExtractionCancelled:
        raise
    except ValueError as exc:
        raise ValueError(str(exc).replace("7z", "cab")) from None

    limits = reader.Limits(
        max_members=MAX_ENTRIES,
        max_total_expanded=min(MAX_TOTAL_UNCOMPRESSED, LISTING_MAX_MEMORY),
        max_member_size=MAX_MEMBER_BYTES,
        max_ratio=int(MAX_COMPRESSION_RATIO),
        ratio_floor=LISTING_RATIO_FLOOR,
        max_seconds=LISTING_MAX_SECONDS,
        max_name_len=LISTING_MAX_NAME_LEN,
        max_header_bytes=LISTING_MAX_HEADER_BYTES,
        max_dict_size=LISTING_MAX_MEMORY,
    )
    ctx = reader.Ctx(
        limits=limits,
        scan_blob=lambda _blob: [],
        deadline=time.monotonic() + LISTING_MAX_SECONDS,
    )
    ctx.strict_cab = True

    def fail(reason: str):
        raise ValueError(f"cab: {reason}")

    try:
        ctx.tick()
        fobj.seek(0)
        data = fobj.read(MAX_ARCHIVE_BYTES + 1)
        if len(data) > MAX_ARCHIVE_BYTES:
            raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
        if len(data) < 36 or data[:4] != _CAB_MAGIC:
            fail("missing or truncated archive header")
        (signature, reserved1, cb_cab, reserved2, coff_files, reserved3,
         _vminor, vmajor, nfold, nfiles, flags, _setid, icab) = struct.unpack_from(
            "<4sIIIIIBBHHHHH", data, 0)
        if vmajor != 1:
            fail("unsupported cabinet version")
        if flags & 0x3 or icab != 0:
            fail("multi-cabinet set rejected")
        if flags & ~0x7:
            fail("unsupported cabinet flags")
        if reserved1 or reserved2 or reserved3:
            fail("damaged header")
        if cb_cab != len(data):
            if cb_cab < len(data) and data[cb_cab:cb_cab + 4] == _CAB_MAGIC:
                fail("multi-cabinet set rejected")
            fail("damaged or truncated archive: size does not match header")
        if nfiles > MAX_ENTRIES or nfold > MAX_ENTRIES:
            fail("too many files or folders")

        pos = 36
        folder_res = data_res = 0
        if flags & 0x4:
            if pos + 4 > len(data):
                fail("truncated reserved header")
            header_res, folder_res, data_res = struct.unpack_from("<HBB", data, pos)
            pos += 4 + header_res
        folders = []
        for _ in range(nfold):
            ctx.tick()
            if pos + 8 + folder_res > len(data):
                fail("truncated folder table")
            folders.append(struct.unpack_from("<IHH", data, pos))
            pos += 8 + folder_res
        if pos > len(data):
            fail("truncated header")
        regions = [(0, pos)]
        header_size = pos

        files = []
        seen: set[str] = set()
        by_folder: dict[int, list] = {}
        file_pos = coff_files
        total = 0
        for index in range(nfiles):
            ctx.tick()
            if file_pos < pos or file_pos + 16 > len(data):
                fail("file table out of range or truncated")
            size, off, ifold, _date, _time, attrs = struct.unpack_from("<IIHHHH", data, file_pos)
            end = data.find(b"\x00", file_pos + 16, min(len(data), file_pos + 16 + 257))
            if end < 0:
                fail("unterminated or oversized member name")
            raw = data[file_pos + 16:end]
            file_pos = end + 1
            if ifold >= 0xFFFD:
                fail("multi-cabinet set rejected")
            if ifold >= nfold:
                fail("invalid folder index")
            # Standard cabinet attributes: read-only, hidden, system, archive,
            # execute after extraction, and UTF-8 name. Never execute members here.
            if attrs & ~0xE7:
                fail("directory, link, or unsupported file attributes rejected")
            try:
                original = raw.decode("utf-8")
            except UnicodeDecodeError:
                fail("invalid member name encoding")
            clean = _cab_member_name(original)
            folded = clean.casefold()
            if folded in seen:
                fail(f"duplicate member rejected: {_scrub_user_path(clean)}")
            seen.add(folded)
            if size > MAX_MEMBER_BYTES:
                fail("member exceeds size cap")
            total += size
            if total > MAX_TOTAL_UNCOMPRESSED:
                fail("archive total uncompressed size exceeds cap")
            files.append((original, clean, size))
            by_folder.setdefault(ifold, []).append((off, size, raw, index))

        if nfiles:
            regions.append((coff_files, file_pos))
            header_size += file_pos - coff_files
        elif coff_files < pos or coff_files >= len(data):
            fail("file table out of range")
        if header_size > LISTING_MAX_HEADER_BYTES:
            fail("header exceeds size limit")
        for _original, clean, _size in files:
            ctx.tick()
            parent = posixpath.dirname(clean.casefold())
            while parent:
                if parent in seen:
                    fail("member is nested under a regular file")
                parent = posixpath.dirname(parent)

        decoded_total = 0
        decoder_memory = 0
        ordered: list[int] = []
        for ifold, (coff, ndata, ctype) in enumerate(folders):
            ctx.tick()
            method = ctype & 0xF
            if method in (0, 1):
                if ctype != method:
                    fail("unsupported compression flags")
            elif method == 3 and not ctype & ~0x1F0F and 15 <= (ctype >> 8) & 0x1F <= 21:
                decoder_memory = max(decoder_memory, 1 << ((ctype >> 8) & 0x1F))
            else:
                fail(f"unsupported compression type {ctype:#x}")

            entries = by_folder.get(ifold, [])
            entries.sort(key=lambda e: (e[0], e[1], e[2]))
            expected = 0
            for off, size, _raw, index in entries:
                ctx.tick()
                if off != expected:
                    fail("overlapping or unlisted file data")
                expected += size
                ordered.append(index)

            at = coff
            folder_size = 0
            for _ in range(ndata):
                ctx.tick()
                if at + 8 + data_res > len(data):
                    fail("truncated data block")
                checksum, cb_data, cb_uncomp = struct.unpack_from("<IHH", data, at)
                start = at + 8 + data_res
                end = start + cb_data
                if end > len(data) or cb_uncomp > 32768:
                    fail("damaged data block")
                if cb_uncomp == 0:
                    fail("multi-cabinet continuation or empty data block rejected")
                if method == 0 and cb_data != cb_uncomp:
                    fail("stored block size mismatch")
                if checksum:
                    actual = _cab_checksum(data[start:end]) ^ _cab_checksum(data[at + 4:start])
                    if actual != checksum:
                        fail("data block checksum mismatch")
                folder_size += cb_uncomp
                decoded_total += cb_uncomp
                if decoded_total > limits.max_total_expanded:
                    fail("archive exceeds memory limit")
                at = end
            if ndata:
                regions.append((coff, at))
            if folder_size != expected:
                fail("file sizes do not match folder data")

        if decoded_total + header_size + decoder_memory > LISTING_MAX_MEMORY:
            fail("archive exceeds memory limit")
        reader.ratio_check(ctx, decoded_total, max(len(data), 1), "cab")

        cursor = 0
        for start, end in sorted(regions):
            ctx.tick()
            if start < cursor:
                fail("overlapping archive structures")
            if start > cursor and data.count(0, cursor, start) != start - cursor:
                fail("unexpected data outside archive structures")
            cursor = end
        if cursor < len(data) and data.count(0, cursor, len(data)) != len(data) - cursor:
            fail("unexpected trailing data")

        wanted = None
        if selection is not None:
            wanted = _cab_member_name(selection["name"])
        selected = None
        count = 0
        for name, blob in reader._cab_members(ctx, data):
            ctx.tick()
            if ctx.problems:
                problem = ctx.problems[0]
                fail(f"{problem['code']}: {_scrub_user_path(problem['reason'])}")
            if count >= len(ordered):
                fail("unexpected decoded member")
            original, clean, size = files[ordered[count]]
            count += 1
            if name != original or len(blob) != size:
                fail("decoded member does not match file table")
            if selection is not None and clean == wanted:
                selected = blob
            del blob
        if ctx.problems:
            problem = ctx.problems[0]
            fail(f"{problem['code']}: {_scrub_user_path(problem['reason'])}")
        if count != len(files):
            fail("member data missing")
        ctx.tick()
        if selection is not None:
            selection["compressed"] = True
            if selected is not None:
                selection["data"] = selected
    except _ExtractionCancelled:
        raise
    except reader.ArchiveProblem as exc:
        raise ValueError(f"cab: {exc.code}: {_scrub_user_path(exc.reason)}") from None
    except MemoryError:
        raise ValueError("cab: archive exceeds memory limit") from None
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"cab: invalid archive ({type(exc).__name__})") from None

    listing = [{"name": clean, "size": size, "compressed_size": size}
               for _original, clean, size in files]
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "format": "cab",
        "entry_count": len(listing),
        "total_uncompressed_bytes": total,
        "entries": listing,
    }


def list_archive_readonly(archive_path: str | Path) -> dict[str, Any]:
    """List zip, tar, tar.gz, tar.xz, tar.bz2, 7z, or cab without extracting; use strict checks for compressed tar, 7z, and cab."""
    return _read_archive_listing(archive_path)


def _read_archive_listing(archive_path: str | Path,
                          selection: dict[str, Any] | None = None) -> dict[str, Any]:
    _p, fobj = _open_regular_archive(archive_path)
    with fobj:
        magic = fobj.read(6)
        compressed = magic[:2] == b"\x1f\x8b" or magic == _LISTING_XZ_MAGIC or magic[:3] == b"BZh"
        filename = _p.name.lower()
        if magic == _7Z_MAGIC or filename.endswith(".7z"):
            if magic != _7Z_MAGIC:
                raise ValueError("7z: missing or truncated archive header")
            if filename.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".cab")):
                raise ValueError("7z: file extension does not match archive contents")
            return _read_7z_listing(fobj, selection)
        if magic[:4] == _CAB_MAGIC or filename.endswith(".cab"):
            if magic[:4] != _CAB_MAGIC:
                raise ValueError("cab: missing or truncated archive header")
            if filename.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2")):
                raise ValueError("cab: file extension does not match archive contents")
            return _read_cab_listing(fobj, selection)
        if filename.endswith((".tar.gz", ".tgz")) and magic[:2] != b"\x1f\x8b":
            raise ValueError("gzip: missing or truncated compressed archive header")
        if filename.endswith((".tar.xz", ".txz")) and magic != _LISTING_XZ_MAGIC:
            raise ValueError("xz: missing or truncated compressed archive header")
        if filename.endswith((".tar.bz2", ".tbz2")) and magic[:3] != b"BZh":
            raise ValueError("bzip2: missing or truncated compressed archive header")
        if magic[:3] == b"BZh" and filename.endswith((".tar", ".zip")):
            raise ValueError("bzip2: file extension does not match compressed archive contents")
        if compressed:
            deadline = time.monotonic() + LISTING_MAX_SECONDS

            def tick() -> None:
                if time.monotonic() > deadline:
                    raise ValueError("compressed tar listing exceeded time limit")

            fobj.seek(0)
            data = fobj.read(MAX_ARCHIVE_BYTES + 1)
            if len(data) > MAX_ARCHIVE_BYTES:
                raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
    if not compressed:
        return inspect_archive_readonly(archive_path)

    try:
        expanded = _listing_decompress(data, tick)
        del data
        if selection is None:
            entries, total = _listing_tar(expanded, tick)
        else:
            locations: dict[str, tuple[int, int]] = {}
            entries, total = _listing_tar(expanded, tick, locations)
            requested = selection["name"]
            wanted = validate_member_name(requested)
            if "\\" in requested:
                raise ValueError("tar: backslash in requested member path rejected")
            selection["compressed"] = True
            if wanted in locations:
                start, size = locations[wanted]
                selection["data"] = bytes(expanded[start:start + size])
        tick()
    except MemoryError:
        raise ValueError("compressed tar listing exceeds memory limit") from None
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "format": "tar",
        "entry_count": len(entries),
        "total_uncompressed_bytes": total,
        "entries": entries,
    }


def _extract_and_scan_member(
    archive_path: str | Path,
    member_name: str,
    *,
    staging_root: str | Path,
    scanner_fn: Callable[[Path], str],
) -> dict[str, Any]:
    """Extract one validated member to an isolated 0700 dir and enforce fail-closed scan before open."""
    if not callable(scanner_fn):
        raise TypeError("scanner_fn must be callable")
    arc_path = _parse_cli_path(archive_path)
    stage_path = _parse_cli_path(staging_root)
    selection: dict[str, Any] = {"name": member_name, "compressed": False}
    report = _read_archive_listing(arc_path, selection)
    compressed_tar = bool(selection["compressed"])
    wanted = validate_member_name(member_name)
    if report["format"] in ("7z", "cab") and "data" not in selection:
        raise KeyError(f"member not found: {wanted}")
    _reject_system_path(stage_path)
    if stage_path.is_symlink() or stage_path.parent.is_symlink():
        raise ValueError(f"refusing symlinked staging_root: {_scrub_user_path(stage_path)}")
    if os.path.lexists(str(stage_path)) and not stat.S_ISDIR(os.lstat(str(stage_path)).st_mode):
        raise ValueError(f"staging_root must be a directory: {_scrub_user_path(stage_path)}")
    if _is_readonly_dir(stage_path):
        raise OSError(errno.EROFS, f"staging_root is read-only or unwritable: {_scrub_user_path(stage_path)}")
    stage_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    cancellation = getattr(scanner_fn, "_cancellation", None)
    if cancellation is not None:
        cancellation.deferred = True
    try:
        work_dir = Path(tempfile.mkdtemp(prefix="wcos-arc-", dir=str(stage_path)))
        if cancellation is not None:
            cancellation.staged_dirs.append(work_dir)
    finally:
        if cancellation is not None:
            cancellation.deferred = False
    out_file = work_dir / Path(wanted).name

    try:
        if cancellation is not None:
            cancellation.check()
        _best_effort_chmod(work_dir, 0o700)
        data: bytes | None = None
        if compressed_tar:
            # Use the same validated snapshot that was checked by the listing parser.
            data = selection.pop("data", None)
        else:
            _p, arc_fobj = _open_regular_archive(arc_path)
            with arc_fobj:
                if report["format"] == "zip":
                    with zipfile.ZipFile(arc_fobj, "r") as zf:
                        for info in zf.infolist():
                            if not info.is_dir() and validate_member_name(info.filename) == wanted:
                                with zf.open(info, "r") as zf_in:
                                    data = zf_in.read(MAX_MEMBER_BYTES + 1)
                                break
                else:
                    with tarfile.open(fileobj=arc_fobj, mode="r:*") as tf:
                        for m in tf.getmembers():
                            if m.isfile() and validate_member_name(m.name) == wanted:
                                fobj = tf.extractfile(m)
                                if fobj is not None:
                                    with fobj:
                                        data = fobj.read(MAX_MEMBER_BYTES + 1)
                                break
        if data is None:
            raise KeyError(f"member not found: {wanted}")
        if len(data) > MAX_MEMBER_BYTES:
            raise ValueError("extracted member exceeds MAX_MEMBER_BYTES")

        fd = os.open(str(out_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0), 0o400)
        try:
            _best_effort_fchmod(fd, 0o400)
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while extracting archive member")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)

        verdict = scanner_fn(out_file)
        if verdict != "clean" or (compressed_tar and not isinstance(verdict, str)):
            raise PermissionError(f"archive member blocked by scanner verdict: {verdict!r}")
        if compressed_tar:
            fd = os.open(str(out_file), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as staged:
                st = os.fstat(staged.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_size != len(data):
                    raise ValueError("staged file changed during scanning")
                if hashlib.sha256(staged.read(len(data) + 1)).digest() != hashlib.sha256(data).digest():
                    raise ValueError("staged file changed during scanning")
        return {
            "schema": SCHEMA_ID,
            "member": wanted,
            "verdict": verdict,
            "extracted_path": str(out_file),
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_size": len(data),
        }
    except BaseException:
        if os.path.lexists(str(out_file)):
            try:
                _best_effort_chmod(out_file, 0o600)
            except OSError:
                pass
        shutil.rmtree(str(work_dir), ignore_errors=True)
        if compressed_tar and os.path.lexists(str(work_dir)):
            raise OSError(errno.EIO, "could not remove blocked staged file") from None
        raise


def _load_extraction_receipts():
    import importlib.util

    here = Path(__file__).resolve().parent
    path = (INSTALLED_SCANNER.parent if here == INSTALLED_HOOK_DIR else here) / "app_receipts.py"
    spec = importlib.util.spec_from_file_location("_wcos_archive_app_receipts", path)
    if spec is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    with open(path, "rb") as f:
        source = f.read()
    exec(compile(source, str(path), "exec"), mod.__dict__)
    return mod


def _write_extraction_receipt(store: Any, verdict: Any, *, archive_path: Any,
                              staged: list[Path], protected: tuple = ()) -> None:
    """Write one redacted receipt without changing the extraction result."""
    try:
        if not isinstance(store, (str, Path)):
            raise ValueError("invalid receipts store")
        raw = str(store)
        if not raw.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in raw):
            raise ValueError("receipts store must be an absolute path")
        if ".." in Path(raw).parts:
            raise ValueError("invalid receipts store")
        path = Path(raw)
        target = os.path.realpath(raw)

        here = Path(__file__).resolve().parent
        others = [archive_path, *protected, Path(__file__).resolve(),
                  here / "app_receipts.py", _scanner_script(), _7z_reader_path()]
        for other in others:
            if other is None:
                continue
            other_raw = os.fspath(other)
            if target == os.path.realpath(other_raw):
                raise ValueError("receipts store overlaps an extraction input")
            if os.path.exists(raw) and os.path.exists(other_raw) and os.path.samefile(raw, other_raw):
                raise ValueError("receipts store overlaps an extraction input")
        if os.path.lexists(raw) and os.path.islink(raw):
            raise ValueError("refusing symlinked receipts store")
        directories = list(staged)
        directories.extend(Path(x) for x in protected if x is not None and os.path.isdir(x))
        for directory in directories:
            d = os.path.realpath(directory)
            if target == d or target.startswith(d + os.sep):
                raise ValueError("receipts store is inside the extracted staging directory")

        ar = _load_extraction_receipts()
        for line in ar._read_lines_no_follow(path, max_bytes=ar.DEFAULT_MAX_BYTES):
            if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                raise ValueError("receipts store is invalid")

        if isinstance(verdict, str) and verdict == "clean":
            outcome, summary = "clean", "Archive member extracted after a clean scan"
        elif isinstance(verdict, str) and verdict in ("malicious", "suspicious"):
            outcome, summary = "denied", "Archive extraction blocked because a threat was detected"
        elif isinstance(verdict, str) and verdict == "unscannable":
            outcome, summary = "denied", "Archive extraction blocked because the member could not be scanned"
        else:
            outcome, summary = "denied", "Archive extraction failed or was blocked"

        receipt = ar.build_receipt(
            app_id="archive-scan-hook",
            app_name="Archive scan hook",
            event_type="scan_verdict",
            resource="archive-extract",
            outcome=outcome,
            summary=summary,
        )
        ar.append_receipt(path, receipt)
    except Exception:
        try:
            print("archive-scan-hook: receipt write failed", file=sys.stderr)
        except Exception:
            pass


def extract_and_scan_member(
    archive_path: str | Path,
    member_name: str,
    *,
    staging_root: str | Path,
    scanner_fn: Callable[[Path], str],
    receipts_store: str | Path | None = None,
) -> dict[str, Any]:
    """Extract and scan one member, optionally writing a redacted receipt."""
    if receipts_store is None:
        return _extract_and_scan_member(
            archive_path, member_name, staging_root=staging_root, scanner_fn=scanner_fn)
    state: dict[str, Any] = {"verdict": "error", "staged": []}

    def tracked(path: Path) -> str:
        state["staged"].append(path.parent)
        verdict = scanner_fn(path)
        state["verdict"] = verdict
        return verdict

    try:
        doc = _extract_and_scan_member(
            archive_path, member_name, staging_root=staging_root,
            scanner_fn=tracked if callable(scanner_fn) else scanner_fn)
    except BaseException:
        verdict = state["verdict"]
        if verdict == "clean":
            verdict = "error"
        _write_extraction_receipt(receipts_store, verdict, archive_path=archive_path,
                                  staged=state["staged"])
        raise
    verdict = "clean" if doc.get("verdict") == "clean" else "error"
    _write_extraction_receipt(receipts_store, verdict, archive_path=archive_path,
                              staged=state["staged"])
    return doc


def _batch_digest(path: Path, check: Callable[[], None]) -> tuple[int, str]:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("staged file changed during scanning")
        digest = hashlib.sha256()
        size = 0
        while True:
            check()
            chunk = f.read(_LISTING_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_MEMBER_BYTES:
                raise ValueError("extracted member exceeds MAX_MEMBER_BYTES")
            digest.update(chunk)
        return size, digest.hexdigest()


def extract_and_scan_members(
    archive_path: str | Path,
    member_names: list[str] | tuple[str, ...],
    *,
    staging_root: str | Path,
    scanner_fn: Callable[[Path], str],
) -> dict[str, Any]:
    """Extract selected members into one private tree only if every member is clean."""
    if not callable(scanner_fn):
        raise TypeError("scanner_fn must be callable")
    if not isinstance(member_names, (list, tuple)) or not member_names:
        raise ValueError("select at least one archive member")
    if len(member_names) > MAX_ENTRIES:
        raise ValueError(f"selection exceeds {MAX_ENTRIES} entries")
    names: list[str] = []
    selected: set[str] = set()
    for member in member_names:
        name = validate_member_name(member)
        if name == ".":
            raise ValueError("invalid archive member name")
        if name in selected:
            raise ValueError(f"duplicate selected archive member: {_scrub_user_path(name)!r}")
        selected.add(name)
        names.append(name)
    for name in names:
        parts = name.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in selected:
                raise ValueError(f"conflicting selected archive member: {_scrub_user_path(name)!r}")

    arc_path = _parse_cli_path(archive_path)
    stage_path = _parse_cli_path(staging_root)
    _reject_system_path(stage_path)
    if stage_path.is_symlink() or stage_path.parent.is_symlink():
        raise ValueError(f"refusing symlinked staging_root: {_scrub_user_path(stage_path)}")
    if os.path.lexists(str(stage_path)) and not stat.S_ISDIR(os.lstat(str(stage_path)).st_mode):
        raise ValueError(f"staging_root must be a directory: {_scrub_user_path(stage_path)}")
    if _is_readonly_dir(stage_path):
        raise OSError(errno.EROFS, f"staging_root is read-only or unwritable: {_scrub_user_path(stage_path)}")

    cancellation = getattr(scanner_fn, "_cancellation", None)
    tracked = getattr(scanner_fn, "_batch_dirs", None)

    def check() -> None:
        if cancellation is not None:
            cancellation.check()
            if cancellation.requested:
                raise _ExtractionCancelled("extraction interrupted")

    def verify(path: Path, doc: dict[str, Any]) -> None:
        if _batch_digest(path, check) != (doc["byte_size"], doc["sha256"]):
            raise ValueError("staged file changed during scanning")

    def scan(path: Path) -> str:
        check()
        before = _batch_digest(path, check)
        verdict = scanner_fn(path)
        check()
        if not isinstance(verdict, str) or verdict != "clean":
            raise PermissionError(f"archive member blocked by scanner verdict: {verdict!r}")
        if _batch_digest(path, check) != before:
            raise ValueError("staged file changed during scanning")
        if os.listdir(path.parent) != [path.name]:
            raise ValueError("unexpected files remain in the staging directory")
        return verdict

    scan._cancellation = cancellation  # type: ignore[attr-defined]

    # Validate the input before creating any staging directory.
    _check_archive_path(arc_path)
    batch: Path | None = None
    try:
        check()
        stage_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if cancellation is not None:
            cancellation.deferred = True
        try:
            batch = Path(tempfile.mkdtemp(prefix="wcos-arc-", dir=str(stage_path)))
            if cancellation is not None:
                cancellation.staged_dirs.append(batch)
            if tracked is not None:
                tracked.insert(0, batch)
        finally:
            if cancellation is not None:
                cancellation.deferred = False
        check()
        _best_effort_chmod(batch, 0o700)

        tops = {name.split("/")[0].casefold() for name in names}
        private_name = ".wcos-batch-private"
        while private_name.casefold() in tops:
            private_name += "_"
        private = batch / private_name
        private.mkdir(mode=0o700)
        source_dir = private / "source"
        source_dir.mkdir(mode=0o700)
        scan_dir = private / "scan"
        scan_dir.mkdir(mode=0o700)

        # Every member is read from the same private copy of the archive.
        snapshot = source_dir / arc_path.name
        _, src = _open_regular_archive(arc_path)
        with src:
            before_st = os.fstat(src.fileno())
            fd = os.open(str(snapshot), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
            with os.fdopen(fd, "wb") as dst:
                copied = 0
                while True:
                    check()
                    chunk = src.read(_LISTING_CHUNK)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_ARCHIVE_BYTES:
                        raise ValueError(f"archive exceeds {MAX_ARCHIVE_BYTES} bytes")
                    dst.write(chunk)
            after_st = os.fstat(src.fileno())
        if (before_st.st_size, before_st.st_mtime_ns, before_st.st_ctime_ns) != (
                after_st.st_size, after_st.st_mtime_ns, after_st.st_ctime_ns) or copied != before_st.st_size:
            raise ValueError("archive changed while preparing extraction")

        report = list_archive_readonly(snapshot)
        check()
        available: dict[str, list[dict[str, Any]]] = {}
        for entry in report["entries"]:
            available.setdefault(entry["name"], []).append(entry)
        declared = 0
        for name in names:
            matches = available.get(name, [])
            if not matches:
                raise KeyError(f"member not found: {name}")
            if len(matches) != 1:
                raise ValueError(f"ambiguous archive member: {_scrub_user_path(name)!r}")
            declared += matches[0]["size"]
            if declared > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("selected members exceed total uncompressed size cap")

        results: list[dict[str, Any]] = []
        total = 0
        for member, name in zip(member_names, names):
            check()
            doc = _extract_and_scan_member(
                snapshot, member, staging_root=scan_dir, scanner_fn=scan)
            check()
            if doc.get("verdict") != "clean" or doc.get("member") != name:
                raise PermissionError("archive member was not reported clean")
            total += doc["byte_size"]
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("selected members exceed total uncompressed size cap")
            results.append(doc)

        # No selected file is arranged for return until every scan is clean.
        for doc in results:
            check()
            source = Path(doc["extracted_path"])
            verify(source, doc)
            parts = doc["member"].split("/")
            parent = batch
            for part in parts[:-1]:
                parent = parent / part
                if os.path.lexists(str(parent)):
                    if not stat.S_ISDIR(os.lstat(str(parent)).st_mode):
                        raise ValueError("staging directory changed during extraction")
                else:
                    parent.mkdir(mode=0o700)
                    _best_effort_chmod(parent, 0o700)
            dest = parent / parts[-1]
            if os.path.lexists(str(dest)):
                raise FileExistsError(errno.EEXIST, "staged member already exists")
            os.rename(str(source), str(dest))
            doc["extracted_path"] = str(dest)

        _remove_cli_staging(private)
        for doc in results:
            check()
            verify(Path(doc["extracted_path"]), doc)
        check()
        return {
            "schema": SCHEMA_ID,
            "verdict": "clean",
            "extracted_dir": str(batch),
            "members": results,
            "total_bytes": total,
        }
    except BaseException:
        if cancellation is not None:
            cancellation.deferred = True
        try:
            if batch is not None:
                _remove_cli_staging(batch)
        finally:
            if cancellation is not None:
                cancellation.deferred = False
        if cancellation is not None:
            cancellation.check()
        raise


SCANNER_TIMEOUT_SECONDS = 120
INSTALLED_HOOK_DIR = Path("/usr/libexec/wcos")
INSTALLED_SCANNER = Path("/usr/lib/wcos/security/wcos_scan.py")


def _scanner_script() -> Path:
    here = Path(__file__).resolve().parent
    # The file named wcos_scan.py in /usr/libexec/wcos is the launcher's D-Bus
    # client, not the file scanner.
    if here == INSTALLED_HOOK_DIR:
        return INSTALLED_SCANNER
    return here / "wcos_scan.py"


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key in scanner output")
        out[key] = value
    return out


def _reject_json_constant(value: str) -> Any:
    raise ValueError("non-finite number in scanner output")


class _ExtractionCancelled(Exception):
    """Unlike InterruptedError, this exception is not retried by selectors."""


class _CliCancellation:
    def __init__(self) -> None:
        self.requested = False
        self.deferred = False
        self.delivered = False
        self.signum: int | None = None
        self.staged_dirs: list[Path] = []

    def handle(self, signum: int, frame: Any) -> None:
        # Repeated cancellation must not interrupt cleanup.
        if self.requested:
            return
        self.requested = True
        self.signum = signum
        if not self.deferred:
            self._raise()

    def _raise(self) -> None:
        self.delivered = True
        if self.signum == signal.SIGINT:
            raise KeyboardInterrupt
        raise _ExtractionCancelled("extraction interrupted")

    def check(self) -> None:
        if self.requested and not self.delivered:
            self._raise()


def _process_stat(pid: int) -> tuple[bytes, int, bytes] | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            fields = fh.read().rsplit(b")", 1)[1].split()
        return fields[0], int(fields[1]), fields[19]
    except (OSError, IndexError, ValueError):
        return None


def _send_process_signal(pid: int, signum: int) -> None:
    try:
        os.kill(pid, signum)
    except (ProcessLookupError, PermissionError):
        pass


def _stop_cli_scanner(proc: subprocess.Popen) -> None:
    """Stop the scanner and its descendants while keeping the caller's process group."""
    descendants: dict[int, bytes] = {}
    if proc.returncode is None:
        _send_process_signal(proc.pid, signal.SIGSTOP)
        for _ in range(20):
            parents: dict[int, list[tuple[int, bytes]]] = {}
            try:
                names = os.listdir("/proc")
            except OSError:
                break
            for name in names:
                if name.isdigit():
                    pid = int(name)
                    info = _process_stat(pid)
                    if info is not None:
                        parents.setdefault(info[1], []).append((pid, info[2]))
            queue = [proc.pid, *descendants]
            seen: set[int] = set()
            added = False
            while queue:
                parent = queue.pop()
                if parent in seen:
                    continue
                seen.add(parent)
                for child, started in parents.get(parent, []):
                    if child not in descendants:
                        descendants[child] = started
                        _send_process_signal(child, signal.SIGSTOP)
                        added = True
                    queue.append(child)
            if not added:
                break

    for child, started in reversed(list(descendants.items())):
        info = _process_stat(child)
        if info is not None and info[2] == started:
            _send_process_signal(child, signal.SIGKILL)
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    proc.wait()

    deadline = time.monotonic() + 1.0
    for child, started in descendants.items():
        while True:
            info = _process_stat(child)
            if info is None or info[2] != started or info[0] in (b"Z", b"X"):
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.01)


def _run_cli_scanner(cmd: list[str], cancellation: _CliCancellation | None = None) -> subprocess.CompletedProcess:
    proc = None
    try:
        # Record the child before delivering a cancellation received during startup.
        if cancellation is not None:
            cancellation.deferred = True
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, encoding="utf-8")
        finally:
            if cancellation is not None:
                cancellation.deferred = False
        if cancellation is not None:
            cancellation.check()
        stdout, stderr = proc.communicate(timeout=SCANNER_TIMEOUT_SECONDS)
        if cancellation is not None:
            cancellation.check()
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    except BaseException:
        if cancellation is not None:
            cancellation.deferred = True
        try:
            if proc is not None:
                _stop_cli_scanner(proc)
        finally:
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()
            if cancellation is not None:
                cancellation.deferred = False
        if cancellation is not None:
            cancellation.check()
        raise
    finally:
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()


def _cli_scanner(args: argparse.Namespace, state: dict[str, Any]) -> Callable[[Path], str]:
    def scan(path: Path) -> str:
        state["verdict"] = "error"
        scanner = _scanner_script()
        if not scanner.is_file():
            raise OSError(errno.ENOENT, "file scanner is not installed")
        absolute = os.path.abspath(str(path))
        with open(absolute, "rb") as f:
            original = f.read(MAX_MEMBER_BYTES + 1)
        digest = hashlib.sha256(original).hexdigest()

        cmd = [sys.executable, "-B", "-E", str(scanner), "scan", "--json",
               "--store=" + str(path.parent / ".scanner-store")]
        for rule in args.rules or []:
            cmd.append("--rules=" + rule)
        if args.hashes is not None:
            cmd.append("--hashes=" + args.hashes)
        if args.definitions is not None:
            cmd.append("--definitions=" + args.definitions)
            if args.keys is not None:
                cmd.append("--keys=" + args.keys)
        cmd.extend(["--", absolute])
        try:
            proc = _run_cli_scanner(cmd, state.get("cancellation"))
        except subprocess.TimeoutExpired:
            raise ValueError("scanner timed out") from None

        try:
            doc = json.loads(proc.stdout, object_pairs_hook=_unique_json_object,
                             parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            detail = proc.stderr.strip()
            raise ValueError("scanner returned no valid result" + (f": {detail}" if detail else "")) from None
        if not isinstance(doc, dict) or type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
            raise ValueError("scanner returned an invalid result")
        results = doc.get("results")
        summary = doc.get("summary")
        if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
            raise ValueError("scanner must return exactly one file result")
        if not isinstance(summary, dict):
            raise ValueError("scanner returned an invalid summary")
        result = results[0]
        verdict = result.get("verdict")
        if result.get("path") != absolute:
            raise ValueError("scanner result does not match the staged file")
        if verdict == "error":
            raise ValueError(f"scanner error: {result.get('reason', 'unknown error')}")
        if result.get("sha256") != digest:
            raise ValueError("scanner result does not match the staged file content")
        st = os.lstat(absolute)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("staged file changed during scanning")
        with open(absolute, "rb") as f:
            if hashlib.sha256(f.read(MAX_MEMBER_BYTES + 1)).hexdigest() != digest:
                raise ValueError("staged file changed during scanning")
        if sorted(os.listdir(path.parent)) != [path.name]:
            raise ValueError("unexpected files remain in the staging directory")

        detections = result.get("detections")
        if not isinstance(detections, list):
            raise ValueError("scanner returned an invalid detection list")
        if verdict == "malicious" and proc.returncode == 1 and detections:
            state["verdict"] = "malicious"
            return "malicious"
        if verdict == "unscannable" and proc.returncode == 3 and not detections:
            state["verdict"] = "unscannable"
            return "unscannable"
        if verdict == "clean" and proc.returncode == 0 and not detections:
            engines = summary.get("engines")
            if (not isinstance(engines, list) or not engines
                    or type(summary.get("files_scanned")) is not int or summary["files_scanned"] != 1
                    or type(summary.get("detected")) is not int or summary["detected"] != 0
                    or type(summary.get("unscannable")) is not int or summary["unscannable"] != 0):
                raise ValueError("scanner returned an inconsistent clean summary")
            archive = result.get("archive", {})
            if not isinstance(archive, dict):
                raise ValueError("scanner returned an invalid archive result")
            if result.get("not_inspected") or archive.get("problems"):
                state["verdict"] = "unscannable"
                return "unscannable"
            state["verdict"] = "clean"
            return "clean"
        raise ValueError("scanner returned an inconsistent or unknown verdict")

    return scan


def _remove_cli_staging(work_dir: Path) -> None:
    if os.path.lexists(str(work_dir)):
        shutil.rmtree(str(work_dir), ignore_errors=True)
    if os.path.lexists(str(work_dir)):
        raise OSError(errno.EIO, "could not remove blocked staged file")


def _run_extract_unrecorded(args: argparse.Namespace) -> int:
    cancellation = _CliCancellation()
    state: dict[str, Any] = {"verdict": "error", "cancellation": cancellation}
    staged_dirs: list[Path] = []
    tracking = getattr(args, "_receipt_tracking", None)
    if tracking is not None:
        tracking["state"] = state
        tracking["staged"] = staged_dirs
    scanner = _cli_scanner(args, state)

    def tracked_scan(path: Path) -> str:
        staged_dirs.append(path.parent)
        return scanner(path)

    tracked_scan._cancellation = cancellation  # type: ignore[attr-defined]

    previous = None
    previous_int = None
    installed = False
    installed_int = False
    try:
        try:
            previous = signal.signal(signal.SIGTERM, cancellation.handle)
            installed = True
            if signal.getsignal(signal.SIGINT) == signal.default_int_handler:
                previous_int = signal.signal(signal.SIGINT, cancellation.handle)
                installed_int = True
        except ValueError:
            # main() may be called from a non-main thread by an embedding caller.
            pass
        if args.keys is not None and args.definitions is None:
            raise ValueError("--keys requires --definitions")
        if args.definitions is not None and (args.rules or args.hashes is not None):
            raise ValueError("--definitions cannot be combined with --rules or --hashes")
        for label in ("hashes", "definitions", "keys"):
            value = getattr(args, label)
            if value is not None:
                _parse_cli_path(value)
        batch = getattr(args, "cmd", None) == "extract-many"
        if batch:
            def batch_scan(path: Path) -> str:
                return scanner(path)

            batch_scan._cancellation = cancellation  # type: ignore[attr-defined]
            batch_scan._batch_dirs = staged_dirs  # type: ignore[attr-defined]
            doc = extract_and_scan_members(
                _parse_cli_path(args.archive),
                args.members,
                staging_root=_parse_cli_path(args.staging_root),
                scanner_fn=batch_scan,
            )
        else:
            doc = extract_and_scan_member(
                _parse_cli_path(args.archive),
                args.member,
                staging_root=_parse_cli_path(args.staging_root),
                scanner_fn=tracked_scan,
            )
        if doc.get("verdict") != "clean" or state["verdict"] != "clean":
            raise PermissionError("archive member was not reported clean")
        cancellation.check()
        if cancellation.requested:
            raise _ExtractionCancelled("extraction interrupted")
        if batch:
            doc["extracted_dir"] = os.path.abspath(doc["extracted_dir"])
            for item in doc["members"]:
                item["extracted_path"] = os.path.abspath(item["extracted_path"])
        else:
            doc["extracted_path"] = os.path.abspath(doc["extracted_path"])
        doc["telemetry_enabled"] = False
        output = json.dumps(doc, indent=2, sort_keys=True, allow_nan=False)
        sys.stdout.write(output + "\n")
        sys.stdout.flush()
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        cancellation.deferred = True
        try:
            cleanup_dirs = list(staged_dirs)
            if cancellation.requested:
                cleanup_dirs.extend(d for d in cancellation.staged_dirs if d not in cleanup_dirs)
            for work_dir in cleanup_dirs:
                _remove_cli_staging(work_dir)
        except OSError as cleanup_exc:
            print(f"archive-scan-hook: {_scrub_user_path(cleanup_exc)}", file=sys.stderr)
            return 2
        verdict = state["verdict"]
        if isinstance(exc, PermissionError) and verdict == "malicious":
            code = 1
        elif isinstance(exc, PermissionError) and verdict == "unscannable":
            code = 3
        else:
            code = 2
        if cancellation.requested or isinstance(exc, KeyboardInterrupt):
            message = "extraction interrupted"
            code = 2
        else:
            message = str(exc)
        print(f"archive-scan-hook: {_scrub_user_path(message)}", file=sys.stderr)
        return code
    finally:
        if installed_int:
            signal.signal(signal.SIGINT, previous_int)
        if installed:
            signal.signal(signal.SIGTERM, previous)


def _run_extract(args: argparse.Namespace) -> int:
    store = getattr(args, "receipts_store", None)
    if store is None:
        return _run_extract_unrecorded(args)
    tracking: dict[str, Any] = {"state": {"verdict": "error"}, "staged": []}
    args._receipt_tracking = tracking

    def record(clean: bool) -> None:
        verdict = tracking["state"].get("verdict", "error")
        if clean:
            verdict = "clean"
        elif verdict == "clean":
            verdict = "error"
        protected = [*(args.rules or []), args.hashes, args.definitions, args.keys]
        _write_extraction_receipt(store, verdict, archive_path=args.archive,
                                  staged=tracking["staged"], protected=tuple(protected))

    try:
        code = _run_extract_unrecorded(args)
    except BaseException:
        record(False)
        raise
    finally:
        del args._receipt_tracking
    record(code == 0)
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="archive_scan_hook.py",
        description="WCOS P7-18 clean-room read-only archive browser & scan-before-open hook.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ls = sub.add_parser("inspect", help="Inspect .zip/.tar/.tar.gz/.tar.xz/.tar.bz2/.tbz2/.7z/.cab archive read-only with zip-slip/bomb checks.")
    p_ls.add_argument("archive", type=str)

    p_ex = sub.add_parser("extract", help="Extract one member and keep it only if the offline scan is clean.")
    p_ex.add_argument("archive", type=str)
    p_ex.add_argument("member", type=str, help="member name as listed by inspect")
    p_ex.add_argument("--staging-root", required=True, help="directory in which to create a private staging directory")
    p_ex.add_argument("--rules", action="append", help="YARA rule file or directory (repeatable)")
    p_ex.add_argument("--hashes", help="SHA-256 block list (JSON)")
    p_ex.add_argument("--definitions", metavar="STORE", help="use the active signed definition set in STORE")
    p_ex.add_argument("--keys", help="trusted definition-signing keys (with --definitions)")
    p_ex.add_argument("--receipts-store", metavar="PATH", default=None,
                      help="write an optional redacted receipt to this absolute path (host-only; disabled by default)")

    p_many = sub.add_parser(
        "extract-many",
        help="Extract selected members with their folders only if every offline scan is clean.")
    p_many.add_argument("archive", type=str)
    p_many.add_argument("members", nargs="+", metavar="member", help="member names as listed by inspect")
    p_many.add_argument("--staging-root", required=True, help="directory in which to create a private staging directory")
    p_many.add_argument("--rules", action="append", help="YARA rule file or directory (repeatable)")
    p_many.add_argument("--hashes", help="SHA-256 block list (JSON)")
    p_many.add_argument("--definitions", metavar="STORE", help="use the active signed definition set in STORE")
    p_many.add_argument("--keys", help="trusted definition-signing keys (with --definitions)")

    os.umask(0o077)
    args = parser.parse_args(argv)
    if args.cmd in ("extract", "extract-many"):
        return _run_extract(args)
    if args.cmd == "inspect":
        try:
            doc = list_archive_readonly(_parse_cli_path(args.archive))
        except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as exc:
            print(f"archive-scan-hook: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        print(json.dumps(doc, indent=2, sort_keys=True, allow_nan=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
