# SPDX-License-Identifier: MPL-2.0
"""Bounded archive scanning for the WCOS scanner prototype (zip, 7z, cab, POSIX and GNU tar, gzip, xz, bzip2).

Everything is decompressed in memory only. Nothing from an archive is ever written to disk and no
member name is ever used as a filesystem path, so path traversal and symlink tricks have nothing
to act on. The readers are written from the public format descriptions (PKWARE APPNOTE, the 7z
format notes, the Microsoft Cabinet and LZX format documentation) and use only the Python standard
library (zipfile, zlib, lzma, bz2); BCJ2 and LZX have no decoder there, so they are implemented here. No third-party archive code is used.

Fail closed: if an archive cannot be scanned completely, for any reason, the result carries a
"problem" with a stable reason code and the caller must not report the archive as clean.

Reason codes (stable, part of the JSON verdict format, see VERDICT_FORMAT.md):
  limit_depth      nesting deeper than Limits.max_depth
  limit_members    more members than Limits.max_members (checked from headers before unpacking)
  limit_expanded   total expanded bytes over Limits.max_total_expanded (counted from real output)
  limit_member     one member larger than Limits.max_member_size
  limit_ratio      expansion ratio above Limits.max_ratio (once past Limits.ratio_floor bytes)
  limit_time       scan deadline (Limits.max_seconds) passed
  limit_memory     a codec asks for more memory than Limits.max_dict_size
  encrypted        encrypted member or encrypted header; cannot be inspected
  unsupported      valid archive using a feature or codec this prototype does not implement
  corrupt          malformed, truncated, overlapping or checksum-failing archive
  engine_error     the rule engine failed on a member
Limit codes abort the whole scan of the top-level file; other codes are recorded and the scan
continues with the remaining members so that detections are still reported.
"""
from __future__ import annotations

import bz2
import io
import lzma
import os
import re
import stat
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass, field

ZIP_LOCAL = b"PK\x03\x04"
ZIP_ENTRY, ZIP_END = b"PK\x01\x02", b"PK\x05\x06"      # central directory entry, end record
ZIP_MAGICS = (ZIP_LOCAL, b"PK\x05\x06")
ZIP_SPLIT_MARKERS = (b"PK\x07\x08", b"PK00")   # may precede the first entry (APPNOTE 8.5.3, 8.5.4)
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
CAB_MAGIC = b"MSCF"
CHUNK = 64 * 1024
MAX_ARCHIVE_FILE_BYTES = 256 * 1024 * 1024
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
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
UNLISTED = "(unlisted data)"          # member name for data that no file entry points to


# Packed contents we recognise but can't unpack (DN-0004). The broker keeps its own copy of this list.
NOT_INSPECTED = ("nsis", "inno", "msi", "upx", "tar", "rar", "iso", "gzip", "xz", "zstd")
# Sources, read Dec 22, 2026. Only the marker values are used; no code was copied.
#   nsis  https://reverseengineering.wiki/index.php/Format:NSIS_installer (4 bytes into a header on a 512-byte boundary)
#   inno  SetupID in Projects/Src/Shared.Struct.pas, https://github.com/jrsoftware/issrc (start of the setup data)
#   msi   https://devblogs.microsoft.com/setup/identifying-windows-installer-file-types/ and [MS-CFB]
#   upx   section names UPX0 and UPX1, as listed at https://github.com/horsicq/XInfoDB (info/PE.sections.txt)
NSIS_MARK = b"\xef\xbe\xad\xdeNullsoftInst"
INNO_MARK = b"Inno Setup Setup Data ("
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"    # [MS-CFB] 2.2
# Class IDs of a package, a patch and a transform: {000C108x-0000-0000-C000-000000000046}
MSI_CLSIDS = tuple(struct.pack("<IHH", 0x000C1080 + n, 0, 0) + bytes.fromhex("c000000000000046") for n in (4, 6, 2))
# At the start of the data: gzip RFC 1952, xz file format 2.1.1.1, zstd RFC 8878, RAR technical note, POSIX ustar, ECMA-119 8.1
START_MARKS = (("gzip", 0, b"\x1f\x8b\x08"), ("xz", 0, b"\xfd7zXZ\0"), ("zstd", 0, b"\x28\xb5\x2f\xfd"),
               ("rar", 0, b"Rar!\x1a\x07"), ("tar", 257, b"ustar"), ("iso", 0x8001, b"CD001"))


@dataclass
class Limits:
    max_depth: int = 3                       # archive-in-archive levels below the top-level file
    max_members: int = 10_000                # members over the whole top-level archive tree
    max_total_expanded: int = 256 * 1024 * 1024
    max_member_size: int = 64 * 1024 * 1024
    max_ratio: int = 200                     # expanded / compressed
    ratio_floor: int = 8 * 1024 * 1024       # ratio only enforced once this much has been expanded
    max_seconds: float = 60.0
    max_name_len: int = 1024
    max_header_bytes: int = 16 * 1024 * 1024
    max_dict_size: int = 64 * 1024 * 1024


class ArchiveProblem(Exception):
    def __init__(self, code: str, reason: str, fatal: bool = False):
        super().__init__(reason)
        self.code, self.reason, self.fatal = code, reason, fatal


class ScanBlobError(Exception):
    """Raised by the scan callback when the rule engine fails on a member."""


@dataclass
class Ctx:
    limits: Limits
    scan_blob: object
    deadline: float
    members: int = 0
    expanded: int = 0
    deepest: int = 0
    detections: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    formats: set = field(default_factory=set)
    not_inspected: set = field(default_factory=set)
    tar_header_bytes: int = 0
    tar_active_memory: int = 0
    gzip_header_bytes: int = 0
    xz_header_bytes: int = 0
    bzip2_header_bytes: int = 0

    def tick(self):
        if time.monotonic() > self.deadline:
            raise ArchiveProblem("limit_time", f"scan took longer than {self.limits.max_seconds:g} s", True)

    def charge(self, n: int):
        self.expanded += n
        if self.expanded > self.limits.max_total_expanded:
            raise ArchiveProblem("limit_expanded",
                                 f"expanded size exceeds {self.limits.max_total_expanded} bytes", True)
        self.tick()

    def add_member(self):
        self.members += 1
        if self.members > self.limits.max_members:
            raise ArchiveProblem("limit_members", f"more than {self.limits.max_members} members", True)

    def problem(self, code, reason, member=None):
        p = {"code": code, "reason": _scrub_user_path(reason)}
        if member:
            p["member"] = _scrub_user_path(member)
        self.problems.append(p)


def detect_format(data: bytes) -> str | None:
    if data[257:265] in (b"ustar\x0000", b"ustar  \x00") and _tar_checksum_ok(data[:512]):
        return "tar"
    if data[:4] in ZIP_MAGICS or (data[:4] in ZIP_SPLIT_MARKERS and data[4:8] == ZIP_LOCAL):
        return "zip"
    if data[:6] == SEVENZ_MAGIC:
        return "7z"
    if data[:4] == CAB_MAGIC:
        return "cab"
    if _is_posix_tar(data):
        return "tar"
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[:3] == b"BZh":
        if len(data) == 3 or ord("1") <= data[3] <= ord("9"):
            return "bzip2"
        if data[4:10] in (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90"):
            return "bzip2"
    return None


def _pe_layout(data: bytes):
    """(section names, end of the last section's data) of a Windows program, or None."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None
    count, opt = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    names, end = [], 0
    for at in range(pe + 24 + opt, pe + 24 + opt + 40 * min(count, 96), 40):
        if at + 40 > len(data):
            break
        size, start = struct.unpack_from("<II", data, at + 16)
        names.append(data[at:at + 8].rstrip(b"\0"))
        if size and start:
            end = max(end, start + size)
    return names, end


def _nsis_header(data: bytes, start: int) -> bool:
    """The NSIS header sits on a 512-byte boundary behind the program."""
    i = data.find(NSIS_MARK, start)
    while i >= 0:
        if i >= 4 and (i - 4) % 512 == 0:
            return True
        i = data.find(NSIS_MARK, ((i - 4) // 512 + 1) * 512 + 4)
    return False


def _is_msi(data: bytes) -> bool:
    """An OLE compound file whose root entry carries a Windows Installer class ID ([MS-CFB] 2.2 and 2.6.1)."""
    if data[:8] != OLE_MAGIC or len(data) < 512:
        return False
    shift, first = struct.unpack_from("<H", data, 0x1E)[0], struct.unpack_from("<I", data, 0x30)[0]
    if shift not in (9, 12):
        return False
    at = ((first + 1) << shift) + 80
    return data[at:at + 16] in MSI_CLSIDS


def recognise_unopened(data: bytes) -> set:
    """Which NOT_INSPECTED formats this data is. Only for telling people: an unknown or disguised packer gives
    nothing, so an empty result never means that everything was inspected."""
    out = {name for name, at, mark in START_MARKS if data[at:at + len(mark)] == mark}
    if _is_msi(data):
        out.add("msi")
    layout = _pe_layout(data)
    if layout is not None:
        names, end = layout
        if {b"UPX0", b"UPX1"} <= set(names):
            out.add("upx")
        if end and _nsis_header(data, end):
            out.add("nsis")
        if end and data.find(INNO_MARK, end) >= 0:
            out.add("inno")
    return out


def _hits(data: bytes, magic: bytes):
    i = data.find(magic)
    while i >= 0:
        yield i
        i = data.find(magic, i + 1)


def _zip_span(data: bytes, end_rec: int):
    """(start, end) of the zip whose end record is at end_rec, or None if those bytes only look like one."""
    if end_rec + 22 > len(data):
        return None
    count, size, off, clen = struct.unpack_from("<HIIH", data, end_rec + 10)
    dir_end = end_rec
    if (count == 0xFFFF or size == 0xFFFFFFFF or off == 0xFFFFFFFF) and end_rec >= 76 \
            and data[end_rec - 20:end_rec - 16] == b"PK\x06\x07" and data[end_rec - 76:end_rec - 72] == b"PK\x06\x06":
        count, size, off = struct.unpack_from("<QQQ", data, end_rec - 76 + 32)
        dir_end = end_rec - 76
    at = dir_end - size
    end = min(len(data), end_rec + 22 + clen)
    if at < 0 or data[at:at + 4] != ZIP_ENTRY:
        # some tools trust the stated offset instead; the reader then refuses the archive
        return (off, end) if off < end_rec and data[off:off + 4] == ZIP_ENTRY else None
    start, p = at, at
    while p + 46 <= dir_end and data[p:p + 4] == ZIP_ENTRY:
        nlen, xlen, mlen = struct.unpack_from("<HHH", data, p + 28)
        head = struct.unpack_from("<I", data, p + 42)[0] + at - off
        if 0 <= head < start:
            start = head
        p += 46 + nlen + xlen + mlen
    return start, end


def _7z_span(data: bytes, at: int):
    if at + 32 > len(data) or zlib.crc32(data[at + 12:at + 32]) != struct.unpack_from("<I", data, at + 8)[0]:
        return None
    nh_off, nh_size = struct.unpack_from("<QQ", data, at + 12)
    return (at, min(len(data), at + 32 + nh_off + nh_size)) if nh_size else None


def _cab_span(data: bytes, at: int):
    if at + 36 > len(data):
        return None
    size, _r, files, _r3, minor, major, nfold, nfiles = struct.unpack_from("<IIIIBBHH", data, at + 8)
    if (major, minor) != (1, 3) or not nfold or not nfiles or not 36 + 8 * nfold <= files < len(data) - at:
        return None
    return at, min(len(data), at + max(size, files + 1))


def _loose_zip_entry(data: bytes, at: int) -> bool:
    """True if a well-formed zip entry starts here. Some tools unpack entries without a directory."""
    if at + 30 > len(data):
        return False
    need, _flags, method, _t, _d, _crc, csize, _usize, nlen, xlen = struct.unpack_from("<HHHHHIIIHH", data, at + 4)
    name = data[at + 30:at + 30 + nlen]
    return (need & 0xFF <= 63 and method in (0, 8, 9, 12, 14, 93, 95, 98, 99) and 0 < nlen == len(name) <= 1024
            and min(name) >= 0x20 and (csize == 0xFFFFFFFF or at + 30 + nlen + xlen + csize <= len(data)))


def find_embedded(data: bytes, tick=lambda: None):
    """Archives inside a file that isn't one itself, such as a self-extracting .exe.
    Returns ([(start, end, format)], loose): the outermost archives in file order, and whether zip
    entries that belong to none of them were found. Every candidate's structure is checked, because
    programs that handle archives contain the magic bytes as plain constants."""
    spans = []
    for magic, fmt, span in ((ZIP_END, "zip", _zip_span), (SEVENZ_MAGIC, "7z", _7z_span), (CAB_MAGIC, "cab", _cab_span)):
        for at in _hits(data, magic):
            tick()
            s = span(data, at)
            if s is not None:
                spans.append((*s, fmt))
    spans.sort(key=lambda s: (s[0], -s[1]))
    out, covered = [], 0
    for s in spans:                    # one inside another is reached, or refused, by the outer one's reader
        if s[1] > covered:
            out.append(s)
            covered = s[1]
    loose, i = False, 0
    for at in _hits(data, ZIP_LOCAL):
        tick()
        while i < len(out) and out[i][1] <= at:
            i += 1
        if not (i < len(out) and out[i][0] <= at) and _loose_zip_entry(data, at):
            loose = True
            break
    return out, loose


def check_unread(data: bytes, start: int, end: int, fmt: str):
    """Fail closed when bytes that fmt's reader never looks at hold the start of another archive.
    Another tool could open that one instead (a zip is found from its end, for example)."""
    for magic in (ZIP_LOCAL, SEVENZ_MAGIC, CAB_MAGIC):
        if data.find(magic, start, end) >= 0:
            raise ArchiveProblem("corrupt", f"{fmt}: another archive is hidden outside the listed members")


def clean_name(raw: str, limit: int) -> str:
    """Printable, bounded form of an attacker-controlled name (report only, never a path)."""
    if not isinstance(raw, str):
        raise TypeError("archive member name must be str")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("archive member name limit must be an int >= 1")
    cap = min(limit, 65536)
    s = "".join(ch if ch.isprintable() and ord(ch) >= 0x20 and ch != "\x7f" else "?" for ch in raw)
    return s if len(s) <= cap else s[:cap] + "..."


def ratio_check(ctx: Ctx, expanded: int, compressed: int, what: str):
    lim = ctx.limits
    if expanded > lim.ratio_floor and expanded > lim.max_ratio * max(compressed, 1):
        raise ArchiveProblem("limit_ratio",
                             f"{what} expands {expanded} bytes from {compressed} (ratio over {lim.max_ratio}:1)",
                             True)


# --------------------------------------------------------------------------- driver

def _validate_limits(limits: Limits) -> None:
    if not isinstance(limits, Limits):
        raise TypeError("limits must be a Limits instance")
    if isinstance(limits.max_seconds, bool) or not isinstance(limits.max_seconds, (int, float)):
        raise ValueError("limits.max_seconds must be a finite number")
    if limits.max_seconds != limits.max_seconds or abs(limits.max_seconds) == float("inf"):
        raise ValueError("limits.max_seconds must be a finite number")
    for field_name, minimum in (
        ("max_depth", 0),
        ("max_members", 1),
        ("max_total_expanded", 0),
        ("max_member_size", 0),
        ("max_ratio", 1),
        ("ratio_floor", 0),
        ("max_name_len", 1),
        ("max_header_bytes", 1),
        ("max_dict_size", 1),
    ):
        val = getattr(limits, field_name)
        if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
            raise ValueError(f"limits.{field_name} must be an int >= {minimum}")
    if limits.max_depth > 64:
        raise ValueError("limits.max_depth must be <= 64")
    if limits.max_name_len > 65536:
        raise ValueError("limits.max_name_len must be <= 65536")


def scan_archive(data: bytes, scan_blob, limits: Limits | None = None) -> dict | None:
    """Scan an archive (format detected from magic bytes). scan_blob(bytes) -> [{"engine","name"}].

    If data isn't an archive itself, the archives inside it are scanned. Returns None if there are none,
    else {"format", "embedded" (how many were found inside; 0 if data is an archive), "members", "expanded_bytes", "max_depth", "detections", "problems",
    "not_inspected" (NOT_INSPECTED formats among the members)}.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    elif not isinstance(data, bytes):
        raise TypeError("archive data must be bytes")
    if not callable(scan_blob):
        raise TypeError("scan_blob must be callable")
    limits = limits or Limits()
    _validate_limits(limits)
    ctx = Ctx(limits, scan_blob, time.monotonic() + limits.max_seconds)
    fmt = detect_format(data)
    embedded = 0
    try:
        if fmt is not None:
            _walk(ctx, data, "", 0)
        else:
            found, loose = find_embedded(data, ctx.tick)
            if not found and not loose:
                return None
            embedded, fmt = len(found), found[0][2] if found else "zip"
            _walk_embedded(ctx, data, found, loose, "", 0)
    except ArchiveProblem as e:
        ctx.problem(e.code, e.reason)
    return {"format": fmt, "embedded": embedded, "members": ctx.members, "expanded_bytes": ctx.expanded,
            "max_depth": ctx.deepest, "detections": ctx.detections, "problems": ctx.problems,
            "not_inspected": ctx.not_inspected}


def _check_safe_archive_path(path: str) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError("invalid archive path: empty, whitespace-only, or control character")
    norm_raw = path.replace("\\", "/")
    if ".." in norm_raw.split("/"):
        raise ValueError(f"refusing '..' traversal in archive path: {_scrub_user_path(path)}")
    lead_norm = "/" + norm_raw.lstrip("/") if norm_raw.startswith("/") else norm_raw
    for cand in (lead_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path: {_scrub_user_path(path)}")
    abs_p = os.path.abspath(path)
    parts = [p for p in abs_p.split(os.sep) if p]
    cur = os.sep if abs_p.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
    return abs_p


def scan_archive_file(path: str, scan_blob, limits: Limits | None = None,
                      max_file_bytes: int = MAX_ARCHIVE_FILE_BYTES) -> dict | None:
    """TOCTOU-safe, bounded, fail-closed file reader + archive scanner (writes zero files)."""
    if not callable(scan_blob):
        raise TypeError("scan_blob must be callable")
    if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int) or max_file_bytes < 1:
        raise ValueError("max_file_bytes must be an int >= 1")
    safe_path = _check_safe_archive_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(safe_path, flags)
    except OSError as e:
        raise OSError(e.errno, _scrub_user_path(e.strerror or str(e))) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"archive target is not a regular file: {_scrub_user_path(safe_path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"archive target is not readable: {_scrub_user_path(safe_path)}")
        if st.st_size > max_file_bytes:
            raise ValueError(f"archive target exceeds {max_file_bytes}-byte cap: {_scrub_user_path(safe_path)}")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_file_bytes + 1)
    if len(raw) > max_file_bytes:
        raise ValueError(f"archive target exceeds {max_file_bytes}-byte cap: {_scrub_user_path(safe_path)}")
    return scan_archive(raw, scan_blob, limits=limits)


def _walk(ctx: Ctx, data: bytes, prefix: str, depth: int, fmt: str | None = None):
    fmt = fmt or detect_format(data)
    ctx.formats.add(fmt)
    ctx.deepest = max(ctx.deepest, depth)
    reader = {"zip": _zip_members, "7z": _7z_members, "cab": _cab_members, "tar": _tar_members, "gzip": _gzip_members, "xz": _xz_members, "bzip2": _bzip2_members}[fmt]
    try:
        for name, blob in reader(ctx, data):
            _member(ctx, prefix + name, blob, depth)
    except ArchiveProblem as e:
        if e.fatal:
            raise
        ctx.problem(e.code, e.reason, prefix.rstrip("!") or None)
    except Exception as e:  # a parser bug must fail closed, never crash the scan or look clean
        ctx.problem("corrupt", f"{fmt}: unexpected {type(e).__name__} while reading archive",
                    prefix.rstrip("!") or None)


def _walk_embedded(ctx: Ctx, data: bytes, found, loose: bool, prefix: str, depth: int):
    for start, end, fmt in found:
        _walk(ctx, data[start:end], f"{prefix}({fmt} at {start})!", depth, fmt)
    if loose:
        ctx.problem("corrupt", "zip entries without a directory inside another file", prefix.rstrip("!") or None)


def _member(ctx: Ctx, path: str, blob: bytes, depth: int):
    try:
        dets = ctx.scan_blob(blob)
        if dets is None or isinstance(dets, (str, bytes, dict)):
            raise ScanBlobError("scan_blob returned non-sequence detections")
        for d in dets:
            if not isinstance(d, dict):
                raise ScanBlobError("scan_blob returned non-object detection entry")
            ctx.detections.append({**d, "member": path})
    except ScanBlobError as e:
        ctx.problem("engine_error", str(e), path)
    unopened = recognise_unopened(blob)
    own = detect_format(blob) is not None
    if _is_posix_tar(blob) and detect_format(blob) == "tar":
        unopened.discard("tar")
    if detect_format(blob) == "gzip":
        unopened.discard("gzip")
    if detect_format(blob) == "xz":
        unopened.discard("xz")
    ctx.not_inspected |= unopened
    found, loose = ([], False) if own else find_embedded(blob, ctx.tick)
    if own or found or loose:
        if depth + 1 > ctx.limits.max_depth:
            raise ArchiveProblem("limit_depth",
                                 f"archive nested deeper than {ctx.limits.max_depth} levels at {path}", True)
        if own:
            _walk(ctx, blob, path + "!", depth + 1)
        else:
            _walk_embedded(ctx, blob, found, loose, path + "!", depth + 1)


def _read_bounded(ctx: Ctx, stream_read, name: str, compressed: int) -> bytes:
    """Read a member in chunks, counting real output (declared sizes are never trusted)."""
    lim = ctx.limits
    out = bytearray()
    while True:
        chunk = stream_read(CHUNK)
        if not chunk:
            break
        ctx.charge(len(chunk))
        out += chunk
        if len(out) > lim.max_member_size:
            raise ArchiveProblem("limit_member",
                                 f"member {name} larger than {lim.max_member_size} bytes", True)
        ratio_check(ctx, len(out), compressed, f"member {name}")
    return bytes(out)


# --------------------------------------------------------------------------- zip

def _zip_entry_count(data: bytes) -> int:
    """Entry count straight from the end-of-central-directory record, before zipfile parses it."""
    i = data.rfind(b"PK\x05\x06", max(0, len(data) - 22 - 65535))
    if i < 0 or i + 22 > len(data):
        raise ArchiveProblem("corrupt", "zip end-of-central-directory record not found")
    total = struct.unpack_from("<H", data, i + 10)[0]
    if total == 0xFFFF:  # zip64: read the real count from the zip64 EOCD
        j = data.rfind(b"PK\x06\x07", max(0, i - 20), i)
        if j >= 0 and j + 20 <= len(data):
            off = struct.unpack_from("<Q", data, j + 8)[0]
            if off + 56 <= len(data) and data[off:off + 4] == b"PK\x06\x06":
                total = struct.unpack_from("<Q", data, off + 32)[0]
    return total


def _zip_members(ctx: Ctx, data: bytes):
    lim = ctx.limits
    if _zip_entry_count(data) > lim.max_members:
        raise ArchiveProblem("limit_members", f"zip declares more than {lim.max_members} entries", True)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except NotImplementedError as e:
        raise ArchiveProblem("unsupported", f"zip: {e}") from None
    except (zipfile.BadZipFile, EOFError, OSError, ValueError, struct.error) as e:
        raise ArchiveProblem("corrupt", f"zip: {e}") from None
    with zf:
        try:
            infos = zf.infolist()
        except NotImplementedError as e:
            raise ArchiveProblem("unsupported", f"zip: {e}") from None
        except (zipfile.BadZipFile, EOFError, OSError, ValueError, struct.error) as e:
            raise ArchiveProblem("corrupt", f"zip: {e}") from None
        if len(infos) > lim.max_members:
            raise ArchiveProblem("limit_members", f"zip has more than {lim.max_members} entries", True)
        # Overlapping local entries are the signature of the "quine / overlap" zip bomb.
        spans = sorted((i.header_offset, i.header_offset + 30 + len(i.filename.encode("utf-8", "replace"))
                        + i.compress_size) for i in infos)
        for (a0, a1), (b0, _b1) in zip(spans, spans[1:]):
            if b0 < a1:
                raise ArchiveProblem("corrupt", "zip entries overlap (zip bomb pattern)")
        for info in infos:
            ctx.tick()
            name = clean_name(info.filename, lim.max_name_len)
            if info.is_dir() and not (info.file_size or info.compress_size):
                continue                       # a "directory" that carries data is scanned like a file
            ctx.add_member()
            if info.flag_bits & 0x1:
                ctx.problem("encrypted", "encrypted member, content not inspected", name)
                continue
            if info.file_size > lim.max_member_size:
                raise ArchiveProblem("limit_member", f"member {name} declares {info.file_size} bytes", True)
            try:
                with zf.open(info) as fh:
                    blob = _read_bounded(ctx, fh.read, name, info.compress_size)
            except ArchiveProblem:
                raise
            except NotImplementedError as e:
                ctx.problem("unsupported", f"zip compression not supported: {e}", name)
                continue
            except RuntimeError as e:  # zipfile reports encryption this way
                ctx.problem("encrypted", f"{e}", name)
                continue
            except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, OverflowError) as e:
                ctx.problem("corrupt", f"zip member unreadable: {e}", name)
                continue
            yield name, blob
        _zip_check_layout(ctx, data, infos, zf.start_dir)


def _zip_check_layout(ctx: Ctx, data: bytes, infos, start_dir: int):
    """Only the central directory was read. Refuse entries it leaves out, and entries whose own header
    names another compression method, because a tool that reads from the front would see those."""
    pos = 0
    for info in sorted(infos, key=lambda i: i.header_offset):
        ctx.tick()
        off = info.header_offset
        if off < 0 or off + 30 > len(data) or data[off:off + 4] != ZIP_LOCAL:
            raise ArchiveProblem("corrupt", "zip: entry header missing")
        if struct.unpack_from("<H", data, off + 8)[0] != info.compress_type:
            raise ArchiveProblem("corrupt", "zip: entry headers disagree on the compression method")
        check_unread(data, pos, off, "zip")
        nlen, xlen = struct.unpack_from("<HH", data, off + 26)
        pos = max(pos, off + 30 + nlen + xlen + info.compress_size)
    check_unread(data, pos, len(data), "zip")


# --------------------------------------------------------------------------- 7z

class _R:
    """Bounds-checked byte reader for 7z headers."""

    def __init__(self, buf: bytes):
        self.b, self.p = buf, 0

    def need(self, n):
        if n < 0 or self.p + n > len(self.b):
            raise ArchiveProblem("corrupt", "7z header truncated")

    def byte(self):
        self.need(1)
        v = self.b[self.p]
        self.p += 1
        return v

    def take(self, n):
        self.need(n)
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def num(self):
        first, mask, value = self.byte(), 0x80, 0
        for i in range(8):
            if not first & mask:
                return value | ((first & (mask - 1)) << (8 * i))
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def bits(self, n):
        out, cur, mask = [], 0, 0
        for _ in range(n):
            if mask == 0:
                cur, mask = self.byte(), 0x80
            out.append(bool(cur & mask))
            mask >>= 1
        return out

    def defined_bits(self, n):
        return [True] * n if self.byte() else self.bits(n)

    def digests(self, n):
        defined = self.defined_bits(n)
        return [self.u32() if d else None for d in defined]


def _count(r: _R, ctx: Ctx, what: str) -> int:
    n = r.num()
    if n > ctx.limits.max_members * 4 + 1024:
        raise ArchiveProblem("limit_members", f"7z header declares {n} {what}", True)
    return n


@dataclass
class _Folder:
    coders: list              # (id bytes, n_in, n_out, props)
    bind: list                # (in_index, out_index)
    packed: list              # in-stream indexes fed by pack streams
    sizes: list = field(default_factory=list)
    crc: int | None = None
    pack_start: int = 0       # index of its first pack stream


def _streams_info(r: _R, ctx: Ctx):
    pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs = 0, [], [], None, None, None
    t = r.byte()
    if t == 0x06:  # PackInfo
        pack_pos = r.num()
        n = _count(r, ctx, "pack streams")
        while True:
            t2 = r.byte()
            if t2 == 0x00:
                break
            if t2 == 0x09:
                pack_sizes = [r.num() for _ in range(n)]
            elif t2 == 0x0A:
                digests = r.digests(n)
                if getattr(ctx, "strict_7z", False):
                    if ctx.pack_digests is not None:
                        raise ArchiveProblem("corrupt", "7z: duplicate packed checksums")
                    ctx.pack_digests = digests
            else:
                raise ArchiveProblem("corrupt", "7z: unexpected pack info property")
        t = r.byte()
    if t == 0x07:  # UnpackInfo
        if r.byte() != 0x0B:
            raise ArchiveProblem("corrupt", "7z: folder list missing")
        nf = _count(r, ctx, "folders")
        if r.byte() != 0:
            raise ArchiveProblem("unsupported", "7z: external folder data")
        used_pack = 0
        for _ in range(nf):
            ncod = r.num()
            if not 0 < ncod <= 32:
                raise ArchiveProblem("corrupt", "7z: bad coder count")
            coders, tin, tout = [], 0, 0
            for _c in range(ncod):
                flag = r.byte()
                cid = bytes(r.take(flag & 0x0F))
                nin = nout = 1
                if flag & 0x10:
                    nin, nout = r.num(), r.num()
                    if nin > 32 or nout > 32:
                        raise ArchiveProblem("corrupt", "7z: bad coder stream count")
                props = bytes(r.take(r.num())) if flag & 0x20 else b""
                if flag & 0x80:
                    raise ArchiveProblem("unsupported", "7z: alternative coder methods")
                coders.append((cid, nin, nout, props))
                tin += nin
                tout += nout
            nbind = tout - 1
            if nbind < 0 or nbind > tin:
                raise ArchiveProblem("corrupt", "7z: bad bind pair count")
            bind = [(r.num(), r.num()) for _ in range(nbind)]
            npk = tin - nbind
            if npk == 1:
                bound_in = {b[0] for b in bind}
                packed = [i for i in range(tin) if i not in bound_in][:1]
            else:
                packed = [r.num() for _ in range(npk)]
            f = _Folder(coders, bind, packed, pack_start=used_pack)
            used_pack += npk
            folders.append(f)
        if r.byte() != 0x0C:
            raise ArchiveProblem("corrupt", "7z: unpack sizes missing")
        for f in folders:
            f.sizes = [r.num() for _ in range(sum(c[2] for c in f.coders))]
        while True:
            t2 = r.byte()
            if t2 == 0x00:
                break
            if t2 == 0x0A:
                for f, c in zip(folders, r.digests(len(folders))):
                    f.crc = c
            else:
                raise ArchiveProblem("corrupt", "7z: unexpected unpack info property")
        t = r.byte()
    if t == 0x08:  # SubStreamsInfo
        sub_n = [1] * len(folders)
        t = r.byte()
        if t == 0x0D:
            sub_n = [r.num() for _ in folders]
            if sum(sub_n) > ctx.limits.max_members * 4 + 1024:
                raise ArchiveProblem("limit_members", "7z declares too many streams", True)
            t = r.byte()
        sub_sizes = []
        for f, n in zip(folders, sub_n):
            sizes = []
            if n:
                if t == 0x09:
                    sizes = [r.num() for _ in range(n - 1)]
                elif n > 1:
                    raise ArchiveProblem("corrupt", "7z: sub stream sizes missing")
                last = _folder_size(f) - sum(sizes)
                if last < 0:
                    raise ArchiveProblem("corrupt", "7z: sub stream sizes exceed folder")
                sizes.append(last)
            sub_sizes.append(sizes)
        if t == 0x09:
            t = r.byte()
        sub_crcs = [None] * sum(sub_n)
        need = []  # stream slots whose CRC is not already the folder CRC
        k = 0
        for f, n in zip(folders, sub_n):
            if n == 1 and f.crc is not None:
                sub_crcs[k] = f.crc
            else:
                need.extend(range(k, k + n))
            k += n
        while t != 0x00:
            if t == 0x0A:
                for slot, c in zip(need, r.digests(len(need))):
                    sub_crcs[slot] = c
            else:
                raise ArchiveProblem("corrupt", "7z: unexpected sub streams property")
            t = r.byte()
        t = r.byte()
    elif folders:
        sub_n = [1] * len(folders)
        sub_sizes = [[_folder_size(f)] for f in folders]
        sub_crcs = [f.crc for f in folders]
    if t != 0x00:
        raise ArchiveProblem("corrupt", "7z: streams info not terminated")
    return pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs


def _folder_size(f: _Folder) -> int:
    bound_out = {b[1] for b in f.bind}
    mains = [i for i in range(len(f.sizes)) if i not in bound_out]
    if len(mains) != 1:
        raise ArchiveProblem("corrupt", "7z: folder has no single output")
    return f.sizes[mains[0]]


LZMA_FILTERS = {b"\x04": "x86", b"\x03\x03\x01\x03": "x86", b"\x05": "ppc", b"\x03\x03\x02\x05": "ppc",
                b"\x06": "ia64", b"\x03\x03\x04\x01": "ia64", b"\x07": "arm", b"\x03\x03\x05\x01": "arm",
                b"\x08": "armt", b"\x03\x03\x07\x01": "armt", b"\x09": "sparc", b"\x03\x03\x08\x05": "sparc"}
BCJ_IDS = {"x86": lzma.FILTER_X86, "ppc": lzma.FILTER_POWERPC, "ia64": lzma.FILTER_IA64,
           "arm": lzma.FILTER_ARM, "armt": lzma.FILTER_ARMTHUMB, "sparc": lzma.FILTER_SPARC}
AES_ID = b"\x06\xf1\x07\x01"


def _decode_chain(f: _Folder) -> list:
    """Coders in decoding order (packed stream first). Only linear chains are supported."""
    n = len(f.coders)
    if any(c[1] != 1 or c[2] != 1 for c in f.coders) or len(f.packed) != 1:
        for c in f.coders:
            if c[0] == AES_ID:
                raise ArchiveProblem("encrypted", "7z: encrypted data")
        raise ArchiveProblem("unsupported", "7z: multi-stream coder (e.g. BCJ2)")
    order, cur = [], f.packed[0]   # with one in/out stream per coder, stream index == coder index
    while True:
        order.append(cur)
        nxt = [a for a, b in f.bind if b == cur]    # who consumes this coder's output
        if not nxt:
            break
        cur = nxt[0]
        if len(order) > n:
            raise ArchiveProblem("corrupt", "7z: coder cycle")
    if len(order) != n:
        raise ArchiveProblem("corrupt", "7z: coder graph not linear")
    return [f.coders[i] for i in order]


def _lzma_filter(cid: bytes, props: bytes, ctx: Ctx):
    cap = ctx.limits.max_dict_size
    if cid == b"\x21":
        if len(props) != 1 or props[0] > 40:
            raise ArchiveProblem("corrupt", "7z: bad LZMA2 properties")
        d = props[0]
        size = 0xFFFFFFFF if d == 40 else (2 | (d & 1)) << (d // 2 + 11)
        if size > cap:
            raise ArchiveProblem("limit_memory", f"LZMA2 dictionary {size} bytes over limit", True)
        return {"id": lzma.FILTER_LZMA2, "dict_size": max(size, 4096)}
    if cid == b"\x03\x01\x01":
        if len(props) != 5:
            raise ArchiveProblem("corrupt", "7z: bad LZMA properties")
        d = props[0]
        if d >= 9 * 5 * 5:
            raise ArchiveProblem("corrupt", "7z: bad LZMA properties byte")
        lc, lp, pb = d % 9, (d // 9) % 5, d // 45
        size = struct.unpack("<I", props[1:])[0]
        if size > cap:
            raise ArchiveProblem("limit_memory", f"LZMA dictionary {size} bytes over limit", True)
        return {"id": lzma.FILTER_LZMA1, "dict_size": max(size, 4096), "lc": lc, "lp": lp, "pb": pb}
    if cid in (b"\x03", b"\x03\x00"):  # delta
        return {"id": lzma.FILTER_DELTA, "dist": (props[0] + 1) if props else 1}
    if cid in LZMA_FILTERS:
        return {"id": BCJ_IDS[LZMA_FILTERS[cid]]}
    return None


BCJ2_ID = b"\x03\x03\x01\x1b"
BCJ2_BRANCH = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]")


def _bcj2_inputs(ctx: Ctx, packs: list, f: _Folder, limit: int) -> list:
    """Decode the four inputs of a folder whose last coder is BCJ2: main, call, jump, range coder."""
    if any(c[0] == AES_ID for c in f.coders):
        raise ArchiveProblem("encrypted", "7z: encrypted data (AES)")
    in_base, starts = 0, []
    for c in f.coders:
        starts.append(in_base)
        in_base += c[1]
    which = [i for i, c in enumerate(f.coders) if c[0] == BCJ2_ID]
    bound_out = {b for _a, b in f.bind}
    if (len(which) != 1 or f.coders[which[0]][1] != 4 or which[0] in bound_out
            or any(c[2] != 1 or (c[1] != 1 and i != which[0]) for i, c in enumerate(f.coders))):
        raise ArchiveProblem("unsupported", "7z: multi-stream coder layout not supported")
    out, used = [], 0
    for k in range(4):
        idx, chain, size = starts[which[0]] + k, [], None
        while idx not in f.packed:
            src = [b for a, b in f.bind if a == idx]
            if len(src) != 1 or src[0] >= len(f.coders) or src[0] == which[0] or len(chain) > len(f.coders):
                raise ArchiveProblem("corrupt", "7z: bad coder graph")
            if size is None:
                size = f.sizes[src[0]]
            chain.insert(0, f.coders[src[0]])
            idx = starts[src[0]]
        n = f.packed.index(idx)
        if n >= len(packs):
            raise ArchiveProblem("corrupt", "7z: pack stream missing")
        if not chain:
            out.append(packs[n])
            continue
        used += size
        if used > limit:
            raise ArchiveProblem("limit_expanded", f"7z folder declares over {limit} bytes", True)
        out.append(b"".join(_exact(_codec_stream(ctx, chain, packs[n], size), size)))
        ctx.tick()
    return out


def _bcj2(ctx: Ctx, main: bytes, call: bytes, jump: bytes, rc: bytes, total: int):
    """BCJ2 keeps the targets of x86 calls and jumps in their own streams, as absolute addresses. A range
    coder with one adaptive bit per branch says whether a target was moved there."""
    if len(rc) < 5:
        raise ArchiveProblem("corrupt", "7z: BCJ2 range coder data too short")
    probs = [1024] * 258
    rng, code, rpos = 0xFFFFFFFF, int.from_bytes(rc[1:5], "big"), 5
    src = {True: [call, 0], False: [jump, 0]}
    out, mpos, done, prev = bytearray(), 0, 0, 0     # done: bytes already yielded; prev: last output byte
    while True:
        if prev == 0x0F and mpos < len(main) and main[mpos] & 0xF0 == 0x80:
            end = mpos + 1                 # 0F was the last byte of a restored target
        else:
            m = BCJ2_BRANCH.search(main, mpos)
            end = m.end() if m else len(main)
            if not m:
                out += main[mpos:end]
                mpos = end
                break
        before = main[end - 2] if end - mpos >= 2 else prev
        out += main[mpos:end]
        mpos = end
        b = main[end - 1]
        if done + len(out) >= total:
            break
        i = before if b == 0xE8 else 256 if b == 0xE9 else 257
        if rng < 1 << 24:
            if rpos >= len(rc):
                raise ArchiveProblem("corrupt", "7z: BCJ2 data ends early")
            rng, code, rpos = (rng << 8) & 0xFFFFFFFF, ((code << 8) | rc[rpos]) & 0xFFFFFFFF, rpos + 1
        bound = (rng >> 11) * probs[i]
        prev = b
        if code < bound:
            rng = bound
            probs[i] += (2048 - probs[i]) >> 5
        else:
            rng, code = rng - bound, code - bound
            probs[i] -= probs[i] >> 5
            s = src[b == 0xE8]
            word = s[0][s[1]:s[1] + 4]
            if len(word) < 4:
                raise ArchiveProblem("corrupt", "7z: BCJ2 data ends early")
            s[1] += 4
            target = (int.from_bytes(word, "big") - (done + len(out) + 4)) & 0xFFFFFFFF
            out += target.to_bytes(4, "little")
            prev = target >> 24
        if len(out) >= CHUNK:
            ctx.tick()
            done += len(out)
            yield bytes(out)
            out.clear()
    yield bytes(out)


def _decode_folder(ctx: Ctx, packs: list, f: _Folder, limit: int, code: str = "limit_expanded"):
    """Yield the folder's output in chunks, at most f's declared size and never more than limit.
    packs: the folder's pack streams, in order."""
    total = _folder_size(f)
    if getattr(ctx, "strict_7z", False):
        _strict_7z_decode_check(ctx, packs, f, code)
    if any(c[0] == BCJ2_ID for c in f.coders):
        if total > limit:
            raise ArchiveProblem(code, f"7z folder declares {total} bytes", True)
        return _exact(_bcj2(ctx, *_bcj2_inputs(ctx, packs, f, limit), total), total)
    chain = _decode_chain(f)
    if any(c[0] == AES_ID for c in chain):
        raise ArchiveProblem("encrypted", "7z: encrypted data (AES)")
    if total > limit:
        raise ArchiveProblem(code, f"7z folder declares {total} bytes", True)
    return _exact(_codec_stream(ctx, chain, packs[0], total), total)


def _codec_stream(ctx: Ctx, chain: list, packed: bytes, total: int):
    if len(chain) == 1 and chain[0][0] == b"\x00":
        return (packed[i:i + CHUNK] for i in range(0, len(packed), CHUNK))
    elif len(chain) == 1 and chain[0][0] == b"\x04\x01\x08":
        return _stream_zlib(zlib.decompressobj(-15), packed, total)
    elif len(chain) == 1 and chain[0][0] == b"\x04\x02\x02":
        return _stream(bz2.BZ2Decompressor(), packed, total)
    else:
        filters = []
        for cid, _i, _o, props in chain:
            flt = _lzma_filter(cid, props, ctx)
            if flt is None:
                raise ArchiveProblem("unsupported", f"7z: codec {cid.hex()} not supported")
            filters.append(flt)
        if filters[0]["id"] not in (lzma.FILTER_LZMA1, lzma.FILTER_LZMA2):
            raise ArchiveProblem("unsupported", "7z: filter chain without LZMA")
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=list(reversed(filters)))
        except lzma.LZMAError as e:
            raise ArchiveProblem("corrupt", f"7z: bad codec parameters: {e}") from None
        return _stream(dec, packed, total)


def _exact(gen, total: int):
    produced = 0
    for chunk in gen:
        if produced + len(chunk) > total:
            chunk = chunk[:total - produced]
        produced += len(chunk)
        if chunk:
            yield chunk
        if produced >= total:
            break
    if produced != total:
        raise ArchiveProblem("corrupt", "7z: data ends before declared size")


def _stream(dec, packed: bytes, total: int):
    """Chunked output of an lzma/bz2 decompressor (they share needs_input/eof semantics)."""
    pos = got = 0
    try:
        while got < total:
            if dec.needs_input:
                piece = packed[pos:pos + CHUNK]
                pos += len(piece)
                if not piece:
                    return
                out = dec.decompress(piece, max_length=CHUNK)
            else:
                out = dec.decompress(b"", max_length=CHUNK)
            if out:
                got += len(out)
                yield out
            elif dec.eof:
                return
    except (lzma.LZMAError, OSError, EOFError, ValueError) as e:
        raise ArchiveProblem("corrupt", f"7z: data error: {e}") from None


def _stream_zlib(dec, packed: bytes, total: int):
    pos = got = 0
    tail = b""
    try:
        while got < total:
            if tail:
                inp = tail
            else:
                inp = packed[pos:pos + CHUNK]
                pos += len(inp)
                if not inp:
                    return
            out = dec.decompress(inp, CHUNK)
            tail = dec.unconsumed_tail
            if out:
                got += len(out)
                yield out
            if dec.eof:
                return
    except zlib.error as e:
        raise ArchiveProblem("corrupt", f"7z: data error: {e}") from None


@dataclass
class _Strict7zContext(Ctx):
    """Additional checks used when 7z members are listed or extracted by the hook."""
    strict_7z: bool = True
    memory_limit: int = 64 * 1024 * 1024
    header_memory: int = 0
    decoder_memory: int = 0
    pack_digests: object = None
    regions: list = field(default_factory=list)
    names: list = field(default_factory=list)
    directories: list = field(default_factory=list)
    validate_metadata: object = None

    def check_memory(self):
        if self.expanded + self.header_memory + self.decoder_memory > self.memory_limit:
            raise ArchiveProblem("limit_memory", "7z: archive exceeds memory limit", True)

    def charge(self, n: int):
        super().charge(n)
        self.check_memory()


def _strict_7z_end(r: _R, what: str):
    if r.p != len(r.b):
        raise ArchiveProblem("corrupt", f"7z: unexpected data in {what}")


def _strict_7z_defined(r: _R, n: int) -> list:
    flag = r.byte()
    if flag not in (0, 1):
        raise ArchiveProblem("corrupt", "7z: invalid metadata bit vector")
    return [True] * n if flag else r.bits(n)


def _strict_7z_streams(ctx: _Strict7zContext, r: _R, data: bytes, boundary: int):
    ctx.pack_digests = None
    info = _streams_info(r, ctx)
    pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs = info
    used = sum(len(f.packed) for f in folders)
    if used != len(pack_sizes):
        raise ArchiveProblem("corrupt", "7z: packed stream counts disagree")
    if folders and (len(sub_n) != len(folders) or len(sub_sizes) != len(folders)):
        raise ArchiveProblem("corrupt", "7z: folder and substream counts disagree")
    pos = 32 + pack_pos
    end = pos + sum(pack_sizes)
    if end > boundary:
        raise ArchiveProblem("corrupt", "7z: packed stream out of range")
    if end > pos:
        ctx.regions.append((pos, end))
    if ctx.pack_digests is not None:
        at = pos
        for size, want in zip(pack_sizes, ctx.pack_digests):
            ctx.tick()
            if want is not None and zlib.crc32(memoryview(data)[at:at + size]) != want:
                raise ArchiveProblem("corrupt", "7z: packed stream checksum mismatch")
            at += size
    for f in folders:
        if any(c[0] == AES_ID for c in f.coders):
            raise ArchiveProblem("encrypted", "7z: encrypted data")
    return info


def _strict_7z_decode_check(ctx: _Strict7zContext, packs: list, f: _Folder, code: str):
    ctx.tick()
    if any(c[0] == AES_ID for c in f.coders):
        raise ArchiveProblem("encrypted", "7z: encrypted data")
    memory = 0
    for cid, _nin, _nout, props in f.coders:
        if cid == b"\x00":
            continue
        if cid == b"\x04\x01\x08":
            memory += 64 * 1024
        elif cid == b"\x04\x02\x02":
            memory += 9 * 400 * 1024 + 256 * 1024
        elif cid == BCJ2_ID:
            continue
        else:
            flt = _lzma_filter(cid, props, ctx)
            if flt is None:
                raise ArchiveProblem("unsupported", f"7z: codec {cid.hex()} not supported")
            if "dict_size" in flt:
                memory += flt["dict_size"] + 128 * 1024
    total = _folder_size(f)
    if any(c[0] == BCJ2_ID for c in f.coders):
        memory += sum(f.sizes) - total
    ctx.decoder_memory = memory
    if code == "limit_member":
        ctx.header_memory += total
    else:
        if ctx.expanded + total > ctx.limits.max_total_expanded:
            raise ArchiveProblem("limit_expanded", "7z: expanded size exceeds limit", True)
        if ctx.expanded + total + ctx.header_memory + memory > ctx.memory_limit:
            raise ArchiveProblem("limit_memory", "7z: archive exceeds memory limit", True)
    ctx.check_memory()
    if len(f.coders) == 1 and f.coders[0][0] == b"\x00":
        if len(packs) != 1 or len(packs[0]) != total:
            raise ArchiveProblem("corrupt", "7z: stored data length mismatch")


def _strict_7z_property(pt: int, body: _R, nfiles: int, empty: list, props: dict):
    if pt == 0x19:  # padding
        return
    if pt in props:
        raise ArchiveProblem("corrupt", f"7z: duplicate file property {pt:#x}")
    if pt == 0x0E:
        if len(body.b) != (nfiles + 7) // 8:
            raise ArchiveProblem("corrupt", "7z: invalid empty stream table")
        props[pt] = body.bits(nfiles)
    elif pt in (0x0F, 0x10):
        if 0x0E not in props:
            raise ArchiveProblem("corrupt", "7z: empty file table without empty streams")
        n = sum(props[0x0E])
        if len(body.b) != (n + 7) // 8:
            raise ArchiveProblem("corrupt", "7z: invalid empty file table")
        props[pt] = body.bits(n)
        if pt == 0x10 and any(props[pt]):
            raise ArchiveProblem("unsupported", "7z: anti-item entries are not supported")
    elif pt == 0x11:
        props[pt] = True
        return
    elif pt in (0x12, 0x13, 0x14, 0x15, 0x18):
        defined = _strict_7z_defined(body, nfiles)
        if body.byte() != 0:
            raise ArchiveProblem("unsupported", "7z: external file metadata")
        width = 4 if pt == 0x15 else 8
        values = [int.from_bytes(body.take(width), "little") if d else None for d in defined]
        props[pt] = values
    else:
        raise ArchiveProblem("unsupported", f"7z: unsupported file property {pt:#x}")
    _strict_7z_end(body, "file metadata")


def _strict_7z_files(ctx: _Strict7zContext, props: dict, names: list, nfiles: int,
                     empty: list, empty_file: list):
    if nfiles and 0x11 not in props:
        raise ArchiveProblem("corrupt", "7z: file names missing")
    attrs = props.get(0x15, [None] * nfiles)
    directories = []
    k = 0
    for i in range(nfiles):
        ctx.tick()
        directory = False
        if empty[i]:
            directory = not (empty_file[k] if k < len(empty_file) else False)
            k += 1
        attr = attrs[i]
        if attr is not None:
            if attr & 0x400:
                raise ArchiveProblem("unsupported", "7z: link or reparse point rejected")
            mode = (attr >> 16) & 0xFFFF
            kind = stat.S_IFMT(mode)
            if kind and kind != (stat.S_IFDIR if directory else stat.S_IFREG):
                raise ArchiveProblem("unsupported", "7z: link, special, or inconsistent member rejected")
            if attr & 0x10 and not directory:
                raise ArchiveProblem("corrupt", "7z: file has directory attributes")
        directories.append(directory)
    ctx.names = list(names)
    ctx.directories = directories
    if ctx.validate_metadata is not None:
        ctx.validate_metadata(ctx.names, ctx.directories)


def _7z_members(ctx: Ctx, data: bytes):
    lim = ctx.limits
    strict = getattr(ctx, "strict_7z", False)
    if len(data) < 32:
        raise ArchiveProblem("corrupt", "7z: file too short")
    start_crc, nh_off, nh_size, nh_crc = struct.unpack_from("<IQQI", data, 8)
    if zlib.crc32(data[12:32]) != start_crc:
        raise ArchiveProblem("corrupt", "7z: start header checksum mismatch")
    if strict:
        if data[:6] != SEVENZ_MAGIC:
            raise ArchiveProblem("corrupt", "7z: missing signature")
        if data[6] != 0 or data[7] > 4:
            raise ArchiveProblem("unsupported", "7z: unsupported format version")
        if 32 + nh_off + nh_size != len(data):
            raise ArchiveProblem("corrupt", "7z: truncated archive or unexpected trailing data")
    if nh_size == 0:
        if strict and (nh_off != 0 or nh_crc != 0):
            raise ArchiveProblem("corrupt", "7z: invalid empty archive")
        return
    if nh_size > lim.max_header_bytes or 32 + nh_off + nh_size > len(data):
        raise ArchiveProblem("corrupt", "7z: next header out of range")
    hdr = data[32 + nh_off:32 + nh_off + nh_size]
    if zlib.crc32(hdr) != nh_crc:
        raise ArchiveProblem("corrupt", "7z: header checksum mismatch")
    for _ in range(4):  # encoded headers may be nested, but only a few levels
        r = _R(hdr)
        t = r.byte()
        if t == 0x01:
            break
        if t != 0x17:
            raise ArchiveProblem("corrupt", "7z: unknown header type")
        if strict:
            pack_pos, pack_sizes, folders, _n, _s, _c = _strict_7z_streams(
                ctx, r, data, 32 + nh_off)
            _strict_7z_end(r, "encoded header")
        else:
            pack_pos, pack_sizes, folders, _n, _s, _c = _streams_info(r, ctx)
        if len(folders) != 1:
            raise ArchiveProblem("corrupt", "7z: encoded header must have one folder")
        f = folders[0]
        off, size = 32 + pack_pos, (pack_sizes[f.pack_start] if f.pack_start < len(pack_sizes) else -1)
        if size < 0 or off + size > len(data):
            raise ArchiveProblem("corrupt", "7z: encoded header out of range")
        out = b"".join(_decode_folder(ctx, [data[off:off + size]], f, lim.max_header_bytes, "limit_member"))
        if f.crc is not None and zlib.crc32(out) != f.crc:
            raise ArchiveProblem("corrupt", "7z: encoded header checksum mismatch")
        hdr = out
    else:
        raise ArchiveProblem("corrupt", "7z: header nesting too deep")
    folders, sub_n, sub_sizes, sub_crcs, pack_pos, pack_sizes = [], [], [], [], 0, []
    nfiles, empty, empty_file, names = 0, [], [], []
    sections = set()
    file_props = {}
    while True:
        t = r.byte()
        if t == 0x00:
            break
        if strict:
            ctx.tick()
            if t in sections:
                raise ArchiveProblem("corrupt", "7z: duplicate header section")
            sections.add(t)
        if t == 0x02:   # archive properties
            while r.byte() != 0:
                r.take(r.num())
        elif t == 0x03:  # additional streams: not used by writers we care about
            raise ArchiveProblem("unsupported", "7z: additional streams")
        elif t == 0x04:
            if strict:
                pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs = _strict_7z_streams(
                    ctx, r, data, 32 + nh_off)
            else:
                pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs = _streams_info(r, ctx)
        elif t == 0x05:
            nfiles = _count(r, ctx, "files")
            if strict and nfiles > lim.max_members:
                raise ArchiveProblem("limit_members", f"7z: more than {lim.max_members} entries", True)
            while True:
                pt = r.byte()
                if pt == 0x00:
                    break
                body = _R(bytes(r.take(r.num())))
                if strict:
                    _strict_7z_property(pt, body, nfiles, empty, file_props)
                    body.p = 0
                if pt == 0x0E:
                    empty = body.bits(nfiles)
                elif pt == 0x0F:
                    empty_file = body.bits(sum(empty))
                elif pt == 0x11:
                    if body.byte() != 0:
                        raise ArchiveProblem("unsupported", "7z: external names")
                    raw = body.b[body.p:]
                    if len(raw) % 2:
                        raise ArchiveProblem("corrupt", "7z: bad name table")
                    if strict:
                        try:
                            parts = raw.decode("utf-16-le", "strict").split("\x00")
                        except UnicodeDecodeError:
                            raise ArchiveProblem("corrupt", "7z: invalid file name encoding") from None
                        if len(parts) != nfiles + 1 or parts[-1] != "":
                            raise ArchiveProblem("corrupt", "7z: bad name table")
                        names = parts[:-1]
                    else:
                        names = raw.decode("utf-16-le", "replace").split("\x00")[:nfiles]
        else:
            raise ArchiveProblem("corrupt", f"7z: unexpected header property {t:#x}")
    sub_n, sub_sizes, sub_crcs = sub_n or [], sub_sizes or [], sub_crcs or []
    if not empty:
        empty = [False] * nfiles
    if len(names) < nfiles:
        names += [f"file{i}" for i in range(len(names), nfiles)]
    stream_files = [i for i in range(nfiles) if not empty[i]]
    if len(stream_files) != sum(sub_n):
        raise ArchiveProblem("corrupt", "7z: file and stream counts disagree")
    if strict:
        _strict_7z_end(r, "header")
        _strict_7z_files(ctx, file_props, names, nfiles, empty, empty_file)
        regions = sorted(ctx.regions)
        at = 32
        for begin, end in regions:
            if begin != at:
                raise ArchiveProblem("corrupt", "7z: overlapping packed streams or unexpected data")
            at = end
        if at != 32 + nh_off:
            raise ArchiveProblem("corrupt", "7z: unexpected data outside packed streams")
        declared = 0
        k = 0
        for f, n, sizes in zip(folders, sub_n, sub_sizes):
            ctx.tick()
            if n == 0:
                raise ArchiveProblem("corrupt", "7z: data without a file entry")
            if sum(sizes) != _folder_size(f):
                raise ArchiveProblem("corrupt", "7z: folder and member sizes disagree")
            for size in sizes:
                if size > lim.max_member_size:
                    raise ArchiveProblem("limit_member", f"7z member of {size} bytes", True)
                declared += size
                want = sub_crcs[k] if k < len(sub_crcs) else None
                if size and want is None and f.crc is None:
                    raise ArchiveProblem("corrupt", "7z: member checksum missing")
                k += 1
        if declared > lim.max_total_expanded:
            raise ArchiveProblem("limit_expanded", "7z: expanded size exceeds limit", True)
    # empty files: scan as empty blobs (cheap) so a name-only member is still counted
    idx_in_empty = {}
    k = 0
    for i in range(nfiles):
        if empty[i]:
            idx_in_empty[i] = empty_file[k] if k < len(empty_file) else False
            k += 1
    for i in range(nfiles):
        if empty[i] and idx_in_empty[i]:
            ctx.add_member()
            yield (names[i] if strict else clean_name(names[i], lim.max_name_len)), b""
    # pack stream offsets
    offs, pos = [], 32 + pack_pos
    for s in pack_sizes:
        offs.append((pos, s))
        pos += s
    fi = 0
    for f, n_streams, sizes, fidx in zip(folders, sub_n, sub_sizes, range(len(folders))):
        unlisted = n_streams == 0      # no file entry points at this folder: scan it as one unnamed blob
        if f.pack_start >= len(offs):
            raise ArchiveProblem("corrupt", "7z: pack stream missing")
        mine = offs[f.pack_start:f.pack_start + len(f.packed)]
        if any(o + s > len(data) for o, s in mine):
            raise ArchiveProblem("corrupt", "7z: pack stream out of range")
        packed, psize = [data[o:o + s] for o, s in mine], sum(s for _o, s in mine)
        folder_total = _folder_size(f)
        if folder_total > lim.max_total_expanded:
            raise ArchiveProblem("limit_expanded", f"7z folder declares {folder_total} bytes", True)
        if unlisted:
            blob = bytearray()
            for chunk in _decode_folder(ctx, packed, f, lim.max_total_expanded):
                ctx.charge(len(chunk))
                blob += chunk
                ratio_check(ctx, len(blob), psize, "7z folder")
                if len(blob) > lim.max_member_size:
                    raise ArchiveProblem("limit_member", "7z unlisted data over size limit", True)
            ctx.add_member()
            yield UNLISTED, bytes(blob)
            continue
        crc_base = sum(sub_n[:fidx])
        buf, produced, si = bytearray(), 0, 0
        folder_crc = 0
        for chunk in _decode_folder(ctx, packed, f, lim.max_total_expanded):
            ctx.charge(len(chunk))
            produced += len(chunk)
            if strict and f.crc is not None:
                folder_crc = zlib.crc32(chunk, folder_crc)
            ratio_check(ctx, produced, psize, "7z folder")
            buf += chunk
            while si < n_streams and len(buf) >= sizes[si]:
                sz = sizes[si]
                if sz > lim.max_member_size:
                    raise ArchiveProblem("limit_member", f"7z member of {sz} bytes", True)
                blob = bytes(buf[:sz])
                del buf[:sz]
                want = sub_crcs[crc_base + si] if crc_base + si < len(sub_crcs) else None
                fno = stream_files[fi]
                fi += 1
                si += 1
                if want is not None and zlib.crc32(blob) != want:
                    ctx.problem("corrupt", "7z: member checksum mismatch",
                                clean_name(names[fno], lim.max_name_len))
                    continue
                ctx.add_member()
                yield (names[fno] if strict else clean_name(names[fno], lim.max_name_len)), blob
            if len(buf) > lim.max_member_size:
                raise ArchiveProblem("limit_member", "7z member over size limit", True)
        if si != n_streams:
            raise ArchiveProblem("corrupt", "7z: folder ended before all members")
        if strict:
            if buf:
                raise ArchiveProblem("corrupt", "7z: unexpected data after folder members")
            if f.crc is not None and folder_crc != f.crc:
                raise ArchiveProblem("corrupt", "7z: folder checksum mismatch")
    check_unread(data, 32, 32 + pack_pos, "7z")
    check_unread(data, pos, 32 + nh_off, "7z")
    check_unread(data, 32 + nh_off + nh_size, len(data), "7z")


# --------------------------------------------------------------------------- cab

def _cstr(data: bytes, pos: int, limit: int):
    end = data.find(b"\x00", pos, pos + limit + 1)
    if end < 0:
        raise ArchiveProblem("corrupt", "cab: unterminated string")
    return data[pos:end], end + 1


def _cab_members(ctx: Ctx, data: bytes):
    lim = ctx.limits
    if len(data) < 36:
        raise ArchiveProblem("corrupt", "cab: file too short")
    (cb_cab, _r2, coff_files, _r3, vminor, vmajor, nfold, nfiles, flags,
     _setid, _icab) = struct.unpack_from("<IIIIBBHHHHH", data, 8)
    if vmajor != 1:
        raise ArchiveProblem("unsupported", f"cab: version {vmajor}.{vminor}")
    if cb_cab > len(data) or coff_files >= len(data):
        raise ArchiveProblem("corrupt", "cab: size or file table out of range")
    if nfiles > lim.max_members or nfold > lim.max_members:
        raise ArchiveProblem("limit_members", "cab declares too many files or folders", True)
    if flags & 0x3:
        raise ArchiveProblem("unsupported", "cab: multi-cabinet set")
    pos, cb_folder_res, cb_data_res = 36, 0, 0
    if flags & 0x4:
        cb_hdr_res, cb_folder_res, cb_data_res = struct.unpack_from("<HBB", data, pos)
        pos += 4 + cb_hdr_res
    folders = []
    for _ in range(nfold):
        if pos + 8 + cb_folder_res > len(data):
            raise ArchiveProblem("corrupt", "cab: folder table truncated")
        coff, ndata, ctype = struct.unpack_from("<IHH", data, pos)
        folders.append((coff, ndata, ctype))
        pos += 8 + cb_folder_res
    files, pos = [], coff_files
    for _ in range(nfiles):
        if pos + 16 > len(data):
            raise ArchiveProblem("corrupt", "cab: file table truncated")
        size, off, ifold, _d, _t, _a = struct.unpack_from("<IIHHHH", data, pos)
        raw, pos = _cstr(data, pos + 16, 256)
        files.append((size, off, ifold, raw))
    by_folder: dict = {}
    for size, off, ifold, raw in files:
        if ifold >= nfold:
            raise ArchiveProblem("unsupported" if ifold >= 0xFFFD else "corrupt", "cab: bad folder index")
        by_folder.setdefault(ifold, []).append((off, size, raw))
    for ifold, (coff, ndata, ctype) in enumerate(folders):
        flist = by_folder.get(ifold, [])
        if not flist and not ndata:
            continue
        method = ctype & 0xF
        if method not in (0, 1) and not (method == 3 and 15 <= ctype >> 8 & 0x1F <= 21):
            raise ArchiveProblem("unsupported", f"cab: compression type {ctype:#x} not supported (Quantum)")
        flist.sort()
        blocks = _cab_blocks(ctx, data, coff, ndata, method, cb_data_res, ctype >> 8 & 0x1F)
        buf, base, total_out = bytearray(), 0, 0
        for off, size, raw in flist:
            name = clean_name(raw.decode("utf-8", "replace"), lim.max_name_len)
            if size > lim.max_member_size:
                raise ArchiveProblem("limit_member", f"cab member {name} of {size} bytes", True)
            if off < base:
                raise ArchiveProblem("corrupt", "cab: overlapping file ranges")
            ctx.add_member()
            while base + len(buf) < off + size:
                try:
                    blk = next(blocks)
                except StopIteration:
                    raise ArchiveProblem("corrupt", "cab: data ends before file does") from None
                ctx.charge(len(blk))
                total_out += len(blk)
                ratio_check(ctx, total_out, max(len(data), 1), "cab folder")
                buf += blk
            skip = off - base
            gap, blob = bytes(buf[:skip]), bytes(buf[skip:skip + size])
            del buf[:skip + size]
            base = off + size
            if gap:                    # bytes between two files that no entry lists
                ctx.add_member()
                yield UNLISTED, gap
            yield name, blob
        for blk in blocks:             # the rest of the folder: also unlisted
            ctx.charge(len(blk))
            total_out += len(blk)
            ratio_check(ctx, total_out, max(len(data), 1), "cab folder")
            buf += blk
            if len(buf) > lim.max_member_size:
                raise ArchiveProblem("limit_member", "cab unlisted data over size limit", True)
        if buf:
            ctx.add_member()
            yield UNLISTED, bytes(buf)
    # cbCabinet can claim any length, so the end is taken from the data blocks themselves
    end = pos
    check_unread(data, 36, coff_files, "cab")
    for coff, ndata, _ctype in sorted(folders):
        ctx.tick()
        at = coff
        for _ in range(ndata):
            if at + 8 + cb_data_res > len(data):
                raise ArchiveProblem("corrupt", "cab: data block truncated")
            at += 8 + cb_data_res + struct.unpack_from("<H", data, at + 4)[0]
        if coff > end:
            check_unread(data, end, coff, "cab")
        end = max(end, at)
    check_unread(data, end, len(data), "cab")


LZX_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
LZX_EXTRA = [0 if s < 4 else min((s >> 1) - 1, 17) for s in range(50)]
LZX_BASE = [sum(1 << e for e in LZX_EXTRA[:s]) for s in range(50)]


def _huffman(lens: list):
    """(longest code, table of (symbol, code length) for every value of that many bits); None if empty."""
    top = max(lens)
    if not top:
        return None
    table, at = [None] * (1 << top), 0
    for n in range(1, top + 1):
        for sym, ln in enumerate(lens):
            if ln == n:
                span = 1 << (top - n)
                if at + span > len(table):
                    raise ValueError("bad code lengths")
                table[at:at + span] = [(sym, n)] * span
                at += span
    if at != len(table) and at != 1 << (top - 1):    # a tree with one code of one bit is allowed
        raise ValueError("bad code lengths")
    return top, table


class _Lzx:
    """LZX as used in cabinets: every data block holds one frame of up to 32 KiB; state carries over."""

    def __init__(self, bits: int, tick=lambda: None):
        self.tick = tick
        self.size, self.slots = 1 << bits, LZX_SLOTS[bits]
        self.main, self.length = [0] * (256 + 8 * self.slots), [0] * 249
        self.rep = [1, 1, 1]
        self.win = bytearray()
        self.left, self.kind, self.trees, self.pad = 0, 0, (None, None, None), False
        self.first, self.e8size, self.frames = True, 0, 0

    # bits come from 16-bit little-endian words, highest bit first
    def _bits(self, n: int) -> int:
        while self.nbit < n:
            self._word()
        self.nbit -= n
        v = self.acc >> self.nbit
        self.acc &= (1 << self.nbit) - 1
        return v

    def _word(self):
        if self.pos + 2 > len(self.src):
            self.over += 1                  # peeking past the end is normal, using those bits isn't
            if self.over > 2:
                raise ValueError("data ends early")
            w = 0
        else:
            w = self.src[self.pos] | self.src[self.pos + 1] << 8
        self.pos += 2
        self.acc = self.acc << 16 | w
        self.nbit += 16

    def _sym(self, tree) -> int:
        if tree is None:
            raise ValueError("symbol from an empty tree")
        top, table = tree
        while self.nbit < top:
            self._word()
        hit = table[self.acc >> (self.nbit - top)]
        if hit is None:
            raise ValueError("bad code")
        self.nbit -= hit[1]
        self.acc &= (1 << self.nbit) - 1
        return hit[0]

    def _lengths(self, lens: list, start: int, end: int):
        pre = _huffman([self._bits(4) for _ in range(20)])
        i = start
        while i < end:
            c = self._sym(pre)
            if c == 17:
                run, v = self._bits(4) + 4, 0
            elif c == 18:
                run, v = self._bits(5) + 20, 0
            elif c == 19:
                run = self._bits(1) + 4
                c = self._sym(pre)
                if c > 16:
                    raise ValueError("bad code length")
                v = (lens[i] - c) % 17
            else:
                run, v = 1, (lens[i] - c) % 17
            if i + run > end:
                raise ValueError("code lengths overrun")
            lens[i:i + run] = [v] * run
            i += run

    def _block(self):
        self.tick()
        if self.pad:                        # an odd-sized stored block is followed by one byte
            self.pos += 1
            self.pad = False
        self.kind = self._bits(3)
        self.left = self._bits(16) << 8 | self._bits(8)
        if self.kind == 3:
            self._bits(self.nbit % 16 or 16)     # 1 to 16 bits of padding, so a whole word if aligned
            self.pos -= 2 * (self.nbit // 16)
            self.acc = self.nbit = 0
            raw = self.src[self.pos:self.pos + 12]
            if len(raw) < 12:
                raise ValueError("data ends early")
            self.rep = list(struct.unpack("<III", raw))
            self.pos += 12
            self.pad = bool(self.left & 1)
        elif self.kind in (1, 2):
            aligned = _huffman([self._bits(3) for _ in range(8)]) if self.kind == 2 else None
            self._lengths(self.main, 0, 256)
            self._lengths(self.main, 256, len(self.main))
            self._lengths(self.length, 0, 249)
            self.trees = _huffman(self.main), _huffman(self.length), aligned
        else:
            raise ValueError("bad block type")

    def frame(self, src: bytes, want: int) -> bytes:
        self.src, self.pos, self.acc, self.nbit, self.over = src, 0, 0, 0, 0
        if self.first:
            self.first = False
            if self._bits(1):
                self.e8size = self._bits(16) << 16 | self._bits(16)
        win = self.win
        if len(win) > 2 * self.size:
            del win[:len(win) - self.size]
        begin, end = len(win), len(win) + want
        while len(win) < end:
            if not self.left:
                self._block()
                continue
            n = min(self.left, end - len(win))
            if self.kind == 3:
                raw = self.src[self.pos:self.pos + n]
                if len(raw) < n:
                    raise ValueError("data ends early")
                win += raw
                self.pos += n
            else:
                self._codes(len(win) + n)
            self.left -= n
        if self.pad and not self.left and self.pos < len(src):
            self.pos, self.pad = self.pos + 1, False
        if self.pos - 2 * (self.nbit // 16) > len(src):
            raise ValueError("data ends early")
        out = bytes(win[begin:])
        base, self.frames = self.frames * 32768, self.frames + 1
        return self._untranslate(out, base) if self.e8size and self.frames <= 32768 and want > 10 else out

    def _codes(self, stop: int):
        win, rep, (main, length, aligned) = self.win, self.rep, self.trees
        while len(win) < stop:
            s = self._sym(main)
            if s < 256:
                win.append(s)
                continue
            s -= 256
            n, slot = s & 7, s >> 3
            if n == 7:
                n += self._sym(length)
            n += 2
            if slot < 3:
                off = rep[slot]
                rep[slot] = rep[0]
            else:
                extra = LZX_EXTRA[slot]
                if aligned is not None and extra >= 3:
                    off = LZX_BASE[slot] - 2 + (self._bits(extra - 3) << 3) + self._sym(aligned)
                else:
                    off = LZX_BASE[slot] - 2 + self._bits(extra)
                rep[2], rep[1] = rep[1], rep[0]
            rep[0] = off
            if not 0 < off <= min(len(win), self.size) or len(win) + n > stop:
                raise ValueError("match out of range")
            if off >= n:
                win += win[len(win) - off:len(win) - off + n]
            else:
                win += (win[-off:] * (n // off + 1))[:n]

    def _untranslate(self, out: bytes, base: int) -> bytes:
        """The packer may turn the targets of x86 calls into absolute ones; turn them back."""
        buf, i, last = bytearray(out), out.find(b"\xe8"), len(out) - 10
        while 0 <= i < last:
            v, here = struct.unpack_from("<i", buf, i + 1)[0], base + i
            if -here <= v < self.e8size:
                struct.pack_into("<I", buf, i + 1, (v - here if v >= 0 else v + self.e8size) & 0xFFFFFFFF)
            i = buf.find(b"\xe8", i + 5)
        return bytes(buf)


def _cab_blocks(ctx: Ctx, data: bytes, coff: int, ndata: int, method: int, res: int, bits: int = 0):
    pos, window = coff, b""
    lzx = _Lzx(bits, ctx.tick) if method == 3 else None
    for _ in range(ndata):
        if pos + 8 + res > len(data):
            raise ArchiveProblem("corrupt", "cab: data block truncated")
        _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", data, pos)
        pos += 8 + res
        if pos + cb_data > len(data) or cb_uncomp > 32768:
            raise ArchiveProblem("corrupt", "cab: bad data block")
        if cb_uncomp == 0:
            raise ArchiveProblem("unsupported", "cab: block continues in another cabinet")
        raw = data[pos:pos + cb_data]
        pos += cb_data
        if method == 0:
            if cb_data != cb_uncomp:
                raise ArchiveProblem("corrupt", "cab: stored block size mismatch")
            out = bytes(raw)
        elif lzx is not None:
            ctx.tick()
            try:
                out = lzx.frame(bytes(raw), cb_uncomp)
            except (IndexError, ValueError) as e:
                raise ArchiveProblem("corrupt", f"cab: LZX data error: {e}") from None
        else:
            if raw[:2] != b"CK":
                raise ArchiveProblem("corrupt", "cab: MSZIP block signature missing")
            try:
                d = zlib.decompressobj(-15, zdict=window) if window else zlib.decompressobj(-15)
                out = d.decompress(raw[2:], 32769)
                if len(out) != cb_uncomp or not d.eof:
                    raise ArchiveProblem("corrupt", "cab: MSZIP block size mismatch")
                if getattr(ctx, "strict_cab", False) and (d.unused_data or d.unconsumed_tail):
                    raise ArchiveProblem("corrupt", "cab: MSZIP block has trailing data")
            except zlib.error as e:
                raise ArchiveProblem("corrupt", f"cab: MSZIP data error: {e}") from None
        window = (window + out)[-32768:]
        yield out


# --------------------------------------------------------------------------- tar

def _is_posix_tar(data: bytes) -> bool:
    """Recognise supported tar headers, both POSIX and GNU."""
    magics = (b"ustar\x0000", b"ustar  \x00")
    if data[257:265] in magics:
        return True
    # A truncated first header is still recognisable once the ustar marker is present.
    return (262 <= len(data) < 512 and data[257:262] == b"ustar"
            and any(m.startswith(data[257:265]) for m in magics))


def _tar_octal(field: bytes, what: str, allow_empty: bool = False) -> int:
    if field and field[0] & 0x80:
        raise ArchiveProblem("unsupported", f"tar: non-octal {what} field")
    value = field.strip(b"\x00 ")
    if not value:
        if allow_empty:
            return 0
        raise ArchiveProblem("corrupt", f"tar: missing {what} field")
    if any(c < 48 or c > 55 for c in value):
        raise ArchiveProblem("corrupt", f"tar: invalid {what} field")
    return int(value, 8)


def _tar_checksum_ok(header: bytes) -> bool:
    if len(header) != 512:
        return False
    try:
        expected = _tar_octal(header[148:156], "checksum")
    except ArchiveProblem:
        return False
    return expected == sum(header[:148]) + 8 * 32 + sum(header[156:])


def _tar_string(field: bytes) -> str:
    return field.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _tar_pax(ctx: Ctx, blob: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    pos = 0
    while pos < len(blob):
        ctx.tick()
        space = blob.find(b" ", pos, min(len(blob), pos + 12))
        if space < 0:
            raise ArchiveProblem("corrupt", "tar: invalid pax record length")
        length_raw = blob[pos:space]
        if not length_raw or any(c < 48 or c > 57 for c in length_raw):
            raise ArchiveProblem("corrupt", "tar: invalid pax record length")
        length = int(length_raw)
        end = pos + length
        if length <= space - pos + 1 or end > len(blob) or blob[end - 1:end] != b"\n":
            raise ArchiveProblem("corrupt", "tar: invalid pax record")
        key_raw, sep, value_raw = blob[space + 1:end - 1].partition(b"=")
        if not sep or not key_raw:
            raise ArchiveProblem("corrupt", "tar: invalid pax record")
        try:
            key = key_raw.decode("utf-8")
            value = value_raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ArchiveProblem("corrupt", "tar: invalid pax text encoding") from None
        if key in out or "\x00" in key or "\x00" in value:
            raise ArchiveProblem("corrupt", "tar: duplicate or invalid pax field")
        out[key] = value
        pos = end
    return out


_TAR_PAX_KEYS = {
    "path", "linkpath", "size", "uid", "gid", "uname", "gname",
    "mtime", "atime", "ctime", "comment", "charset", "hdrcharset",
}


def _tar_scan_extra(ctx: Ctx, blob: bytes, name: str):
    try:
        dets = ctx.scan_blob(blob)
        if dets is None or isinstance(dets, (str, bytes, dict)):
            raise ScanBlobError("scan_blob returned non-sequence detections")
        for d in dets:
            if not isinstance(d, dict):
                raise ScanBlobError("scan_blob returned non-object detection entry")
            ctx.detections.append({**d, "member": name})
    except ScanBlobError as e:
        ctx.problem("engine_error", str(e), name)


def _tar_nonzero(ctx: Ctx, data: bytes, start: int, end: int) -> bool:
    for at in range(start, end, CHUNK):
        ctx.tick()
        if data[at:min(end, at + CHUNK)].strip(b"\x00"):
            return True
    return False


def _tar_members(ctx: Ctx, data: bytes):
    lim = ctx.limits
    zero = bytes(512)
    pos = 0
    global_pax: dict[str, str] = {}
    local_pax: dict[str, str] = {}
    pending_local = False
    gnu_name: str | None = None
    extensions = 0

    def header_charge(n: int):
        ctx.tar_header_bytes += n
        if ctx.tar_header_bytes > lim.max_header_bytes:
            raise ArchiveProblem("limit_memory", "tar headers exceed the header size limit", True)

    while True:
        ctx.tick()
        if pos + 512 > len(data):
            raise ArchiveProblem("corrupt", "tar: truncated archive or missing end marker")
        header = data[pos:pos + 512]
        if header == zero:
            if data[pos + 512:pos + 1024] != zero:
                raise ArchiveProblem("corrupt", "tar: truncated or invalid end marker")
            if pending_local:
                raise ArchiveProblem("corrupt", "tar: extended header without a following member")
            end = pos + 1024
            if _tar_nonzero(ctx, data, end, len(data)):
                ctx.problem("corrupt", "tar: unexpected data after the end marker")
                for at in range(end, len(data), CHUNK):
                    ctx.tick()
                    chunk = data[at:min(len(data), at + CHUNK)]
                    if chunk.strip(b"\x00"):
                        _tar_scan_extra(ctx, chunk, UNLISTED)
            return

        header_charge(512)
        if not _tar_checksum_ok(header):
            raise ArchiveProblem("corrupt", f"tar: header checksum mismatch at offset {pos}")
        magic = header[257:265]
        if magic not in (b"ustar\x0000", b"ustar  \x00"):
            raise ArchiveProblem("unsupported", "tar: member is not a POSIX ustar, pax, or GNU tar header")
        is_gnu = magic == b"ustar  \x00"

        kind = header[156:157]
        start = pos + 512

        if is_gnu and header[386:498].strip(b"\x00"):
            ctx.problem("unsupported", "tar: GNU sparse metadata cannot be fully inspected")

        if is_gnu and kind == b"L":
            extensions += 1
            if extensions > max(2, lim.max_members * 2):
                raise ArchiveProblem("limit_members", "tar has too many extended headers", True)
            if pending_local:
                raise ArchiveProblem("corrupt", "tar: repeated or conflicting extended header")
            size = _tar_octal(header[124:136], "size")
            header_charge(size)
            if size > lim.max_member_size:
                raise ArchiveProblem("limit_member", "tar long-name record exceeds member size limit", True)
            if ctx.tar_active_memory + size > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", "tar long-name record exceeds memory limit", True)
            padded = (size + 511) // 512 * 512
            if start + padded > len(data):
                available = min(size, len(data) - start)
                if available:
                    ctx.charge(available)
                    _tar_scan_extra(ctx, data[start:start + available], UNLISTED)
                raise ArchiveProblem("corrupt", "tar: truncated GNU long-name record")
            blob = data[start:start + size]
            ctx.charge(size)
            if blob:
                _tar_scan_extra(ctx, blob, UNLISTED)
            if _tar_nonzero(ctx, data, start + size, start + padded):
                ctx.problem("corrupt", "tar: nonzero padding in GNU long-name record")
                _tar_scan_extra(ctx, data[start + size:start + padded], UNLISTED)
            raw_long, sep, rest = blob.partition(b"\x00")
            if not raw_long or rest.strip(b"\x00"):
                raise ArchiveProblem("corrupt", "tar: empty or invalid GNU long-name record")
            try:
                gnu_name = raw_long.decode("utf-8")
            except UnicodeDecodeError:
                raise ArchiveProblem("unsupported", "tar: GNU long name is not UTF-8") from None
            if len(gnu_name) > lim.max_name_len:
                raise ArchiveProblem("unsupported", "tar: GNU long name exceeds the name length limit")
            pending_local = True
            pos = start + padded
            continue

        if kind in (b"x", b"g"):
            if gnu_name is not None:
                raise ArchiveProblem("corrupt", "tar: GNU long-name record followed by another extended header")
            extensions += 1
            if extensions > max(2, lim.max_members * 2):
                raise ArchiveProblem("limit_members", "tar has too many extended headers", True)
            if kind == b"x" and pending_local:
                raise ArchiveProblem("corrupt", "tar: repeated local extended header")
            size = _tar_octal(header[124:136], "size")
            header_charge(size)
            if size > lim.max_member_size:
                raise ArchiveProblem("limit_member", "tar extended header exceeds member size limit", True)
            if ctx.tar_active_memory + size > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", "tar extended header exceeds memory limit", True)
            padded = (size + 511) // 512 * 512
            if start + padded > len(data):
                raise ArchiveProblem("corrupt", "tar: truncated extended header")
            blob = data[start:start + size]
            ctx.charge(size)
            if _tar_nonzero(ctx, data, start + size, start + padded):
                ctx.problem("corrupt", "tar: nonzero padding in extended header")
                _tar_scan_extra(ctx, data[start + size:start + padded], UNLISTED)
            records = _tar_pax(ctx, blob)
            if blob:
                _tar_scan_extra(ctx, blob, UNLISTED)
            for key, value in records.items():
                if key not in _TAR_PAX_KEYS:
                    ctx.problem("unsupported", "tar: unsupported extended header field")
                if key == "size" and value:
                    if len(value) > 20 or any(c < "0" or c > "9" for c in value):
                        raise ArchiveProblem("corrupt", "tar: invalid extended file size")
            if kind == b"g":
                for key, value in records.items():
                    if value:
                        global_pax[key] = value
                    else:
                        global_pax.pop(key, None)
            else:
                local_pax = records
                pending_local = True
            metadata_size = sum(len(k) + len(v) for d in (global_pax, local_pax) for k, v in d.items())
            if ctx.tar_active_memory + metadata_size > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", "tar metadata exceeds memory limit", True)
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

        raw_name = _tar_string(header[:100])
        # GNU headers store timestamps and sparse metadata where POSIX headers store a prefix.
        prefix = "" if is_gnu else _tar_string(header[345:500])
        if prefix:
            raw_name = prefix + "/" + raw_name
        if gnu_name is not None:
            raw_name = gnu_name
            gnu_name = None
            if "path" in effective and effective["path"] != raw_name:
                ctx.problem("corrupt", "tar: conflicting GNU and pax member names")
        if "path" in effective:
            raw_name = effective["path"]
        name = clean_name(raw_name, lim.max_name_len)
        if not raw_name:
            raise ArchiveProblem("corrupt", "tar: member has no name")

        if "size" in effective:
            size = int(effective["size"])
        else:
            size = _tar_octal(header[124:136], "size", allow_empty=kind not in (b"0", b"\x00", b"7"))

        regular = kind in (b"0", b"\x00", b"7")
        if not (kind == b"5" and size == 0):
            ctx.add_member()
        if size > lim.max_member_size:
            raise ArchiveProblem("limit_member", f"member {name} declares {size} bytes", True)

        padded = (size + 511) // 512 * 512
        if start + padded > len(data):
            if regular and start < len(data):
                available = min(size, len(data) - start)
                if available and ctx.tar_active_memory + available <= lim.max_dict_size:
                    ctx.charge(available)
                    _tar_scan_extra(ctx, data[start:start + available], name)
            raise ArchiveProblem("corrupt", f"tar: truncated member {name}")

        if _tar_nonzero(ctx, data, start + size, start + padded):
            ctx.problem("corrupt", f"tar: nonzero padding after member {name}", name)
            _tar_scan_extra(ctx, data[start + size:start + padded], UNLISTED)

        if not regular and kind != b"5":
            ctx.problem("unsupported", "tar: link, special, or unknown entry cannot be fully inspected", name)
        elif kind == b"5" and size:
            ctx.problem("corrupt", "tar: directory entry contains data", name)

        if size:
            metadata_size = sum(len(k.encode("utf-8")) + len(v.encode("utf-8"))
                                for k, v in global_pax.items())
            if ctx.tar_active_memory + size + metadata_size > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", f"tar member {name} exceeds memory limit", True)
            if ctx.expanded + size > lim.max_total_expanded:
                raise ArchiveProblem("limit_expanded",
                                     f"expanded size exceeds {lim.max_total_expanded} bytes", True)
            ctx.charge(size)
            ratio_check(ctx, size, size, f"member {name}")
            blob = data[start:start + size]
            ctx.tar_active_memory += size
            try:
                yield name, blob
            finally:
                ctx.tar_active_memory -= size
            del blob
        elif regular:
            yield name, b""
        pos = start + padded


# --------------------------------------------------------------------------- gzip

def _gzip_header_metadata(ctx: Ctx, data: bytes, pos: int) -> list[bytes]:
    """Validate and return optional gzip header fields without using them as paths."""
    if pos + 10 > len(data):
        raise ArchiveProblem("corrupt", "gzip: truncated header")
    if data[pos:pos + 2] != b"\x1f\x8b":
        raise ArchiveProblem("corrupt", "gzip: invalid header")
    if data[pos + 2] != 8:
        raise ArchiveProblem("unsupported", "gzip: unsupported compression method")
    flags = data[pos + 3]
    if flags & 0xE0:
        raise ArchiveProblem("corrupt", "gzip: reserved header flags are set")
    at = pos + 10
    fields: list[bytes] = []
    limit = ctx.limits.max_header_bytes

    def check(end: int):
        if end - pos > limit:
            raise ArchiveProblem("limit_memory", "gzip header exceeds the header size limit", True)

    if flags & 0x04:
        if at + 2 > len(data):
            raise ArchiveProblem("corrupt", "gzip: truncated extra field")
        size = struct.unpack_from("<H", data, at)[0]
        at += 2
        if at + size > len(data):
            raise ArchiveProblem("corrupt", "gzip: truncated extra field")
        check(at + size)
        fields.append(data[at:at + size])
        at += size
    for flag in (0x08, 0x10):
        if flags & flag:
            end = data.find(b"\x00", at, min(len(data), pos + limit))
            if end < 0:
                if len(data) >= pos + limit:
                    raise ArchiveProblem("limit_memory", "gzip header exceeds the header size limit", True)
                raise ArchiveProblem("corrupt", "gzip: truncated header text")
            fields.append(data[at:end])
            at = end + 1
    if flags & 0x02:
        if at + 2 > len(data):
            raise ArchiveProblem("corrupt", "gzip: truncated header checksum")
        expected = struct.unpack_from("<H", data, at)[0]
        if (zlib.crc32(data[pos:at]) & 0xFFFF) != expected:
            raise ArchiveProblem("corrupt", "gzip: header checksum mismatch")
        at += 2
    check(at)
    ctx.gzip_header_bytes += at - pos
    if ctx.gzip_header_bytes > limit:
        raise ArchiveProblem("limit_memory", "gzip headers exceed the header size limit", True)
    return fields


def _gzip_members(ctx: Ctx, data: bytes):
    """Decompress concatenated gzip members as one logical stream, entirely in memory."""
    lim = ctx.limits
    name = "(gzip data)"
    out = bytearray()
    pos = 0
    compressed = 0
    window = 32 * 1024

    if ctx.tar_active_memory + window > lim.max_dict_size:
        raise ArchiveProblem("limit_memory", "gzip decompression window exceeds memory limit", True)

    try:
        while pos < len(data):
            ctx.tick()
            if pos and data[pos:pos + 2] != b"\x1f\x8b":
                ctx.problem("corrupt", "gzip: unexpected trailing data")
                for at in range(pos, len(data), CHUNK):
                    ctx.tick()
                    _tar_scan_extra(ctx, data[at:min(len(data), at + CHUNK)], UNLISTED)
                break

            ctx.add_member()
            member_start = pos
            for field_data in _gzip_header_metadata(ctx, data, pos):
                if field_data:
                    _tar_scan_extra(ctx, field_data, UNLISTED)

            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            tail = b""
            while not dec.eof:
                ctx.tick()
                if tail:
                    inp = tail
                elif pos < len(data):
                    inp = data[pos:pos + CHUNK]
                    pos += len(inp)
                else:
                    inp = b""

                remaining = min(
                    lim.max_member_size - len(out),
                    lim.max_total_expanded - ctx.expanded,
                    lim.max_dict_size - ctx.tar_active_memory - window - len(out),
                )
                max_length = min(CHUNK, max(0, remaining) + 1)
                try:
                    chunk = dec.decompress(inp, max_length)
                except zlib.error as e:
                    raise ArchiveProblem("corrupt", f"gzip: {e}") from None
                tail = dec.unconsumed_tail

                if chunk:
                    if len(out) + len(chunk) > lim.max_member_size:
                        raise ArchiveProblem("limit_member",
                                             f"gzip data larger than {lim.max_member_size} bytes", True)
                    if ctx.tar_active_memory + window + len(out) + len(chunk) > lim.max_dict_size:
                        raise ArchiveProblem("limit_memory", "gzip data exceeds memory limit", True)
                    ctx.charge(len(chunk))
                    out.extend(chunk)
                    # The whole input is an upper bound on compressed bytes. Check the
                    # exact compressed size when each member finishes.
                    ratio_check(ctx, len(out), len(data), "gzip data")

                if not inp and not chunk and not tail and not dec.eof:
                    raise ArchiveProblem("corrupt", "gzip: truncated data")

            pos -= len(dec.unused_data)
            if pos <= member_start:
                raise ArchiveProblem("corrupt", "gzip: member made no progress")
            compressed += pos - member_start
            ratio_check(ctx, len(out), compressed, "gzip data")
            del dec
    except ArchiveProblem as e:
        if e.fatal:
            raise
        ctx.problem(e.code, e.reason)
        if not out:
            return

    blob = bytes(out)
    del out
    ctx.tar_active_memory += len(blob) + window
    try:
        yield name, blob
    finally:
        ctx.tar_active_memory -= len(blob) + window


# --------------------------------------------------------------------------- xz

XZ_MAGIC = b"\xfd7zXZ\x00"
XZ_DECODER_OVERHEAD = 128 * 1024


def _xz_varint(data: bytes, at: int, end: int) -> tuple[int, int]:
    value = 0
    for i in range(9):
        if at >= end:
            raise ValueError("truncated integer")
        b = data[at]
        at += 1
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            if i and b == 0:
                raise ValueError("non-minimal integer")
            return value, at
    raise ValueError("integer too long")


def _xz_block_memory(ctx: Ctx, data: bytes, at: int, end: int) -> tuple[int, int]:
    """Return the dictionary size and header size of the block at `at`."""
    if at >= end:
        raise ValueError("truncated block header")
    if data[at] == 0:
        return 0, 0
    size = (data[at] + 1) * 4
    if at + size > end:
        raise ValueError("truncated block header")
    header_end = at + size - 4
    if zlib.crc32(data[at:header_end]) != struct.unpack_from("<I", data, header_end)[0]:
        raise ValueError("block header checksum mismatch")
    flags = data[at + 1]
    if flags & 0x3C:
        raise ValueError("reserved block header flags are set")
    p = at + 2
    for flag in (0x40, 0x80):
        if flags & flag:
            _, p = _xz_varint(data, p, header_end)
    dictionary = 0
    for _ in range((flags & 3) + 1):
        fid, p = _xz_varint(data, p, header_end)
        plen, p = _xz_varint(data, p, header_end)
        if p + plen > header_end:
            raise ValueError("truncated filter properties")
        if fid == lzma.FILTER_LZMA2:
            if plen != 1 or data[p] > 40:
                raise ValueError("invalid LZMA2 dictionary")
            bits = data[p]
            dictionary = 0xFFFFFFFF if bits == 40 else (2 | (bits & 1)) << (bits // 2 + 11)
        p += plen
    return dictionary, size


def _xz_index(ctx: Ctx, data: bytes, start: int, end: int):
    """Read the index of a stream ending at `end`; return None if this isn't its footer."""
    footer = end - 12
    if footer < start + 12 or data[end - 2:end] != b"YZ":
        return None
    if zlib.crc32(data[footer + 4:end - 2]) != struct.unpack_from("<I", data, footer)[0]:
        return None
    if data[footer + 8:footer + 10] != data[start + 6:start + 8]:
        return None
    index_size = (struct.unpack_from("<I", data, footer + 4)[0] + 1) * 4
    index = footer - index_size
    if index < start + 12 or data[index] != 0:
        return None
    if index_size > ctx.limits.max_header_bytes:
        raise ArchiveProblem("limit_memory", "xz index exceeds the header size limit", True)
    if zlib.crc32(data[index:footer - 4]) != struct.unpack_from("<I", data, footer - 4)[0]:
        return None
    try:
        p = index + 1
        count, p = _xz_varint(data, p, footer - 4)
        if count > footer - 4 - p:
            return None
        block = start + 12
        dictionary = 0
        headers = 24 + index_size
        for i in range(count):
            if i % 256 == 0:
                ctx.tick()
            unpadded, p = _xz_varint(data, p, footer - 4)
            _, p = _xz_varint(data, p, footer - 4)
            padded = (unpadded + 3) & ~3
            if unpadded == 0 or block + padded > index:
                return None
            d, size = _xz_block_memory(ctx, data, block, block + padded)
            if not size:
                return None
            dictionary = max(dictionary, d)
            headers += size
            block += padded
        if block != index:
            return None
        return dictionary, headers, index_size
    except ValueError:
        return None


def _xz_metadata(ctx: Ctx, data: bytes, start: int) -> tuple[int, int]:
    """Estimate decoder memory and metadata size, inspecting every indexed block."""
    if len(data) - start < 12:
        raise ArchiveProblem("corrupt", "xz: truncated header")
    if data[start:start + 6] != XZ_MAGIC:
        raise ArchiveProblem("corrupt", "xz: invalid header")
    if zlib.crc32(data[start + 6:start + 8]) != struct.unpack_from("<I", data, start + 8)[0]:
        raise ArchiveProblem("corrupt", "xz: stream header checksum mismatch")

    search = start + 30
    attempts = 0
    while True:
        ctx.tick()
        found = data.find(b"YZ", search)
        if found < 0:
            break
        search = found + 1
        end = found + 2
        if (end - start) % 4:
            continue
        footer = end - 12
        if zlib.crc32(data[footer + 4:end - 2]) != struct.unpack_from("<I", data, footer)[0]:
            continue
        attempts += 1
        if attempts > 10000:
            raise ArchiveProblem("limit_memory", "xz: too many candidate stream footers", True)
        info = _xz_index(ctx, data, start, end)
        if info is not None:
            dictionary, headers, index_size = info
            return dictionary + XZ_DECODER_OVERHEAD + index_size * 8, headers

    # A damaged or truncated stream may still contain data worth scanning.
    try:
        dictionary, size = _xz_block_memory(ctx, data, start + 12, len(data))
    except ValueError as e:
        raise ArchiveProblem("corrupt", f"xz: {e}") from None
    return dictionary + XZ_DECODER_OVERHEAD, 12 + size


def _xz_members(ctx: Ctx, data: bytes):
    """Decompress concatenated xz streams as one logical stream, entirely in memory."""
    lim = ctx.limits
    out = bytearray()
    pos = 0
    compressed = 0

    try:
        while pos < len(data):
            ctx.tick()
            if pos and data[pos] == 0:
                end = pos
                while end < len(data) and data[end] == 0:
                    end += 1
                    if (end - pos) % CHUNK == 0:
                        ctx.tick()
                if (end - pos) % 4:
                    ctx.problem("corrupt", "xz: invalid stream padding")
                    for at in range(end, len(data), CHUNK):
                        ctx.tick()
                        _tar_scan_extra(ctx, data[at:min(len(data), at + CHUNK)], UNLISTED)
                    break
                pos = end
                continue

            if pos and data[pos:pos + 6] != XZ_MAGIC:
                ctx.problem("corrupt", "xz: unexpected trailing data")
                for at in range(pos, len(data), CHUNK):
                    ctx.tick()
                    _tar_scan_extra(ctx, data[at:min(len(data), at + CHUNK)], UNLISTED)
                break

            ctx.add_member()
            stream_start = pos
            decoder_memory, headers = _xz_metadata(ctx, data, pos)
            ctx.xz_header_bytes += headers
            if ctx.xz_header_bytes > lim.max_header_bytes:
                raise ArchiveProblem("limit_memory", "xz headers exceed the header size limit", True)
            if ctx.tar_active_memory + len(out) + decoder_memory > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", "xz decoder exceeds memory limit", True)

            dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=decoder_memory)
            while not dec.eof:
                ctx.tick()
                inp = b""
                if dec.needs_input:
                    if pos >= len(data):
                        raise ArchiveProblem("corrupt", "xz: truncated data")
                    inp = data[pos:pos + CHUNK]
                    pos += len(inp)

                remaining = min(
                    lim.max_member_size - len(out),
                    lim.max_total_expanded - ctx.expanded,
                    lim.max_dict_size - ctx.tar_active_memory - decoder_memory - len(out),
                )
                try:
                    chunk = dec.decompress(inp, max_length=min(CHUNK, max(0, remaining) + 1))
                except lzma.LZMAError as e:
                    message = str(e)
                    if "memory" in message.lower():
                        raise ArchiveProblem("limit_memory", f"xz: {message}", True) from None
                    if "unsupported" in message.lower():
                        raise ArchiveProblem("unsupported", f"xz: {message}") from None
                    raise ArchiveProblem("corrupt", f"xz: {message}") from None
                except MemoryError:
                    raise ArchiveProblem("limit_memory", "xz decoder ran out of memory", True) from None

                if chunk:
                    if len(out) + len(chunk) > lim.max_member_size:
                        raise ArchiveProblem("limit_member",
                                             f"xz data larger than {lim.max_member_size} bytes", True)
                    if ctx.tar_active_memory + decoder_memory + len(out) + len(chunk) > lim.max_dict_size:
                        raise ArchiveProblem("limit_memory", "xz data exceeds memory limit", True)
                    ctx.charge(len(chunk))
                    out.extend(chunk)
                    ratio_check(ctx, len(out), len(data), "xz data")

            pos -= len(dec.unused_data)
            if pos <= stream_start:
                raise ArchiveProblem("corrupt", "xz: stream made no progress")
            compressed += pos - stream_start
            ratio_check(ctx, len(out), compressed, "xz data")
            del dec
    except ArchiveProblem as e:
        if e.fatal:
            raise
        ctx.problem(e.code, e.reason)
        if not out:
            return

    blob = bytes(out)
    del out
    ctx.tar_active_memory += len(blob)
    try:
        yield "(xz data)", blob
    finally:
        ctx.tar_active_memory -= len(blob)


# --------------------------------------------------------------------------- bzip2

def _bzip2_members(ctx: Ctx, data: bytes):
    """Decompress concatenated bzip2 streams as one logical stream, entirely in memory."""
    lim = ctx.limits
    out = bytearray()
    pos = 0
    compressed = 0

    try:
        while pos < len(data):
            ctx.tick()
            if pos and data[pos:pos + 3] != b"BZh":
                ctx.problem("corrupt", "bzip2: unexpected trailing data")
                for at in range(pos, len(data), CHUNK):
                    ctx.tick()
                    _tar_scan_extra(ctx, data[at:min(len(data), at + CHUNK)], UNLISTED)
                break

            ctx.add_member()
            stream_start = pos
            if len(data) - pos < 4:
                raise ArchiveProblem("corrupt", "bzip2: truncated header")
            if data[pos:pos + 3] != b"BZh":
                raise ArchiveProblem("corrupt", "bzip2: invalid header")
            if data[pos + 3] < ord("1") or data[pos + 3] > ord("9"):
                raise ArchiveProblem("corrupt", "bzip2: invalid block size")
            level = data[pos + 3] - ord("0")
            ctx.bzip2_header_bytes += 4
            if ctx.bzip2_header_bytes > lim.max_header_bytes:
                raise ArchiveProblem("limit_memory", "bzip2 headers exceed the header size limit", True)

            # libbz2 decompression uses about 100 KB plus 400 KB per block-size level.
            decoder_memory = level * 400 * 1024 + 256 * 1024
            if ctx.tar_active_memory + len(out) + decoder_memory > lim.max_dict_size:
                raise ArchiveProblem("limit_memory", "bzip2 decoder exceeds memory limit", True)

            dec = bz2.BZ2Decompressor()
            while not dec.eof:
                ctx.tick()
                inp = b""
                if dec.needs_input:
                    if pos >= len(data):
                        raise ArchiveProblem("corrupt", "bzip2: truncated data")
                    inp = data[pos:pos + CHUNK]
                    pos += len(inp)

                remaining = min(
                    lim.max_member_size - len(out),
                    lim.max_total_expanded - ctx.expanded,
                    lim.max_dict_size - ctx.tar_active_memory - decoder_memory - len(out),
                )
                try:
                    chunk = dec.decompress(inp, max_length=min(CHUNK, max(0, remaining) + 1))
                except (OSError, EOFError, ValueError) as e:
                    raise ArchiveProblem("corrupt", f"bzip2: corrupt data: {e}") from None
                except MemoryError:
                    raise ArchiveProblem("limit_memory", "bzip2 decoder ran out of memory", True) from None

                if chunk:
                    if len(out) + len(chunk) > lim.max_member_size:
                        raise ArchiveProblem("limit_member",
                                             f"bzip2 data larger than {lim.max_member_size} bytes", True)
                    if ctx.tar_active_memory + decoder_memory + len(out) + len(chunk) > lim.max_dict_size:
                        raise ArchiveProblem("limit_memory", "bzip2 data exceeds memory limit", True)
                    ctx.charge(len(chunk))
                    out.extend(chunk)
                    ratio_check(ctx, len(out), len(data), "bzip2 data")

            pos -= len(dec.unused_data)
            if pos <= stream_start:
                raise ArchiveProblem("corrupt", "bzip2: stream made no progress")
            compressed += pos - stream_start
            ratio_check(ctx, len(out), compressed, "bzip2 data")
            del dec
    except ArchiveProblem as e:
        if e.fatal:
            raise
        ctx.problem(e.code, e.reason)
        if not out:
            return
    except MemoryError:
        raise ArchiveProblem("limit_memory", "bzip2 decoder ran out of memory", True) from None

    blob = bytes(out)
    del out
    ctx.tar_active_memory += len(blob)
    try:
        yield "(bzip2 data)", blob
    finally:
        ctx.tar_active_memory -= len(blob)
