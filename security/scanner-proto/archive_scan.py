"""Bounded archive scanning for the WCOS scanner prototype (zip, 7z, cab).

Everything is decompressed in memory only. Nothing from an archive is ever written to disk and no
member name is ever used as a filesystem path, so path traversal and symlink tricks have nothing
to act on. The readers are written from the public format descriptions (PKWARE APPNOTE, the 7z
format notes, the Microsoft Cabinet file format documentation) and use only the Python standard
library (zipfile, zlib, lzma, bz2). No third-party archive code is used.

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
import struct
import time
import zipfile
import zlib
from dataclasses import dataclass, field

ZIP_LOCAL = b"PK\x03\x04"
ZIP_MAGICS = (ZIP_LOCAL, b"PK\x05\x06")
ZIP_SPLIT_MARKERS = (b"PK\x07\x08", b"PK00")   # may precede the first entry (APPNOTE 8.5.3, 8.5.4)
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
CAB_MAGIC = b"MSCF"
CHUNK = 64 * 1024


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
        p = {"code": code, "reason": reason}
        if member:
            p["member"] = member
        self.problems.append(p)


def detect_format(data: bytes) -> str | None:
    if data[:4] in ZIP_MAGICS or (data[:4] in ZIP_SPLIT_MARKERS and data[4:8] == ZIP_LOCAL):
        return "zip"
    if data[:6] == SEVENZ_MAGIC:
        return "7z"
    if data[:4] == CAB_MAGIC:
        return "cab"
    return None


def check_unread(data: bytes, start: int, end: int, fmt: str):
    """Fail closed when bytes that fmt's reader never looks at hold the start of another archive.
    Another tool could open that one instead (a zip is found from its end, for example)."""
    for magic in (ZIP_LOCAL, SEVENZ_MAGIC, CAB_MAGIC):
        if data.find(magic, start, end) >= 0:
            raise ArchiveProblem("corrupt", f"{fmt}: another archive is hidden outside the listed members")


def clean_name(raw: str, limit: int) -> str:
    """Printable, bounded form of an attacker-controlled name (report only, never a path)."""
    s = "".join(ch if ch.isprintable() else "?" for ch in raw)
    return s if len(s) <= limit else s[:limit] + "..."


def ratio_check(ctx: Ctx, expanded: int, compressed: int, what: str):
    lim = ctx.limits
    if expanded > lim.ratio_floor and expanded > lim.max_ratio * max(compressed, 1):
        raise ArchiveProblem("limit_ratio",
                             f"{what} expands {expanded} bytes from {compressed} (ratio over {lim.max_ratio}:1)",
                             True)


# --------------------------------------------------------------------------- driver

def scan_archive(data: bytes, scan_blob, limits: Limits | None = None) -> dict:
    """Scan an archive (format detected from magic bytes). scan_blob(bytes) -> [{"engine","name"}].

    Returns {"format", "members", "expanded_bytes", "max_depth", "detections", "problems"}.
    """
    limits = limits or Limits()
    ctx = Ctx(limits, scan_blob, time.monotonic() + limits.max_seconds)
    fmt = detect_format(data)
    try:
        if fmt is None:
            raise ArchiveProblem("unsupported", "not a recognised archive")
        _walk(ctx, data, "", 0)
    except ArchiveProblem as e:
        ctx.problem(e.code, e.reason)
    return {"format": fmt, "members": ctx.members, "expanded_bytes": ctx.expanded,
            "max_depth": ctx.deepest, "detections": ctx.detections, "problems": ctx.problems}


def _walk(ctx: Ctx, data: bytes, prefix: str, depth: int):
    fmt = detect_format(data)
    ctx.formats.add(fmt)
    ctx.deepest = max(ctx.deepest, depth)
    reader = {"zip": _zip_members, "7z": _7z_members, "cab": _cab_members}[fmt]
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


def _member(ctx: Ctx, path: str, blob: bytes, depth: int):
    try:
        for d in ctx.scan_blob(blob):
            ctx.detections.append({**d, "member": path})
    except ScanBlobError as e:
        ctx.problem("engine_error", str(e), path)
    if detect_format(blob) is not None:
        if depth + 1 > ctx.limits.max_depth:
            raise ArchiveProblem("limit_depth",
                                 f"archive nested deeper than {ctx.limits.max_depth} levels at {path}", True)
        _walk(ctx, blob, path + "!", depth + 1)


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
                r.digests(n)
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


def _decode_folder(ctx: Ctx, packed: bytes, f: _Folder, limit: int, code: str = "limit_expanded"):
    """Yield the folder's output in chunks, at most f's declared size and never more than limit."""
    chain = _decode_chain(f)
    if chain[0][0] == AES_ID or any(c[0] == AES_ID for c in chain):
        raise ArchiveProblem("encrypted", "7z: encrypted data (AES)")
    total = _folder_size(f)
    if total > limit:
        raise ArchiveProblem(code, f"7z folder declares {total} bytes", True)
    produced = 0
    if len(chain) == 1 and chain[0][0] == b"\x00":
        gen = (packed[i:i + CHUNK] for i in range(0, len(packed), CHUNK))
    elif len(chain) == 1 and chain[0][0] == b"\x04\x01\x08":
        gen = _stream_zlib(zlib.decompressobj(-15), packed, total)
    elif len(chain) == 1 and chain[0][0] == b"\x04\x02\x02":
        gen = _stream(bz2.BZ2Decompressor(), packed, total)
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
        gen = _stream(dec, packed, total)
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


def _7z_members(ctx: Ctx, data: bytes):
    lim = ctx.limits
    if len(data) < 32:
        raise ArchiveProblem("corrupt", "7z: file too short")
    start_crc, nh_off, nh_size, nh_crc = struct.unpack_from("<IQQI", data, 8)
    if zlib.crc32(data[12:32]) != start_crc:
        raise ArchiveProblem("corrupt", "7z: start header checksum mismatch")
    if nh_size == 0:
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
        pack_pos, pack_sizes, folders, _n, _s, _c = _streams_info(r, ctx)
        if len(folders) != 1:
            raise ArchiveProblem("corrupt", "7z: encoded header must have one folder")
        f = folders[0]
        off, size = 32 + pack_pos, (pack_sizes[f.pack_start] if f.pack_start < len(pack_sizes) else -1)
        if size < 0 or off + size > len(data):
            raise ArchiveProblem("corrupt", "7z: encoded header out of range")
        out = b"".join(_decode_folder(ctx, data[off:off + size], f, lim.max_header_bytes, "limit_member"))
        if f.crc is not None and zlib.crc32(out) != f.crc:
            raise ArchiveProblem("corrupt", "7z: encoded header checksum mismatch")
        hdr = out
    else:
        raise ArchiveProblem("corrupt", "7z: header nesting too deep")
    folders, sub_n, sub_sizes, sub_crcs, pack_pos, pack_sizes = [], [], [], [], 0, []
    nfiles, empty, empty_file, names = 0, [], [], []
    while True:
        t = r.byte()
        if t == 0x00:
            break
        if t == 0x02:   # archive properties
            while r.byte() != 0:
                r.take(r.num())
        elif t == 0x03:  # additional streams: not used by writers we care about
            raise ArchiveProblem("unsupported", "7z: additional streams")
        elif t == 0x04:
            pack_pos, pack_sizes, folders, sub_n, sub_sizes, sub_crcs = _streams_info(r, ctx)
        elif t == 0x05:
            nfiles = _count(r, ctx, "files")
            while True:
                pt = r.byte()
                if pt == 0x00:
                    break
                body = _R(bytes(r.take(r.num())))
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
            yield clean_name(names[i], lim.max_name_len), b""
    # pack stream offsets
    offs, pos = [], 32 + pack_pos
    for s in pack_sizes:
        offs.append((pos, s))
        pos += s
    fi = 0
    for f, n_streams, sizes, fidx in zip(folders, sub_n, sub_sizes, range(len(folders))):
        if n_streams == 0:
            continue
        if f.pack_start >= len(offs):
            raise ArchiveProblem("corrupt", "7z: pack stream missing")
        poff, psize = offs[f.pack_start]
        if poff + psize > len(data):
            raise ArchiveProblem("corrupt", "7z: pack stream out of range")
        packed = data[poff:poff + psize]
        folder_total = _folder_size(f)
        if folder_total > lim.max_total_expanded:
            raise ArchiveProblem("limit_expanded", f"7z folder declares {folder_total} bytes", True)
        crc_base = sum(sub_n[:fidx])
        buf, produced, si = bytearray(), 0, 0
        for chunk in _decode_folder(ctx, packed, f, lim.max_total_expanded):
            ctx.charge(len(chunk))
            produced += len(chunk)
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
                yield clean_name(names[fno], lim.max_name_len), blob
            if len(buf) > lim.max_member_size:
                raise ArchiveProblem("limit_member", "7z member over size limit", True)
        if si != n_streams:
            raise ArchiveProblem("corrupt", "7z: folder ended before all members")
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
    for ifold, flist in sorted(by_folder.items()):
        coff, ndata, ctype = folders[ifold]
        method = ctype & 0xF
        if method not in (0, 1):
            raise ArchiveProblem("unsupported",
                                 f"cab: compression type {ctype:#x} not supported (only stored and MSZIP)")
        flist.sort()
        blocks = _cab_blocks(ctx, data, coff, ndata, method, cb_data_res)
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
            blob = bytes(buf[skip:skip + size])
            del buf[:skip + size]
            base = off + size
            yield name, blob
    # cbCabinet can claim any length, so the end is taken from the data blocks themselves
    end = pos
    for coff, ndata, _ctype in folders:
        ctx.tick()
        at = coff
        for _ in range(ndata):
            if at + 8 + cb_data_res > len(data):
                raise ArchiveProblem("corrupt", "cab: data block truncated")
            at += 8 + cb_data_res + struct.unpack_from("<H", data, at + 4)[0]
        end = max(end, at)
    check_unread(data, end, len(data), "cab")


def _cab_blocks(ctx: Ctx, data: bytes, coff: int, ndata: int, method: int, res: int):
    pos, window = coff, b""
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
        else:
            if raw[:2] != b"CK":
                raise ArchiveProblem("corrupt", "cab: MSZIP block signature missing")
            try:
                d = zlib.decompressobj(-15, zdict=window) if window else zlib.decompressobj(-15)
                out = d.decompress(raw[2:], 32769)
                if len(out) != cb_uncomp or not d.eof:
                    raise ArchiveProblem("corrupt", "cab: MSZIP block size mismatch")
            except zlib.error as e:
                raise ArchiveProblem("corrupt", f"cab: MSZIP data error: {e}") from None
        window = (window + out)[-32768:]
        yield out
