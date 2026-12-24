# SPDX-License-Identifier: MPL-2.0
"""Archive writers for tests. Archives are generated at test time, in memory. Only the four small
REAL_TOOLS samples at the end are committed; they hold a harmless marker.

zip uses the standard library. 7z and cab have no writer in the standard library, so minimal
writers are implemented here from the public format descriptions (stored/LZMA/LZMA2/BCJ for 7z,
BCJ2 for 7z, stored/MSZIP/LZX for cab). They exist only to produce test inputs for archive_scan.py.
"""
import base64
import io
import lzma
import struct
import zipfile
import zlib


def eicar() -> bytes:
    """EICAR test string from split pieces (the contiguous string is never in a source file)."""
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


def marker() -> bytes:
    """The project's own harmless marker, joined at run time so this file does not match its rule."""
    return b"xx " + b"WCOS-" + b"SYNTHETIC-MALWARE-" + b"MARKER-001" + b" yy\n"


def make_zip(files, method=zipfile.ZIP_DEFLATED) -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", method) as z:
        for name, data in files:
            z.writestr(name, data)
    return bio.getvalue()


# ----------------------------------------------------------------------------- 7z

def _num(n: int) -> bytes:
    for extra in range(8):
        if n < (1 << (7 * (extra + 1))):
            first = (0xFF << (8 - extra)) & 0xFF
            return bytes([first | (n >> (8 * extra))]) + (n & ((1 << (8 * extra)) - 1)).to_bytes(extra, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _bits(flags) -> bytes:
    out = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}
LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}
LZMA1_PROPS = bytes([(2 * 5 + 0) * 9 + 3]) + (1 << 20).to_bytes(4, "little")
LZMA2_PROPS = bytes([16])  # 2 << (16//2 + 11) ... = 1 MiB


def _pack(method: str, data: bytes):
    """-> (packed bytes, list of (coder id, props), coder unpack sizes in coder order)"""
    if method == "copy":
        return data, [(b"\x00", b"")], [len(data)]
    if method == "lzma":
        return lzma.compress(data, lzma.FORMAT_RAW, filters=[LZMA1]), [(b"\x03\x01\x01", LZMA1_PROPS)], [len(data)]
    if method == "lzma2":
        return lzma.compress(data, lzma.FORMAT_RAW, filters=[LZMA2]), [(b"\x21", LZMA2_PROPS)], [len(data)]
    if method == "bcj+lzma":  # two coders, as 7-Zip writes for executables: [BCJ, LZMA] + bind pair
        packed = lzma.compress(data, lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_X86}, LZMA1])
        return packed, [(b"\x03\x03\x01\x03", b""), (b"\x03\x01\x01", LZMA1_PROPS)], [len(data), len(data)]
    if method == "ppmd":   # id only; the data is junk, the reader must refuse it as unsupported
        return b"\x00" * 8, [(b"\x03\x04\x01", b"\x06\x00\x00\x00\x01")], [len(data)]
    if method == "aes":
        return b"\x00" * 16, [(b"\x06\xf1\x07\x01", b"\x00"), (b"\x03\x01\x01", LZMA1_PROPS)], [len(data), len(data)]
    raise ValueError(method)


def _folder(coders) -> bytes:
    b = bytearray(_num(len(coders)))
    for cid, props in coders:
        b.append(len(cid) | (0x20 if props else 0))
        b += cid
        if props:
            b += _num(len(props)) + props
    if len(coders) == 2:
        b += _num(0) + _num(1)   # coder 0 input <- coder 1 output
    return bytes(b)


def make_7z(files, method="lzma", solid=True, encode_header=False, lie_unpack_size=None,
            corrupt_data=False) -> bytes:
    """files: [(name, bytes)]. Empty bytes become 'empty file' entries."""
    streams = [(n, d) for n, d in files if d]
    groups = [streams] if solid and streams else [[s] for s in streams]
    packed_all, folders, unpack_sizes, nums, sizes, crcs = bytearray(), [], [], [], [], []
    pack_sizes = []
    for g in groups:
        blob = b"".join(d for _n, d in g)
        packed, coders, usizes = _pack(method, blob)
        if corrupt_data:
            packed = bytearray(packed)
            packed[len(packed) // 2] ^= 0x55
            packed = bytes(packed)
        packed_all += packed
        pack_sizes.append(len(packed))
        folders.append(_folder(coders))
        us = list(usizes)
        if lie_unpack_size:
            us = [lie_unpack_size] * len(us)
        unpack_sizes.append(us)
        nums.append(len(g))
        sizes.append([len(d) for _n, d in g])
        crcs += [zlib.crc32(d) for _n, d in g]
    hdr = bytearray(b"\x01")
    if folders:
        hdr += b"\x04\x06" + _num(0) + _num(len(folders)) + b"\x09" + b"".join(_num(s) for s in pack_sizes) + b"\x00"
        hdr += b"\x07\x0b" + _num(len(folders)) + b"\x00" + b"".join(folders)
        hdr += b"\x0c" + b"".join(_num(s) for us in unpack_sizes for s in us) + b"\x00"
        hdr += b"\x08\x0d" + b"".join(_num(n) for n in nums)
        hdr += b"\x09" + b"".join(_num(s) for sz in sizes for s in sz[:-1])
        hdr += b"\x0a\x01" + b"".join(struct.pack("<I", c) for c in crcs) + b"\x00\x00"
    hdr += b"\x05" + _num(len(files))
    empty = [not d for _n, d in files]
    ordered = [f for f in files if f[1]] + [f for f in files if not f[1]]  # streams first, then empties
    empty = [not d for _n, d in ordered]
    if any(empty):
        eb = _bits(empty)
        hdr += b"\x0e" + _num(len(eb)) + eb
        ef = _bits([True] * sum(empty))
        hdr += b"\x0f" + _num(len(ef)) + ef
    names = b"".join(n.encode("utf-16-le") + b"\x00\x00" for n, _d in ordered)
    hdr += b"\x11" + _num(len(names) + 1) + b"\x00" + names + b"\x00"
    hdr += b"\x00"
    hdr = bytes(hdr)
    body = bytes(packed_all)
    if encode_header:
        hp, hc, hs = _pack("lzma", hdr)
        pos = len(body)
        body += hp
        hdr = (b"\x17\x06" + _num(pos) + _num(1) + b"\x09" + _num(len(hp)) + b"\x00"
               + b"\x07\x0b" + _num(1) + b"\x00" + _folder(hc) + b"\x0c" + _num(len(hdr))
               + b"\x0a\x01" + struct.pack("<I", zlib.crc32(hdr)) + b"\x00\x00")
    start = struct.pack("<QQI", len(body), len(hdr), zlib.crc32(hdr))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + hdr


# ----------------------------------------------------------------------------- cab

def make_cab(files, method="mszip", ctype=None, flags=0, bad_block=False) -> bytes:
    """One folder. method 'mszip' or 'none'. ctype overrides the folder compression type field."""
    blob = b"".join(d for _n, d in files)
    blocks, window = [], b""
    for i in range(0, max(len(blob), 1), 32768):
        chunk = blob[i:i + 32768]
        if method == "mszip":
            co = zlib.compressobj(6, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY, window) if window \
                else zlib.compressobj(6, zlib.DEFLATED, -15)
            comp = b"CK" + co.compress(chunk) + co.flush()
        else:
            comp = chunk
        window = (window + chunk)[-32768:]
        blocks.append((comp, len(chunk) + (7 if bad_block else 0)))
    ftab = bytearray()
    off = 0
    for n, d in files:
        ftab += struct.pack("<IIHHHH", len(d), off, 0, 0, 0, 0x20) + n.encode() + b"\x00"
        off += len(d)
    coff_files = 36 + 8
    coff_data = coff_files + len(ftab)
    data = bytearray()
    for comp, ulen in blocks:
        data += struct.pack("<IHH", 0, len(comp), ulen) + comp
    tc = ctype if ctype is not None else (1 if method == "mszip" else 0)
    total = coff_data + len(data)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, coff_files, 0, 3, 1, 1, len(files), flags, 1234, 0)
    return head + struct.pack("<IHH", coff_data, len(blocks), tc) + bytes(ftab) + bytes(data)


def make_cab_folders(folders, listed) -> bytes:
    """folders: [(cab compression type, [(data block, unpacked size)])]; listed: [(name, folder, offset, size)]."""
    ftab = b"".join(struct.pack("<IIHHHH", size, off, i, 0, 0, 0x20) + n.encode() + b"\x00"
                    for n, i, off, size in listed)
    at = 36 + 8 * len(folders) + len(ftab)
    table, body = b"", b""
    for ctype, blocks in folders:
        table += struct.pack("<IHH", at + len(body), len(blocks), ctype)
        body += b"".join(struct.pack("<IHH", 0, len(c), n) + c for c, n in blocks)
    return (b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, at + len(body), 0, 36 + len(table), 0, 3, 1, len(folders),
                                  len(listed), 0, 1234, 0) + table + ftab + body)


def mszip(data: bytes) -> list:
    """One MSZIP data block, for up to 32 KiB."""
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    return [(b"CK" + co.compress(data) + co.flush(), len(data))]


def _codes(lens) -> list:
    out, code, top = [None] * len(lens), 0, max(lens)
    for n in range(1, top + 1):
        for sym, ln in enumerate(lens):
            if ln == n:
                out[sym] = (code >> (top - n), n)
                code += 1 << (top - n)
    return out


_MAIN, _LEN, _PRE = [8] * 16 + [9] * 480, [7] * 7 + [8] * 242, [4] * 12 + [5] * 8     # complete code sets


class _LzxBits:
    def __init__(self):
        self.out, self.acc, self.n = bytearray(), 0, 0

    def put(self, v, n):
        self.acc, self.n = self.acc << n | v, self.n + n
        while self.n >= 16:
            self.n -= 16
            self.out += struct.pack("<H", self.acc >> self.n)
            self.acc &= (1 << self.n) - 1

    def align(self):
        if self.n:
            self.put(0, 16 - self.n)


def lzx(data: bytes, kinds=("verbatim",), e8size=0) -> list:
    """LZX data blocks (32 KiB window) with one LZX block per entry of kinds in each frame."""
    frames, rep, old = [], [1, 1, 1], {"main": [0] * 496, "len": [0] * 249}
    src = bytearray(data)
    if e8size:                       # x86 call targets become absolute
        for base in range(0, len(src), 32768):
            i, last = base, min(base + 32768, len(src)) - 10
            while i < last:
                if src[i] != 0xE8:
                    i += 1
                    continue
                v = struct.unpack_from("<i", src, i + 1)[0]
                if -i <= v < e8size - i:
                    struct.pack_into("<i", src, i + 1, v + i)
                elif e8size - i <= v < e8size:
                    struct.pack_into("<i", src, i + 1, v - e8size)
                i += 5
    src, seen = bytes(src), {}
    base_of, extra_of = [], []
    for s in range(30):
        extra_of.append(0 if s < 4 else (s >> 1) - 1)
        base_of.append(sum(1 << e for e in extra_of[:s]))
    for fpos in range(0, len(src), 32768):
        w, fend = _LzxBits(), min(fpos + 32768, len(src))
        if fpos == 0:
            w.put(bool(e8size), 1)
            if e8size:
                w.put(e8size >> 16, 16)
                w.put(e8size & 0xFFFF, 16)
        step = (fend - fpos) // len(kinds) | 1       # odd, so stored blocks need their pad byte
        p = fpos
        for k, kind in enumerate(kinds):
            stop = fend if k == len(kinds) - 1 else min(p + step, fend)
            size = stop - p
            w.put({"verbatim": 1, "aligned": 2, "stored": 3}[kind], 3)
            w.put(size >> 8, 16)
            w.put(size & 0xFF, 8)
            if kind == "stored":
                w.put(0, 16 - w.n)                   # a whole word when already aligned
                w.out += struct.pack("<III", *rep) + src[p:stop] + bytes(size & 1)
                p = stop
                continue
            if kind == "aligned":
                for _ in range(8):
                    w.put(3, 3)
            for name, new, parts in (("main", _MAIN, ((0, 256), (256, 496))), ("len", _LEN, ((0, 249),))):
                for a, b in parts:
                    for n in _PRE:
                        w.put(n, 4)
                    for i in range(a, b):
                        w.put(*_codes(_PRE)[(old[name][i] - new[i]) % 17])
                old[name] = new
            main, length = _codes(_MAIN), _codes(_LEN)
            while p < stop:
                key, n = src[p:p + 3], 0
                q = seen.get(key, -1)
                if len(key) == 3 and 0 <= q and p - q <= 32765:
                    while n < 257 and p + n < stop and src[q + n] == src[p + n]:
                        n += 1
                seen[key] = p
                if n < 3:
                    w.put(*main[src[p]])
                    p += 1
                    continue
                off = p - q
                if off in rep:
                    slot = rep.index(off)
                    rep[slot], rep[0] = rep[0], off
                else:
                    slot = max(s for s in range(3, 30) if base_of[s] <= off + 2)
                    rep = [off, rep[0], rep[1]]
                w.put(*main[256 + slot * 8 + min(n - 2, 7)])
                if n - 2 >= 7:
                    w.put(*length[n - 9])
                if slot >= 3:
                    v, e = off + 2 - base_of[slot], extra_of[slot]
                    if kind == "aligned" and e >= 3:
                        w.put(v >> 3, e - 3)
                        w.put(v & 7, 3)              # eight codes of three bits: code == value
                    else:
                        w.put(v, e)
                p += n
        w.align()
        frames.append((bytes(w.out), fend - fpos))
    return frames


LZX15 = 0x0F03


def _bcj2_split(data: bytes):
    """Plain x86 bytes -> BCJ2's four streams. Every second candidate branch is moved, so both bits occur."""
    main, call, jump, probs = bytearray(), bytearray(), bytearray(), [1024] * 258
    low, rng, cache, pending, rc = 0, 0xFFFFFFFF, 0, 1, bytearray()

    def shift():
        nonlocal low, cache, pending
        if low < 0xFF000000 or low >= 1 << 32:
            for k in range(pending):
                rc.append(((cache if k == 0 else 0xFF) + (low >> 32)) & 0xFF)
            pending, cache = 0, low >> 24 & 0xFF
        pending += 1
        low = (low & 0x00FFFFFF) << 8

    i, prev, turn = 0, 0, 0
    while i < len(data):
        b = data[i]
        main.append(b)
        i += 1
        if not (b & 0xFE == 0xE8 or (prev == 0x0F and b & 0xF0 == 0x80)):
            prev = b
            continue
        if i == len(data):
            break
        if rng < 1 << 24:
            rng = rng << 8 & 0xFFFFFFFF
            shift()
        ctx = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        turn += 1
        move = i + 4 <= len(data) and turn % 2 == 1
        bound = (rng >> 11) * probs[ctx]
        prev = b
        if move:
            low, rng = low + bound, rng - bound
            probs[ctx] -= probs[ctx] >> 5
            target = int.from_bytes(data[i:i + 4], "little") + i + 4 & 0xFFFFFFFF
            (call if b == 0xE8 else jump).extend(target.to_bytes(4, "big"))
            i += 4
            prev = data[i - 1]
        else:
            rng = bound
            probs[ctx] += 2048 - probs[ctx] >> 5
    for _ in range(5):
        shift()
    return bytes(main), bytes(call), bytes(jump), bytes(rc)


def make_7z_bcj2(name: str, data: bytes, drop=None) -> bytes:
    """One file packed as 7-Zip packs programs: BCJ2 over three LZMA streams and a raw one."""
    parts = _bcj2_split(data)
    packs = [lzma.compress(p, lzma.FORMAT_RAW, filters=[LZMA1]) for p in parts[:3]] + [parts[3]]
    if drop is not None:
        packs[drop] = packs[drop][:len(packs[drop]) // 2]
    lz = b"\x23\x03\x01\x01" + _num(5) + LZMA1_PROPS
    # coders: LZMA (jump), LZMA (call), LZMA (main), BCJ2 with inputs 3 to 6; the order 7-Zip writes
    folder = (_num(4) + lz * 3 + b"\x14\x03\x03\x01\x1b" + _num(4) + _num(1)
              + b"".join(_num(n) for n in (5, 0, 4, 1, 3, 2, 2, 6, 1, 0)))
    packs = [packs[0], packs[3], packs[1], packs[2]]
    sizes = [len(parts[2]), len(parts[1]), len(parts[0]), len(data)]
    names = name.encode("utf-16-le") + b"\x00\x00"
    hdr = (b"\x01\x04\x06" + _num(0) + _num(4) + b"\x09" + b"".join(_num(len(p)) for p in packs) + b"\x00"
           + b"\x07\x0b" + _num(1) + b"\x00" + folder + b"\x0c" + b"".join(_num(s) for s in sizes)
           + b"\x00\x08\x0a\x01" + struct.pack("<I", zlib.crc32(data)) + b"\x00\x00"
           + b"\x05" + _num(1) + b"\x11" + _num(len(names) + 1) + b"\x00" + names + b"\x00\x00")
    body = b"".join(packs)
    start = struct.pack("<QQI", len(body), len(hdr), zlib.crc32(hdr))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + hdr


# Archives written by 7-Zip 25.01 and gcab 1.6, not by the writers above, so a mistake shared by our writer
# and our reader can't hide. Each holds m.bin (the harmless marker above, never EICAR) and readme.txt.
REAL_TOOLS = {
    "7z-lzma2": (
        "N3q8ryccAAT9Req/pgAAAAAAAAAgAAAAAAAAAB5XL0rgAJ8AM10APGB8rkMnS3Z9DsP5yFTujJpWUmIvte6NqtqJmjPkLIIB"
        "cVvTWzw3snOU3Suuf0AATAAAAAAAgTMHrg/Rp0+UoJCgd17FQBifEm4ogiQf0WbIClNzTxPlSwCW0LbETD9MBBiiISV+Akuw"
        "JqlLVg2i+x1UXgH8ko9mQvGwWqSHEQA1pLl71PCW1rF8EWMozO38AvGzME3S39TpBMdZAAAAFwY7AQlrAAcLAQABIwMBAQVd"
        "ABAAAAx2CgHbath6AAA="
    ),
    "7z-deflate": (
        "N3q8ryccAARwh41epQAAAAAAAAAgAAAAAAAAAGBTv7LFxUsKABAQANC9U7jAFEeQpsivhpIDKAtly+25hc17e/OqU4bcYjFY"
        "rIagfFWEb3JIIITk57DR51wfvAAAgTMHrg/Rp0+UoJCgckPUWaivTQvf7eB2pJ+63yIGSCKcTLetPZiv3jNsJwXlNv/7FhCx"
        "bz1SirCYQuSWsutwgddxWXvyf5F+q20woRXhVCjO/yjbDd6EIEDhaXFOf34U0g6NOwQAAAAXBjsBCWoABwsBAAEjAwEBBV0A"
        "EAAADHYKAXKueg4AAA=="
    ),
    "7z-bzip2": (
        "N3q8ryccAAQjUZ5kxwAAAAAAAAAgAAAAAAAAAOK29/tCWmg5MUFZJlNZTt61zgAATt+AABBAAmAAKm+coAJEgGAgAECUoaNG"
        "TQ9I2jUKAAABg+AQeNZT9lMW2Xme6rY0rwNSkBtWgzLgELghgEHAQvo8fxdyRThQkE7etc4AAIEzB64P02kuPUDAkM7ly3b2"
        "U4CaHsDVXM/D/1sa9+izNky0YQtJw66k4h2efjfAaN8cQzfkhQ6B44mru0FSG16EyOJFUTfZZk5P2+jtXDId7SdnElTL/Xw/"
        "FZOzOelGoq0TKgkm6wAAFwZdAQlqAAcLAQABIwMBAQVdABAAAAx2CgF3tBLzAAA="
    ),
    "cab-mszip": (
        "TVNDRgAAAACbAAAAAAAAACwAAAAAAAAAAwEBAAIAAAAAAAAAYQAAAAEAAQAoAAAAAAAAAAAAll2VSiAAbVxtLmJpbgB4AAAA"
        "KAAAAAAAll2VSiAAbVxyZWFkbWUudHh0ACUFlT4yAKAAQ0urqFAId/YP1g2O9AvxcA3xdNb1dfQJdwxyBdJB3q5BugYGhgqV"
        "lVwZqTk5+QNAAgA="
    ),
}


def real_tool(name: str) -> bytes:
    return base64.b64decode(REAL_TOOLS[name])
