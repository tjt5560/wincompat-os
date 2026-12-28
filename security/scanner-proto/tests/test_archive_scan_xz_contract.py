#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for in-memory xz and tar.xz scanning."""

from __future__ import annotations

import lzma
import importlib.util
import io
import struct
import sys
import tarfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ascan = _load("archive_scan", "archive_scan.py")


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def xz(data: bytes, dictionary: int = 4096, check: int = lzma.CHECK_CRC64) -> bytes:
    c = lzma.LZMACompressor(
        format=lzma.FORMAT_XZ, check=check,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dictionary}],
    )
    return c.compress(data) + c.flush()


def tar(entries) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for entry in entries:
            name, body = entry[:2]
            info = tarfile.TarInfo(name)
            info.size = len(body)
            if len(entry) > 2:
                info.type = entry[2]
                info.linkname = "target"
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


class TestArchiveScanXzContract(unittest.TestCase):
    def scan(self, data, limits=None):
        self.seen = []

        def callback(blob):
            self.seen.append(blob)
            if eicar() in blob:
                return [{"engine": "test", "name": "EICAR-Test-File"}]
            return []

        return ascan.scan_archive(data, callback, limits)

    def assert_problem(self, result, code):
        self.assertIsNotNone(result)
        self.assertIn(code, [p["code"] for p in result["problems"]])

    def test_plain_empty_and_concatenated_xz_in_memory(self):
        with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
             mock.patch("io.open", side_effect=AssertionError("unexpected file access")):
            result = self.scan(xz(b"hello"))
            self.assertEqual(result["format"], "xz")
            self.assertEqual(result["problems"], [])
            self.assertEqual(self.seen, [b"hello"])
            self.assertNotIn("xz", result["not_inspected"])

            empty = self.scan(xz(b""))
            self.assertEqual(empty["problems"], [])

            sample = eicar()
            result = self.scan(xz(sample[:20]) + xz(b"") + xz(sample[20:]))
            self.assertEqual(result["problems"], [])
            self.assertEqual(result["members"], 3)
            self.assertEqual(result["expanded_bytes"], len(sample))
            self.assertEqual(len(result["detections"]), 1)

    def test_tar_gz_and_nested_archives(self):
        archive = tar([("clean.txt", b"hello"), ("test.com", eicar())])
        split = xz(archive[:700]) + xz(archive[700:])
        result = self.scan(split)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["max_depth"], 1)
        self.assertIn("(xz data)!test.com", [d["member"] for d in result["detections"]])

        linked = self.scan(xz(tar([("link", b"", tarfile.SYMTYPE)])))
        self.assert_problem(linked, "unsupported")

        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("inner.xz", xz(eicar()))
        for data in (zipped.getvalue(), tar([("inner.xz", xz(eicar()))]), xz(xz(eicar()))):
            with self.subTest(prefix=data[:3]):
                result = self.scan(data)
                self.assertEqual(result["problems"], [])
                self.assertTrue(result["detections"])
                self.assertNotIn("xz", result["not_inspected"])

    def test_integrity_checks_filters_and_padding(self):
        for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256):
            with self.subTest(check=check):
                data = xz(b"synthetic content" * 20, check=check)
                self.assertEqual(self.scan(data)["problems"], [])
                if check != lzma.CHECK_NONE:
                    back = (int.from_bytes(data[-8:-4], "little") + 1) * 4
                    bad = bytearray(data)
                    bad[-12 - back - 1] ^= 1
                    self.assert_problem(self.scan(bytes(bad)), "corrupt")

        c = lzma.LZMACompressor(format=lzma.FORMAT_XZ, filters=[
            {"id": lzma.FILTER_X86},
            {"id": lzma.FILTER_LZMA2, "dict_size": 4096},
        ])
        data = c.compress(eicar()) + c.flush()
        result = self.scan(data)
        self.assertEqual(result["problems"], [])
        self.assertTrue(result["detections"])

        default = self.scan(lzma.compress(b"default preset"))
        self.assertEqual(default["problems"], [])

        padded = xz(b"first") + bytes(4) + xz(eicar()) + bytes(8)
        result = self.scan(padded)
        self.assertEqual(result["problems"], [])
        self.assertTrue(result["detections"])
        self.assert_problem(self.scan(xz(b"first"), ascan.Limits(max_header_bytes=12)), "limit_memory")

    def test_truncated_corrupt_checksums_and_trailing_data(self):
        data = xz(b"synthetic content" * 20)
        for cut in range(6, len(data)):
            with self.subTest(cut=cut):
                result = self.scan(data[:cut])
                self.assertIsNotNone(result)
                self.assertTrue(result["problems"])

        back = (int.from_bytes(data[-8:-4], "little") + 1) * 4
        for offset in (6, 8, 12, 14, len(data) - 12 - back + 1, len(data) - 12, len(data) - 1):
            with self.subTest(offset=offset):
                bad = bytearray(data)
                bad[offset] ^= 1
                result = self.scan(bytes(bad))
                self.assertTrue(result["problems"])

        self.assert_problem(self.scan(xz(b"first") + xz(b"second")[:-2]), "corrupt")
        self.assert_problem(self.scan(xz(b"first") + b"\xfd7zXZ\x00"), "corrupt")
        for trailing in (b"\0", b"\0\0", b"unexpected", b"\0" + xz(b"second"), eicar()):
            with self.subTest(trailing=len(trailing)):
                self.assert_problem(self.scan(xz(b"first") + trailing), "corrupt")
        self.assertTrue(self.scan(xz(b"first") + eicar())["detections"])
        self.assertTrue(self.scan(xz(b"first") + b"unexpected" + eicar())["detections"])

        bad = bytearray(data)
        bad[14] = 0x7F
        size = (bad[12] + 1) * 4
        bad[12 + size - 4:12 + size] = struct.pack("<I", zlib.crc32(bad[12:12 + size - 4]))
        self.assert_problem(self.scan(bytes(bad)), "unsupported")

    def test_decoder_memory_and_later_blocks(self):
        large = xz(b"hello", dictionary=1024 * 1024)
        limit = ascan.Limits(max_dict_size=512 * 1024)
        self.assert_problem(self.scan(large, limit), "limit_memory")
        self.assert_problem(self.scan(xz(b"first") + large, limit), "limit_memory")

        # Join two blocks with different dictionary sizes into one xz stream.
        def varint(n):
            out = bytearray()
            while n >= 128:
                out.append((n & 127) | 128)
                n >>= 7
            out.append(n)
            return bytes(out)

        blocks = b""
        records = b""
        for body, dictionary in ((b"first", 4096), (eicar(), 1024 * 1024)):
            d = xz(body, dictionary=dictionary)
            back = (int.from_bytes(d[-8:-4], "little") + 1) * 4
            blocks += d[12:-12 - back]
            idx = d[-12 - back:-16]
            records += idx[2:].rstrip(b"\0")
        index = b"\0" + varint(2) + records
        index += bytes((-len(index)) % 4)
        index += struct.pack("<I", zlib.crc32(index))
        base = xz(b"first")
        backward = struct.pack("<I", len(index) // 4 - 1) + base[6:8]
        footer = struct.pack("<I", zlib.crc32(backward)) + backward + b"YZ"
        multi = base[:12] + blocks + index + footer
        self.assertEqual(lzma.decompress(multi), b"first" + eicar())
        result = self.scan(multi)
        self.assertEqual(result["problems"], [])
        self.assertTrue(result["detections"])
        self.assert_problem(self.scan(multi, limit), "limit_memory")

    def test_limits_across_concatenated_members(self):
        data = xz(b"a" * 600) + xz(b"b" * 600)
        cases = [
            (ascan.Limits(max_member_size=1000), "limit_member"),
            (ascan.Limits(max_total_expanded=1000), "limit_expanded"),
            (ascan.Limits(max_members=1), "limit_members"),
            (ascan.Limits(max_dict_size=4096 + 128 * 1024 + 1000), "limit_memory"),
            (ascan.Limits(max_dict_size=1024), "limit_memory"),
            (ascan.Limits(max_ratio=3, ratio_floor=0), "limit_ratio"),
        ]
        for limits, code in cases:
            with self.subTest(code=code, limits=limits):
                self.assert_problem(self.scan(data, limits), code)

        nested = xz(tar([("a", b"hello")]))
        self.assert_problem(self.scan(nested, ascan.Limits(max_depth=0)), "limit_depth")
        self.assert_problem(self.scan(xz(xz(b"a")), ascan.Limits(max_depth=0)), "limit_depth")

        ticks = [0.0]

        def clock():
            ticks[0] += 1.0
            return ticks[0]

        with mock.patch.object(ascan.time, "monotonic", side_effect=clock):
            self.assert_problem(self.scan(data, ascan.Limits(max_seconds=2)), "limit_time")

        # Trailing bytes must not dilute the compression ratio.
        bomb = xz(bytes(5000))
        self.assert_problem(
            self.scan(bomb + bytes(5000), ascan.Limits(max_ratio=3, ratio_floor=0)),
            "limit_ratio",
        )

    def test_scanner_verdicts(self):
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        ws = _load("wcos_xz_contract_scan", "wcos_scan.py")
        import hashlib
        hashes = {hashlib.sha256(eicar()).hexdigest(): "EICAR-Test-File"}

        def scan(data):
            return ws.scan_data(
                {"path": "sample", "verdict": "clean", "detections": [], "sha256": None},
                data, 0.0, None, hashes,
            )

        clean = scan(xz(tar([("a", b"hello")])))
        self.assertEqual(clean["verdict"], "clean")
        self.assertNotIn("not_inspected", clean)
        self.assertEqual(scan(xz(eicar()))["verdict"], "malicious")
        self.assertEqual(scan(xz(b"hello")[:-1])["verdict"], "unscannable")
        self.assertEqual(scan(xz(b"hello") + b"tail")["verdict"], "unscannable")


if __name__ == "__main__":
    unittest.main()
