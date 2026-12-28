#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for in-memory gzip and tar.gz scanning."""

from __future__ import annotations

import gzip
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


def gz(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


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


class TestArchiveScanGzipContract(unittest.TestCase):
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

    def test_plain_empty_and_concatenated_gzip_in_memory(self):
        with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
             mock.patch("io.open", side_effect=AssertionError("unexpected file access")):
            result = self.scan(gz(b"hello"))
            self.assertEqual(result["format"], "gzip")
            self.assertEqual(result["problems"], [])
            self.assertEqual(self.seen, [b"hello"])
            self.assertNotIn("gzip", result["not_inspected"])

            empty = self.scan(gz(b""))
            self.assertEqual(empty["problems"], [])

            sample = eicar()
            result = self.scan(gz(sample[:20]) + gz(b"") + gz(sample[20:]))
            self.assertEqual(result["problems"], [])
            self.assertEqual(result["members"], 3)
            self.assertEqual(result["expanded_bytes"], len(sample))
            self.assertEqual(len(result["detections"]), 1)

    def test_tar_gz_and_nested_archives(self):
        archive = tar([("clean.txt", b"hello"), ("test.com", eicar())])
        split = gz(archive[:700]) + gz(archive[700:])
        result = self.scan(split)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["max_depth"], 1)
        self.assertIn("(gzip data)!test.com", [d["member"] for d in result["detections"]])

        linked = self.scan(gz(tar([("link", b"", tarfile.SYMTYPE)])))
        self.assert_problem(linked, "unsupported")

        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("inner.gz", gz(eicar()))
        for data in (zipped.getvalue(), tar([("inner.gz", gz(eicar()))]), gz(gz(eicar()))):
            with self.subTest(prefix=data[:3]):
                result = self.scan(data)
                self.assertEqual(result["problems"], [])
                self.assertTrue(result["detections"])
                self.assertNotIn("gzip", result["not_inspected"])

    def test_optional_headers(self):
        base = gz(b"hello")
        header = bytearray(base[:10])
        header[3] = 0x02 | 0x04 | 0x08 | 0x10
        header += struct.pack("<H", 3) + b"abc" + b"name.txt\0" + b"comment\0"
        header += struct.pack("<H", zlib.crc32(header) & 0xFFFF)
        data = bytes(header) + base[10:]
        self.assertEqual(self.scan(data)["problems"], [])
        bad = bytearray(data)
        bad[len(header) - 1] ^= 1
        self.assert_problem(self.scan(bytes(bad)), "corrupt")
        self.assert_problem(self.scan(data, ascan.Limits(max_header_bytes=12)), "limit_memory")

        header = bytearray(base[:10])
        header[3] = 0x10
        result = self.scan(bytes(header) + eicar() + b"\0" + base[10:])
        self.assertTrue(result["detections"])

    def test_truncated_corrupt_checksums_and_trailing_data(self):
        data = gz(b"synthetic content" * 20)
        for cut in range(3, len(data)):
            with self.subTest(cut=cut):
                self.assert_problem(self.scan(data[:cut]), "corrupt")

        for offset in (-8, -4):
            bad = bytearray(data)
            bad[offset] ^= 1
            self.assert_problem(self.scan(bytes(bad)), "corrupt")

        bad = bytearray(data)
        bad[10] = 0xFF
        self.assert_problem(self.scan(bytes(bad)), "corrupt")

        bad = bytearray(data)
        bad[3] |= 0x80
        self.assert_problem(self.scan(bytes(bad)), "corrupt")

        self.assert_problem(self.scan(gz(b"first") + gz(b"second")[:-2]), "corrupt")
        self.assert_problem(self.scan(gz(b"first") + b"\x1f"), "corrupt")
        for trailing in (b"\0", b"unexpected", eicar()):
            self.assert_problem(self.scan(gz(b"first") + trailing), "corrupt")
        self.assertTrue(self.scan(gz(b"first") + eicar())["detections"])

        second = bytearray(gz(b"second"))
        second[2] = 7
        self.assert_problem(self.scan(gz(b"first") + bytes(second)), "unsupported")

    def test_limits_across_concatenated_members(self):
        data = gz(b"a" * 600) + gz(b"b" * 600)
        cases = [
            (ascan.Limits(max_member_size=1000), "limit_member"),
            (ascan.Limits(max_total_expanded=1000), "limit_expanded"),
            (ascan.Limits(max_members=1), "limit_members"),
            (ascan.Limits(max_dict_size=32768 + 1000), "limit_memory"),
            (ascan.Limits(max_dict_size=1024), "limit_memory"),
            (ascan.Limits(max_ratio=3, ratio_floor=0), "limit_ratio"),
        ]
        for limits, code in cases:
            with self.subTest(code=code, limits=limits):
                self.assert_problem(self.scan(data, limits), code)

        nested = gz(tar([("a", b"hello")]))
        self.assert_problem(self.scan(nested, ascan.Limits(max_depth=0)), "limit_depth")
        self.assert_problem(self.scan(gz(gz(b"a")), ascan.Limits(max_depth=0)), "limit_depth")

        ticks = [0.0]

        def clock():
            ticks[0] += 1.0
            return ticks[0]

        with mock.patch.object(ascan.time, "monotonic", side_effect=clock):
            self.assert_problem(self.scan(data, ascan.Limits(max_seconds=2)), "limit_time")

        # Trailing bytes must not dilute the compression ratio.
        bomb = gz(bytes(5000))
        self.assert_problem(
            self.scan(bomb + bytes(5000), ascan.Limits(max_ratio=3, ratio_floor=0)),
            "limit_ratio",
        )

    def test_scanner_verdicts(self):
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        ws = _load("wcos_gzip_contract_scan", "wcos_scan.py")
        import hashlib
        hashes = {hashlib.sha256(eicar()).hexdigest(): "EICAR-Test-File"}

        def scan(data):
            return ws.scan_data(
                {"path": "sample", "verdict": "clean", "detections": [], "sha256": None},
                data, 0.0, None, hashes,
            )

        clean = scan(gz(tar([("a", b"hello")])))
        self.assertEqual(clean["verdict"], "clean")
        self.assertNotIn("not_inspected", clean)
        self.assertEqual(scan(gz(eicar()))["verdict"], "malicious")
        self.assertEqual(scan(gz(b"hello")[:-1])["verdict"], "unscannable")
        self.assertEqual(scan(gz(b"hello") + b"tail")["verdict"], "unscannable")


if __name__ == "__main__":
    unittest.main()
