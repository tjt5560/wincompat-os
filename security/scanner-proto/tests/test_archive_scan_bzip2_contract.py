#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for in-memory bzip2 and tar.bz2 scanning."""

from __future__ import annotations

import bz2
import gzip
import importlib.util
import io
import sys
import tarfile
import unittest
import zipfile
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


bz = bz2.compress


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


class TestArchiveScanBzip2Contract(unittest.TestCase):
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

    def test_plain_empty_and_concatenated_bzip2_in_memory(self):
        with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
             mock.patch("io.open", side_effect=AssertionError("unexpected file access")):
            for level in range(1, 10):
                with self.subTest(level=level):
                    result = self.scan(bz(b"hello", compresslevel=level))
                    self.assertEqual(result["format"], "bzip2")
                    self.assertEqual(result["problems"], [])
                    self.assertEqual(self.seen, [b"hello"])
                    self.assertEqual(result["not_inspected"], set())

            self.assertEqual(self.scan(bz(b""))["problems"], [])
            self.assertEqual(self.scan(bz(b"") + bz(b""))["problems"], [])

            sample = eicar()
            result = self.scan(bz(sample[:20], compresslevel=1) + bz(b"") + bz(sample[20:]))
            self.assertEqual(result["problems"], [])
            self.assertEqual(result["members"], 3)
            self.assertEqual(result["expanded_bytes"], len(sample))
            self.assertEqual(len(result["detections"]), 1)

            content = bytes(range(256)) * 1200 + sample
            result = self.scan(bz(content, compresslevel=1))
            self.assertEqual(result["problems"], [])
            self.assertEqual(self.seen, [content])
            self.assertTrue(result["detections"])

    def test_tar_bz2_and_nested_archives(self):
        archive = tar([("clean.txt", b"hello"), ("test.com", eicar())])
        result = self.scan(bz(archive[:700]) + bz(archive[700:]))
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["max_depth"], 1)
        self.assertIn("(bzip2 data)!test.com", [d["member"] for d in result["detections"]])

        clean = self.scan(bz(tar([("clean.txt", b"hello")])))
        self.assertEqual(clean["problems"], [])
        self.assertEqual(clean["detections"], [])

        self.assert_problem(self.scan(bz(tar([("link", b"", tarfile.SYMTYPE)]))), "unsupported")

        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("inner.bz2", bz(eicar()))
        for data in (zipped.getvalue(), tar([("inner.bz2", bz(eicar()))]),
                     bz(bz(eicar())), gzip.compress(bz(eicar())), bz(gzip.compress(eicar()))):
            with self.subTest(prefix=data[:3]):
                result = self.scan(data)
                self.assertEqual(result["problems"], [])
                self.assertTrue(result["detections"])
                self.assertEqual(result["not_inspected"], set())

    def test_truncated_corrupt_checksums_and_trailing_data(self):
        data = bz(b"synthetic content" * 20)
        for cut in range(3, len(data)):
            with self.subTest(cut=cut):
                result = self.scan(data[:cut])
                self.assertIsNotNone(result)
                self.assertTrue(result["problems"])

        def flip(blob, bit):
            bad = bytearray(blob)
            bad[bit // 8] ^= 0x80 >> (bit % 8)
            return bytes(bad)

        bits = "".join(f"{byte:08b}" for byte in data)
        end = bits.rfind(f"{0x177245385090:048b}")
        self.assertGreater(end, 0)
        # Block magic, block checksum, end marker and combined stream checksum.
        positions = [32, 32 + 47, 80, 80 + 31, end, end + 47, end + 48, end + 48 + 31]
        for bit in positions:
            with self.subTest(bit=bit):
                self.assert_problem(self.scan(flip(data, bit)), "corrupt")

        for level in (b"0", b":", b"x", b"\xff"):
            with self.subTest(level=level):
                self.assert_problem(self.scan(data[:3] + level + data[4:]), "corrupt")

        empty = bytearray(bz(b""))
        empty[-1] ^= 1
        self.assert_problem(self.scan(bytes(empty)), "corrupt")

        self.assert_problem(self.scan(bz(b"first") + bz(b"second")[:-2]), "corrupt")
        self.assert_problem(self.scan(bz(b"first") + b"BZh"), "corrupt")
        for trailing in (b"\0", b"\0" * 4, b"B", b"BZ", b"unexpected",
                         b"\0" + bz(b"second"), gzip.compress(b"second"), eicar()):
            with self.subTest(trailing=len(trailing)):
                self.assert_problem(self.scan(bz(b"first") + trailing), "corrupt")
        self.assertTrue(self.scan(bz(b"first") + eicar())["detections"])
        self.assertTrue(self.scan(bz(b"first") + b"unexpected" + eicar())["detections"])

        partial = self.scan(bz(eicar()) + bz(b"second")[:-2])
        self.assert_problem(partial, "corrupt")
        self.assertTrue(partial["detections"])

    def test_limits_across_concatenated_streams(self):
        data = bz(b"a" * 600, compresslevel=1) + bz(b"b" * 600, compresslevel=1)
        decoder = 400 * 1024 + 256 * 1024
        cases = [
            (ascan.Limits(max_member_size=1000), "limit_member"),
            (ascan.Limits(max_total_expanded=1000), "limit_expanded"),
            (ascan.Limits(max_members=1), "limit_members"),
            (ascan.Limits(max_dict_size=decoder + 1000), "limit_memory"),
            (ascan.Limits(max_dict_size=1024), "limit_memory"),
            (ascan.Limits(max_ratio=3, ratio_floor=0), "limit_ratio"),
            (ascan.Limits(max_header_bytes=7), "limit_memory"),
        ]
        for limits, code in cases:
            with self.subTest(code=code, limits=limits):
                self.assert_problem(self.scan(data, limits), code)

        self.assertEqual(self.scan(data, ascan.Limits(max_header_bytes=8))["problems"], [])
        later = bz(b"first", compresslevel=1) + bz(b"second", compresslevel=9)
        self.assert_problem(self.scan(later, ascan.Limits(max_dict_size=decoder + 1000)), "limit_memory")

        nested = bz(tar([("a", b"hello")]))
        self.assert_problem(self.scan(nested, ascan.Limits(max_depth=0)), "limit_depth")
        self.assert_problem(self.scan(bz(bz(b"a")), ascan.Limits(max_depth=0)), "limit_depth")

        ticks = [0.0]

        def clock():
            ticks[0] += 1.0
            return ticks[0]

        with mock.patch.object(ascan.time, "monotonic", side_effect=clock):
            self.assert_problem(self.scan(data, ascan.Limits(max_seconds=2)), "limit_time")

        bomb = bz(bytes(5000))
        self.assert_problem(
            self.scan(bomb + bytes(5000), ascan.Limits(max_ratio=3, ratio_floor=0)),
            "limit_ratio",
        )

    def test_scanner_verdicts(self):
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        ws = _load("wcos_bzip2_contract_scan", "wcos_scan.py")
        import hashlib
        hashes = {hashlib.sha256(eicar()).hexdigest(): "EICAR-Test-File"}

        def scan(data):
            return ws.scan_data(
                {"path": "sample", "verdict": "clean", "detections": [], "sha256": None},
                data, 0.0, None, hashes,
            )

        clean = scan(bz(tar([("a", b"hello")])))
        self.assertEqual(clean["verdict"], "clean")
        self.assertNotIn("not_inspected", clean)
        self.assertEqual(scan(bz(eicar()))["verdict"], "malicious")
        self.assertEqual(scan(bz(b"hello")[:-1])["verdict"], "unscannable")
        self.assertEqual(scan(bz(b"hello") + b"tail")["verdict"], "unscannable")


if __name__ == "__main__":
    unittest.main()
