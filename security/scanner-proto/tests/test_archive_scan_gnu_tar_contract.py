#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for in-memory scanning of GNU tar archives."""

from __future__ import annotations

import bz2
import gzip
import lzma
import importlib.util
import io
import sys
import tarfile
import unittest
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


def tar(entries, fmt=tarfile.USTAR_FORMAT, pax=None) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt, pax_headers=pax) as archive:
        for entry in entries:
            name, body = entry[:2]
            kind = entry[2] if len(entry) > 2 else tarfile.REGTYPE
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(body)
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = "target"
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


def fix_checksum(data: bytearray, offset=0) -> bytes:
    data[offset + 148:offset + 156] = b" " * 8
    checksum = sum(data[offset:offset + 512])
    data[offset + 148:offset + 156] = f"{checksum:06o}\0 ".encode("ascii")
    return bytes(data)


def entry(name: bytes, kind: bytes, body: bytes = b"", fields=None) -> bytes:
    info = tarfile.TarInfo("placeholder")
    info.type = kind
    info.size = len(body)
    h = bytearray(info.tobuf(format=tarfile.GNU_FORMAT))
    h[:100] = name[:100].ljust(100, b"\0")
    for offset, value in (fields or {}).items():
        h[offset:offset + len(value)] = value
    return fix_checksum(h) + body + bytes((-len(body)) % 512)


def long_name(name: bytes) -> bytes:
    return entry(b"././@LongLink", b"L", name + b"\0")


END = bytes(1024)
COMPRESSIONS = {
    "plain": lambda b: b,
    "gzip": gzip.compress,
    "xz": lambda b: lzma.compress(b, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}]),
    "bzip2": bz2.compress,
}


class TestArchiveScanGnuTarContract(unittest.TestCase):
    def scan(self, data, limits=None):
        self.seen = []

        def callback(blob):
            self.seen.append(blob)
            if eicar() in blob:
                return [{"engine": "test", "name": "EICAR-Test-File"}]
            return []

        return ascan.scan_archive(data, callback, limits)

    def codes(self, result):
        self.assertIsNotNone(result)
        return [p["code"] for p in result["problems"]]

    def test_files_directories_and_long_names(self):
        long = "d" * 120 + "/"
        name = long + "é" * 20 + ".txt"
        data = tar([
            ("folder/", b"", tarfile.DIRTYPE),
            ("folder/a.txt", b"hello"),
            (long, b"", tarfile.DIRTYPE),
            (name, eicar()),
            ("after.txt", eicar()),
            ("empty", b""),
        ], fmt=tarfile.GNU_FORMAT)
        for kind, compress in COMPRESSIONS.items():
            with self.subTest(compression=kind):
                packed = compress(data)
                with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")), \
                     mock.patch("io.open", side_effect=AssertionError("unexpected file access")):
                    result = self.scan(packed)
                self.assertEqual(result["problems"], [])
                self.assertEqual(result["not_inspected"], set())
                prefix = "" if kind == "plain" else f"({kind} data)!"
                expected = [prefix + name, prefix + "after.txt"]
                if kind != "plain":
                    expected.insert(0, f"({kind} data)")
                self.assertEqual([d["member"] for d in result["detections"]], expected)
                self.assertIn(b"hello", self.seen)

    def test_gnu_timestamps_are_not_name_prefixes(self):
        data = entry(b"test.com", b"0", eicar(), {
            345: b"00000000001\0",
            357: b"00000000002\0",
        }) + END
        result = self.scan(data)
        self.assertEqual(result["problems"], [])
        self.assertEqual([d["member"] for d in result["detections"]], ["test.com"])

        unterminated = entry(b"././@LongLink", b"L", b"n" * 120) + entry(b"n", b"0", eicar()) + END
        result = self.scan(unterminated)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["detections"][0]["member"], "n" * 120)

    def test_nested_gnu_archives(self):
        inner = tar([("x" * 130, eicar())], fmt=tarfile.GNU_FORMAT)
        for kind, compress in COMPRESSIONS.items():
            with self.subTest(compression=kind):
                outer = tar([("inner", compress(inner))], fmt=tarfile.GNU_FORMAT)
                result = self.scan(outer)
                self.assertEqual(result["problems"], [])
                self.assertEqual(result["not_inspected"], set())
                self.assertTrue(any(d["member"].endswith("x" * 130) for d in result["detections"]))
        self.assertIn("limit_depth", self.codes(self.scan(
            gzip.compress(inner), ascan.Limits(max_depth=0))))

    def test_unsupported_entries(self):
        kinds = (b"S", b"1", b"2", b"3", b"4", b"6", b"K", b"M", b"D", b"N", b"V", b"Z")
        for kind in kinds:
            for compression, compress in COMPRESSIONS.items():
                with self.subTest(kind=kind, compression=compression):
                    data = entry(b"special", kind) + entry(b"test.com", b"0", eicar()) + END
                    result = self.scan(compress(data))
                    self.assertIn("unsupported", self.codes(result))
                    self.assertTrue(result["detections"])

        for offset in (386, 482, 483):
            with self.subTest(offset=offset):
                data = entry(b"a", b"0", b"hello", {offset: b"1"}) + END
                self.assertIn("unsupported", self.codes(self.scan(data)))

        extended = entry(b"sparse", b"S", b"data", {482: b"\x01"}) + END
        self.assertTrue(self.codes(self.scan(extended)))
        directory = entry(b"dir/", b"5", b"data") + END
        self.assertIn("corrupt", self.codes(self.scan(directory)))

    def test_truncated_and_orphaned_long_names(self):
        record = long_name(b"a" * 700)
        member = entry(b"a", b"0", eicar())
        for cut in (262, 263, 264, 265, 300, 511, 512, 600, 1024, 1200, 1535):
            with self.subTest(cut=cut):
                self.assertIn("corrupt", self.codes(self.scan((record + member + END)[:cut])))

        cases = [
            record + END,
            entry(b"first", b"0", b"hello") + record + END,
            record + record + member + END,
            entry(b"././@LongLink", b"L", b"") + member + END,
            entry(b"././@LongLink", b"L", b"\0") + member + END,
            entry(b"././@LongLink", b"L", b"abc\0hidden\0") + member + END,
            record + entry(b"PaxHeader", b"x", b"") + member + END,
            record + member[:700],
        ]
        padding = bytearray(record)
        padding[512 + 701] = 1
        cases.append(bytes(padding) + member + END)
        bad = bytearray(record)
        bad[0] ^= 1
        cases.append(bytes(bad) + member + END)

        for i, data in enumerate(cases):
            for kind, compress in COMPRESSIONS.items():
                with self.subTest(case=i, compression=kind):
                    self.assertIn("corrupt", self.codes(self.scan(compress(data))))

        partial = long_name(eicar())[:512 + len(eicar())]
        result = self.scan(partial)
        self.assertIn("corrupt", self.codes(result))
        self.assertTrue(result["detections"])

    def test_limits(self):
        data = long_name(b"a" * 120) + entry(b"a", b"0", b"12345") + entry(b"b", b"0", b"67890") + END
        cases = [
            (ascan.Limits(max_members=1), "limit_members"),
            (ascan.Limits(max_member_size=100), "limit_member"),
            (ascan.Limits(max_total_expanded=125), "limit_expanded"),
            (ascan.Limits(max_dict_size=100), "limit_memory"),
            (ascan.Limits(max_header_bytes=600), "limit_memory"),
            (ascan.Limits(max_name_len=119), "unsupported"),
        ]
        for limits, code in cases:
            with self.subTest(code=code, limits=limits):
                self.assertIn(code, self.codes(self.scan(data, limits)))
        self.assertEqual(self.scan(data, ascan.Limits(max_name_len=120))["problems"], [])

        clock = iter([0.0] + [100.0] * 100)
        with mock.patch.object(ascan.time, "monotonic", side_effect=lambda: next(clock)):
            self.assertIn("limit_time", self.codes(self.scan(data, ascan.Limits(max_seconds=1))))

        bomb = long_name(b"a" * 1000) + entry(b"a", b"0", bytes(20000)) + END
        self.assertIn("limit_ratio", self.codes(self.scan(
            gzip.compress(bomb), ascan.Limits(max_ratio=3, ratio_floor=0))))

    def test_scanner_verdicts(self):
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        ws = _load("wcos_gnu_tar_contract_scan", "wcos_scan.py")
        import hashlib
        hashes = {hashlib.sha256(eicar()).hexdigest(): "EICAR-Test-File"}

        def scan(data):
            return ws.scan_data({"path": "sample", "verdict": "clean", "detections": [], "sha256": None},
                                data, 0.0, None, hashes)

        clean = tar([("a" * 120, b"hello"), ("dir/", b"", tarfile.DIRTYPE)], fmt=tarfile.GNU_FORMAT)
        for kind, compress in COMPRESSIONS.items():
            with self.subTest(compression=kind):
                result = scan(compress(clean))
                self.assertEqual(result["verdict"], "clean")
                self.assertNotIn("not_inspected", result)
                detected = tar([("test.com", eicar())], fmt=tarfile.GNU_FORMAT)
                self.assertEqual(scan(compress(detected))["verdict"], "malicious")
                self.assertEqual(scan(compress(entry(b"sparse", b"S") + END))["verdict"], "unscannable")
                self.assertEqual(scan(compress(long_name(b"a" * 120) + END))["verdict"], "unscannable")


if __name__ == "__main__":
    unittest.main()
