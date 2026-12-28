#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for in-memory scanning of uncompressed POSIX tar archives."""

from __future__ import annotations

import gzip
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


def zip_bytes(name, body) -> bytes:
    import zipfile
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, body)
    return out.getvalue()


def fix_checksum(data: bytearray, offset=0) -> bytes:
    data[offset + 148:offset + 156] = b" " * 8
    checksum = sum(data[offset:offset + 512])
    data[offset + 148:offset + 156] = f"{checksum:06o}\0 ".encode("ascii")
    return bytes(data)


def pax_record(key: str, value: str) -> bytes:
    body = f" {key}={value}\n".encode()
    length = len(body) + 1
    while len(str(length)) + len(body) != length:
        length = len(str(length)) + len(body)
    return str(length).encode() + body


def raw_entry(name: bytes, kind: bytes, body: bytes) -> bytes:
    info = tarfile.TarInfo(name.decode())
    info.type = kind
    info.size = len(body)
    return info.tobuf(format=tarfile.USTAR_FORMAT) + body + bytes((-len(body)) % 512)


class TestArchiveScanTarContract(unittest.TestCase):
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

    def test_clean_files_directories_and_pax_names(self):
        long_name = "a" * 110 + "/" + "b" * 10 + ".txt"
        for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT):
            with self.subTest(fmt=fmt):
                data = tar([("folder/", b"", tarfile.DIRTYPE), ("folder/a.txt", b"hello"),
                            (long_name, b"world"), ("empty", b"")], fmt=fmt)
                with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")):
                    result = self.scan(data)
                self.assertEqual(result["format"], "tar")
                self.assertEqual(result["problems"], [])
                self.assertEqual(result["members"], 3)
                self.assertNotIn("tar", result["not_inspected"])
                self.assertIn(b"hello", self.seen)
                self.assertIn(b"world", self.seen)

    def test_eicar_and_nested_archives(self):
        inner = tar([("test.com", eicar())])
        cases = [
            (inner, "test.com"),
            (tar([("inner.tar", inner)]), "inner.tar!test.com"),
            (zip_bytes("inner.tar", inner), "inner.tar!test.com"),
            (tar([("inner.zip", zip_bytes("test.com", eicar()))]), "inner.zip!test.com"),
        ]
        for data, member in cases:
            with self.subTest(member=member):
                result = self.scan(data)
                self.assertEqual(result["problems"], [])
                self.assertIn(member, [d["member"] for d in result["detections"]])
                self.assertNotIn("tar", result["not_inspected"])

    def test_pax_size_and_global_metadata(self):
        body = eicar()
        inner = bytearray(tar([("test.com", body)])[:1024])
        inner[124:136] = b"00000000000\0"
        data = (raw_entry(b"PaxHeader", b"x", pax_record("size", str(len(body))))
                + fix_checksum(inner) + bytes(1024))
        result = self.scan(data)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["detections"][0]["member"], "test.com")

        result = self.scan(tar([("a", body)], fmt=tarfile.PAX_FORMAT, pax={"comment": "synthetic"}))
        self.assertEqual(result["problems"], [])
        self.assertTrue(result["detections"])

        sparse = (raw_entry(b"PaxHeader", b"x", pax_record("GNU.sparse.map", "0,1"))
                  + raw_entry(b"a", b"0", b"x") + bytes(1024))
        self.assertIn("unsupported", self.codes(self.scan(sparse)))
        bad = raw_entry(b"PaxHeader", b"x", b"99 path=x\n") + bytes(1024)
        self.assertIn("corrupt", self.codes(self.scan(bad)))
        dangling = raw_entry(b"PaxHeader", b"x", pax_record("path", "a")) + bytes(1024)
        self.assertIn("corrupt", self.codes(self.scan(dangling)))

    def test_truncated_and_corrupt_archives(self):
        data = tar([("a", b"a" * 600), ("b", b"second")])
        for cut in (262, 264, 300, 511, 512, 700, 1112, 1200, 1536, 2048, 2560, 3000):
            with self.subTest(cut=cut):
                self.assertIn("corrupt", self.codes(self.scan(data[:cut])))

        bad = bytearray(data)
        bad[0] ^= 1
        self.assertIn("corrupt", self.codes(self.scan(bytes(bad))))

        bad = bytearray(data)
        bad[124:136] = b"99999999999\0"
        self.assertIn("corrupt", self.codes(self.scan(fix_checksum(bad))))

        bad = bytearray(data)
        bad[512 + 600] = 1
        self.assertIn("corrupt", self.codes(self.scan(bytes(bad))))

        trailing = data + eicar()
        result = self.scan(trailing)
        self.assertIn("corrupt", self.codes(result))
        self.assertTrue(result["detections"])

    def test_links_and_special_entries_are_problems(self):
        kinds = (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                 tarfile.FIFOTYPE, b"Z")
        for kind in kinds:
            with self.subTest(kind=kind):
                data = tar([("special", b"", kind), ("test.com", eicar())])
                result = self.scan(data)
                self.assertIn("unsupported", self.codes(result))
                self.assertEqual(result["detections"][0]["member"], "test.com")

    def test_limits(self):
        nested = tar([("inner.tar", tar([("a", b"12345")]))])
        self.assertIn("limit_depth", self.codes(self.scan(nested, ascan.Limits(max_depth=0))))
        data = tar([("a", b"12345"), ("b", b"67890")])
        cases = [
            (ascan.Limits(max_members=1), "limit_members"),
            (ascan.Limits(max_member_size=4), "limit_member"),
            (ascan.Limits(max_total_expanded=9), "limit_expanded"),
            (ascan.Limits(max_dict_size=4), "limit_memory"),
            (ascan.Limits(max_header_bytes=511), "limit_memory"),
        ]
        for limits, code in cases:
            with self.subTest(code=code, limits=limits):
                self.assertIn(code, self.codes(self.scan(data, limits)))

        clock = iter([0.0] + [100.0] * 100)
        with mock.patch.object(ascan.time, "monotonic", side_effect=lambda: next(clock)):
            result = self.scan(data, ascan.Limits(max_seconds=1))
        self.assertIn("limit_time", self.codes(result))

        inner = tar([("a", b"12345")])
        result = self.scan(tar([("inner", inner)]), ascan.Limits(max_dict_size=len(inner)))
        self.assertIn("limit_memory", self.codes(result))

    def test_scanner_verdicts_and_unsupported_formats(self):
        if str(PROTO) not in sys.path:
            sys.path.insert(0, str(PROTO))
        ws = _load("wcos_tar_contract_scan", "wcos_scan.py")

        def scan(data):
            return ws.scan_data({"path": "sample", "verdict": "clean", "detections": [], "sha256": None},
                                data, 0.0, None, {})

        clean = tar([("a", b"hello")])
        result = scan(clean)
        self.assertEqual(result["verdict"], "clean")
        self.assertNotIn("not_inspected", result)
        self.assertEqual(scan(clean[:600])["verdict"], "unscannable")
        self.assertEqual(scan(tar([("link", b"", tarfile.SYMTYPE)]))["verdict"], "unscannable")

        compressed = gzip.compress(clean)
        result = ascan.scan_archive(compressed, lambda b: [])
        self.assertEqual(result["format"], "gzip")
        self.assertEqual(result["problems"], [])
        self.assertEqual(scan(compressed)["verdict"], "clean")
        self.assertNotIn("not_inspected", scan(compressed))

        legacy = bytearray(tar([("a", b"hello")]))
        legacy[257:265] = b"ustar\x00xx"
        legacy = fix_checksum(legacy)
        self.assertIsNone(ascan.scan_archive(legacy, lambda b: []))
        self.assertEqual(scan(legacy).get("not_inspected"), ["tar"])
        nested = self.scan(tar([("legacy.tar", legacy), ("compressed.zst", b"\x28\xb5\x2f\xfd" + bytes(12))]))
        self.assertEqual(nested["not_inspected"], {"tar", "zstd"})


if __name__ == "__main__":
    unittest.main()
