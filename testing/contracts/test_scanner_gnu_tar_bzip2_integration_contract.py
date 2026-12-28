#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged scanner checks plain and bzip2 GNU tar archives."""
from __future__ import annotations

import bz2
import importlib.util
from pathlib import Path
import sys
import tarfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load_fixture():
    path = ROOT / "testing/contracts/test_scanner_tar_integration_contract.py"
    spec = importlib.util.spec_from_file_location("scanner_gnu_tar_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()
FORMATS = (
    ("tar", ".tar", lambda data: data, ""),
    ("bzip2", ".tar.bz2", bz2.compress, "(bzip2 data)!"),
)
END = bytes(1024)
LONG_DIR = "d" * 120 + "/"
LONG_FILE = LONG_DIR + "f" * 110 + ".txt"


def gnu(entries):
    return FIXTURE.tar(entries, fmt=tarfile.GNU_FORMAT)


def entry(name, kind, body=b"", fields=None):
    info = tarfile.TarInfo("placeholder")
    info.type = kind
    info.size = len(body)
    header = bytearray(info.tobuf(format=tarfile.GNU_FORMAT))
    header[:100] = name[:100].ljust(100, b"\0")
    for offset, value in (fields or {}).items():
        header[offset:offset + len(value)] = value
    header[148:156] = b" " * 8
    header[148:156] = f"{sum(header):06o}\0 ".encode("ascii")
    return bytes(header) + body + bytes((-len(body)) % 512)


def long_name(name):
    return entry(b"././@LongLink", b"L", name + b"\0")


class ScannerGnuTarBzip2IntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ScannerTarIntegrationContract(
            "test_clean_archives_and_nested_clean_archives")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        # Scanning must work independently of the staged archive hook.
        (self.f.root / "usr/libexec/wcos/archive_scan_hook.py").unlink()

    def put(self, data, suffix):
        path = self.f.put(data)
        target = path.with_name(path.name[:-len(".tar")] + suffix)
        path.rename(target)
        return target

    def scan(self, data, expected, suffix, *options):
        path = self.put(data, suffix)
        return self.f.scan([path], expected, *options)[path]

    def assert_clean(self, result, fmt, members):
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["detections"], [])
        self.assertNotIn("not_inspected", result)
        self.assertEqual(result["archive"]["format"], fmt)
        self.assertEqual(result["archive"]["members"], members)
        self.assertEqual(result["archive"].get("problems", []), [])

    def test_clean_files_and_long_names(self):
        data = gnu([
            (LONG_DIR, b"", tarfile.DIRTYPE),
            (LONG_FILE, b"synthetic clean document"),
            (LONG_DIR + "caf\u00e9.txt", b""),
            ("after.txt", b"another synthetic document"),
        ])
        self.assertEqual(data[156:157], b"L")
        self.assertEqual(data[257:265], b"ustar  \0")
        for fmt, suffix, pack, _ in FORMATS:
            with self.subTest(format=fmt):
                extra = 1 if fmt == "bzip2" else 0
                self.assert_clean(self.scan(pack(data), 0, suffix), fmt, 3 + extra)
                nested = gnu([("inner.tar", data)])
                self.assert_clean(self.scan(pack(nested), 0, suffix), fmt, 4 + extra)

        split = bz2.compress(data[:700]) + bz2.compress(b"") + bz2.compress(data[700:])
        self.assert_clean(self.scan(split, 0, ".tar.bz2"), "bzip2", 6)

    def test_eicar_detections_report_full_long_names(self):
        sample = FIXTURE.eicar()
        infected = gnu([
            ("clean.txt", b"synthetic clean document"),
            (LONG_FILE, sample),
        ])
        for fmt, suffix, pack, prefix in FORMATS:
            with self.subTest(format=fmt):
                result = self.scan(pack(infected), 1, suffix)
                self.f.assert_detected(result, prefix + LONG_FILE)
                self.assertEqual(result["archive"]["format"], fmt)
                self.assertEqual(result["archive"].get("problems", []), [])

                nested = gnu([("inner", bz2.compress(infected))])
                result = self.scan(pack(nested), 1, suffix)
                self.f.assert_detected(
                    result, prefix + "inner!(bzip2 data)!" + LONG_FILE)
                self.assertEqual(result["archive"].get("problems", []), [])

        split = bz2.compress(infected[:600]) + bz2.compress(infected[600:])
        self.f.assert_detected(
            self.scan(split, 1, ".tar.bz2"), "(bzip2 data)!" + LONG_FILE)

    def test_truncated_archives_are_unscannable(self):
        first = entry(b"clean.txt", b"0", b"synthetic clean document")
        record = long_name(LONG_FILE.encode())
        member = entry(b"short.txt", b"0", b"a" * 600)
        data = first + record + member + END
        start = len(first)
        cases = {
            "truncated long-name record": data[:start + 550],
            "truncated member header": data[:start + len(record) + 100],
            "truncated member content": data[:start + len(record) + 600],
            "missing archive end": data[:-1024],
            "orphaned long name": first + record + END,
            "duplicate long name": first + record + record + member + END,
        }
        bad = bytearray(data)
        bad[start] ^= 1
        cases["damaged long-name header"] = bytes(bad)
        for fmt, suffix, pack, _ in FORMATS:
            for label, damaged in cases.items():
                with self.subTest(format=fmt, case=label):
                    self.f.assert_unscannable(
                        self.scan(pack(damaged), 3, suffix), "corrupt")

        compressed = bz2.compress(data)
        corrupt = bytearray(compressed)
        corrupt[-5] ^= 1
        for label, damaged in {
            "truncated bzip2 header": compressed[:5],
            "truncated bzip2 content": compressed[:len(compressed) // 2],
            "truncated bzip2 footer": compressed[:-1],
            "corrupt bzip2 checksum": bytes(corrupt),
            "trailing bzip2 data": compressed + b"unexpected",
            "truncated second bzip2 stream": compressed + bz2.compress(b"second")[:-1],
        }.items():
            with self.subTest(case=label):
                self.f.assert_unscannable(
                    self.scan(damaged, 3, ".tar.bz2"), "corrupt")

    def test_sparse_entries_are_unscannable(self):
        first = entry(b"clean.txt", b"0", b"synthetic clean document")
        cases = {
            "sparse entry": entry(b"sparse.bin", b"S"),
            "sparse entry with data": entry(b"sparse.bin", b"S", b"synthetic data"),
            "extended sparse entry": entry(
                b"sparse.bin", b"S", b"synthetic data", {482: b"\x01"}),
            "long-named sparse entry": long_name(LONG_FILE.encode())
            + entry(b"sparse.bin", b"S"),
            "sparse metadata on regular file": entry(
                b"sparse.bin", b"0", b"synthetic data", {386: b"00000000001\0"}),
        }
        for fmt, suffix, pack, _ in FORMATS:
            for label, sparse in cases.items():
                with self.subTest(format=fmt, case=label):
                    self.f.assert_unscannable(
                        self.scan(pack(first + sparse + END), 3, suffix), "unsupported")

    def test_detections_preserve_problems_and_directory_scan_reports_each_file(self):
        sample = FIXTURE.eicar()
        detected = entry(b"test.com", b"0", sample)
        sparse = entry(b"sparse.bin", b"S")
        for fmt, suffix, pack, prefix in FORMATS:
            with self.subTest(format=fmt):
                result = self.scan(pack(sparse + detected + END), 1, suffix)
                self.f.assert_detected(result, prefix + "test.com")
                self.assertIn("unsupported",
                              [p["code"] for p in result["archive"]["problems"]])
                result = self.scan(
                    pack(detected + long_name(LONG_FILE.encode()) + END), 1, suffix)
                self.f.assert_detected(result, prefix + "test.com")
                self.assertIn("corrupt",
                              [p["code"] for p in result["archive"]["problems"]])

        for path in self.f.inputs.iterdir():
            path.unlink()
        clean = []
        blocked = []
        for fmt, suffix, pack, _ in FORMATS:
            clean.append((self.put(pack(gnu([(LONG_FILE, b"clean")])), suffix), fmt))
            blocked.append(self.put(pack(sparse + END), suffix))
        results = self.f.scan([self.f.inputs], 3)
        for path, fmt in clean:
            self.assert_clean(results[path], fmt, 2 if fmt == "bzip2" else 1)
        for path in blocked:
            self.f.assert_unscannable(results[path], "unsupported")

        infected = self.put(bz2.compress(detected + END), ".tar.bz2")
        results = self.f.scan([self.f.inputs], 1)
        self.f.assert_detected(results[infected], "(bzip2 data)!test.com")
        for path in blocked:
            self.f.assert_unscannable(results[path], "unsupported")
        self.assertFalse(self.f.store.exists())


if __name__ == "__main__":
    unittest.main()
