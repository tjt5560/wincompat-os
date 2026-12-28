#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged scanner reports verdicts for synthetic gzip files."""
from __future__ import annotations

import gzip
import hashlib
import json
import importlib.util
from pathlib import Path
import sys
import tarfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load_fixture():
    path = ROOT / "testing/contracts/test_scanner_tar_integration_contract.py"
    spec = importlib.util.spec_from_file_location("scanner_gzip_tar_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()
eicar = FIXTURE.eicar
tar = FIXTURE.tar


def gz(data):
    return gzip.compress(data, mtime=0)


def flip(data, offset):
    damaged = bytearray(data)
    damaged[offset] ^= 1
    return bytes(damaged)


class ScannerGzipIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ScannerTarIntegrationContract(
            "test_clean_archives_and_nested_clean_archives")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def put(self, data, suffix=".gz"):
        path = self.f.put(data)
        target = path.with_suffix(suffix)
        path.rename(target)
        return target

    def one(self, data, expected, suffix=".gz", options=()):
        path = self.put(data, suffix)
        return self.f.scan([path], expected, *options)[path]

    def assert_clean(self, result, members):
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["detections"], [])
        self.assertNotIn("not_inspected", result)
        self.assertEqual(result["archive"]["format"], "gzip")
        self.assertEqual(result["archive"]["members"], members)
        self.assertEqual(result["archive"].get("problems", []), [])

    def test_clean_gzip_tar_gz_and_concatenated_members(self):
        clean_tar = tar([
            ("folder/", b"", tarfile.DIRTYPE),
            ("folder/readme.txt", b"synthetic clean document"),
        ])
        cases = [
            ("plain", gz(b"synthetic clean document"), ".gz", 1),
            ("empty", gz(b""), ".gz", 1),
            ("concatenated", gz(b"first ") + gz(b"") + gz(b"second"), ".gz", 3),
            ("tar", gz(clean_tar), ".tar.gz", 2),
            ("split tar", gz(clean_tar[:700]) + gz(clean_tar[700:]), ".tar.gz", 3),
            ("pax tar", gz(tar([("a" * 120, b"hello")], fmt=tarfile.PAX_FORMAT)),
             ".tar.gz", 2),
        ]
        for label, data, suffix, members in cases:
            with self.subTest(case=label):
                self.assert_clean(self.one(data, 0, suffix), members)

    def test_eicar_is_detected_in_single_concatenated_and_nested_data(self):
        sample = eicar()
        infected = tar([("test.com", sample)])
        cases = [
            (gz(sample), ".gz", "(gzip data)"),
            (gz(sample[:20]) + gz(b"") + gz(sample[20:]), ".gz", "(gzip data)"),
            (gz(infected), ".tar.gz", "(gzip data)!test.com"),
            (gz(infected[:700]) + gz(infected[700:]), ".tar.gz", "(gzip data)!test.com"),
            (gz(tar([("inner.gz", gz(sample))])), ".tar.gz",
             "(gzip data)!inner.gz!(gzip data)"),
            (gz(gz(sample)), ".gz", "(gzip data)!(gzip data)"),
        ]
        for index, (data, suffix, member) in enumerate(cases):
            with self.subTest(case=index, member=member):
                result = self.one(data, 1, suffix)
                self.f.assert_detected(result, member)
                self.assertEqual(result["archive"]["format"], "gzip")
                self.assertEqual(result["archive"].get("problems", []), [])

        combined = b"first member\n" + sample
        hashes = self.f.base / "hashes.json"
        hashes.write_text(json.dumps({
            "format": "wcos-hash-list-v1",
            "sha256": {hashlib.sha256(combined).hexdigest(): "Synthetic combined sample"},
        }), encoding="utf-8")
        result = self.one(gz(b"first member\n") + gz(sample), 1,
                          options=("--hashes", hashes))
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn(
            {"engine": "sha256", "name": "Synthetic combined sample", "member": "(gzip data)"},
            result["detections"])
        self.assertEqual(result["archive"].get("problems", []), [])

    def test_damaged_gzip_and_tar_gz_are_unscannable(self):
        for suffix, payload in (
            (".gz", b"synthetic clean document" * 4),
            (".tar.gz", tar([("a.txt", b"hello")])),
        ):
            data = gz(payload)
            invalid = bytearray(data)
            invalid[10] = 0xFF
            cases = [
                ("truncated header", data[:5], "corrupt"),
                ("truncated content", data[:len(data) // 2], "corrupt"),
                ("truncated footer", data[:-1], "corrupt"),
                ("checksum", flip(data, -8), "corrupt"),
                ("length", flip(data, -4), "corrupt"),
                ("invalid compressed data", bytes(invalid), "corrupt"),
                ("trailing data", data + b"unexpected", "corrupt"),
                ("truncated second member", data + gz(b"second")[:-2], "corrupt"),
                ("damaged second member", data + flip(gz(b"second"), -8), "corrupt"),
            ]
            for label, sample, code in cases:
                with self.subTest(suffix=suffix, case=label):
                    self.f.assert_unscannable(self.one(sample, 3, suffix), code)

        inner = tar([("a.txt", b"hello")])[:600]
        self.f.assert_unscannable(self.one(gz(inner), 3, ".tar.gz"), "corrupt")
        linked = tar([("link", b"", tarfile.SYMTYPE)])
        self.f.assert_unscannable(self.one(gz(linked), 3, ".tar.gz"), "unsupported")

    def test_limits_apply_across_concatenated_members(self):
        first, second = gz(b"a" * 600), gz(b"b" * 600)
        self.assert_clean(self.one(first, 0, options=("--max-archive-members", "1")), 1)
        self.f.assert_unscannable(
            self.one(first + second, 3, options=("--max-archive-members", "1")),
            "limit_members")

        half = gz(bytes(600 * 1024))
        self.assert_clean(self.one(half, 0, options=("--max-archive-expanded-mb", "1")), 1)
        self.f.assert_unscannable(
            self.one(half + half, 3, options=("--max-archive-expanded-mb", "1")),
            "limit_expanded")

        nested = gz(tar([("inner.gz", gz(b"hello"))]))
        self.f.assert_unscannable(
            self.one(nested, 3, ".tar.gz", options=("--max-archive-depth", "1")),
            "limit_depth")

    def test_damaged_files_keep_detections_and_directory_scan_reports_each_verdict(self):
        sample = eicar()
        for data, suffix, member in (
            (gz(sample) + b"unexpected", ".gz", "(gzip data)"),
            (gz(tar([("test.com", sample)]))[:-1], ".tar.gz", "(gzip data)!test.com"),
        ):
            with self.subTest(suffix=suffix):
                result = self.one(data, 1, suffix)
                self.f.assert_detected(result, member)
                self.assertIn("corrupt", [p["code"] for p in result["archive"]["problems"]])
                for path in self.f.inputs.iterdir():
                    path.unlink()

        clean = self.put(gz(b"synthetic clean document"))
        clean_tar = self.put(gz(tar([("../outside.txt", b"hello")])), ".tar.gz")
        damaged = self.put(gz(b"hello")[:-1])
        results = self.f.scan([self.f.inputs], 3)
        self.assert_clean(results[clean], 1)
        self.assert_clean(results[clean_tar], 2)
        self.f.assert_unscannable(results[damaged], "corrupt")

        infected = self.put(gz(tar([("test.com", sample)])), ".tar.gz")
        results = self.f.scan([self.f.inputs], 1)
        self.assert_clean(results[clean], 1)
        self.assert_clean(results[clean_tar], 2)
        self.f.assert_unscannable(results[damaged], "corrupt")
        self.f.assert_detected(results[infected], "(gzip data)!test.com")
        self.assertFalse(self.f.store.exists())


if __name__ == "__main__":
    unittest.main()
