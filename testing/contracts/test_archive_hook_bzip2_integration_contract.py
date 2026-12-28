#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged archive hook lists and extracts bzip2 tar archives."""
from __future__ import annotations

import bz2
import gzip
import importlib.util
import io
import json
import lzma
from pathlib import Path
import shutil
import sys
import tarfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load_fixture():
    path = ROOT / "testing/contracts/test_archive_hook_compressed_extract_integration_contract.py"
    spec = importlib.util.spec_from_file_location("archive_hook_bzip2_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()
CLEAN = FIXTURE.CLEAN
SUFFIXES = (".tar.bz2", ".tbz2")
LONG = "docs/" + "a" * 120 + "/" + "b" * 110 + ".txt"
LONG_DETECTED = "docs/" + "c" * 120 + "/detected.com"
LONG_NESTED = "docs/" + "d" * 120 + "/nested.zip"


def gnu(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, body, *kind in entries:
            info = tarfile.TarInfo(name)
            info.size = len(body)
            if kind:
                info.type = kind[0]
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


class ArchiveHookBzip2IntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ArchiveHookCompressedExtractIntegrationContract(
            "test_clean_members_are_listed_and_extracted_separately")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.addCleanup(self.f.tearDown)

    def members(self):
        marker = FIXTURE.eicar()
        return {
            "docs/clean.txt": CLEAN,
            LONG: CLEAN + b"long name\n",
            "empty.txt": b"",
            LONG_DETECTED: marker,
            LONG_NESTED: FIXTURE.zipped("inner.com", marker),
            "broken.zip": b"PK\x03\x04broken",
        }

    def raw(self):
        return gnu([("docs", b"", tarfile.DIRTYPE), *self.members().items()])

    def inspect(self, archive):
        return self.f.run_cmd(self.f.command("inspect", archive))

    def assert_listed(self, archive, names):
        result = self.inspect(archive)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        doc = json.loads(result.stdout)
        self.assertEqual(doc["format"], "tar")
        self.assertEqual([entry["name"] for entry in doc["entries"]], list(names))
        self.assertNotIn(FIXTURE.eicar().decode(), result.stdout)

    def test_clean_members_with_gnu_long_names_are_listed_and_extracted(self):
        raw = self.raw()
        self.assertIn(b"././@LongLink", raw)
        self.assertIn(b"ustar  \0", raw)
        for suffix in SUFFIXES:
            with self.subTest(suffix=suffix):
                data = bz2.compress(raw[:700]) + bz2.compress(b"") + bz2.compress(raw[700:])
                archive = self.f.put(data, suffix)
                self.assert_listed(archive, self.members())
                self.f.assert_no_new_files()
                extracted = []
                for member in ("docs/clean.txt", LONG, "empty.txt"):
                    extracted.append(self.f.assert_extracted(
                        self.f.extract(archive, member), member, self.members()[member]))
                self.assertEqual(len({path.parent for path in extracted}), len(extracted))
                for path in extracted:
                    shutil.rmtree(path.parent)
                self.f.assert_no_new_files()

    def test_detections_and_unscannable_members_preserve_previous_extraction(self):
        for suffix in SUFFIXES:
            with self.subTest(suffix=suffix):
                archive = self.f.put(bz2.compress(self.raw()), suffix)
                previous = self.f.assert_extracted(
                    self.f.extract(archive, LONG), LONG, self.members()[LONG])
                existing = {previous: self.members()[LONG]}
                for member, code in (
                    (LONG_DETECTED, 1),
                    (LONG_NESTED, 1),
                    ("broken.zip", 3),
                ):
                    with self.subTest(member=member):
                        self.f.assert_blocked(self.f.extract(archive, member), code, existing)
                shutil.rmtree(previous.parent)
                self.f.assert_no_new_files()

    def assert_rejected(self, data, suffix, existing):
        archive = self.f.put(data, suffix)
        self.f.assert_blocked(self.inspect(archive), 2, existing)
        self.f.assert_blocked(self.f.extract(archive, LONG), 2, existing)
        fresh = self.f.base / "new-staging"
        self.f.assert_blocked(self.f.extract(archive, LONG, staging=fresh), 2, existing)
        self.assertFalse(fresh.exists())

    def test_mismatched_extensions_are_rejected(self):
        raw = gnu([(LONG, CLEAN)])
        compressed = bz2.compress(raw)
        previous = self.f.assert_extracted(
            self.f.extract(self.f.put(compressed, ".tar.bz2"), LONG), LONG, CLEAN)
        existing = {previous: CLEAN}
        wrong = {
            "tar": raw,
            "zip": FIXTURE.zipped(LONG, CLEAN),
            "gzip": gzip.compress(raw),
            "xz": lzma.compress(raw),
        }
        for suffix in SUFFIXES:
            for label, data in wrong.items():
                with self.subTest(suffix=suffix, content=label):
                    self.assert_rejected(data, suffix, existing)
        for suffix in (".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".zip"):
            with self.subTest(suffix=suffix, content="bzip2"):
                self.assert_rejected(compressed, suffix, existing)

    def test_damaged_and_unsafe_archives_are_rejected(self):
        raw = gnu([(LONG, CLEAN)])
        valid = bz2.compress(raw)
        corrupt = bytearray(valid)
        corrupt[-5] ^= 0xFF
        cases = {
            "truncated": valid[:-1],
            "checksum": bytes(corrupt),
            "trailing data": valid + b"unexpected",
            "truncated tar": bz2.compress(raw[:600]),
            "sparse": bz2.compress(gnu([
                (LONG, CLEAN), ("sparse", b"", tarfile.GNUTYPE_SPARSE)])),
            "long traversal": bz2.compress(gnu([
                (LONG, CLEAN), ("a" * 120 + "/../../escape.txt", CLEAN)])),
        }
        for suffix in SUFFIXES:
            for label, data in cases.items():
                with self.subTest(suffix=suffix, case=label):
                    self.assert_rejected(data, suffix, {})
        self.assertFalse((self.f.base / "escape.txt").exists())


if __name__ == "__main__":
    unittest.main()
