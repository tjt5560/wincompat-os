#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged desktop archive hook lists and extracts CAB archives."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load(
    "staged_cab_fixture",
    "testing/contracts/test_archive_hook_compressed_extract_integration_contract.py")
# Reuse only the generator for synthetic CAB archives; all operations use the installed hook.
GEN = load(
    "staged_cab_generator",
    "security/scanner-proto/tests/test_archive_scan_hook_cab_contract.py")
CLEAN = FIXTURE.CLEAN


class StagedArchiveCabIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ArchiveHookCompressedExtractIntegrationContract(
            "test_clean_members_are_listed_and_extracted_separately")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.reader = self.f.security / "archive_scan.py"
        self.assertEqual(
            self.reader.read_bytes(),
            (ROOT / "security/scanner-proto/archive_scan.py").read_bytes())

    def members(self):
        marker = FIXTURE.eicar()
        return {
            "docs/clean.txt": CLEAN,
            "docs/empty.txt": b"",
            "second.txt": b"second synthetic document\n",
            "detected.com": marker,
            "nested.zip": FIXTURE.zipped("inner.com", marker),
        }

    def data(self, method="mszip"):
        entries = [(name.replace("/", "\\"), body) for name, body in self.members().items()]
        return GEN.make_cab([entries[:2], entries[2:]], method=method)

    def inspect(self, archive):
        return self.f.run_cmd(self.f.command("inspect", archive))

    def test_staged_hook_lists_and_extracts_clean_members(self):
        for method in ("none", "mszip"):
            with self.subTest(method=method):
                archive = self.f.put(self.data(method), ".cab")
                listing = self.inspect(archive)
                self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
                self.assertEqual(listing.stderr, "")
                doc = json.loads(listing.stdout)
                self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                self.assertEqual(doc["format"], "cab")
                self.assertIs(doc["telemetry_enabled"], False)
                self.assertEqual(
                    [(e["name"], e["size"]) for e in doc["entries"]],
                    [(name, len(body)) for name, body in self.members().items()])
                self.assertNotIn(FIXTURE.eicar().decode(), listing.stdout)
                self.f.assert_no_new_files()

                extracted = []
                for member in ("docs/clean.txt", "docs/empty.txt", "second.txt"):
                    extracted.append(self.f.assert_extracted(
                        self.f.extract(archive, member), member, self.members()[member]))
                self.assertEqual(len({p.parent for p in extracted}), 3)
                self.f.assert_no_new_files({p: p.read_bytes() for p in extracted})
                for path in extracted:
                    shutil.rmtree(path.parent)
                self.f.assert_no_new_files()

    def test_generated_eicar_is_blocked_and_leaves_no_extracted_files(self):
        for method in ("none", "mszip"):
            with self.subTest(method=method):
                archive = self.f.put(self.data(method), ".cab")
                for member in ("detected.com", "nested.zip"):
                    self.f.assert_blocked(self.f.extract(archive, member), 1)
                    fresh = self.f.base / "new-staging"
                    self.f.assert_blocked(
                        self.f.extract(archive, member, staging=fresh), 1)
                    self.assertFalse(fresh.exists() and any(fresh.iterdir()))

                previous = self.f.assert_extracted(
                    self.f.extract(archive), "docs/clean.txt", CLEAN)
                existing = {previous: CLEAN}
                for member in ("detected.com", "nested.zip"):
                    self.f.assert_blocked(self.f.extract(archive, member), 1, existing)
                shutil.rmtree(previous.parent)
                self.f.assert_no_new_files()

    def test_invalid_archives_and_missing_scanner_fail_closed(self):
        valid = self.data()
        archive = self.f.put(valid, ".cab")
        previous = self.f.assert_extracted(
            self.f.extract(archive), "docs/clean.txt", CLEAN)
        existing = {previous: CLEAN}
        corrupt = bytearray(valid)
        corrupt[struct.unpack_from("<I", valid, 36)[0]] ^= 0xFF
        cases = {
            "truncated": valid[:-1],
            "damaged": bytes(corrupt),
            "multi-cabinet": GEN.patch(valid, 30, "<H", 1),
            "unsafe path": GEN.make_cab([[
                ("docs\\clean.txt", CLEAN), ("..\\escape.txt", CLEAN)]]),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                bad = self.f.put(data, ".cab")
                self.f.assert_blocked(self.inspect(bad), 2, existing)
                self.f.assert_blocked(self.f.extract(bad), 2, existing)
        self.assertFalse((self.f.base / "escape.txt").exists())

        with self.f.scanner_override(None):
            self.f.assert_blocked(self.f.extract(archive), 2, existing)

        original = self.reader.read_bytes()
        self.reader.unlink()
        try:
            for result in (self.inspect(archive), self.f.extract(archive)):
                self.f.assert_blocked(result, 2, existing)
                self.assertIn("reader is unavailable", result.stderr)
        finally:
            self.reader.write_bytes(original)

        retry = self.f.assert_extracted(
            self.f.extract(archive), "docs/clean.txt", CLEAN)
        shutil.rmtree(retry.parent)
        shutil.rmtree(previous.parent)
        self.f.assert_no_new_files()


if __name__ == "__main__":
    unittest.main()
