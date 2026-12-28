#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged desktop archive hook lists and extracts 7z archives."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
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
    "staged_7z_fixture",
    "testing/contracts/test_archive_hook_compressed_extract_integration_contract.py")
# Reuse only the generator for synthetic 7z archives; all operations use the installed hook.
GEN = load(
    "staged_7z_generator",
    "security/scanner-proto/tests/test_archive_scan_hook_7z_contract.py")
CLEAN = FIXTURE.CLEAN


class StagedArchive7zIntegrationContract(unittest.TestCase):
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
            "docs/second.txt": b"second synthetic document\n",
            "empty.txt": b"",
            "detected.com": marker,
            "nested.zip": FIXTURE.zipped("inner.com", marker),
        }

    def archive(self, solid=True, entries=None, **options):
        if entries is None:
            entries = [("docs", None), *self.members().items()]
        return self.f.put(GEN.make_7z(entries, solid=solid, **options), ".7z")

    def inspect(self, archive):
        return self.f.run_cmd(self.f.command("inspect", archive))

    def previous(self, archive):
        path = self.f.assert_extracted(
            self.f.extract(archive), "docs/clean.txt", CLEAN)
        return path, {path: CLEAN}

    def test_installed_hook_lists_and_extracts_solid_and_non_solid_archives(self):
        for solid, encoded in ((True, False), (False, False), (True, True), (False, True)):
            with self.subTest(solid=solid, encoded=encoded):
                archive = self.archive(solid=solid, encoded=encoded)
                listing = self.inspect(archive)
                self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
                self.assertEqual(listing.stderr, "")
                doc = json.loads(listing.stdout)
                self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                self.assertEqual(doc["format"], "7z")
                self.assertIs(doc["telemetry_enabled"], False)
                self.assertEqual(
                    [(e["name"], e["size"]) for e in doc["entries"]],
                    [(name, len(body)) for name, body in self.members().items()])
                self.assertNotIn(FIXTURE.eicar().decode(), listing.stdout)
                self.f.assert_no_new_files()

                extracted = []
                for member in ("docs/clean.txt", "docs/second.txt", "empty.txt"):
                    extracted.append(self.f.assert_extracted(
                        self.f.extract(archive, member), member, self.members()[member]))
                self.assertEqual(len({p.parent for p in extracted}), 3)
                existing = {p: p.read_bytes() for p in extracted}
                self.f.assert_no_new_files(existing)
                for path in extracted:
                    shutil.rmtree(path.parent)
                self.f.assert_no_new_files()

    def test_detected_members_leave_no_extracted_files(self):
        for solid in (True, False):
            with self.subTest(solid=solid):
                archive = self.archive(solid=solid)
                for member in ("detected.com", "nested.zip"):
                    self.f.assert_blocked(self.f.extract(archive, member), 1)
                previous, existing = self.previous(archive)
                for member in ("detected.com", "nested.zip"):
                    self.f.assert_blocked(self.f.extract(archive, member), 1, existing)
                shutil.rmtree(previous.parent)
                self.f.assert_no_new_files()

    def test_encrypted_and_damaged_archives_are_rejected(self):
        clean = self.archive()
        previous, existing = self.previous(clean)
        for solid in (True, False):
            entries = [("docs/clean.txt", CLEAN), ("other.txt", b"other synthetic content")]
            valid = GEN.make_7z(entries, method="copy", solid=solid)
            content = bytearray(valid)
            content[32 + len(CLEAN)] ^= 1
            header = bytearray(valid)
            header[-1] ^= 1
            cases = {
                "encrypted contents": GEN.make_7z(entries, method="aes", solid=solid),
                "encrypted header": GEN.make_7z(
                    entries, solid=solid, encoded=True, encoded_method="aes"),
                "truncated": valid[:-1],
                "truncated signature": valid[:6],
                "damaged contents": bytes(content),
                "damaged header": bytes(header),
                "trailing data": valid + b"unexpected",
                "unsafe path": GEN.make_7z(
                    [*entries, ("../escape.txt", CLEAN)], solid=solid),
            }
            for label, data in cases.items():
                with self.subTest(solid=solid, case=label):
                    archive = self.f.put(data, ".7z")
                    self.f.assert_blocked(self.inspect(archive), 2, existing)
                    self.f.assert_blocked(self.f.extract(archive), 2, existing)
                    fresh = self.f.base / "new-staging"
                    self.f.assert_blocked(
                        self.f.extract(archive, staging=fresh), 2, existing)
                    self.assertFalse(fresh.exists())
        self.assertFalse((self.f.base / "escape.txt").exists())
        shutil.rmtree(previous.parent)
        self.f.assert_no_new_files()

    def test_cancellation_during_scan_removes_extracted_files(self):
        ready = self.f.base / "scan-ready.json"
        wrapper = (
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            f"ready = Path({str(ready)!r})\n"
            "staged = Path(sys.argv[-1])\n"
            "pending = ready.with_suffix('.tmp')\n"
            "pending.write_text(json.dumps({\n"
            "    'hook': os.getppid(), 'scanner': os.getpid(),\n"
            "    'staged': str(staged), 'exists': staged.is_file()}))\n"
            "pending.replace(ready)\n"
            "time.sleep(60)\n"
        )
        for solid in (True, False):
            archive = self.archive(solid=solid)
            for signum in (signal.SIGTERM, signal.SIGINT):
                with self.subTest(solid=solid, signal=signum.name):
                    ready.unlink(missing_ok=True)
                    with self.f.scanner_override(wrapper):
                        proc = subprocess.Popen(
                            self.f.extract_command(archive, "docs/clean.txt"),
                            cwd=self.f.work, env=self.f.env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)
                        try:
                            deadline = time.monotonic() + 30
                            while not ready.exists():
                                if proc.poll() is not None or time.monotonic() > deadline:
                                    self.fail("extraction did not reach the scanner")
                                time.sleep(0.02)
                            state = json.loads(ready.read_text(encoding="utf-8"))
                            self.assertTrue(state["exists"])
                            staged = Path(state["staged"])
                            self.assertEqual(staged.parent.parent, self.f.staging)
                            self.assertEqual(staged.read_bytes(), CLEAN)
                            os.kill(state["hook"], signum)
                            stdout, stderr = proc.communicate(timeout=5)
                            self.assertEqual(proc.returncode, 2, stdout + stderr)
                            self.assertEqual(stdout, "")
                            self.assertTrue(
                                stderr.startswith(
                                    "archive-scan-hook: extraction interrupted\n"),
                                stderr)
                            self.f.assert_no_new_files()
                            scanner = Path(f"/proc/{state['scanner']}/stat")
                            try:
                                status = scanner.read_text().rsplit(")", 1)[1].split()[0]
                            except FileNotFoundError:
                                status = "Z"
                            self.assertEqual(status, "Z", "cancelled scanner is still running")
                        finally:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.communicate()
                    retry = self.f.assert_extracted(
                        self.f.extract(archive), "docs/clean.txt", CLEAN)
                    shutil.rmtree(retry.parent)
                    self.f.assert_no_new_files()

    def test_missing_installed_reader_fails_closed(self):
        archives = [self.archive(solid=solid) for solid in (True, False)]
        previous, existing = self.previous(archives[0])
        original = self.reader.read_bytes()
        self.reader.unlink()
        try:
            for archive in archives:
                with self.subTest(archive=archive.name):
                    listing = self.inspect(archive)
                    self.f.assert_blocked(listing, 2, existing)
                    self.assertIn("reader is unavailable", listing.stderr)
                    extracted = self.f.extract(archive)
                    self.f.assert_blocked(extracted, 2, existing)
                    self.assertIn("reader is unavailable", extracted.stderr)
                    fresh = self.f.base / "new-staging"
                    self.f.assert_blocked(
                        self.f.extract(archive, staging=fresh), 2, existing)
                    self.assertFalse(fresh.exists())

            zipped = self.f.put(FIXTURE.zipped("docs/clean.txt", CLEAN), ".zip")
            listing = self.inspect(zipped)
            self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
            self.assertEqual(json.loads(listing.stdout)["format"], "zip")
            self.f.assert_no_new_files(existing)
        finally:
            self.reader.write_bytes(original)

        for archive in archives:
            listing = self.inspect(archive)
            self.assertEqual(listing.returncode, 0, listing.stdout + listing.stderr)
            restored = self.f.assert_extracted(
                self.f.extract(archive), "docs/clean.txt", CLEAN)
            shutil.rmtree(restored.parent)
        shutil.rmtree(previous.parent)
        self.f.assert_no_new_files()


if __name__ == "__main__":
    unittest.main()
