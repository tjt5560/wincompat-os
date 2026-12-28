#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged desktop archive hook extracts batches of members."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import unittest
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]

spec = importlib.util.spec_from_file_location(
    "staged_extract_many_fixture",
    ROOT / "testing/contracts/test_archive_hook_compressed_extract_integration_contract.py")
FIXTURE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = FIXTURE
spec.loader.exec_module(FIXTURE)


class StagedArchiveExtractManyIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ArchiveHookCompressedExtractIntegrationContract(
            "test_clean_members_are_listed_and_extracted_separately")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.clean = {
            "docs/a.txt": FIXTURE.CLEAN,
            "other/a.txt": b"different synthetic document with the same name\n",
            "docs/deep/empty.txt": b"",
            "-leading.txt": b"synthetic leading dash\n",
        }

    def archives(self, detected=False):
        entries = dict(self.clean)
        entries["unselected.txt"] = b"not selected"
        if detected:
            entries["last/deep/detected.com"] = FIXTURE.eicar()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
        return [
            self.f.put(out.getvalue(), ".zip"),
            self.f.put(FIXTURE.tar(entries.items()), ".tar"),
            self.f.archive(".tar.gz", FIXTURE.gzip.compress, entries.items()),
        ]

    def extract_many(self, archive, members):
        return self.f.run_cmd(self.f.command(
            "extract-many", "--staging-root", self.f.staging, "--", archive, *members))

    def snapshot(self):
        result = {}
        for path in [self.f.staging, *sorted(self.f.staging.rglob("*"))]:
            mode = stat.S_IMODE(path.lstat().st_mode)
            result[str(path.relative_to(self.f.staging))] = (
                mode, path.read_bytes() if path.is_file() else None)
        return result

    def assert_clean_batch(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
        self.assertEqual(doc["verdict"], "clean")
        self.assertIs(doc["telemetry_enabled"], False)
        root = Path(doc["extracted_dir"])
        self.assertTrue(root.is_absolute())
        self.assertEqual(root.parent, self.f.staging)
        self.assertFalse(root.is_symlink())
        self.assertEqual([m["member"] for m in doc["members"]], list(self.clean))
        self.assertEqual(doc["total_bytes"], sum(len(v) for v in self.clean.values()))

        expected = set(self.clean)
        for name in self.clean:
            expected.update(str(p) for p in PurePosixPath(name).parents if str(p) != ".")
        self.assertEqual({str(p.relative_to(root)) for p in root.rglob("*")}, expected)
        for item in doc["members"]:
            name = item["member"]
            data = self.clean[name]
            path = root / name
            self.assertEqual(Path(item["extracted_path"]), path)
            self.assertEqual(item["verdict"], "clean")
            self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(item["byte_size"], len(data))
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        for directory in [root, *[p for p in root.rglob("*") if p.is_dir()]]:
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertNotIn(FIXTURE.eicar().decode(), result.stdout)
        return root

    def test_staged_hook_extracts_clean_batch_with_folder_structure(self):
        for archive in self.archives(detected=True):
            with self.subTest(archive=archive.name):
                # The detected member is present but not selected.
                root = self.assert_clean_batch(self.extract_many(archive, list(self.clean)))
                self.assertEqual(set(self.f.staging.iterdir()), {self.f.keep, root})
                shutil.rmtree(root)
                self.f.assert_no_new_files()

    def test_generated_eicar_in_last_member_removes_whole_batch(self):
        selected = [*self.clean, "last/deep/detected.com"]
        for archive in self.archives(detected=True):
            with self.subTest(archive=archive.name):
                before = self.snapshot()
                self.f.assert_blocked(self.extract_many(archive, selected), 1)
                self.assertEqual(self.snapshot(), before)

                previous = self.assert_clean_batch(
                    self.extract_many(archive, list(self.clean)))
                before = self.snapshot()
                result = self.extract_many(archive, selected)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.strip())
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn(FIXTURE.eicar().decode(), result.stderr)
                self.assertEqual(self.snapshot(), before)

                retry = self.assert_clean_batch(self.extract_many(archive, list(self.clean)))
                self.assertNotEqual(retry, previous)
                shutil.rmtree(retry)
                shutil.rmtree(previous)
                self.f.assert_no_new_files()


if __name__ == "__main__":
    unittest.main()
