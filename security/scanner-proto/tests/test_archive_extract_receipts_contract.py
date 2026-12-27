#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for optional archive extraction receipts."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
HOOK = PROTO / "archive_scan_hook.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _eicar() -> bytes:
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class ArchiveExtractReceiptsContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-receipts-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.stage = self.tmp / "private-staging"
        self.stage.mkdir(mode=0o700)
        self.store = self.tmp / "receipts" / "receipts.jsonl"
        self.entries = {
            "confidential/clean-member.txt": b"synthetic clean document",
            "confidential/detected-member.com": _eicar(),
            "confidential/uninspected-member.gz": b"\x1f\x8b\x08\x00synthetic",
        }
        self.zip = self.tmp / "confidential-archive.zip"
        with zipfile.ZipFile(self.zip, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, data in self.entries.items():
                zf.writestr(name, data)
        self.tar = self.tmp / "confidential-archive.tar"
        with tarfile.open(self.tar, "w") as tf:
            for name, data in self.entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env.update(HOME=str(self.tmp / "home"), XDG_STATE_HOME=str(self.tmp / "state"),
                        PYTHONDONTWRITEBYTECODE="1")
        self.hook = _load("archive_receipts_hook", HOOK)
        self.receipts = _load("archive_receipts_store", PROTO / "app_receipts.py")
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)

    def args(self, member: str, store: str | Path | None = None,
             archive: Path | None = None, extra: tuple[str, ...] = ()) -> list[str]:
        args = ["extract", "--staging-root", str(self.stage), *extra]
        if store is not None:
            args += ["--receipts-store", str(store)]
        return args + ["--", str(archive or self.zip), member]

    def run_cli(self, member: str, store: str | Path | None = None,
                archive: Path | None = None, extra: tuple[str, ...] = ()):
        return subprocess.run(
            [sys.executable, "-B", str(HOOK), *self.args(member, store, archive, extra)],
            cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=60,
        )

    def records(self) -> list[dict]:
        if not self.store.exists():
            return []
        return [json.loads(line) for line in self.store.read_text().splitlines()]

    def clear_stage(self) -> None:
        for child in self.stage.iterdir():
            shutil.rmtree(child)

    def test_disabled_by_default_and_listing_writes_nothing(self) -> None:
        with mock.patch.object(self.hook, "_load_extraction_receipts",
                               side_effect=AssertionError("receipts must stay disabled")):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.hook.main(self.args("confidential/clean-member.txt")), 0)
                self.assertEqual(self.hook.main(self.args("confidential/detected-member.com")), 1)
                self.assertEqual(self.hook.main(["inspect", str(self.zip)]), 0)
            doc = self.hook.extract_and_scan_member(
                self.zip, "confidential/clean-member.txt",
                staging_root=self.stage, scanner_fn=lambda _: "clean")
        self.assertEqual(doc["verdict"], "clean")
        result = self.run_cli("confidential/clean-member.txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertFalse(self.store.parent.exists())
        self.assertFalse((self.tmp / "state").exists())
        self.assertFalse((self.tmp / "home").exists())
        listing = subprocess.run(
            [sys.executable, "-B", str(HOOK), "inspect", "--receipts-store",
             str(self.store), str(self.zip)],
            cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(listing.returncode, 2)
        self.assertFalse(self.store.exists())

    def test_zip_and_tar_results_are_recorded_without_names(self) -> None:
        cases = [
            ("confidential/clean-member.txt", 0, "clean"),
            ("confidential/detected-member.com", 1, "denied"),
            ("confidential/uninspected-member.gz", 3, "denied"),
            ("confidential/missing-member.txt", 2, "denied"),
            ("../confidential/escape.txt", 2, "denied"),
        ]
        expected = []
        for archive in (self.zip, self.tar):
            before = archive.read_bytes()
            for member, code, outcome in cases:
                with self.subTest(archive=archive.suffix, member=member):
                    result = self.run_cli(member, self.store, archive)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertNotIn("receipt write failed", result.stderr)
                    expected.append(outcome)
                    self.assertEqual([r["outcome"] for r in self.records()], expected)
                    if code == 0:
                        self.assertEqual(Path(json.loads(result.stdout)["extracted_path"]).read_bytes(),
                                         self.entries[member])
                    else:
                        self.assertEqual(result.stdout, "")
                        self.assertEqual(list(self.stage.iterdir()), [])
                    self.clear_stage()
            self.assertEqual(archive.read_bytes(), before)

        invalid = self.tmp / "confidential-invalid.zip"
        invalid.write_bytes(b"not an archive")
        self.assertEqual(self.run_cli("confidential/clean-member.txt", self.store, invalid).returncode, 2)
        keys = self.tmp / "keys"
        keys.mkdir()
        self.assertEqual(self.run_cli("confidential/clean-member.txt", self.store,
                                      extra=("--keys", str(keys))).returncode, 2)
        records = self.records()
        self.assertEqual([r["outcome"] for r in records], expected + ["denied", "denied"])
        for record in records:
            self.assertEqual(self.receipts.validate_receipt(record), [])
            self.assertEqual(record["event_type"], "scan_verdict")
            self.assertIs(record["telemetry_enabled"], False)
            self.assertEqual(record["app_id"], "archive-scan-hook")
            self.assertEqual(record["resource"], "archive-extract")
        text = self.store.read_text()
        secrets = [str(self.tmp), "confidential", "clean-member", "detected-member",
                   "uninspected-member", "missing-member", "escape.txt", "wcos-arc-",
                   "synthetic clean document"]
        secrets += [hashlib.sha256(data).hexdigest() for data in self.entries.values()]
        for secret in secrets:
            self.assertNotIn(secret, text)

    def test_library_records_each_result_and_preserves_exceptions(self) -> None:
        member = "confidential/clean-member.txt"

        def extract(scanner):
            return self.hook.extract_and_scan_member(
                self.zip, member, staging_root=self.stage,
                scanner_fn=scanner, receipts_store=self.store)

        doc = extract(lambda _: "clean")
        self.assertEqual(Path(doc["extracted_path"]).read_bytes(), self.entries[member])
        self.clear_stage()

        def fail(_):
            raise RuntimeError("confidential scanner failure")

        for scanner, error in [
            (lambda _: "malicious", PermissionError),
            (lambda _: "unscannable", PermissionError),
            (lambda _: "confidential unknown verdict", PermissionError),
            (lambda _: [], PermissionError),
            (fail, RuntimeError),
        ]:
            with self.subTest(error=error):
                with self.assertRaises(error):
                    extract(scanner)
                self.assertEqual(list(self.stage.iterdir()), [])
        self.assertEqual([r["outcome"] for r in self.records()], ["clean"] + ["denied"] * 5)
        self.assertNotIn("confidential", self.store.read_text())

    def test_receipt_failures_do_not_change_extraction(self) -> None:
        corrupt = self.tmp / "corrupt.jsonl"
        corrupt.write_bytes(b"unrelated existing content\n")
        target = self.tmp / "target.jsonl"
        target.write_bytes(b"")
        link = self.tmp / "link.jsonl"
        link.symlink_to(target)
        dangling = self.tmp / "dangling.jsonl"
        dangling.symlink_to(self.tmp / "absent.jsonl")
        blocker = self.tmp / "blocker"
        blocker.write_bytes(b"not a directory")

        stores = [
            corrupt, link, dangling, blocker / "receipts.jsonl",
            self.zip, "relative.jsonl", "",
        ]
        for store in stores:
            for member, code in [
                ("confidential/clean-member.txt", 0),
                ("confidential/detected-member.com", 1),
                ("confidential/uninspected-member.gz", 3),
                ("confidential/missing-member.txt", 2),
            ]:
                with self.subTest(store=str(store), member=member):
                    baseline = self.run_cli(member)
                    self.clear_stage()
                    result = self.run_cli(member, store)
                    self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                    self.assertIn("archive-scan-hook: receipt write failed", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    if code == 0:
                        doc = json.loads(result.stdout)
                        original = json.loads(baseline.stdout)
                        extracted = Path(doc.pop("extracted_path"))
                        original.pop("extracted_path")
                        self.assertEqual(doc, original)
                        self.assertEqual(extracted.read_bytes(), self.entries[member])
                    else:
                        self.assertEqual(result.stdout, "")
                        self.assertEqual(list(self.stage.iterdir()), [])
                        self.assertEqual(
                            result.stderr,
                            baseline.stderr + "archive-scan-hook: receipt write failed\n")
                    self.clear_stage()

        self.assertEqual(corrupt.read_bytes(), b"unrelated existing content\n")
        self.assertEqual(target.read_bytes(), b"")
        self.assertTrue(link.is_symlink())
        self.assertTrue(dangling.is_symlink())
        self.assertFalse((self.tmp / "absent.jsonl").exists())
        self.assertFalse((self.tmp / "relative.jsonl").exists())
        with zipfile.ZipFile(self.zip) as zf:
            self.assertEqual(zf.read("confidential/clean-member.txt"),
                             self.entries["confidential/clean-member.txt"])

    def test_library_write_failure_preserves_result_and_staging(self) -> None:
        writer = self.receipts
        with mock.patch.object(self.hook, "_load_extraction_receipts", return_value=writer):
            with mock.patch.object(writer, "append_receipt", side_effect=OSError("disk full")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    doc = self.hook.extract_and_scan_member(
                        self.zip, "confidential/clean-member.txt",
                        staging_root=self.stage, scanner_fn=lambda _: "clean",
                        receipts_store=self.store)
                    with self.assertRaisesRegex(PermissionError, "malicious"):
                        self.hook.extract_and_scan_member(
                            self.zip, "confidential/detected-member.com",
                            staging_root=self.stage, scanner_fn=lambda _: "malicious",
                            receipts_store=self.store)
        extracted = Path(doc["extracted_path"])
        self.assertEqual(extracted.read_bytes(), self.entries["confidential/clean-member.txt"])
        self.assertEqual(list(self.stage.iterdir()), [extracted.parent])
        self.assertEqual(err.getvalue(), "archive-scan-hook: receipt write failed\n" * 2)

        chosen: list[Path] = []

        def choose(path: Path) -> str:
            chosen.append(path)
            return "clean"

        # Direct the receipt into the staging directory created by this extraction.
        original = self.hook._write_extraction_receipt

        def inside_stage(store, verdict, **kwargs):
            return original(chosen[-1].parent / "receipts.jsonl", verdict, **kwargs)

        with mock.patch.object(self.hook, "_write_extraction_receipt", side_effect=inside_stage):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                doc = self.hook.extract_and_scan_member(
                    self.zip, "confidential/clean-member.txt",
                    staging_root=self.stage, scanner_fn=choose, receipts_store=self.store)
        self.assertIn("receipt write failed", err.getvalue())
        self.assertEqual(os.listdir(Path(doc["extracted_path"]).parent), ["clean-member.txt"])

    def test_output_failure_is_recorded_as_denied(self) -> None:
        class BrokenOutput(io.StringIO):
            def write(self, value):
                raise OSError("output unavailable")

        with contextlib.redirect_stdout(BrokenOutput()), contextlib.redirect_stderr(io.StringIO()):
            code = self.hook.main(self.args("confidential/clean-member.txt", self.store))
        self.assertEqual(code, 2)
        self.assertEqual([r["outcome"] for r in self.records()], ["denied"])
        self.assertEqual(list(self.stage.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
