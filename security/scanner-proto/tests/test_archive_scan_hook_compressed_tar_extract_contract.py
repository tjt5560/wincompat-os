#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for scan-before-open extraction from gzip and xz tar archives."""

from __future__ import annotations

import gzip
import hashlib
import shutil
import stat
import zipfile
import importlib.util
import io
import json
import lzma
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("archive_scan_hook_compressed_extract", HOOK)
assert spec and spec.loader
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)


def xz(data: bytes, dictionary: int = 4096) -> bytes:
    c = lzma.LZMACompressor(
        format=lzma.FORMAT_XZ,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dictionary}],
    )
    return c.compress(data) + c.flush()


CODECS = (
    (".tar.gz", gzip.compress),
    (".tar.xz", xz),
)


def tar(entries, fmt=tarfile.PAX_FORMAT, global_pax=None) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt, pax_headers=global_pax) as archive:
        for entry in entries:
            name, body = entry[:2]
            info = tarfile.TarInfo(name)
            info.size = len(body)
            if len(entry) > 2:
                info.type = entry[2]
            if len(entry) > 3:
                info.pax_headers = entry[3]
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


def block(data: bytes) -> bytes:
    return data + bytes((-len(data)) % 512)


def raw_header(name: bytes, body: bytes = b"", kind: bytes = b"0", size=None,
               link: bytes = b"", gnu: bool = False) -> bytes:
    info = tarfile.TarInfo("placeholder")
    info.type = kind
    info.size = len(body) if size is None else size
    h = bytearray(info.tobuf(format=tarfile.USTAR_FORMAT))
    h[:100] = name.ljust(100, b"\0")
    h[157:257] = link.ljust(100, b"\0")
    if gnu:
        h[257:265] = b"ustar  \0"
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + block(body)


def pax_record(key: str, value: str) -> bytes:
    content = f" {key}={value}\n".encode()
    n = len(content) + 1
    while len(str(n)) + len(content) != n:
        n = len(str(n)) + len(content)
    return str(n).encode() + content


END = bytes(1024)


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def zipped(name: str, body: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(name, body)
    return out.getvalue()


class TestCompressedTarExtractContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing")

    def write(self, data, suffix):
        path = self.root / ("archive" + suffix)
        path.write_bytes(data)
        return path

    def cli(self, path, member, *extra, hook_path=HOOK):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HOME"] = str(self.root / "home")
        env["XDG_STATE_HOME"] = str(self.root / "state")
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(hook_path),
             "extract", "--staging-root", str(self.stage), *extra, "--", str(path), member],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=60,
        )

    def extract(self, path, member, scanner, **kwargs):
        return hook.extract_and_scan_member(
            path, member, staging_root=self.stage, scanner_fn=scanner, **kwargs)

    def assert_clean_stage(self):
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")

    def assert_blocked(self, result, code):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assert_clean_stage()

    def test_clean_members_are_returned_from_isolated_staging(self):
        long_name = "docs/" + "n" * 120 + ".txt"
        entries = {
            "docs/clean.txt": b"synthetic clean document",
            "-leading.txt": b"leading dash",
            "empty.txt": b"",
            long_name: os.urandom(70000),
            "nested.zip": zipped("inner.txt", b"inner clean document"),
        }
        for fmt in (tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            raw = tar([("docs", b"", tarfile.DIRTYPE), *entries.items()], fmt)
            for suffix, compress in CODECS:
                data = compress(raw[:1024]) + compress(raw[1024:])
                path = self.write(data, suffix)
                for member, body in entries.items():
                    with self.subTest(fmt=fmt, suffix=suffix, member=member):
                        result = self.cli(path, member)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        doc = json.loads(result.stdout)
                        out = Path(doc["extracted_path"])
                        self.assertEqual(out.parent.parent, self.stage)
                        self.assertTrue(out.parent.name.startswith("wcos-arc-"))
                        self.assertEqual(out.name, Path(member).name)
                        self.assertEqual(list(out.parent.iterdir()), [out])
                        self.assertEqual(out.read_bytes(), body)
                        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o400)
                        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
                        self.assertEqual(doc["verdict"], "clean")
                        self.assertEqual(doc["member"], member)
                        self.assertEqual(doc["sha256"], hashlib.sha256(body).hexdigest())
                        self.assertEqual(doc["byte_size"], len(body))
                        shutil.rmtree(out.parent)
                self.assertEqual(path.read_bytes(), data)
        self.assert_clean_stage()

    def test_detected_unscannable_and_failed_scans_remove_member(self):
        marker = eicar()
        entries = [
            ("clean.txt", b"clean"),
            ("detected.com", marker),
            ("nested.zip", zipped("inner.com", marker)),
            ("broken.zip", b"PK\x03\x04broken"),
        ]
        for suffix, compress in CODECS:
            path = self.write(compress(tar(entries)), suffix)
            for member, code in (("detected.com", 1), ("nested.zip", 1), ("broken.zip", 3)):
                with self.subTest(suffix=suffix, member=member):
                    self.assert_blocked(self.cli(path, member), code)
            self.assert_blocked(
                self.cli(path, "clean.txt", "--hashes", str(self.root / "missing.json")), 2)
            isolated = self.root / ("isolated" + suffix)
            isolated.mkdir()
            copied = isolated / HOOK.name
            shutil.copy2(HOOK, copied)
            self.assert_blocked(self.cli(path, "clean.txt", hook_path=copied), 2)

            result = self.cli(path, "clean.txt")
            self.assertEqual(result.returncode, 0, result.stderr)
            shutil.rmtree(Path(json.loads(result.stdout)["extracted_path"]).parent)

    def test_library_scanner_verdicts_and_changes_fail_closed(self):
        marker = eicar()
        raw = tar([("clean.txt", b"clean"), ("detected.com", marker)])
        for suffix, compress in CODECS:
            path = self.write(compress(raw), suffix)

            def scan(staged):
                self.assertEqual(staged.parent.parent, self.stage)
                self.assertTrue(staged.is_file())
                return "malicious" if marker in staged.read_bytes() else "clean"

            with self.assertRaises(PermissionError):
                self.extract(path, "detected.com", scan)
            self.assert_clean_stage()

            for verdict in ("malicious", "suspicious", "unscannable", "error", None, True, ""):
                with self.subTest(suffix=suffix, verdict=verdict):
                    with self.assertRaises(PermissionError):
                        self.extract(path, "clean.txt", lambda _p, v=verdict: v)
                    self.assert_clean_stage()

            for error in (RuntimeError("scanner failed"), InterruptedError("interrupted")):
                def fail(_path, error=error):
                    raise error
                with self.assertRaises(type(error)):
                    self.extract(path, "clean.txt", fail)
                self.assert_clean_stage()

            def change(staged):
                staged.chmod(0o600)
                staged.write_bytes(b"other")
                return "clean"

            def replace(staged):
                staged.unlink()
                staged.symlink_to(self.sentinel)
                return "clean"

            for scanner in (change, replace):
                with self.assertRaises((ValueError, OSError)):
                    self.extract(path, "clean.txt", scanner)
                self.assert_clean_stage()

    def test_invalid_archives_are_rejected_before_staging(self):
        good = raw_header(b"clean.txt", b"clean")
        cases = [
            good + raw_header(b"../escape", b"x") + END,
            good + raw_header(b"/absolute", b"x") + END,
            good + raw_header(b"clean.txt", b"duplicate") + END,
            good + raw_header(b"PaxHeader", pax_record("path", "../escape"), b"x")
            + raw_header(b"other", b"x") + END,
            good,
        ]
        for kind in (b"1", b"2", b"3", b"4", b"6", b"S"):
            cases.append(good + raw_header(b"special", kind=kind) + END)
        cases.append(good + END + b"unexpected")

        for suffix, compress in CODECS:
            valid = compress(good + END)
            corrupt = bytearray(valid)
            corrupt[-5] ^= 0xFF
            archives = [compress(c) for c in cases]
            archives += [valid[:-4], bytes(corrupt), valid + b"trailing", b"", compress(b"not tar")]
            for i, data in enumerate(archives):
                with self.subTest(suffix=suffix, case=i):
                    path = self.write(data, suffix)
                    scanner = mock.Mock(return_value="clean")
                    new_stage = self.root / "new-stage"
                    with self.assertRaises(ValueError):
                        hook.extract_and_scan_member(
                            path, "clean.txt", staging_root=new_stage, scanner_fn=scanner)
                    scanner.assert_not_called()
                    self.assertFalse(new_stage.exists())

            path = self.write(compress(tar([("docs", b"", tarfile.DIRTYPE),
                                            ("docs/clean.txt", b"clean")])), suffix)
            for member in ("docs", "missing", "../docs/clean.txt", "/docs/clean.txt",
                           "docs\\clean.txt"):
                with self.subTest(suffix=suffix, member=member):
                    scanner = mock.Mock(return_value="clean")
                    with self.assertRaises((ValueError, KeyError)):
                        self.extract(path, member, scanner)
                    scanner.assert_not_called()
                    self.assert_clean_stage()
        self.assertFalse((self.root / "escape").exists())

    def test_listing_limits_also_apply_to_extraction(self):
        raw = tar([("a", b"a" * 100), ("b", b"b" * 100)])
        for suffix, compress in CODECS:
            path = self.write(compress(raw), suffix)
            for name, value in (
                ("MAX_ENTRIES", 1),
                ("MAX_TOTAL_UNCOMPRESSED", len(raw) - 1),
                ("MAX_MEMBER_BYTES", 99),
                ("MAX_ARCHIVE_BYTES", 10),
                ("LISTING_MAX_MEMORY", 1024),
                ("LISTING_MAX_HEADER_BYTES", 512),
                ("LISTING_MAX_SECONDS", -1),
            ):
                with self.subTest(suffix=suffix, limit=name):
                    scanner = mock.Mock(return_value="clean")
                    with mock.patch.object(hook, name, value):
                        with self.assertRaises(ValueError):
                            self.extract(path, "a", scanner)
                    scanner.assert_not_called()
                    self.assert_clean_stage()

            bomb = self.write(compress(tar([("zeros", bytes(256 * 1024))])), suffix)
            with mock.patch.object(hook, "LISTING_RATIO_FLOOR", 1024):
                with self.assertRaisesRegex(ValueError, "ratio"):
                    self.extract(bomb, "zeros", mock.Mock(return_value="clean"))
            self.assert_clean_stage()

        path = self.write(xz(raw, dictionary=128 * 1024 * 1024), ".tar.xz")
        with self.assertRaisesRegex(ValueError, "memory"):
            self.extract(path, "a", mock.Mock(return_value="clean"))
        self.assert_clean_stage()

    def test_extraction_uses_validated_snapshot_and_preserves_existing_files(self):
        for suffix, compress in CODECS:
            path = self.write(compress(tar([("a.txt", b"original")])), suffix)
            original_mkdir = hook.tempfile.mkdtemp

            def replace_archive(*args, **kwargs):
                path.write_bytes(compress(tar([("a.txt", b"replaced")])))
                return original_mkdir(*args, **kwargs)

            with mock.patch.object(hook.tempfile, "mkdtemp", side_effect=replace_archive):
                first = self.extract(path, "a.txt", lambda _p: "clean")
            second = self.extract(path, "a.txt", lambda _p: "clean")
            a, b = Path(first["extracted_path"]), Path(second["extracted_path"])
            self.assertNotEqual(a.parent, b.parent)
            self.assertEqual(a.read_bytes(), b"original")
            self.assertEqual(b.read_bytes(), b"replaced")
            shutil.rmtree(a.parent)
            shutil.rmtree(b.parent)
        self.assert_clean_stage()

    def test_optional_receipts_record_extraction_results(self):
        store = self.root / "receipts.jsonl"
        marker = eicar()
        for suffix, compress in CODECS:
            path = self.write(compress(tar([("clean.txt", b"clean"),
                                            ("detected.com", marker)])), suffix)
            result = self.cli(path, "clean.txt", "--receipts-store", str(store))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            shutil.rmtree(Path(json.loads(result.stdout)["extracted_path"]).parent)
            blocked = self.cli(path, "detected.com", "--receipts-store", str(store))
            self.assert_blocked(blocked, 1)
        receipts = [json.loads(line) for line in store.read_text().splitlines()]
        self.assertEqual([r["outcome"] for r in receipts], ["clean", "denied", "clean", "denied"])


if __name__ == "__main__":
    unittest.main()
