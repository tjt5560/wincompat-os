#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: the staged scanner reports verdicts for synthetic tar archives."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "security/scanner-proto"
STAGE = ROOT / "kernel/systemd-image/desktop/stage_archive_hook.py"


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


def tar(entries, fmt=tarfile.USTAR_FORMAT):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt) as archive:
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


def zipped(name, body):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(name, body)
    return out.getvalue()


class ScannerTarIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-scanner-tar-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.root = self.base / "rootfs"
        self.root.mkdir()
        self.inputs = self.base / "inputs"
        self.inputs.mkdir()
        self.work = self.base / "work"
        self.work.mkdir()
        self.store = self.base / "quarantine"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base / "home"),
            "XDG_STATE_HOME": str(self.base / "state"),
            "TMPDIR": str(self.work),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        staged = self.run_cmd(STAGE, self.root)
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.scanner = self.root / "usr/lib/wcos/security/wcos_scan.py"
        for name in ("wcos_scan.py", "archive_scan.py"):
            self.assertEqual((self.scanner.parent / name).read_bytes(),
                             (SOURCE / name).read_bytes())
        self.counter = 0

    def run_cmd(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-I", "-W", "error::ResourceWarning", *map(str, args)],
            cwd=self.work, env=self.env, capture_output=True, text=True, timeout=90)

    def snapshot(self):
        result = {}
        for path in sorted(self.base.rglob("*")):
            key = str(path.relative_to(self.base))
            if path.is_symlink():
                result[key] = ("link", os.readlink(path))
            elif path.is_file():
                result[key] = ("file", path.read_bytes())
            else:
                result[key] = ("dir", None)
        return result

    def put(self, data):
        self.counter += 1
        path = self.inputs / f"sample-{self.counter}.tar"
        path.write_bytes(data)
        return path

    def scan(self, paths, expected, *options):
        before = self.snapshot()
        result = self.run_cmd(self.scanner, "scan", *paths, "--json",
                              "--store", self.store, *options)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertNotIn(eicar().decode(), result.stdout)
        self.assertEqual(before, self.snapshot(), "scanning changed files or extracted members")
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema_version"], 1)
        expected_files = []
        for path in paths:
            if path.is_dir():
                expected_files.extend(sorted(p for p in path.rglob("*") if p.is_file()))
            else:
                expected_files.append(path)
        self.assertEqual(sorted(r["path"] for r in doc["results"]),
                         sorted(str(p) for p in expected_files))
        verdicts = [r["verdict"] for r in doc["results"]]
        self.assertEqual(doc["summary"]["files_scanned"], len(expected_files))
        self.assertEqual(doc["summary"]["detected"], verdicts.count("malicious"))
        self.assertEqual(doc["summary"]["unscannable"], verdicts.count("unscannable"))
        for item in doc["results"]:
            self.assertEqual(item["sha256"],
                             hashlib.sha256(Path(item["path"]).read_bytes()).hexdigest())
        return {Path(r["path"]): r for r in doc["results"]}

    def one(self, data, expected, *options):
        path = self.put(data)
        return self.scan([path], expected, *options)[path]

    def assert_clean(self, result, members):
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["detections"], [])
        self.assertNotIn("not_inspected", result)
        self.assertEqual(result["archive"]["format"], "tar")
        self.assertEqual(result["archive"]["members"], members)
        self.assertEqual(result["archive"].get("problems", []), [])

    def assert_detected(self, result, member):
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn(
            {"engine": "sha256", "name": "EICAR-Test-File (sha256)", "member": member},
            result["detections"])

    def assert_unscannable(self, result, code):
        self.assertEqual(result["verdict"], "unscannable")
        self.assertEqual(result["detections"], [])
        self.assertEqual(result["reason_code"], code)
        self.assertIn(code, [p["code"] for p in result["archive"]["problems"]])

    def test_clean_archives_and_nested_clean_archives(self):
        for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT):
            with self.subTest(fmt=fmt):
                data = tar([
                    ("folder/", b"", tarfile.DIRTYPE),
                    ("folder/readme.txt", b"synthetic clean document"),
                    ("folder/" + "a" * (110 if fmt == tarfile.PAX_FORMAT else 10), b"another document"),
                    ("empty", b""),
                ], fmt=fmt)
                self.assert_clean(self.one(data, 0), 3)
        inner = tar([("readme.txt", b"synthetic nested document")])
        self.assert_clean(self.one(tar([
            ("inner.tar", inner),
            ("inner.zip", zipped("readme.txt", b"zip document")),
        ]), 0), 4)

    def test_eicar_is_detected_in_direct_and_nested_members(self):
        infected = tar([("test.com", eicar())])
        cases = [
            (infected, "test.com"),
            (tar([("test.com", eicar())], fmt=tarfile.PAX_FORMAT), "test.com"),
            (tar([("inner.tar", infected)]), "inner.tar!test.com"),
            (tar([("inner.zip", zipped("test.com", eicar()))]), "inner.zip!test.com"),
        ]
        for data, member in cases:
            with self.subTest(member=member):
                result = self.one(data, 1)
                self.assert_detected(result, member)
                self.assertEqual(result["archive"].get("problems", []), [])
        outer = self.one(zipped("inner.tar", infected), 1)
        self.assert_detected(outer, "inner.tar!test.com")

    def test_damaged_archives_and_links_are_unscannable(self):
        data = tar([("a.txt", b"a" * 600), ("b.txt", b"second")])
        bad_checksum = bytearray(data)
        bad_checksum[0] ^= 1
        bad_padding = bytearray(data)
        bad_padding[512 + 600] = 1
        cases = [
            ("truncated content", data[:600], "corrupt"),
            ("truncated header", data[:1200], "corrupt"),
            ("missing end", data[:3072], "corrupt"),
            ("checksum", bytes(bad_checksum), "corrupt"),
            ("padding", bytes(bad_padding), "corrupt"),
            ("trailing data", data + b"unexpected trailing data", "corrupt"),
            ("nested damage", tar([("inner.tar", data[:600])]), "corrupt"),
            ("symbolic link", tar([("link", b"", tarfile.SYMTYPE)]), "unsupported"),
            ("hard link", tar([("link", b"", tarfile.LNKTYPE)]), "unsupported"),
            ("fifo", tar([("pipe", b"", tarfile.FIFOTYPE)]), "unsupported"),
        ]
        for label, sample, code in cases:
            with self.subTest(case=label):
                self.assert_unscannable(self.one(sample, 3), code)

        self.assert_unscannable(
            self.one(tar([("outer.tar", tar([("inner.tar", tar([("a", b"hello")]))]))]), 3,
                     "--max-archive-depth", "1"),
            "limit_depth")
        self.assert_unscannable(
            self.one(data, 3, "--max-archive-members", "1"), "limit_members")

    def test_detection_takes_precedence_and_keeps_archive_problems(self):
        cases = [
            (tar([("link", b"", tarfile.SYMTYPE), ("test.com", eicar())]), "unsupported"),
            (tar([("test.com", eicar())]) + b"unexpected trailing data", "corrupt"),
            (tar([("inner.tar", tar([("a", b"hello")])[:600]),
                  ("test.com", eicar())]), "corrupt"),
        ]
        for data, code in cases:
            with self.subTest(code=code):
                result = self.one(data, 1)
                self.assert_detected(result, "test.com")
                self.assertIn(code, [p["code"] for p in result["archive"]["problems"]])

    def test_directory_scan_reports_each_verdict_without_extracting(self):
        clean = self.put(tar([("../outside.txt", b"synthetic clean document")]))
        damaged = self.put(tar([("a.txt", b"hello")])[:600])
        results = self.scan([self.inputs], 3)
        self.assert_clean(results[clean], 1)
        self.assert_unscannable(results[damaged], "corrupt")

        infected = self.put(tar([("test.com", eicar())]))
        results = self.scan([self.inputs], 1)
        self.assert_clean(results[clean], 1)
        self.assert_unscannable(results[damaged], "corrupt")
        self.assert_detected(results[infected], "test.com")
        self.assertFalse(self.store.exists())


if __name__ == "__main__":
    unittest.main()
