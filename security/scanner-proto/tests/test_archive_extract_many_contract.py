#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for all-or-nothing extraction of several archive members."""
from __future__ import annotations

import struct
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
import zlib
from unittest import mock

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("wcos_archive_extract_many", HOOK)
assert spec and spec.loader
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)

def checksum(data: bytes) -> int:
    value = 0
    for i in range(0, len(data) - len(data) % 4, 4):
        value ^= int.from_bytes(data[i:i + 4], "little")
    rest = 0
    for byte in data[len(data) - len(data) % 4:]:
        rest = rest * 256 + byte
    return value ^ rest


def make_cab(folders, *, method="mszip", checksums=True, reserved=False,
             flags=0, cabinet_index=0) -> bytes:
    """folders: list of lists of (name, content[, attributes])."""
    folder_res = 2 if reserved else 0
    data_res = 3 if reserved else 0
    prefix = b""
    if reserved:
        flags |= 4
        prefix = struct.pack("<HBB", 3, folder_res, data_res) + b"abc"
    file_table = bytearray()
    bodies = []
    count = 0
    for folder_index, files in enumerate(folders):
        content = b"".join(f[1] for f in files)
        offset = 0
        for f in files:
            name, blob = f[0], f[1]
            raw = name if isinstance(name, bytes) else name.encode("utf-8")
            attrs = f[2] if len(f) > 2 else 0xA0
            file_table += struct.pack("<IIHHHH", len(blob), offset, folder_index, 0, 0, attrs)
            file_table += raw + b"\x00"
            offset += len(blob)
            count += 1
        body = bytearray()
        blocks = 0
        window = b""
        for i in range(0, len(content), 32768):
            chunk = content[i:i + 32768]
            if method == "mszip":
                c = (zlib.compressobj(6, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY, window)
                     if window else zlib.compressobj(6, zlib.DEFLATED, -15))
                packed = b"CK" + c.compress(chunk) + c.flush()
            else:
                packed = chunk
            window = (window + chunk)[-32768:]
            sizes = struct.pack("<HH", len(packed), len(chunk)) + b"\x00" * data_res
            value = (checksum(packed) ^ checksum(sizes)) if checksums else 0
            body += struct.pack("<I", value) + sizes + packed
            blocks += 1
        bodies.append((bytes(body), blocks))

    coff_files = 36 + len(prefix) + len(folders) * (8 + folder_res)
    at = coff_files + len(file_table)
    folder_table = bytearray()
    ctype = 1 if method == "mszip" else 0
    for body, blocks in bodies:
        folder_table += struct.pack("<IHH", at, blocks, ctype) + b"\x00" * folder_res
        at += len(body)
    header = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, at, 0, coff_files, 0, 3, 1,
        len(folders), count, flags, 1234, cabinet_index)
    return header + prefix + bytes(folder_table) + bytes(file_table) + b"".join(b for b, _ in bodies)


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


WRAPPER = r"""
import importlib.util, os, signal, sys
sys.dont_write_bytecode = True
path, mode = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("archive_hook_under_test", path)
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)
count = 0
original = hook._cli_scanner

def make(args, state):
    scan = original(args, state)
    def wrapped(p):
        global count
        count += 1
        if count == 2 and mode in ("term", "int"):
            os.kill(os.getpid(), signal.SIGTERM if mode == "term" else signal.SIGINT)
        if count == 2 and mode == "error":
            raise OSError("synthetic scanner failure")
        return scan(p)
    return wrapped

hook._cli_scanner = make
if mode == "staging":
    original_mkdtemp = hook.tempfile.mkdtemp
    def mkdtemp(*a, **kw):
        result = original_mkdtemp(*a, **kw)
        os.kill(os.getpid(), signal.SIGTERM)
        return result
    hook.tempfile.mkdtemp = mkdtemp
elif mode == "move":
    original_rename = hook.os.rename
    def rename(*a, **kw):
        original_rename(*a, **kw)
        os.kill(os.getpid(), signal.SIGTERM)
    hook.os.rename = rename
elif mode == "late":
    original_extract = hook.extract_and_scan_members
    def extract(*a, **kw):
        result = original_extract(*a, **kw)
        os.kill(os.getpid(), signal.SIGTERM)
        return result
    hook.extract_and_scan_members = extract

before = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
code = hook.main(sys.argv[3:])
if before != (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)):
    raise SystemExit("signal handlers were not restored")
raise SystemExit(code)
"""


class ArchiveExtractManyContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-extract-many-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.stage = self.tmp / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env.update(HOME=str(self.tmp / "home"), XDG_STATE_HOME=str(self.tmp / "state"),
                        PYTHONDONTWRITEBYTECODE="1")
        self.entries = {
            "docs/a.txt": b"first document",
            "other/a.txt": b"second document",
            "docs/deep/empty.txt": b"",
            "-leading.txt": b"leading dash",
            "unselected.txt": b"not selected",
            "detected.com": eicar(),
            "broken.zip": b"PK\x03\x04broken",
        }
        self.zip = self.make_zip("sample.zip", self.entries)

    def make_zip(self, filename, entries):
        path = self.tmp / filename
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
                items = entries.items() if isinstance(entries, dict) else entries
                for name, data in items:
                    zf.writestr(name, data)
        return path

    def make_tar(self, suffix, mode):
        path = self.tmp / ("sample" + suffix)
        with tarfile.open(path, mode) as tf:
            for name, data in self.entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return path

    def args(self, archive, members, *extra):
        return ["extract-many", "--staging-root", str(self.stage), *extra,
                "--", str(archive), *members]

    def run_cli(self, args, mode=None):
        cmd = [sys.executable, "-B", str(HOOK), *args]
        if mode is not None:
            cmd = [sys.executable, "-B", "-c", WRAPPER, str(HOOK), mode, *args]
        return subprocess.run(cmd, cwd=str(self.tmp), env=self.env,
                              capture_output=True, text=True, timeout=60)

    def assert_clean_stage(self):
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")

    def assert_blocked(self, result, code):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assert_clean_stage()

    def test_supported_archives_preserve_folder_structure(self):
        archives = [self.zip]
        for suffix, mode in ((".tar", "w"), (".tar.gz", "w:gz"),
                             (".tar.xz", "w:xz"), (".tar.bz2", "w:bz2")):
            archives.append(self.make_tar(suffix, mode))
        selected = ["docs/a.txt", "other/a.txt", "docs/deep/empty.txt", "-leading.txt"]
        for archive in archives:
            with self.subTest(archive=archive.name):
                before = archive.read_bytes()
                result = self.run_cli(self.args(archive, selected))
                self.assertEqual(result.returncode, 0, result.stderr)
                doc = json.loads(result.stdout)
                root = Path(doc["extracted_dir"])
                self.assertTrue(root.is_absolute())
                self.assertEqual(root.parent, self.stage)
                self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                self.assertEqual(doc["verdict"], "clean")
                self.assertIs(doc["telemetry_enabled"], False)
                self.assertEqual([m["member"] for m in doc["members"]], selected)
                files = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
                self.assertEqual(files, set(selected))
                for item in doc["members"]:
                    path = Path(item["extracted_path"])
                    self.assertEqual(path, root / item["member"])
                    data = self.entries[item["member"]]
                    self.assertEqual(path.read_bytes(), data)
                    self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
                    self.assertEqual(item["byte_size"], len(data))
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                for directory in [root, *[p for p in root.rglob("*") if p.is_dir()]]:
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                self.assertEqual(doc["total_bytes"], sum(len(self.entries[n]) for n in selected))
                self.assertEqual(archive.read_bytes(), before)
                shutil.rmtree(root)
        self.assert_clean_stage()

    def test_cabinet_preserves_folders(self):
        cab = self.tmp / "sample.cab"
        cab.write_bytes(make_cab([[('m\\one.txt', b'one'), ('m\\deep\\two.txt', b'two')]], method='none'))
        listing = hook.list_archive_readonly(cab)
        names = [e["name"] for e in listing["entries"]]
        self.assertGreaterEqual(len(names), 2)
        result = self.run_cli(self.args(cab, names))
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        root = Path(doc["extracted_dir"])
        self.assertEqual({str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}, set(names))

    def test_detection_and_scan_failure_remove_entire_batch(self):
        for bad, code in (("detected.com", 1), ("broken.zip", 3), ("missing.txt", 2)):
            for selected in (["docs/a.txt", bad, "other/a.txt"], [bad, "docs/a.txt"]):
                with self.subTest(selected=selected):
                    self.assert_blocked(self.run_cli(self.args(self.zip, selected)), code)
        self.assert_blocked(
            self.run_cli(self.args(self.zip, ["docs/a.txt", "other/a.txt"]), "error"), 2)
        self.assert_blocked(
            self.run_cli(self.args(self.zip, ["docs/a.txt"], "--hashes", str(self.tmp / "none"))), 2)

    def test_cancellation_removes_entire_batch(self):
        for mode in ("term", "int", "staging", "move", "late"):
            with self.subTest(mode=mode):
                result = self.run_cli(self.args(self.zip, ["docs/a.txt", "other/a.txt"]), mode)
                self.assert_blocked(result, 2)
                self.assertIn("extraction interrupted", result.stderr)

    def test_api_scans_every_member_before_returning(self):
        scanned = []

        def scan(path):
            scanned.append(path.read_bytes())
            return "clean"

        doc = hook.extract_and_scan_members(
            self.zip, ["docs/a.txt", "other/a.txt"], staging_root=self.stage, scanner_fn=scan)
        self.assertEqual(scanned, [b"first document", b"second document"])
        shutil.rmtree(doc["extracted_dir"])

        for outcome in ("malicious", "unscannable", None, True, OSError("failed"), KeyboardInterrupt()):
            with self.subTest(outcome=repr(outcome)):
                calls = []

                def failing(path):
                    calls.append(path)
                    if len(calls) == 1:
                        return "clean"
                    if isinstance(outcome, BaseException):
                        raise outcome
                    return outcome

                with self.assertRaises((PermissionError, OSError, KeyboardInterrupt)):
                    hook.extract_and_scan_members(
                        self.zip, ["docs/a.txt", "other/a.txt"],
                        staging_root=self.stage, scanner_fn=failing)
                self.assert_clean_stage()

    def test_changed_staged_files_remove_batch(self):
        first = []

        def scan(path):
            if not first:
                first.append(path)
            else:
                os.chmod(first[0], 0o600)
                first[0].write_bytes(b"changed")
            return "clean"

        with self.assertRaises(ValueError):
            hook.extract_and_scan_members(
                self.zip, ["docs/a.txt", "other/a.txt"],
                staging_root=self.stage, scanner_fn=scan)
        self.assert_clean_stage()

    def test_batch_uses_one_archive_snapshot(self):
        def scan(path):
            self.make_zip("sample.zip", {"docs/a.txt": b"replacement", "other/a.txt": b"replacement"})
            return "clean"

        doc = hook.extract_and_scan_members(
            self.zip, ["docs/a.txt", "other/a.txt"], staging_root=self.stage, scanner_fn=scan)
        self.assertEqual([Path(m["extracted_path"]).read_bytes() for m in doc["members"]],
                         [b"first document", b"second document"])

    def test_invalid_and_conflicting_selections(self):
        archive = self.make_zip("conflict.zip", {
            "a": b"file", "a/b": b"nested", "../escape": b"escape"})
        self.assert_blocked(self.run_cli(self.args(archive, ["a"])), 2)
        archive = self.make_zip("conflict2.zip", {"a": b"file", "a/b": b"nested"})
        self.assert_blocked(self.run_cli(self.args(archive, ["a", "a/b"])), 2)
        for selected in ([], ["../escape"], ["/absolute"], ["docs/a.txt", "./docs/a.txt"], ["."]):
            with self.subTest(selected=selected):
                self.assert_blocked(self.run_cli(self.args(self.zip, selected)), 2)
        duplicate = self.make_zip("duplicate.zip", [("a", b"one"), ("a", b"two")])
        self.assert_blocked(self.run_cli(self.args(duplicate, ["a"])), 2)
        link = self.tmp / "link"
        link.symlink_to(self.stage, target_is_directory=True)
        self.assert_blocked(self.run_cli(
            ["extract-many", "--staging-root", str(link), "--", str(self.zip), "docs/a.txt"]), 2)

    def test_private_directory_name_does_not_conflict(self):
        archive = self.make_zip("private.zip", {
            ".wcos-batch-private/a.txt": b"one", ".wcos-batch-private_/b.txt": b"two"})
        names = [".wcos-batch-private/a.txt", ".wcos-batch-private_/b.txt"]
        result = self.run_cli(self.args(archive, names))
        self.assertEqual(result.returncode, 0, result.stderr)
        root = Path(json.loads(result.stdout)["extracted_dir"])
        self.assertEqual({str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}, set(names))

    def test_existing_limits_apply(self):
        cases = (
            ("MAX_ENTRIES", 1),
            ("MAX_MEMBER_BYTES", 2),
            ("MAX_TOTAL_UNCOMPRESSED", 4),
            ("MAX_ARCHIVE_BYTES", 10),
        )
        for name, value in cases:
            with self.subTest(limit=name), mock.patch.object(hook, name, value):
                with self.assertRaises(ValueError):
                    hook.extract_and_scan_members(
                        self.zip, ["docs/a.txt", "other/a.txt"],
                        staging_root=self.stage, scanner_fn=lambda p: "clean")
                self.assert_clean_stage()

    def test_single_member_extraction_is_unchanged(self):
        result = self.run_cli(["extract", "--staging-root", str(self.stage),
                               "--", str(self.zip), "docs/a.txt"])
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        path = Path(doc["extracted_path"])
        self.assertEqual(path.name, "a.txt")
        self.assertEqual(path.parent.parent, self.stage)
        self.assertEqual(path.read_bytes(), b"first document")
        self.assertNotIn("members", doc)


if __name__ == "__main__":
    unittest.main()
