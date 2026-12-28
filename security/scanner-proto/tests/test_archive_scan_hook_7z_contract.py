#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for listing and extracting 7z archives."""
from __future__ import annotations

import bz2
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest import mock

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("archive_scan_hook_7z", HOOK)
assert spec and spec.loader
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)

CLEAN = b"synthetic clean document\n"


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def num(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    return b"\xff" + n.to_bytes(8, "little")


def bits(flags) -> bytes:
    out = bytearray((len(flags) + 7) // 8)
    for i, flag in enumerate(flags):
        if flag:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def prop(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + num(len(body)) + body


def pack(method: str, data: bytes, dictionary: int = 1 << 20):
    if method == "copy":
        return data, b"\x01\x00"
    if method == "lzma":
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": 3, "lp": 0, "pb": 2}]
        props = b"\x5d" + struct.pack("<I", dictionary)
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters), (
            b"\x23\x03\x01\x01" + num(len(props)) + props)
    if method == "lzma2":
        filters = [{"id": lzma.FILTER_LZMA2, "dict_size": dictionary}]
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters), b"\x21\x21\x01\x10"
    if method == "deflate":
        c = zlib.compressobj(wbits=-15)
        return c.compress(data) + c.flush(), b"\x03\x04\x01\x08"
    if method == "bzip2":
        return bz2.compress(data), b"\x03\x04\x02\x02"
    if method == "aes":
        return data, b"\x04\x06\xf1\x07\x01"
    if method == "unsupported":
        return data, b"\x03\x03\x04\x01"
    raise ValueError(method)


def streams(groups, method="lzma", dictionary=1 << 20, checksums=True):
    body = bytearray()
    packed_sizes, coders, unpacked = [], [], []
    for group in groups:
        blob = b"".join(group)
        packed, coder = pack(method, blob, dictionary)
        body += packed
        packed_sizes.append(len(packed))
        coders.append(b"\x01" + coder)
        unpacked.append(len(blob))
    h = b"\x06\x00" + num(len(groups)) + b"\x09"
    h += b"".join(num(n) for n in packed_sizes) + b"\x00"
    h += b"\x07\x0b" + num(len(groups)) + b"\x00" + b"".join(coders)
    h += b"\x0c" + b"".join(num(n) for n in unpacked) + b"\x00"
    h += b"\x08\x0d" + b"".join(num(len(g)) for g in groups)
    h += b"\x09" + b"".join(num(len(d)) for g in groups for d in g[:-1])
    if checksums:
        h += b"\x0a\x01" + b"".join(struct.pack("<I", zlib.crc32(d)) for g in groups for d in g)
    h += b"\x00\x00"
    return bytes(body), h


def assemble(body: bytes, header: bytes) -> bytes:
    start = struct.pack("<QQI", len(body), len(header), zlib.crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + header


def make_7z(entries, method="lzma", solid=True, encoded=False, encoded_method="lzma",
            dictionary=1 << 20, checksums=True, extra=b"", raw_names=None) -> bytes:
    """entries: (name, bytes or None for a directory[, attributes])."""
    content = [e[1] for e in entries if e[1]]
    groups = ([content] if solid else [[c] for c in content]) if content else []
    body = b""
    header = b"\x01"
    if groups:
        body, info = streams(groups, method, dictionary, checksums)
        header += b"\x04" + info
    header += b"\x05" + num(len(entries))
    empty = [not e[1] for e in entries]
    if any(empty):
        header += prop(0x0E, bits(empty))
        header += prop(0x0F, bits([e[1] is not None for e in entries if not e[1]]))
    names = b"".join(e[0].encode("utf-16-le") + b"\x00\x00" for e in entries)
    if raw_names is not None:
        names = raw_names
    header += prop(0x11, b"\x00" + names)
    if any(len(e) > 2 for e in entries):
        attrs = []
        for e in entries:
            if len(e) > 2:
                attrs.append(e[2])
            else:
                attrs.append(0x10 if e[1] is None else 0x20)
        header += prop(0x15, b"\x01\x00" + b"".join(struct.pack("<I", a) for a in attrs))
    header += extra + b"\x00\x00"
    if encoded:
        packed, info = streams([[header]], encoded_method)
        # The encoded header's packed stream follows the file data.
        assert info[:3] == b"\x06\x00\x01"
        info = b"\x06" + num(len(body)) + info[2:]
        body += packed
        header = b"\x17" + info
    return assemble(body, header)


class ArchiveHook7zContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-7z-hook-")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.env["HOME"] = str(self.root / "home")

    def put(self, data: bytes, suffix=".7z") -> Path:
        path = self.root / ("archive" + suffix)
        path.write_bytes(data)
        return path

    def run_cli(self, action, archive, member="clean.txt", script=HOOK):
        cmd = [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), action]
        if action == "extract":
            cmd += ["--staging-root", str(self.stage), "--", str(archive), member]
        else:
            cmd += [str(archive)]
        return subprocess.run(cmd, cwd=self.root, env=self.env, capture_output=True,
                              text=True, timeout=30)

    def assert_blocked(self, result, code=2):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")

    def assert_rejected(self, data, suffix=".7z"):
        archive = self.put(data, suffix)
        self.assert_blocked(self.run_cli("inspect", archive))
        self.assert_blocked(self.run_cli("extract", archive))
        self.assertEqual(archive.read_bytes(), data)

    def test_lists_and_extracts_supported_archives(self):
        entries = [
            ("docs", None, 0x8010 | ((stat.S_IFDIR | 0o755) << 16)),
            ("docs/empty.txt", b""),
            ("clean.txt", CLEAN, 0x8020 | ((stat.S_IFREG | 0o644) << 16)),
            ("docs/second.txt", b"second document\n"),
        ]
        cases = [(m, True, False) for m in ("copy", "lzma", "lzma2", "deflate", "bzip2")]
        cases += [("lzma", False, False), ("lzma2", True, True), ("copy", False, True)]
        for method, solid, encoded in cases:
            with self.subTest(method=method, solid=solid, encoded=encoded):
                data = make_7z(entries, method=method, solid=solid, encoded=encoded)
                archive = self.put(data, ".7Z" if encoded else ".7z")
                listed = self.run_cli("inspect", archive)
                self.assertEqual(listed.returncode, 0, listed.stderr)
                doc = json.loads(listed.stdout)
                self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                self.assertEqual(doc["format"], "7z")
                self.assertFalse(doc["telemetry_enabled"])
                self.assertEqual([e["name"] for e in doc["entries"]],
                                 ["docs/empty.txt", "clean.txt", "docs/second.txt"])
                self.assertEqual(doc["total_uncompressed_bytes"], len(CLEAN) + len(b"second document\n"))
                self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
                result = self.run_cli("extract", archive)
                self.assertEqual(result.returncode, 0, result.stderr)
                out = json.loads(result.stdout)
                path = Path(out["extracted_path"])
                self.assertEqual(out["member"], "clean.txt")
                self.assertEqual(out["verdict"], "clean")
                self.assertEqual(path.read_bytes(), CLEAN)
                self.assertEqual(out["sha256"], hashlib.sha256(CLEAN).hexdigest())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                shutil.rmtree(path.parent)
                self.assertEqual(archive.read_bytes(), data)

    def test_empty_files_directories_and_archives(self):
        archive = self.put(make_7z([("docs", None), ("empty.txt", b"")]))
        result = self.run_cli("extract", archive, "empty.txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        path = Path(json.loads(result.stdout)["extracted_path"])
        self.assertEqual(path.read_bytes(), b"")
        shutil.rmtree(path.parent)
        self.assert_blocked(self.run_cli("extract", archive, "docs"))
        self.assert_blocked(self.run_cli("extract", archive, "missing.txt"))
        for data in (assemble(b"", b""), make_7z([]), make_7z([("docs", None)])):
            archive = self.put(data)
            self.assertEqual(hook.list_archive_readonly(archive)["entries"], [])

    def test_eicar_and_scanner_failures_remove_staged_files(self):
        for solid in (True, False):
            archive = self.put(make_7z([
                ("clean.txt", CLEAN),
                ("test.txt", eicar()),
                ("unknown.txt", b"\x1f\x8b\x08\x00synthetic"),
            ], solid=solid, encoded=True))
            listed = self.run_cli("inspect", archive)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assert_blocked(self.run_cli("extract", archive, "test.txt"), 1)
            self.assert_blocked(self.run_cli("extract", archive, "unknown.txt"), 3)
            with self.assertRaises(PermissionError):
                hook.extract_and_scan_member(archive, "clean.txt", staging_root=self.stage,
                                             scanner_fn=lambda _p: "error")

            def change(path):
                path.chmod(0o600)
                path.write_bytes(b"changed")
                return "clean"

            with self.assertRaises(ValueError):
                hook.extract_and_scan_member(archive, "clean.txt", staging_root=self.stage,
                                             scanner_fn=change)
            self.assertEqual(list(self.stage.iterdir()), [self.sentinel])

    def test_encrypted_and_unsupported_archives_are_rejected(self):
        for data in (
            make_7z([("clean.txt", CLEAN)], method="aes"),
            make_7z([("clean.txt", CLEAN)], encoded=True, encoded_method="aes"),
            make_7z([("clean.txt", CLEAN)], method="unsupported"),
            make_7z([("clean.txt", CLEAN)], encoded=True, encoded_method="unsupported"),
            make_7z([("clean.txt", CLEAN)], extra=prop(0x7F, b"")),
        ):
            with self.subTest(data=hashlib.sha256(data).hexdigest()):
                self.assert_rejected(data)
        data = bytearray(make_7z([("clean.txt", CLEAN)]))
        data[6] = 1
        self.assert_rejected(bytes(data))

    def test_damaged_archives_are_rejected(self):
        data = make_7z([("clean.txt", CLEAN), ("other.txt", b"other content")], method="copy")
        start_bad = bytearray(data)
        start_bad[8] ^= 1
        content_bad = bytearray(data)
        content_bad[32 + len(CLEAN)] ^= 1
        header_bad = bytearray(data)
        header_bad[-1] ^= 1
        cases = [
            b"", data[:6], data[:31], data[:-1], data + b"trailing",
            bytes(start_bad), bytes(content_bad), bytes(header_bad),
            make_7z([("clean.txt", CLEAN)], checksums=False),
            make_7z([("clean.txt", CLEAN)], raw_names=b"\x00\xd8\x00\x00"),
            make_7z([("clean.txt", CLEAN)], raw_names=b"a\x00"),
            make_7z([("clean.txt", CLEAN)], extra=prop(0x15, b"\x01")),
            make_7z([("clean.txt", CLEAN)], extra=prop(0x15, b"\x01\x00" + b"\x00" * 4)
                    + prop(0x15, b"\x01\x00" + b"\x00" * 4)),
        ]
        for i, bad in enumerate(cases):
            with self.subTest(case=i):
                self.assert_rejected(bad)
        self.assert_rejected(data, ".zip")
        self.assert_rejected(data, ".tar")
        self.assert_rejected(b"PK\x03\x04" + b"\x00" * 40, ".7z")

    def test_unsafe_paths_and_links_are_rejected(self):
        names = ["../outside", "/absolute", "C:/drive", "C:drive", "a\\b",
                 "a/../../b", "a/b/..", "bad\x00name", "bad\nname", "bad\x85name",
                 "x" * 1025, ""]
        for name in names:
            with self.subTest(name=name):
                self.assert_rejected(make_7z([("clean.txt", CLEAN), (name, b"other")]))
                self.assert_rejected(make_7z([("clean.txt", CLEAN), (name, None)]))
        for entries in (
            [("clean.txt", CLEAN), ("./clean.txt", b"other")],
            [("clean.txt", CLEAN), ("clean.txt/child", b"other")],
            [("clean.txt", CLEAN), ("link", b"clean.txt", 0x8000 | (stat.S_IFLNK << 16))],
            [("clean.txt", CLEAN), ("link", None, 0x400)],
            [("clean.txt", CLEAN), ("pipe", b"x", 0x8000 | (stat.S_IFIFO << 16))],
            [("clean.txt", CLEAN), ("deleted", None)],
        ):
            extra = prop(0x10, b"\x80") if entries[-1][0] == "deleted" else b""
            with self.subTest(last=entries[-1][0]):
                self.assert_rejected(make_7z(entries, extra=extra))
        archive = self.put(make_7z([("clean.txt", CLEAN)]))
        self.assert_blocked(self.run_cli("extract", archive, "../clean.txt"))
        self.assert_blocked(self.run_cli("extract", archive, "dir\\clean.txt"))

    def test_existing_limits_apply(self):
        archive = self.put(make_7z([("clean.txt", CLEAN), ("second.txt", b"x" * 2048)]))
        limits = (
            ("MAX_ENTRIES", 1),
            ("MAX_MEMBER_BYTES", 100),
            ("MAX_TOTAL_UNCOMPRESSED", 1024),
            ("LISTING_MAX_MEMORY", 1024),
            ("LISTING_MAX_HEADER_BYTES", 10),
            ("MAX_ARCHIVE_BYTES", 10),
            ("LISTING_MAX_SECONDS", -1),
        )
        scanner = mock.Mock(return_value="clean")
        for name, value in limits:
            with self.subTest(limit=name), mock.patch.object(hook, name, value):
                with self.assertRaises(ValueError):
                    hook.list_archive_readonly(archive)
                with self.assertRaises(ValueError):
                    hook.extract_and_scan_member(archive, "clean.txt",
                                                 staging_root=self.stage, scanner_fn=scanner)
        with mock.patch.object(hook, "LISTING_RATIO_FLOOR", 100), \
                mock.patch.object(hook, "MAX_COMPRESSION_RATIO", 2):
            with self.assertRaisesRegex(ValueError, "ratio"):
                hook.list_archive_readonly(archive)
        scanner.assert_not_called()
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assert_rejected(make_7z([("clean.txt", CLEAN)], dictionary=64 * 1024 * 1024))
        with mock.patch.object(hook, "MAX_ENTRIES", 1):
            archive = self.put(make_7z([("docs", None), ("clean.txt", CLEAN)]))
            with self.assertRaises(ValueError):
                hook.list_archive_readonly(archive)

    def test_reader_is_required_only_for_7z(self):
        archive = self.put(make_7z([("clean.txt", CLEAN)]))
        with mock.patch.object(hook, "_7z_reader_module", None), \
                mock.patch.object(hook, "_7z_reader_path", return_value=self.root / "missing.py"):
            with self.assertRaisesRegex(ValueError, "reader is unavailable"):
                hook.list_archive_readonly(archive)
            scanner = mock.Mock(return_value="clean")
            with self.assertRaises(ValueError):
                hook.extract_and_scan_member(archive, "clean.txt", staging_root=self.stage,
                                             scanner_fn=scanner)
            scanner.assert_not_called()
            import zipfile
            zipped = self.root / "plain.zip"
            with zipfile.ZipFile(zipped, "w") as z:
                z.writestr("clean.txt", CLEAN)
            self.assertEqual(hook.list_archive_readonly(zipped)["format"], "zip")
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])


if __name__ == "__main__":
    unittest.main()
