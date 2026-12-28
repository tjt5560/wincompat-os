#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for read-only listing of gzip and xz tar archives."""

from __future__ import annotations

import gzip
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
spec = importlib.util.spec_from_file_location("archive_scan_hook_listing", HOOK)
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


class TestCompressedTarListingContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, data: bytes, suffix: str) -> Path:
        path = self.root / ("archive" + suffix)
        path.write_bytes(data)
        return path

    def cli(self, *args: str):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(HOOK), *args],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=60,
        )

    def test_lists_supported_tar_formats_without_writing(self):
        long_name = "docs/" + "a" * 120 + ".txt"
        for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            entries = [
                ("./", b"", tarfile.DIRTYPE),
                ("./docs", b"", tarfile.DIRTYPE),
                ("./docs/read me.txt", b"hello"),
                ("./docs/empty", b""),
            ]
            expected = ["docs/read me.txt", "docs/empty"]
            if fmt != tarfile.USTAR_FORMAT:
                entries.append((long_name, b"long"))
                expected.append(long_name)
            raw = tar(entries, fmt)
            for suffix, compress in CODECS:
                with self.subTest(fmt=fmt, suffix=suffix):
                    data = compress(raw)
                    path = self.write(data, suffix)
                    path.chmod(0o400)
                    before = sorted(p.name for p in self.root.iterdir())
                    result = hook.list_archive_readonly(path)
                    self.assertEqual(result["schema"], "wcos-archive-hook-v1")
                    self.assertEqual(result["format"], "tar")
                    self.assertFalse(result["telemetry_enabled"])
                    self.assertEqual([e["name"] for e in result["entries"]], expected)
                    self.assertEqual(result["entry_count"], len(expected))
                    self.assertEqual(result["total_uncompressed_bytes"],
                                     sum(len(e[1]) for e in entries))
                    run = self.cli("inspect", str(path))
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(json.loads(run.stdout), result)
                    self.assertEqual(path.read_bytes(), data)
                    self.assertEqual(sorted(p.name for p in self.root.iterdir()), before)
                    path.chmod(0o600)

    def test_empty_concatenated_and_large_chunked_archives(self):
        raw = tar([("data.bin", os.urandom(180000))])
        for suffix, compress in CODECS:
            with self.subTest(suffix=suffix):
                empty = hook.list_archive_readonly(self.write(compress(tar([])), suffix))
                self.assertEqual(empty["entries"], [])
                padding = bytes(4) if suffix == ".tar.xz" else b""
                data = compress(raw[:70000]) + padding + compress(raw[70000:])
                if suffix == ".tar.xz":
                    data += bytes(8)
                result = hook.list_archive_readonly(self.write(data, suffix))
                self.assertEqual(result["entries"], [
                    {"name": "data.bin", "size": 180000, "compressed_size": 180000}
                ])

        p = self.write(xz(tar([])) + bytes(3), ".tar.xz")
        with self.assertRaises(ValueError):
            hook.list_archive_readonly(p)

    def test_rejects_unsafe_paths_and_duplicate_members(self):
        names = [b"/etc/file", b"../escape", b"a/../../escape", b"a/..",
                 b"C:/file", b"a\\..\\escape", b"bad\nname", b"bad\xffname",
                 b"bad\xc2\x85name", b"."]
        cases = [raw_header(n, b"x") + END for n in names]
        cases += [
            raw_header(b"../dir", kind=b"5") + END,
            raw_header(b"a", b"x") + raw_header(b"./a", b"y") + END,
            raw_header(b"a", b"x") + raw_header(b"a/b", b"y") + END,
            raw_header(b"a/b", b"y") + raw_header(b"a", b"x") + END,
        ]
        for kind in (b"x", b"g"):
            cases.append(raw_header(b"PaxHeader", pax_record("path", "../escape"), kind)
                         + raw_header(b"safe", b"x") + END)
        cases.append(raw_header(b"././@LongLink", b"../escape\0", b"L", gnu=True)
                     + raw_header(b"safe", b"x", gnu=True) + END)
        for suffix, compress in CODECS:
            for i, case in enumerate(cases):
                with self.subTest(suffix=suffix, case=i):
                    with self.assertRaises(ValueError):
                        hook.list_archive_readonly(self.write(compress(case), suffix))

    def test_rejects_links_special_and_sparse_files(self):
        cases = [raw_header(b"special", kind=k) + END
                 for k in (b"1", b"2", b"3", b"4", b"6", b"S", b"K", b"Z")]
        cases += [
            raw_header(b"file", b"x", link=b"target") + END,
            raw_header(b"PaxHeader", pax_record("linkpath", "target"), b"x")
            + raw_header(b"file", b"x") + END,
            raw_header(b"PaxHeader", pax_record("GNU.sparse.map", "0,1"), b"x")
            + raw_header(b"file", b"x") + END,
            raw_header(b"directory", b"x", kind=b"5") + END,
        ]
        for suffix, compress in CODECS:
            for i, case in enumerate(cases):
                with self.subTest(suffix=suffix, case=i):
                    with self.assertRaises(ValueError):
                        hook.list_archive_readonly(self.write(compress(case), suffix))

    def test_rejects_corrupt_and_truncated_archives(self):
        member = raw_header(b"file", b"content")
        raw = member + END
        bad_checksum = bytearray(raw)
        bad_checksum[0] ^= 1
        bad_padding = bytearray(raw)
        bad_padding[512 + 7] = 1
        inner = [
            b"", b"not a tar archive", member, member + bytes(512),
            member[:600], member[:100], bytes(bad_checksum), bytes(bad_padding),
            raw + b"hidden",
            raw_header(b"file", size=4096) + END,
            raw_header(b"PaxHeader", b"99 path=x\n", b"x") + member + END,
            raw_header(b"PaxHeader", pax_record("comment", "orphan"), b"x") + END,
        ]
        for suffix, compress in CODECS:
            good = compress(raw)
            corrupt = bytearray(good)
            corrupt[-5] ^= 0xFF
            outer = [b"", good[:1], good[:4], good[:-1], good[:-4],
                     good[:len(good) // 2], bytes(corrupt), good + b"trailing",
                     good + good[:3]]
            outer += [compress(x) for x in inner]
            for i, case in enumerate(outer):
                with self.subTest(suffix=suffix, case=i):
                    with self.assertRaises(ValueError):
                        hook.list_archive_readonly(self.write(case, suffix))
            run = self.cli("inspect", str(self.write(good[:-4], suffix)))
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, "")
            self.assertIn("archive-scan-hook:", run.stderr)

    def test_enforces_limits_on_decompressed_data(self):
        raw = raw_header(b"dir", kind=b"5") + raw_header(b"a", b"a" * 100) \
            + raw_header(b"b", b"b" * 100) + END
        limits = [
            ("MAX_ENTRIES", 2),
            ("MAX_TOTAL_UNCOMPRESSED", len(raw) - 1),
            ("MAX_MEMBER_BYTES", 99),
            ("MAX_ARCHIVE_BYTES", 10),
            ("LISTING_MAX_MEMORY", 1024),
            ("LISTING_MAX_HEADER_BYTES", 512),
            ("LISTING_MAX_SECONDS", -1),
            ("LISTING_MAX_NAME_LEN", 1),
        ]
        for suffix, compress in CODECS:
            data = compress(raw)
            path = self.write(data, suffix)
            with mock.patch.object(hook, "MAX_TOTAL_UNCOMPRESSED", len(raw)), \
                 mock.patch.object(hook, "MAX_ENTRIES", 3):
                self.assertEqual(hook.list_archive_readonly(path)["entry_count"], 2)
            for name, value in limits:
                with self.subTest(suffix=suffix, limit=name):
                    with mock.patch.object(hook, name, value):
                        with self.assertRaises(ValueError):
                            hook.list_archive_readonly(path)

            bomb = compress(tar([("zeros", bytes(256 * 1024))]))
            path = self.write(bomb, suffix)
            with mock.patch.object(hook, "LISTING_RATIO_FLOOR", 1024):
                with self.assertRaisesRegex(ValueError, "ratio"):
                    hook.list_archive_readonly(path)

            oversized = raw_header(b"PaxHeader", pax_record("size", str(10 ** 12)), b"x")
            oversized += raw_header(b"a") + END
            with self.assertRaisesRegex(ValueError, "size cap"):
                hook.list_archive_readonly(self.write(compress(oversized), suffix))

        path = self.write(xz(raw, dictionary=128 * 1024 * 1024), ".tar.xz")
        with self.assertRaisesRegex(ValueError, "memory"):
            hook.list_archive_readonly(path)

    def test_plain_archives_and_extraction_keep_previous_behavior(self):
        raw = tar([("a.txt", b"hello")])
        plain = self.write(raw, ".tar")
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("a.txt", b"hello")
        zip_path = self.write(zipped.getvalue(), ".zip")
        for path in (plain, zip_path):
            self.assertEqual(hook.list_archive_readonly(path), hook.inspect_archive_readonly(path))

        for i, (suffix, compress) in enumerate(CODECS):
            path = self.write(compress(raw), suffix)
            with mock.patch.object(hook, "list_archive_readonly",
                                   side_effect=AssertionError("extraction must not use new listing")):
                result = hook.extract_and_scan_member(
                    path, "a.txt", staging_root=self.root / f"stage{i}",
                    scanner_fn=lambda _path: "clean",
                )
            self.assertEqual(result["verdict"], "clean")
            self.assertEqual(Path(result["extracted_path"]).read_bytes(), b"hello")

        link = self.root / "link.tar.gz"
        link.symlink_to(self.write(gzip.compress(raw), ".tar.gz"))
        with self.assertRaises(ValueError):
            hook.list_archive_readonly(link)


if __name__ == "__main__":
    unittest.main()
