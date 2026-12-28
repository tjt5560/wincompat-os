#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for listing and extracting cabinet archives."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from unittest import mock

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("archive_scan_hook_cab", HOOK)
assert spec and spec.loader
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)

CLEAN = b"synthetic clean document\n"
# Harmless cabinet written by an independent tool; its paths use backslashes.
INDEPENDENT = base64.b64decode(
    "TVNDRgAAAACbAAAAAAAAACwAAAAAAAAAAwEBAAIAAAAAAAAAYQAAAAEAAQAoAAAAAAAAAAAAll2VSiAAbVxtLmJpbgB4AAAA"
    "KAAAAAAAll2VSiAAbVxyZWFkbWUudHh0ACUFlT4yAKAAQ0urqFAId/YP1g2O9AvxcA3xdNb1dfQJdwxyBdJB3q5BugYGhgqV"
    "lVwZqTk5+QNAAgA="
)


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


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


def patch(data: bytes, offset: int, fmt: str, value: int) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


WRAPPER = r"""
import importlib.util, os, signal, sys
sys.dont_write_bytecode = True
path, mode = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("cab_hook", path)
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)
signum = signal.SIGINT if mode.endswith("int") else signal.SIGTERM

if mode.startswith("decode"):
    reader = hook._load_7z_reader()
    original = reader._cab_members
    def decode(ctx, data):
        for item in original(ctx, data):
            os.kill(os.getpid(), signum)
            yield item
    reader._cab_members = decode
elif mode.startswith("staging"):
    original_mkdtemp = hook.tempfile.mkdtemp
    def mkdtemp(*args, **kwargs):
        result = original_mkdtemp(*args, **kwargs)
        os.kill(os.getpid(), signum)
        return result
    hook.tempfile.mkdtemp = mkdtemp
elif mode.startswith("scan"):
    def scanner(args, state):
        def scan(staged):
            assert staged.read_bytes()
            os.kill(os.getpid(), signum)
            return "clean"
        return scan
    hook._cli_scanner = scanner
elif mode.startswith("late"):
    original_extract = hook.extract_and_scan_member
    def extract(*args, **kwargs):
        result = original_extract(*args, **kwargs)
        os.kill(os.getpid(), signum)
        return result
    hook.extract_and_scan_member = extract
raise SystemExit(hook.main(sys.argv[3:]))
"""


class ArchiveScanHookCabContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-cab-")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env.update(PYTHONDONTWRITEBYTECODE="1", HOME=str(self.root / "home"))

    def put(self, data: bytes, suffix=".cab") -> Path:
        path = self.root / ("archive" + suffix)
        path.write_bytes(data)
        return path

    def run_cli(self, action, archive, member="clean.txt", mode=None):
        cmd = [sys.executable, "-B", "-W", "error::ResourceWarning"]
        cmd += [str(HOOK)] if mode is None else ["-c", WRAPPER, str(HOOK), mode]
        cmd += [action]
        if action == "extract":
            cmd += ["--staging-root", str(self.stage), "--", str(archive), member]
        else:
            cmd += [str(archive)]
        return subprocess.run(cmd, cwd=self.root, env=self.env, capture_output=True,
                              text=True, timeout=30)

    def assert_clean_stage(self):
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")

    def assert_blocked(self, result, code=2):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assert_clean_stage()

    def assert_rejected(self, data, suffix=".cab"):
        archive = self.put(data, suffix)
        self.assert_blocked(self.run_cli("inspect", archive))
        self.assert_blocked(self.run_cli("extract", archive))
        self.assertEqual(archive.read_bytes(), data)

    def extract_clean(self, archive, member, expected):
        result = self.run_cli("extract", archive, member)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        out = json.loads(result.stdout)
        path = Path(out["extracted_path"])
        self.assertEqual(out["member"], member.replace("\\", "/"))
        self.assertEqual(out["verdict"], "clean")
        self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(out["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        shutil.rmtree(path.parent)

    def test_lists_and_extracts_supported_archives(self):
        large = b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(1100))
        for method in ("none", "mszip"):
            for checksums, reserved in ((False, False), (True, False), (True, True)):
                with self.subTest(method=method, checksums=checksums, reserved=reserved):
                    data = make_cab([
                        [("docs\\clean.txt", CLEAN), ("docs\\empty.txt", b""), ("large.bin", large)],
                        [("second.txt", b"second\n", 0x60)],
                    ], method=method, checksums=checksums, reserved=reserved)
                    archive = self.put(data, ".CAB")
                    listed = self.run_cli("inspect", archive)
                    self.assertEqual(listed.returncode, 0, listed.stderr)
                    doc = json.loads(listed.stdout)
                    self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                    self.assertEqual(doc["format"], "cab")
                    self.assertFalse(doc["telemetry_enabled"])
                    self.assertEqual([e["name"] for e in doc["entries"]],
                                     ["docs/clean.txt", "docs/empty.txt", "large.bin", "second.txt"])
                    self.assertEqual(doc["total_uncompressed_bytes"], len(CLEAN) + len(large) + 7)
                    self.assert_clean_stage()
                    self.extract_clean(archive, "docs/clean.txt", CLEAN)
                    self.extract_clean(archive, "docs\\clean.txt", CLEAN)
                    self.extract_clean(archive, "docs/empty.txt", b"")
                    self.extract_clean(archive, "large.bin", large)
                    self.assertEqual(archive.read_bytes(), data)

    def test_independent_archive_and_member_order(self):
        archive = self.put(INDEPENDENT)
        doc = hook.list_archive_readonly(archive)
        self.assertEqual([(e["name"], e["size"]) for e in doc["entries"]],
                         [("m/m.bin", 40), ("m/readme.txt", 120)])
        self.extract_clean(archive, "m/readme.txt",
                           self._decoded(INDEPENDENT)[1])

        # The scanner decodes folders in order; listing preserves the file table order.
        data = bytearray(make_cab([
            [("first.txt", b"first")],
            [("second.txt", b"second"), ("empty-z", b""), ("empty-a", b"")],
        ], method="none"))
        coff = struct.unpack_from("<I", data, 16)[0]
        first_end = data.index(0, coff + 16) + 1
        second_end = data.index(0, first_end + 16) + 1
        data[coff:second_end] = data[first_end:second_end] + data[coff:first_end]
        archive = self.put(bytes(data))
        self.assertEqual([e["name"] for e in hook.list_archive_readonly(archive)["entries"]],
                         ["second.txt", "first.txt", "empty-z", "empty-a"])
        self.extract_clean(archive, "first.txt", b"first")
        self.extract_clean(archive, "second.txt", b"second")
        self.assert_blocked(self.run_cli("extract", archive, "missing.txt"))

        archive = self.put(make_cab([[("clean.txt", CLEAN), ("(unlisted data)", b"named")]]))
        self.extract_clean(archive, "(unlisted data)", b"named")
        archive = self.put(make_cab([[("caf\u00e9.txt", CLEAN)]]))
        self.extract_clean(archive, "caf\u00e9.txt", CLEAN)

    def _decoded(self, data):
        reader = hook._load_7z_reader()
        ctx = reader.Ctx(limits=reader.Limits(), scan_blob=lambda _b: [],
                         deadline=time.monotonic() + 30)
        return [blob for _name, blob in reader._cab_members(ctx, data)]

    def test_lzx_uses_existing_reader(self):
        # A single LZX uncompressed block containing CLEAN.
        packed = lzx_uncompressed(CLEAN)
        data = bytearray(make_cab([[("clean.txt", CLEAN)]], method="none", checksums=False))
        coff = struct.unpack_from("<I", data, 36)[0]
        data = data[:coff] + struct.pack("<IHH", 0, len(packed), len(CLEAN)) + packed
        data = bytearray(patch(bytes(data), 8, "<I", len(data)))
        struct.pack_into("<H", data, 36 + 6, 15 << 8 | 3)
        archive = self.put(bytes(data))
        self.assertEqual(hook.list_archive_readonly(archive)["entries"][0]["name"], "clean.txt")
        self.extract_clean(archive, "clean.txt", CLEAN)

    def test_eicar_and_scanner_failures_remove_staged_files(self):
        for method in ("none", "mszip"):
            archive = self.put(make_cab([[
                ("clean.txt", CLEAN),
                ("test.txt", eicar()),
                ("unknown.txt", b"\x1f\x8b\x08\x00synthetic"),
            ]], method=method))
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
            self.assert_clean_stage()

    def test_unsafe_paths_are_rejected(self):
        names = [
            "../outside", "..\\outside", "/absolute", "\\absolute", "\\\\server\\share\\x",
            "C:\\drive", "C:drive", "a\\..\\..\\b", "a/b/..", "a//b", "./a", "a/",
            "a:stream", "bad\x00name", "bad\nname", "bad\x85name", "bad\u202ename",
            "x" * 257, "", b"\xff\xfe",
        ]
        for name in names:
            with self.subTest(name=name):
                self.assert_rejected(make_cab([[("clean.txt", CLEAN), (name, b"other")]]))
        for entries in (
            [("clean.txt", CLEAN), ("clean.txt", b"other")],
            [("clean.txt", CLEAN), ("CLEAN.TXT", b"other")],
            [("clean.txt", CLEAN), ("clean.txt\\child", b"other")],
            [("dir/a", b"a"), ("dir\\a", b"b"), ("clean.txt", CLEAN)],
            [("clean.txt", CLEAN), ("link", b"clean.txt", 0x400)],
            [("clean.txt", CLEAN), ("directory", b"", 0x10)],
        ):
            with self.subTest(entries=entries):
                self.assert_rejected(make_cab([entries]))
        archive = self.put(make_cab([[("clean.txt", CLEAN)]]))
        self.assert_blocked(self.run_cli("extract", archive, "..\\clean.txt"))
        self.assertFalse((self.root / "outside").exists())

    def test_multi_cabinet_sets_are_rejected(self):
        base = make_cab([[("clean.txt", CLEAN)]])
        coff_files = struct.unpack_from("<I", base, 16)[0]
        coff_data = struct.unpack_from("<I", base, 36)[0]
        cases = [patch(base, 30, "<H", flag) for flag in (1, 2, 3)]
        cases += [
            patch(base, 34, "<H", 1),
            base + base,
            patch(base, coff_data + 6, "<H", 0),
        ]
        cases += [patch(base, coff_files + 8, "<H", index) for index in (0xFFFD, 0xFFFE, 0xFFFF)]
        for data in cases:
            with self.subTest(data=data[:36]):
                self.assert_rejected(data)
                result = self.run_cli("inspect", self.put(data))
                self.assertIn("multi-cabinet", result.stderr)

    def test_damaged_and_mismatched_archives_are_rejected(self):
        base = make_cab([[("clean.txt", CLEAN), ("second.txt", b"second")]])
        coff_files = struct.unpack_from("<I", base, 16)[0]
        coff_data = struct.unpack_from("<I", base, 36)[0]
        second = base.index(0, coff_files + 16) + 1
        cases = [b"", b"MS", b"not a cabinet", base[:-1], base + b"trailing"]
        cases += [
            patch(base, 8, "<I", len(base) + 10),
            patch(base, 4, "<I", 1),
            patch(base, 16, "<I", 36),
            patch(base, 16, "<I", len(base) + 1),
            patch(base, 25, "<B", 2),
            patch(base, 28, "<H", 3),
            patch(base, 30, "<H", 0x80),
            patch(base, 36, "<I", 44),
            patch(base, 36, "<I", len(base) + 1),
            patch(base, 40, "<H", 2),
            patch(base, 42, "<H", 2),
            patch(base, coff_files, "<I", len(CLEAN) + 1),
            patch(base, coff_files, "<I", len(CLEAN) - 1),
            patch(base, second + 4, "<I", 0),
            patch(base, coff_files + 8, "<H", 4),
            patch(base, coff_data, "<I", 0x12345678),
            patch(base, coff_data + 4, "<H", 65535),
            patch(base, coff_data + 8, "<H", 0),
        ]
        stored = make_cab([[("clean.txt", CLEAN)]], method="none")
        cases.append(stored[:-1] + bytes([stored[-1] ^ 1]))

        # Append unused bytes to an otherwise valid MSZIP stream.
        data = bytearray(make_cab([[("clean.txt", CLEAN)]], checksums=False))
        at = struct.unpack_from("<I", data, 36)[0]
        length = struct.unpack_from("<H", data, at + 4)[0]
        data += b"x"
        struct.pack_into("<H", data, at + 4, length + 1)
        struct.pack_into("<I", data, 8, len(data))
        cases.append(bytes(data))

        unterminated = bytearray(base)
        name_start = coff_files + 16
        unterminated[name_start:second] = b"x" * (len(unterminated) - name_start)
        cases.append(bytes(unterminated))

        for i, data in enumerate(cases):
            with self.subTest(case=i):
                self.assert_rejected(data)
        for suffix in (".zip", ".tar", ".tar.gz"):
            self.assert_rejected(base, suffix)
        zipped = self.root / "plain.zip"
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("clean.txt", CLEAN)
        self.assert_rejected(zipped.read_bytes(), ".cab")

    def test_limits_and_missing_reader_fail_closed(self):
        archive = self.put(make_cab([[("clean.txt", CLEAN), ("second.txt", b"x" * 2048)]]))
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
        with mock.patch.object(hook, "_7z_reader_module", None), \
                mock.patch.object(hook, "_7z_reader_path", return_value=self.root / "missing.py"):
            with self.assertRaisesRegex(ValueError, "cab: archive reader is unavailable"):
                hook.list_archive_readonly(archive)
            with self.assertRaises(ValueError):
                hook.extract_and_scan_member(archive, "clean.txt",
                                             staging_root=self.stage, scanner_fn=scanner)
            zipped = self.root / "plain.zip"
            with zipfile.ZipFile(zipped, "w") as z:
                z.writestr("clean.txt", CLEAN)
            self.assertEqual(hook.list_archive_readonly(zipped)["format"], "zip")
        scanner.assert_not_called()
        self.assert_clean_stage()

    def test_cancellation_leaves_no_extracted_files(self):
        archive = self.put(make_cab([[("clean.txt", CLEAN)]]))
        for phase in ("decode", "staging", "scan", "late"):
            for suffix in ("term", "int"):
                with self.subTest(phase=phase, signal=suffix):
                    result = self.run_cli("extract", archive, mode=phase + "-" + suffix)
                    self.assert_blocked(result)
                    self.assertEqual(result.stderr, "archive-scan-hook: extraction interrupted\n")

        def cancel(_path):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            hook.extract_and_scan_member(archive, "clean.txt", staging_root=self.stage,
                                         scanner_fn=cancel)
        self.assert_clean_stage()


def lzx_uncompressed(data: bytes) -> bytes:
    # LZX header: no translation, then an uncompressed block (type 3) and its 24-bit size.
    bits = "0" + "011" + format(len(data), "024b")
    bits += "0" * (-len(bits) % 16)
    out = bytearray()
    for i in range(0, len(bits), 16):
        out += int(bits[i:i + 16], 2).to_bytes(2, "little")
    out += struct.pack("<III", 1, 1, 1) + data
    if len(data) % 2:
        out += b"\x00"
    return bytes(out)


if __name__ == "__main__":
    unittest.main()
