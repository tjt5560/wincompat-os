#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for listing and extracting bzip2 tar archives."""
from __future__ import annotations

import bz2
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("archive_scan_hook_bzip2", HOOK)
assert spec and spec.loader
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)

CLEAN = b"synthetic clean document\n"
LONG = "docs/" + "a" * 120 + "/" + "b" * 110 + ".txt"
SUFFIXES = (".tar.bz2", ".tbz2")


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def tar(entries, fmt=tarfile.GNU_FORMAT) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt) as archive:
        for entry in entries:
            name, body = entry[:2]
            info = tarfile.TarInfo(name)
            info.size = len(body)
            if len(entry) > 2:
                info.type = entry[2]
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


class ArchiveHookBzip2Contract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-bzip2-hook-")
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

    def put(self, data: bytes, suffix=".tar.bz2") -> Path:
        path = self.root / ("archive" + suffix)
        path.write_bytes(data)
        return path

    def command(self, action, archive, member="clean.txt"):
        cmd = [sys.executable, "-B", "-W", "error::ResourceWarning", str(HOOK), action]
        if action == "extract":
            return cmd + ["--staging-root", str(self.stage), "--", str(archive), member]
        return cmd + [str(archive)]

    def run_cli(self, action, archive, member="clean.txt"):
        return subprocess.run(self.command(action, archive, member), cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=30)

    def assert_blocked(self, result, code=2):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")

    def assert_archive_rejected(self, data, suffix=".tar.bz2", member="clean.txt"):
        archive = self.put(data, suffix)
        self.assert_blocked(self.run_cli("inspect", archive))
        self.assert_blocked(self.run_cli("extract", archive, member))
        self.assertEqual(archive.read_bytes(), data)

    def test_lists_and_extracts_gnu_and_posix_archives(self):
        for suffix in SUFFIXES:
            for fmt in (tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
                with self.subTest(suffix=suffix, fmt=fmt):
                    raw = tar([("docs", b"", tarfile.DIRTYPE), ("clean.txt", CLEAN),
                               (LONG, CLEAN + b"long"), ("empty.txt", b"")], fmt)
                    data = bz2.compress(raw)
                    archive = self.put(data, suffix)
                    listed = self.run_cli("inspect", archive)
                    self.assertEqual(listed.returncode, 0, listed.stderr)
                    doc = json.loads(listed.stdout)
                    self.assertEqual(doc["format"], "tar")
                    self.assertEqual([e["name"] for e in doc["entries"]],
                                     ["clean.txt", LONG, "empty.txt"])
                    self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
                    for member, expected in (("clean.txt", CLEAN), (LONG, CLEAN + b"long"),
                                             ("empty.txt", b"")):
                        result = self.run_cli("extract", archive, member)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        out = json.loads(result.stdout)
                        path = Path(out["extracted_path"])
                        self.assertEqual(out["member"], member)
                        self.assertEqual(out["verdict"], "clean")
                        self.assertEqual(path.read_bytes(), expected)
                        self.assertEqual(out["sha256"], hashlib.sha256(expected).hexdigest())
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                        shutil.rmtree(path.parent)
                    self.assertEqual(archive.read_bytes(), data)

    def test_concatenated_streams_and_uppercase_extensions(self):
        raw = tar([(LONG, CLEAN)])
        data = bz2.compress(raw[:700], 1) + bz2.compress(b"", 9) + bz2.compress(raw[700:], 9)
        for suffix in (".TAR.BZ2", ".TBZ2"):
            with self.subTest(suffix=suffix):
                archive = self.put(data, suffix)
                listed = self.run_cli("inspect", archive)
                self.assertEqual(listed.returncode, 0, listed.stderr)
                self.assertEqual(json.loads(listed.stdout)["entries"][0]["name"], LONG)
                result = self.run_cli("extract", archive, LONG)
                self.assertEqual(result.returncode, 0, result.stderr)
                shutil.rmtree(Path(json.loads(result.stdout)["extracted_path"]).parent)

    def test_damaged_archives_fail_closed(self):
        raw = tar([("clean.txt", CLEAN)])
        data = bz2.compress(raw)
        corrupt = bytearray(data)
        corrupt[-5] ^= 0xFF
        cases = {
            "empty": b"",
            "short header": data[:3],
            "header only": data[:4],
            "truncated": data[:len(data) // 2],
            "missing footer": data[:-1],
            "checksum": bytes(corrupt),
            "invalid block size": data[:3] + b"0" + data[4:],
            "trailing data": data + b"unexpected",
            "trailing zeros": data + b"\x00" * 4,
            "truncated second stream": data + bz2.compress(b"")[:-1],
            "mixed streams": data + gzip.compress(b""),
            "not a tar": bz2.compress(CLEAN),
            "truncated tar": bz2.compress(raw[:600]),
            "sparse": bz2.compress(tar([("clean.txt", CLEAN), ("sparse", b"", tarfile.GNUTYPE_SPARSE)])),
            "orphaned long name": bz2.compress(self.orphan_long_name()),
        }
        for suffix in SUFFIXES:
            for label, damaged in cases.items():
                with self.subTest(suffix=suffix, case=label):
                    self.assert_archive_rejected(damaged, suffix)

    def orphan_long_name(self):
        info = tarfile.TarInfo("././@LongLink")
        body = LONG.encode() + b"\x00"
        info.type = tarfile.GNUTYPE_LONGNAME
        info.size = len(body)
        return info.tobuf(format=tarfile.GNU_FORMAT) + body + bytes((-len(body)) % 512) + bytes(1024)

    def test_extension_mismatches_fail_closed(self):
        raw = tar([("clean.txt", CLEAN)])
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as zf:
            zf.writestr("clean.txt", CLEAN)
        for suffix in SUFFIXES:
            for label, data in (("tar", raw), ("zip", zipped.getvalue()),
                                ("gzip", gzip.compress(raw)), ("xz", lzma.compress(raw))):
                with self.subTest(suffix=suffix, content=label):
                    self.assert_archive_rejected(data, suffix)
        for suffix in (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar", ".zip"):
            with self.subTest(suffix=suffix, content="bzip2"):
                self.assert_archive_rejected(bz2.compress(raw), suffix)

    def test_unsafe_paths_and_links_are_rejected(self):
        cases = [
            ("../escape.txt", CLEAN),
            ("/absolute.txt", CLEAN),
            ("docs/../../escape.txt", CLEAN),
            ("docs\\escape.txt", CLEAN),
            ("link", b"", tarfile.SYMTYPE),
            ("hardlink", b"", tarfile.LNKTYPE),
            ("clean.txt", b"duplicate"),
        ]
        for suffix in SUFFIXES:
            for entry in cases:
                with self.subTest(suffix=suffix, entry=entry[0]):
                    data = bz2.compress(tar([("clean.txt", CLEAN), entry]))
                    self.assert_archive_rejected(data, suffix)
        self.assertFalse((self.root / "escape.txt").exists())

    def test_existing_limits_apply(self):
        raw = tar([("clean.txt", CLEAN), ("second.txt", b"x" * 2048)])
        archive = self.put(bz2.compress(raw))
        limits = (
            ("MAX_ENTRIES", 1),
            ("MAX_MEMBER_BYTES", 100),
            ("MAX_TOTAL_UNCOMPRESSED", 1024),
            ("LISTING_MAX_MEMORY", 1024),
            ("LISTING_MAX_HEADER_BYTES", 100),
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

    def test_detection_and_unscannable_members_are_removed(self):
        for suffix in SUFFIXES:
            with self.subTest(suffix=suffix):
                archive = self.put(bz2.compress(tar([
                    (LONG, eicar()),
                    ("unknown.txt", b"\x1f\x8b\x08\x00synthetic"),
                ])), suffix)
                self.assert_blocked(self.run_cli("extract", archive, LONG), 1)
                self.assert_blocked(self.run_cli("extract", archive, "unknown.txt"), 3)
                self.assert_blocked(self.run_cli("extract", archive, "missing.txt"), 2)

    def test_cancellation_removes_staged_member(self):
        ready = self.root / "ready.json"
        scanner = self.root / "scanner.py"
        scanner.write_text(
            "import json, os, time\n"
            "from pathlib import Path\n"
            f"ready = Path({str(ready)!r})\n"
            "pending = ready.with_suffix('.tmp')\n"
            "pending.write_text(json.dumps({'pid': os.getpid()}))\n"
            "pending.replace(ready)\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        wrapper = (
            "import importlib.util, sys\n"
            "from pathlib import Path\n"
            "sys.dont_write_bytecode = True\n"
            f"spec = importlib.util.spec_from_file_location('hook', {str(HOOK)!r})\n"
            "hook = importlib.util.module_from_spec(spec)\n"
            "sys.modules['hook'] = hook\n"
            "spec.loader.exec_module(hook)\n"
            f"hook._scanner_script = lambda: Path({str(scanner)!r})\n"
            "raise SystemExit(hook.main(sys.argv[1:]))\n"
        )
        for suffix in SUFFIXES:
            with self.subTest(suffix=suffix):
                ready.unlink(missing_ok=True)
                archive = self.put(bz2.compress(tar([(LONG, CLEAN)])), suffix)
                args = self.command("extract", archive, LONG)[5:]
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", wrapper, *args],
                    cwd=self.root, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, start_new_session=True)
                try:
                    deadline = time.monotonic() + 15
                    while not ready.exists():
                        if proc.poll() is not None or time.monotonic() > deadline:
                            self.fail("extraction did not reach the scanner")
                        time.sleep(0.02)
                    pid = json.loads(ready.read_text())["pid"]
                    proc.send_signal(signal.SIGTERM)
                    stdout, stderr = proc.communicate(timeout=5)
                    self.assert_blocked(subprocess.CompletedProcess(proc.args, proc.returncode,
                                                                    stdout, stderr))
                    self.assertEqual(stderr, "archive-scan-hook: extraction interrupted\n")
                    self.assertFalse(Path(f"/proc/{pid}").exists())
                finally:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.communicate()


if __name__ == "__main__":
    unittest.main()
