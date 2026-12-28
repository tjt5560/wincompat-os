#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: staged 7z and CAB batch extraction and synchronized cancellation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import select
import shutil
import signal
import stat
import subprocess
import sys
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
    "staged_extract_many_cancel_fixture",
    "testing/contracts/test_archive_hook_compressed_extract_integration_contract.py")
SEVEN = load(
    "staged_extract_many_cancel_7z",
    "security/scanner-proto/tests/test_archive_scan_hook_7z_contract.py")
CAB = load(
    "staged_extract_many_cancel_cab",
    "security/scanner-proto/tests/test_archive_scan_hook_cab_contract.py")


class StagedArchiveExtractMany7zCabIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = FIXTURE.ArchiveHookCompressedExtractIntegrationContract(
            "test_clean_members_are_listed_and_extracted_separately")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.entries = {
            "docs/a.txt": FIXTURE.CLEAN,
            "other/a.txt": b"second synthetic document\n",
            "docs/deep/empty.txt": b"",
        }
        self.ready = self.f.base / "scan-ready.fifo"
        os.mkfifo(self.ready, 0o600)
        self.ready_fd = os.open(self.ready, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, self.ready_fd)
        self.log = self.f.base / "scans.jsonl"

    def archives(self):
        entries = {**self.entries, "unselected.txt": b"not selected"}
        cab = [(name.replace("/", "\\"), data) for name, data in entries.items()]
        return [
            self.f.put(SEVEN.make_7z(list(entries.items()), solid=True), ".7z"),
            self.f.put(SEVEN.make_7z(list(entries.items()), solid=False), ".7z"),
            self.f.put(CAB.make_cab([cab[:2], cab[2:]], method="mszip"), ".cab"),
            self.f.put(CAB.make_cab([cab], method="none"), ".cab"),
        ]

    def command(self, archive):
        return self.f.command(
            "extract-many", "--staging-root", self.f.staging,
            "--", archive, *self.entries)

    def snapshot(self):
        result = {}
        for path in [self.f.staging, *sorted(self.f.staging.rglob("*"))]:
            info = path.lstat()
            # Creating and removing a batch changes the staging root's modification time.
            modified = None if path == self.f.staging else info.st_mtime_ns
            result[str(path.relative_to(self.f.staging))] = (
                info.st_ino, stat.S_IMODE(info.st_mode), modified,
                path.read_bytes() if path.is_file() else None)
        return result

    def assert_clean(self, result):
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
        self.assertEqual([m["member"] for m in doc["members"]], list(self.entries))
        self.assertEqual(doc["total_bytes"], sum(map(len, self.entries.values())))
        expected = set(self.entries)
        for name in self.entries:
            expected.update(str(p) for p in PurePosixPath(name).parents if str(p) != ".")
        self.assertEqual({str(p.relative_to(root)) for p in root.rglob("*")}, expected)
        for item in doc["members"]:
            name = item["member"]
            data = self.entries[name]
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
        return root

    def test_clean_batches_preserve_folders(self):
        for archive in self.archives():
            with self.subTest(archive=archive.name):
                root = self.assert_clean(self.f.run_cmd(self.command(archive)))
                self.assertEqual(set(self.f.staging.iterdir()), {self.f.keep, root})
                shutil.rmtree(root)
                self.f.assert_no_new_files()

    def wait_ready(self, proc):
        data = b""
        while not data.endswith(b"\n"):
            readable, _, _ = select.select([self.ready_fd], [], [], 30)
            if not readable:
                self.fail("batch extraction did not reach the second scan")
            chunk = os.read(self.ready_fd, 4096)
            if not chunk:
                self.fail(f"scanner notification closed; exit code {proc.poll()}")
            data += chunk
        return json.loads(data)

    def test_sigterm_during_second_scan_removes_only_cancelled_batch(self):
        scanner = self.f.security / "wcos_scan.py"
        original = self.f.security / "wcos_scan_original.py"
        original.write_bytes(scanner.read_bytes())
        self.addCleanup(original.unlink, missing_ok=True)
        wrapper = f"""import json, os, signal, sys
from pathlib import Path

staged = Path(sys.argv[-1])
log = Path({str(self.log)!r})
previous = log.read_text().splitlines() if log.exists() else []
state = {{
    "hook": os.getppid(),
    "scanner": os.getpid(),
    "staged": str(staged),
    "content": staged.read_bytes().hex(),
}}
with log.open("a") as handle:
    handle.write(json.dumps(state) + "\\n")
if len(previous) == 1:
    fd = os.open({str(self.ready)!r}, os.O_WRONLY)
    try:
        os.write(fd, (json.dumps(state) + "\\n").encode())
    finally:
        os.close(fd)
    while True:
        signal.pause()
os.execv(sys.executable, [sys.executable, "-B", "-E", {str(original)!r}, *sys.argv[1:]])
"""
        # The installed scanner path is visible inside the mount namespace.
        wrapper = wrapper.replace(
            repr(str(original)), repr("/usr/lib/wcos/security/wcos_scan_original.py"))

        for archive in self.archives():
            with self.subTest(archive=archive.name):
                previous = self.assert_clean(self.f.run_cmd(self.command(archive)))
                existing = self.f.staging / "existing"
                existing.mkdir(mode=0o700)
                (existing / "keep.txt").write_bytes(b"existing nested file")
                before = self.snapshot()
                self.log.unlink(missing_ok=True)

                with self.f.scanner_override(wrapper):
                    proc = subprocess.Popen(
                        self.command(archive), cwd=self.f.work, env=self.f.env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, start_new_session=True)
                    try:
                        state = self.wait_ready(proc)
                        self.assertIsNone(proc.poll())
                        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
                        self.assertEqual(
                            [bytes.fromhex(call["content"]) for call in calls],
                            list(self.entries.values())[:2])
                        staged = Path(state["staged"])
                        self.assertEqual(staged.read_bytes(), self.entries["other/a.txt"])
                        new = set(self.f.staging.iterdir()) - {self.f.keep, previous, existing}
                        self.assertEqual(len(new), 1)
                        batch = new.pop()
                        self.assertTrue(staged.is_relative_to(batch))

                        os.kill(state["hook"], signal.SIGTERM)
                        stdout, stderr = proc.communicate(timeout=15)
                        self.assertEqual(proc.returncode, 2, stdout + stderr)
                        self.assertEqual(stdout, "")
                        self.assertTrue(
                            stderr.startswith("archive-scan-hook: extraction interrupted\n"),
                            stderr)
                        self.assertNotIn("Traceback", stderr)
                    finally:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.communicate()

                self.assertFalse(batch.exists())
                self.assertEqual(self.snapshot(), before)
                calls = [json.loads(line) for line in self.log.read_text().splitlines()]
                self.assertEqual(len(calls), 2, "the third member was scanned after cancellation")
                try:
                    status = Path(f"/proc/{state['scanner']}/stat").read_text()
                    status = status.rsplit(")", 1)[1].split()[0]
                except FileNotFoundError:
                    status = "Z"
                self.assertEqual(status, "Z", "cancelled scanner is still running")

                retry = self.assert_clean(self.f.run_cmd(self.command(archive)))
                self.assertNotEqual(retry, previous)
                for directory in (retry, previous, existing):
                    shutil.rmtree(directory)
                self.f.assert_no_new_files()


if __name__ == "__main__":
    unittest.main()
