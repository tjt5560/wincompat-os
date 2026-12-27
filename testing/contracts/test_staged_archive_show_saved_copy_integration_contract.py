#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration: reveal copies saved from archives scanned by the staged hook."""

from __future__ import annotations

import ctypes
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "wcos_staged_archive_reveal_fixture",
    ROOT / "testing/contracts/test_staged_archive_extraction_integration_contract.py",
)
staged = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(staged)

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, ArchiveScanJob, ArchiveScanState};
use std::io::{BufRead, Write};
use std::path::Path;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn show(job: &ArchiveScanJob) {
    match job.saved_copy_target() {
        Ok((path, folder)) => println!("shown\t{}\t{}",
            hex(path.to_string_lossy().as_bytes()),
            hex(folder.to_string_lossy().as_bytes())),
        Err(e) => println!("unavailable\t{}", hex(e.as_bytes())),
    }
    std::io::stdout().flush().unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let preview = files_tabs_archive::ArchiveExtractPreview::from_archive(
        Path::new(&args[1]), Path::new(&args[2])).unwrap();
    let index = preview.entries().iter().position(|e| e.name == args[3]).unwrap();
    let job = preview.start_scan_extract(index).unwrap();
    let state = match job.wait() {
        ArchiveScanState::Clean { path, .. } => format!("clean:{}", path.to_string_lossy()),
        ArchiveScanState::Blocked(e) => format!("blocked:{}", e),
        other => panic!("unexpected extraction state: {:?}", other),
    };
    println!("state\t{}\t{}", hex(state.as_bytes()),
        hex(job.command().unwrap_or_default().as_bytes()));
    show(&job);

    let folder = Path::new(&args[4]);
    let saved = archive_extract::save_destination(folder, "saved copy.txt")
        .and_then(|destination| job.start_save_copy(&destination))
        .and_then(|saving| saving.wait());
    match saved {
        Ok(path) => println!("saved\t{}", hex(path.to_string_lossy().as_bytes())),
        Err(e) => println!("denied\t{}", hex(e.as_bytes())),
    }
    println!("ready\t{}", job.has_saved_copy());
    std::io::stdout().flush().unwrap();

    for line in std::io::stdin().lock().lines() {
        match line.unwrap().as_str() {
            "show" => show(&job),
            "close" => {
                job.cancel();
                job.wait();
                println!("closed\t{}", job.has_staged_files());
                std::io::stdout().flush().unwrap();
            }
            "quit" => break,
            other => panic!("unknown command: {}", other),
        }
    }
}
"""

IN_OPEN = 0x00000020
IN_CLOSE_NOWRITE = 0x00000010
IN_ISDIR = 0x40000000
IN_ALL_EVENTS = 0x00000FFF


class _Fixture(staged.StagedArchiveExtractionIntegrationTest):
    @classmethod
    def setUpClass(cls):
        original = staged.HARNESS
        staged.HARNESS = HARNESS
        try:
            super().setUpClass()
        finally:
            staged.HARNESS = original


class StagedArchiveShowSavedCopyIntegrationTest(_Fixture):
    def setUp(self):
        super().setUp()
        self.destination = self.base / "saved"
        self.destination.mkdir()
        self.saved = self.destination / "saved copy.txt"
        self.launch_marker = self.base / "launched"
        blockers = self.base / "bin"
        blockers.mkdir()
        for name in ("xdg-open", "gio", "wcos-open", "wine", "wine64"):
            path = blockers / name
            path.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' '{name}' >> '{self.launch_marker}'\n"
                "exit 1\n",
                encoding="utf-8",
            )
            path.chmod(0o755)
        self.env["PATH"] = str(blockers) + os.pathsep + self.env.get("PATH", "")
        self.proc = None
        self.processes = []
        self.counter = 0

    def read(self):
        line = self.proc.stdout.readline()
        if not line:
            _, err = self.proc.communicate(timeout=10)
            self.fail("harness exited unexpectedly: " + err)
        return line.rstrip("\n").split("\t")

    def start(self, kind, member="docs/clean.txt"):
        self.counter += 1
        self.destination = self.base / f"saved-{self.counter}"
        self.destination.mkdir()
        self.saved = self.destination / "saved copy.txt"
        namespace = ["unshare", "--user", "--mount", "--net"]
        if os.geteuid() != 0:
            namespace += ["--map-current-user", "--keep-caps"]
        self.proc = subprocess.Popen(
            namespace + [
                sys.executable, "-B", "-c", staged.NAMESPACE,
                str(self.rootfs), str(staged.SOURCE),
                str(self.binary), str(self.archives[kind][0]), str(self.home),
                member, str(self.destination),
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=self.env, cwd=self.base,
        )
        self.processes.append(self.proc)
        state = self.read()
        self.assertEqual(state[0], "state")
        initial = self.read()
        saved = self.read()
        ready = self.read()
        self.assertEqual(ready[0], "ready")
        return {
            "state": bytes.fromhex(state[1]).decode(),
            "command": bytes.fromhex(state[2]).decode(),
            "initial": initial,
            "saved": saved,
            "ready": ready[1],
        }

    def kill(self):
        for proc in self.processes:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
        self.processes.clear()
        self.proc = None

    def send(self, command):
        self.proc.stdin.write(command + "\n")
        self.proc.stdin.flush()
        return self.read()

    def stop(self):
        proc = self.proc
        out, err = proc.communicate("quit\n", timeout=10)
        self.processes.remove(proc)
        self.proc = None
        self.assertEqual(proc.returncode, 0, out + err)

    def tearDown(self):
        self.kill()
        super().tearDown()
        self.assertFalse(self.launch_marker.exists())

    def assert_saved(self, kind):
        result = self.start(kind)
        self.assertTrue(result["state"].startswith("clean:"), result)
        self.assertIn("/usr/libexec/wcos/archive_scan_hook.py", result["command"])
        self.assertNotIn(str(staged.SOURCE), result["command"])
        self.assertEqual(result["initial"][0], "unavailable")
        self.assertEqual(result["saved"][0], "saved", result)
        self.assertEqual(bytes.fromhex(result["saved"][1]).decode(), str(self.saved))
        self.assertEqual(result["ready"], "true")
        self.assertEqual(self.saved.read_bytes(), staged.CLEAN)
        return Path(result["state"].split(":", 1)[1])

    def assert_shown(self, row):
        self.assertEqual(row[0], "shown", row)
        self.assertEqual(
            [bytes.fromhex(value).decode() for value in row[1:]],
            [str(self.saved), str(self.destination)],
        )

    def assert_unavailable(self, row):
        self.assertEqual(len(row), 2, row)
        self.assertEqual(row[0], "unavailable", row)
        self.assertIn(
            "The saved copy is unavailable.", bytes.fromhex(row[1]).decode()
        )

    def watch(self):
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        self.assertGreaterEqual(fd, 0, os.strerror(ctypes.get_errno()))
        self.addCleanup(self.close_watch, fd)
        watch = libc.inotify_add_watch(
            fd, os.fsencode(self.destination), ctypes.c_uint32(IN_ALL_EVENTS)
        )
        self.assertGreaterEqual(watch, 0, os.strerror(ctypes.get_errno()))
        return fd

    def close_watch(self, fd):
        if fd in getattr(self, "_closed_watches", set()):
            return
        os.close(fd)
        if not hasattr(self, "_closed_watches"):
            self._closed_watches = set()
        self._closed_watches.add(fd)

    def events(self, fd):
        result = []
        while True:
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                break
            if not data:
                break
            offset = 0
            while offset < len(data):
                _, mask, _, length = struct.unpack_from("iIII", data, offset)
                offset += 16
                name = data[offset:offset + length].split(b"\0", 1)[0].decode()
                offset += length
                result.append((mask, name))
        return result

    def test_saved_zip_and_tar_copies_are_revealed_without_opening(self):
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                temporary = self.assert_saved(kind)
                before = self.saved.stat()
                fd = self.watch()
                try:
                    self.assert_shown(self.send("show"))
                    self.assert_shown(self.send("show"))
                    # Checking the destination opens its directory, never the saved file.
                    for event in self.events(fd):
                        self.assertIn(
                            event,
                            [(IN_ISDIR | IN_OPEN, ""),
                             (IN_ISDIR | IN_CLOSE_NOWRITE, "")],
                        )
                    after = self.saved.stat()
                    self.assertEqual(
                        (after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode),
                        (before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode),
                    )
                    # Confirm that the monitor detects an actual open.
                    with self.saved.open("rb") as handle:
                        self.assertEqual(handle.read(), staged.CLEAN)
                    detected = self.events(fd)
                    self.assertTrue(
                        any(mask & IN_OPEN and name == self.saved.name
                            for mask, name in detected),
                        detected,
                    )
                finally:
                    self.close_watch(fd)
                self.assertEqual(self.send("close"), ["closed", "false"])
                self.assertFalse(temporary.exists())
                self.stop()
                self.assertEqual(self.saved.read_bytes(), staged.CLEAN)

    def test_moved_or_removed_zip_and_tar_copies_are_unavailable(self):
        for kind in ("zip", "tar"):
            for case in ("moved", "removed", "symlink"):
                with self.subTest(kind=kind, case=case):
                    temporary = self.assert_saved(kind)
                    self.assert_shown(self.send("show"))
                    moved = self.base / f"moved-{self.counter}.txt"
                    if case == "removed":
                        self.saved.unlink()
                    else:
                        self.saved.rename(moved)
                        if case == "symlink":
                            self.saved.symlink_to(moved)
                    self.assert_unavailable(self.send("show"))
                    self.assert_unavailable(self.send("show"))
                    if case == "moved":
                        self.assertFalse(os.path.lexists(self.saved))
                        self.assertEqual(moved.read_bytes(), staged.CLEAN)
                        moved.rename(self.saved)
                        self.assert_shown(self.send("show"))
                    elif case == "removed":
                        self.assertEqual(list(self.destination.iterdir()), [])
                    else:
                        self.assertTrue(self.saved.is_symlink())
                        self.assertEqual(moved.read_bytes(), staged.CLEAN)
                    self.assertEqual(self.send("close"), ["closed", "false"])
                    self.assertFalse(temporary.exists())
                    self.stop()

    def test_blocked_extractions_have_no_saved_copy_to_show(self):
        for kind in ("zip", "tar"):
            for missing in (False, True):
                with self.subTest(kind=kind, missing_scanner=missing):
                    scanner = self.security / "wcos_scan.py"
                    backup = self.base / "scanner-backup"
                    if missing:
                        scanner.rename(backup)
                    try:
                        result = self.start(
                            kind, "docs/clean.txt" if missing else "eicar.com"
                        )
                        self.assertTrue(result["state"].startswith("blocked:"), result)
                        self.assertEqual(result["initial"][0], "unavailable")
                        self.assertEqual(result["saved"][0], "denied")
                        self.assertEqual(result["ready"], "false")
                        self.assertEqual(self.send("show")[0], "unavailable")
                        self.assertEqual(self.send("close"), ["closed", "false"])
                        self.stop()
                        self.assertEqual(list(self.destination.iterdir()), [])
                    finally:
                        if missing:
                            backup.rename(scanner)

    def test_files_button_selects_target_and_keeps_folder_when_unavailable(self):
        explorer = (staged.SRC / "explorer.rs").read_text(encoding="utf-8")
        show = explorer.split("    fn show_saved_copy(&self) {", 1)[1]
        show = show.split("    /// Leave the temporary folder", 1)[0]
        navigate = show.index("explorer.go(Place::Folder(folder), true)")
        failure = show[:navigate]
        self.assertIn("job.saved_copy_target()", failure)
        self.assertIn("self.set_save_status(unavailable);", failure)
        self.assertIn("return;", failure)
        self.assertNotIn("explorer.go(", failure)
        self.assertIn("explorer.selection.select_item(pos, true)", show)
        self.assertIn("explorer.go(previous, false)", show)
        self.assertIn("ui.show_saved_copy()", explorer)
        for pattern in (r"\.activate\s*\(", r"open_selection", r"Command",
                        r"wcos_open", r"launch", r"show_uri", r"fs::read"):
            self.assertIsNone(re.search(pattern, show), pattern)


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name in sorted(StagedArchiveShowSavedCopyIntegrationTest.__dict__):
        if name.startswith("test_"):
            suite.addTest(StagedArchiveShowSavedCopyIntegrationTest(name))
    return suite


if __name__ == "__main__":
    unittest.main()
