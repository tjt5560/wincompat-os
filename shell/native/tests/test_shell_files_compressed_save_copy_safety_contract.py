#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files saves scanned copies from compressed tar archives.
Suggested smoke ID: shell.files-compressed-save-copy-safety-contract
Covers shell/native/src/files_tabs_archive.rs, shell/native/src/archive_extract.rs,
and shell/native/src/explorer.rs."""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, CompressedArchive};
use std::path::Path;
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn fail(stage: &str, e: &str) {
    println!("{}\t{}", stage, hex(e));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let archive = Path::new(&args[1]);
    let home = Path::new(&args[2]);
    let hook = Path::new(&args[3]);
    let member = args[4].as_str();
    let mode = args[5].as_str();
    let marker = Path::new(&args[6]);
    let destination = Path::new(&args[7]);
    let start = Instant::now();
    let listing = match CompressedArchive::start_listing_with_hook(archive, home, hook) {
        Ok(j) => j,
        Err(e) => { fail("list-error", &e); return; }
    };
    let listed = loop {
        if let Some(r) = listing.poll() { break r; }
        if start.elapsed() > Duration::from_secs(30) { fail("list-error", "timeout"); return; }
        std::thread::sleep(Duration::from_millis(5));
    };
    let listed = match listed {
        Ok(l) => l,
        Err(e) => { fail("list-error", &e); return; }
    };
    if mode == "change" {
        std::fs::write(archive, std::fs::read(&args[8]).unwrap()).unwrap();
    }
    let index = listed.entries().iter().position(|e| e.name == member).unwrap_or(usize::MAX);
    let chosen = match archive_extract::save_destination(
        destination.parent().unwrap(), destination.file_name().unwrap().to_str().unwrap()) {
        Ok(p) => p,
        Err(e) => { fail("save-error", &e); return; }
    };
    let job = match listed.start_save_copy(index, &chosen) {
        Ok(j) => j,
        Err(e) => { fail("save-error", &e); return; }
    };
    if mode.starts_with("cancel") || mode == "drop" || mode == "shutdown" {
        let waiting = Instant::now();
        while !marker.exists() && waiting.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(5));
        }
        if !marker.exists() {
            job.cancel();
            archive_extract::finish_all();
            fail("test-error", "operation did not reach cancellation point");
            return;
        }
        if mode == "cancel-copy" {
            println!("partial\t{}", destination.exists());
        }
        if mode == "drop" {
            drop(job);
            archive_extract::finish_all();
            fail("save-error", "dropped");
            return;
        } else if mode == "shutdown" {
            archive_extract::finish_all();
        } else {
            job.cancel();
        }
    }
    let waiting = Instant::now();
    let result = loop {
        if let Some(r) = job.poll() { break r; }
        if waiting.elapsed() > Duration::from_secs(30) {
            job.cancel();
            archive_extract::finish_all();
            fail("test-error", "timeout");
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    match result {
        Ok(saved) => println!("saved\t{}\t{}", hex(&saved.path.to_string_lossy()),
                             saved.warning.is_some()),
        Err(e) => fail("save-error", &e),
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def xz(data):
    compressor = lzma.LZMACompressor(
        format=lzma.FORMAT_XZ,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}],
    )
    return compressor.compress(data) + compressor.flush()


CODECS = ((".tar.gz", gzip.compress), (".tar.xz", xz), (".tar.bz2", bz2.compress))
LONG = "documents/" + "nested-directory-" * 8 + "/notes.bin"
BINARY = bytes(range(256)) * 300


class FilesCompressedSaveCopyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-compressed-build-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name)
        # Pause a temporary copy of the save worker so cancellation during writing
        # is deterministic. Without the test environment variable it runs unchanged.
        tabs = (SRC / "files_tabs_archive.rs").read_text(encoding="utf-8")
        extract = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        # Locate the save worker without depending on the viewer's read loop.
        worker = extract.index("fn save_worker(")
        needle = "        output\n            .sync_all()"
        at = extract.index(needle, worker)
        pause = """        if let Some(marker) = std::env::var_os("WCOS_TEST_PAUSE_COPY") {
            std::fs::write(&marker, b"writing").unwrap();
            let started = Instant::now();
            while !shared.cancelled() && started.elapsed() < Duration::from_secs(15) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
"""
        extract = extract[:at] + pause + extract[at:]
        (base / "archive_extract.rs").write_text(extract, encoding="utf-8")
        (base / "files_tabs_archive.rs").write_text(tabs, encoding="utf-8")
        modules = [
            f"#[path = {json.dumps(str((base if name == 'files_tabs_archive' else SRC) / (name + '.rs')))}]\nmod {name};"
            for name in ("files_tabs_archive", "json", "text")
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = base / "harness"
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-compressed-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.home = self.base / "profile"
        self.home.mkdir()
        self.stage = self.home / ".cache/wcos/archive-staging"
        self.marker = self.base / "started"
        self.log = self.base / "calls.jsonl"
        self.output = self.base / "output"
        self.output.mkdir()
        self.dest = self.output / "copy.bin"
        self.special = "-odd; $(touch injected).txt"

    def make(self, suffix=".tar.gz", name="sample"):
        compress = dict(CODECS)[suffix]
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for member, data in (
                ("docs/readme.txt", b"Clean text\n"),
                (LONG, BINARY),
                ("empty.txt", b""),
                ("eicar.com", eicar()),
            ):
                info = tarfile.TarInfo(member)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        path = self.base / (name + suffix)
        path.write_bytes(compress(raw.getvalue()))
        return path

    def wrapper(self, action, replacement=None):
        path = self.base / "hook_wrapper.py"
        path.write_text(
            "import os, signal, subprocess, sys, time\n"
            "from pathlib import Path\n"
            f"hook = {str(HOOK)!r}\n"
            f"marker = Path({str(self.marker)!r})\n"
            f"destination = Path({str(self.dest)!r})\n"
            f"replacement = {str(replacement) if replacement else ''!r}\n"
            f"action = {action!r}\n"
            "args = sys.argv[1:]\n"
            "if args[0] != 'extract':\n"
            "    os.execv(sys.executable, [sys.executable, '-B', hook, *args])\n"
            "if action == 'delay':\n"
            "    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))\n"
            "    marker.write_text(str(os.getpid()))\n"
            "    time.sleep(30)\n"
            "    sys.exit(2)\n"
            "r = subprocess.run([sys.executable, '-B', hook, *args])\n"
            "if action == 'race':\n"
            "    destination.write_bytes(b'created by another process')\n"
            "elif action == 'change':\n"
            "    archive = Path(args[args.index('--') + 1])\n"
            "    archive.write_bytes(Path(replacement).read_bytes())\n"
            "elif action == 'fail':\n"
            "    sys.exit(2)\n"
            "sys.exit(r.returncode)\n",
            encoding="utf-8",
        )
        return path

    def run_save(self, archive, member="docs/readme.txt", mode="run", hook=HOOK,
                 destination=None, replacement=None):
        destination = destination or self.dest
        env = dict(os.environ)
        env.pop("WCOS_TEST_PAUSE_COPY", None)
        if mode == "cancel-copy":
            env["WCOS_TEST_PAUSE_COPY"] = str(self.marker)
        args = [str(self.binary), str(archive), str(self.home), str(hook), member,
                mode, str(self.marker), str(destination)]
        if replacement is not None:
            args.append(str(replacement))
        r = subprocess.run(args, capture_output=True, text=True, timeout=60,
                           cwd=self.base, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = []
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if parts[0] in ("list-error", "save-error", "test-error", "saved"):
                parts[1] = bytes.fromhex(parts[1]).decode()
            rows.append(parts)
        self.assertTrue(rows, r.stderr)
        self.assertNotEqual(rows[-1][0], "test-error", rows)
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [])
        return rows

    def denied(self, rows):
        self.assertIn(rows[-1][0], ("list-error", "save-error"), rows)
        self.assertTrue(rows[-1][1])
        return rows[-1][1]

    def test_01_saves_clean_members_from_all_compressed_formats(self):
        for suffix, _ in CODECS:
            archive = self.make(suffix)
            original = archive.read_bytes()
            for member, content in (
                ("docs/readme.txt", b"Clean text\n"),
                (LONG, BINARY),
                ("empty.txt", b""),
            ):
                with self.subTest(suffix=suffix, member=member):
                    rows = self.run_save(archive, member)
                    self.assertEqual(rows, [["saved", str(self.dest), "false"]])
                    self.assertEqual(self.dest.read_bytes(), content)
                    self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
                    self.dest.unlink()
            self.assertEqual(archive.read_bytes(), original)

    def test_02_detections_and_damaged_archives_save_nothing(self):
        for suffix, _ in CODECS:
            with self.subTest(suffix=suffix):
                archive = self.make(suffix)
                self.assertIn("threat", self.denied(self.run_save(archive, "eicar.com")))
                self.denied(self.run_save(archive, hook=self.wrapper("fail")))
                valid = archive.read_bytes()
                damaged = self.base / ("damaged" + suffix)
                for data in (valid[:-4], valid + b"unexpected trailing data"):
                    damaged.write_bytes(data)
                    rows = self.run_save(damaged)
                    self.denied(rows)
                    self.assertEqual(rows[-1][0], "list-error")
                    archive = self.make(suffix)
                    self.denied(self.run_save(archive, mode="change", replacement=damaged))
                    archive = self.make(suffix)
                    self.denied(self.run_save(
                        archive, hook=self.wrapper("change", replacement=damaged)))
                self.assertEqual(list(self.output.iterdir()), [])

    def test_03_existing_destinations_are_never_overwritten(self):
        for suffix, _ in CODECS:
            with self.subTest(suffix=suffix):
                archive = self.make(suffix)
                self.dest.write_bytes(b"original")
                self.assertIn("already exists", self.denied(self.run_save(archive)))
                self.assertEqual(self.dest.read_bytes(), b"original")
                self.dest.unlink()

                target = self.base / "target.txt"
                target.write_bytes(b"target")
                self.dest.symlink_to(target)
                self.denied(self.run_save(archive))
                self.assertTrue(self.dest.is_symlink())
                self.assertEqual(target.read_bytes(), b"target")
                self.dest.unlink()

                missing = self.base / "missing.txt"
                self.dest.symlink_to(missing)
                self.denied(self.run_save(archive))
                self.assertTrue(self.dest.is_symlink())
                self.assertFalse(missing.exists())
                self.dest.unlink()

                self.assertIn("already exists",
                              self.denied(self.run_save(archive, hook=self.wrapper("race"))))
                self.assertEqual(self.dest.read_bytes(), b"created by another process")
                self.dest.unlink()

                self.denied(self.run_save(archive, member="missing member"))
                self.denied(self.run_save(
                    archive, destination=self.stage / "inside.txt"))
                self.assertEqual(list(self.output.iterdir()), [])

    def test_04_cancellation_during_scan_or_copy_saves_nothing(self):
        for suffix, _ in CODECS:
            archive = self.make(suffix)
            for mode in ("cancel", "drop", "shutdown", "cancel-copy"):
                with self.subTest(suffix=suffix, mode=mode):
                    if self.marker.exists():
                        self.marker.unlink()
                    hook = HOOK if mode == "cancel-copy" else self.wrapper("delay")
                    rows = self.run_save(archive, LONG, mode=mode, hook=hook)
                    self.denied(rows)
                    self.assertEqual(list(self.output.iterdir()), [])
                    if mode == "cancel-copy":
                        self.assertIn(["partial", "true"], rows)
                    else:
                        pid = int(self.marker.read_text())
                        with self.assertRaises(ProcessLookupError):
                            os.kill(pid, 0)
            # Cancelling one operation must not prevent a later successful save.
            self.assertEqual(self.run_save(archive)[-1][0], "saved")
            self.dest.unlink()

    def test_05_compressed_browser_offers_save_copy(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = explorer.split("// BEGIN compressed archive browser", 1)[1]
        ui = ui.split("// END compressed archive browser", 1)[0]
        for expected in (
            'gtk::Button::with_label("Save a copy")',
            "ui.choose_save_destination()",
            "ui.confirm_save()",
            "ui.cancel_save_choice()",
            "archive.start_save_copy(index, &destination)",
            "save_destination(",
            "saving.cancel()",
            "self.saving.borrow_mut().take()",
        ):
            self.assertIn(expected, ui)
        self.assertNotIn(".wait()", ui)
        backend = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        start = backend.index("fn save_compressed_member(")
        section = backend[start:backend.index("// END compressed archive browsing", start)]
        self.assertIn(".start_scan_extract_with_hook(index, &archive.hook)", section)
        self.assertIn("job.save_copy(destination)", section)
        for pattern in (r"\bunsafe\b", r"std::net", r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, section))
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs",
                     SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
