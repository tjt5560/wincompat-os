#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files browses compressed tar archives through the archive hook
and opens a member only after a clean scan.
Covers shell/native/src/files_tabs_archive.rs, shell/native/src/archive_extract.rs,
and shell/native/src/explorer.rs."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, CompressedArchive, CompressedJob};
use std::path::Path;
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn wait<T: Send + 'static>(job: &CompressedJob<T>) -> Result<T, String> {
    let start = Instant::now();
    loop {
        if let Some(r) = job.poll() {
            return r;
        }
        if start.elapsed() > Duration::from_secs(30) {
            return Err("test timeout".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn cancel<T: Send + 'static>(job: &CompressedJob<T>, marker: &Path, shutdown: bool) -> Result<T, String> {
    let start = Instant::now();
    while !marker.exists() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !marker.exists() {
        return Err("hook did not start".into());
    }
    println!("pending\t{}", job.poll().is_none());
    if shutdown {
        archive_extract::finish_all();
    } else {
        job.cancel();
    }
    wait(job)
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
    let started = Instant::now();
    let job = match CompressedArchive::start_listing_with_hook(archive, home, hook) {
        Ok(j) => j,
        Err(e) => { fail("list-error", &e); return; }
    };
    println!("started\t{}", started.elapsed().as_millis());
    let listed = if mode.starts_with("cancel-list") {
        cancel(&job, marker, mode.ends_with("shutdown"))
    } else {
        wait(&job)
    };
    let listed = match listed {
        Ok(l) => l,
        Err(e) => { fail("list-error", &e); return; }
    };
    for e in listed.entries() {
        println!("entry\t{}\t{}", hex(&e.name), e.size);
    }
    if member.is_empty() {
        return;
    }
    if mode == "change" {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(archive).unwrap();
        f.write_all(b"changed").unwrap();
    }
    let index = listed.entries().iter().position(|e| e.name == member).unwrap_or(usize::MAX);
    let job = match listed.start_open(index) {
        Ok(j) => j,
        Err(e) => { fail("open-error", &e); return; }
    };
    let opened = if mode.starts_with("cancel-open") {
        cancel(&job, marker, mode.ends_with("shutdown"))
    } else {
        wait(&job)
    };
    match opened {
        Ok(c) => println!("open\t{}\t{}\t{}\t{}", hex(&c.member), hex(&c.text),
                          c.binary, c.truncated),
        Err(e) => fail("open-error", &e),
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class FilesCompressedArchiveContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-compressed-build-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name)
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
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
        self.special = "-odd; $(touch injected).txt"

    def make(self, name="sample.tar.gz", files=None, links=False):
        path = self.base / name
        mode = "w:xz" if name.lower().endswith(".tar.xz") else "w:gz"
        if files is None:
            files = [
                ("docs/readme.txt", "First line\nSecond line: café\n".encode()),
                (self.special, b"literal member name"),
                ("data.bin", b"\x00\x01\x02\xff"),
                ("eicar.com", eicar()),
            ]
        with tarfile.open(path, mode) as archive:
            for member, data in files:
                info = tarfile.TarInfo(member)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            if links:
                info = tarfile.TarInfo("link")
                info.type = tarfile.SYMTYPE
                info.linkname = "docs/readme.txt"
                archive.addfile(info)
        return path

    def wrapper(self, action="record", phase="inspect"):
        path = self.base / "hook_wrapper.py"
        path.write_text(
            f"""import json, os, signal, subprocess, sys, time
from pathlib import Path
hook = {str(HOOK)!r}
log = Path({str(self.log)!r})
marker = Path({str(self.marker)!r})
args = sys.argv[1:]
with log.open("a") as f:
    f.write(json.dumps({{"args": args, "dont_write_bytecode": sys.dont_write_bytecode}}) + "\\n")
action = {action!r}
phase = {phase!r}
if args[0] != phase:
    os.execv(sys.executable, [sys.executable, "-B", hook, *args])
if action == "delay":
    def stop(*_):
        sys.exit(2)
    signal.signal(signal.SIGTERM, stop)
    marker.write_text(str(os.getpid()))
    time.sleep(30)
    sys.exit(2)
r = subprocess.run([sys.executable, "-B", hook, *args], capture_output=True)
if action == "record":
    sys.stdout.buffer.write(r.stdout)
    sys.stderr.buffer.write(r.stderr)
    sys.exit(r.returncode)
if action == "malformed":
    print("not json")
    sys.exit(0)
if action == "oversized":
    sys.stdout.buffer.write(b" " * (5 * 1024 * 1024))
    sys.exit(0)
if action.startswith("exit"):
    sys.stdout.buffer.write(r.stdout)
    sys.stderr.write("synthetic scan failure\\n")
    sys.exit(int(action[4:]))
data = json.loads(r.stdout)
if action == "wrong-format":
    data["format"] = "zip"
elif action == "wrong-count":
    data["entry_count"] += 1
elif action == "traversal":
    data["entries"][0]["name"] = "../escape"
elif action == "duplicate":
    data["entries"][1]["name"] = data["entries"][0]["name"]
elif action == "tamper":
    p = Path(data["extracted_path"])
    p.chmod(0o600)
    b = p.read_bytes()
    p.write_bytes(bytes([b[0] ^ 1]) + b[1:])
elif action == "wrong-member":
    data["member"] = "other.txt"
elif action == "not-clean":
    data["verdict"] = "unknown"
elif action == "outside":
    data["extracted_path"] = str(log)
print(json.dumps(data))
""",
            encoding="utf-8",
        )
        return path

    def run_job(self, archive, member="", hook=HOOK, mode="run"):
        r = subprocess.run(
            [str(self.binary), str(archive), str(self.home), str(hook),
             member, mode, str(self.marker)],
            capture_output=True, text=True, timeout=60, cwd=self.base,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = []
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            kind = parts[0]
            if kind == "entry":
                rows.append([kind, bytes.fromhex(parts[1]).decode(), int(parts[2])])
            elif kind in ("list-error", "open-error"):
                rows.append([kind, bytes.fromhex(parts[1]).decode()])
            elif kind == "open":
                rows.append([kind, bytes.fromhex(parts[1]).decode(),
                             bytes.fromhex(parts[2]).decode(),
                             parts[3] == "true", parts[4] == "true"])
            else:
                rows.append(parts)
        return rows

    def assert_clean_stage(self):
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [])

    def assert_error(self, rows, kind):
        kinds = [r[0] for r in rows]
        self.assertIn(kind, kinds, rows)
        self.assertNotIn("open", kinds, rows)
        if kind == "list-error":
            self.assertNotIn("entry", kinds, rows)
        error = next(r[1] for r in rows if r[0] == kind)
        self.assertTrue(error)
        self.assert_clean_stage()
        return error

    def test_01_browse_and_open_all_compressed_formats(self):
        for name in ("sample.tar.gz", "sample.tgz", "sample.tar.xz", "UPPER.TAR.GZ"):
            with self.subTest(name=name):
                archive = self.make(name)
                original = archive.read_bytes()
                if self.log.exists():
                    self.log.unlink()
                hook = self.wrapper()
                rows = self.run_job(archive, hook=hook)
                self.assertEqual(
                    [r[1] for r in rows if r[0] == "entry"],
                    ["docs/readme.txt", self.special, "data.bin", "eicar.com"],
                )
                self.assert_clean_stage()
                if name == "sample.tar.gz":
                    self.assertFalse(self.stage.exists(), "listing must not extract files")
                rows = self.run_job(archive, "docs/readme.txt", hook=hook)
                self.assertEqual(
                    rows[-1],
                    ["open", "docs/readme.txt", "First line\nSecond line: café\n", False, False],
                )
                calls = [json.loads(line) for line in self.log.read_text().splitlines()]
                self.assertEqual([c["args"][0] for c in calls], ["inspect", "inspect", "extract"])
                self.assertTrue(all(c["dont_write_bytecode"] for c in calls))
                self.assertEqual(calls[0]["args"], ["inspect", "--", str(archive)])
                extract = calls[2]["args"]
                self.assertEqual(extract[1], "--staging-root")
                self.assertEqual(extract[3:], ["--", str(archive), "docs/readme.txt"])
                self.assertNotIn("--receipts-store", extract)
                self.assert_clean_stage()
                self.assertEqual(archive.read_bytes(), original)

        archive = self.make()
        rows = self.run_job(archive, self.special)
        self.assertEqual(rows[-1][2], "literal member name")
        self.assertFalse((self.base / "injected").exists())
        rows = self.run_job(archive, "data.bin")
        self.assertEqual(rows[-1][0], "open")
        self.assertTrue(rows[-1][3])
        self.assertIn("00 01 02 ff", rows[-1][2])
        empty = self.make("empty.tgz", files=[])
        self.assertEqual([r[0] for r in self.run_job(empty)], ["started"])
        large = self.make("large.tgz", files=[("large.txt", b"a" * (256 * 1024 + 10))])
        rows = self.run_job(large, "large.txt")
        self.assertEqual(rows[-1][0], "open")
        self.assertTrue(rows[-1][4])
        self.assertEqual(len(rows[-1][2]), 256 * 1024)
        self.assert_clean_stage()

    def test_02_listing_failures_show_no_entries(self):
        good = self.make()
        data = good.read_bytes()
        cases = []
        for name, content in (
            ("cut.tar.gz", data[:-8]),
            ("bad.tgz", b"not an archive"),
            ("mismatch.tar.xz", data),
            ("trailing.tar.gz", data + b"unexpected trailing data"),
        ):
            path = self.base / name
            path.write_bytes(content)
            cases.append(path)
        cases.append(self.make("unsafe.tgz", files=[("../escape", b"x")]))
        cases.append(self.make("links.tar.xz", links=True))
        link = self.base / "link.tgz"
        link.symlink_to(good)
        cases.append(link)
        cases.append(self.base / "missing.tgz")
        other = self.base / "other.tar"
        other.write_bytes(data)
        cases.append(other)
        for path in cases:
            with self.subTest(path=path.name):
                self.assert_error(self.run_job(path, "docs/readme.txt"), "list-error")
        self.assert_error(
            self.run_job(good, "docs/readme.txt", hook=self.base / "missing-hook.py"),
            "list-error",
        )
        for action in ("malformed", "oversized", "exit2", "wrong-format",
                       "wrong-count", "traversal", "duplicate"):
            with self.subTest(action=action):
                hook = self.wrapper(action, "inspect")
                self.assert_error(self.run_job(good, "docs/readme.txt", hook=hook), "list-error")

    def test_03_scan_failures_never_open_content(self):
        for name in ("sample.tar.gz", "sample.tgz", "sample.tar.xz"):
            with self.subTest(name=name):
                archive = self.make(name)
                error = self.assert_error(self.run_job(archive, "eicar.com"), "open-error")
                self.assertIn("threat", error)
        archive = self.make()
        for action in ("exit1", "exit2", "exit3", "malformed", "tamper",
                       "wrong-member", "not-clean", "outside"):
            with self.subTest(action=action):
                hook = self.wrapper(action, "extract")
                self.assert_error(
                    self.run_job(archive, "docs/readme.txt", hook=hook), "open-error"
                )
        self.assert_error(self.run_job(archive, "missing.txt"), "open-error")
        error = self.assert_error(
            self.run_job(archive, "docs/readme.txt", mode="change"), "open-error"
        )
        self.assertIn("changed", error)

    def test_04_listing_and_opening_are_background_and_cancellable(self):
        archive = self.make()
        for phase, mode in (
            ("inspect", "cancel-list"),
            ("extract", "cancel-open"),
            ("inspect", "cancel-list-shutdown"),
            ("extract", "cancel-open-shutdown"),
        ):
            with self.subTest(mode=mode):
                if self.marker.exists():
                    self.marker.unlink()
                hook = self.wrapper("delay", phase)
                rows = self.run_job(archive, "docs/readme.txt", hook=hook, mode=mode)
                self.assertIn(["pending", "true"], rows)
                self.assertLess(int(rows[0][1]), 3000)
                self.assert_error(rows, "list-error" if phase == "inspect" else "open-error")
                pid = int(self.marker.read_text())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_05_files_window_uses_background_compressed_browser(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = explorer.split("// BEGIN compressed archive browser", 1)[1]
        ui = ui.split("// END compressed archive browser", 1)[0]
        self.assertIn("CompressedArchive::start_listing(path, &self.home)", ui)
        self.assertIn("archive.start_open(index)", ui)
        self.assertIn("glib::timeout_add_local", ui)
        self.assertIn("Could not list the archive", ui)
        self.assertIn("Could not open the file", ui)
        self.assertIn("viewer.set_editable(false)", ui)
        self.assertNotIn(".wait()", ui)
        self.assertNotIn("launch_default_for_uri", ui)
        opening = explorer.split("fn open_file(self: &Rc<Self>, row: &Row)", 1)[1]
        opening = opening.split("\n    fn ", 1)[0]
        self.assertIn("self.compressed_archive_browser(&row.path)", opening)
        menu = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        menu = menu.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        self.assertIn("self.compressed_archive_browser(&row.path)", menu)
        backend = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        backend = backend.split("// BEGIN compressed archive browsing", 1)[1]
        for text in (ui, backend):
            for pattern in (r"\bunsafe\b", r"std::net", r"set_markup",
                            r"\.unwrap\s*\(", r"\.expect\s*\("):
                self.assertIsNone(re.search(pattern, text), pattern)
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs",
                     SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]),
            )


if __name__ == "__main__":
    unittest.main()
