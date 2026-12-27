#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files scans and extracts one explicitly selected archive member
off the UI thread, exposes only clean staged files, and removes them afterwards."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, ArchiveScanState};
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn show(s: &ArchiveScanState) {
    match s {
        ArchiveScanState::Running => println!("running\t"),
        ArchiveScanState::Cancelling => println!("cancelling\t"),
        ArchiveScanState::Clean { path, size } =>
            println!("clean\t{}\t{}", hex(&path.to_string_lossy()), size),
        ArchiveScanState::Blocked(e) => println!("blocked\t{}", hex(e)),
        ArchiveScanState::Cancelled => println!("cancelled\t"),
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = files_tabs_archive::ArchiveExtractPreview::from_archive_with_hook(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2]),
        std::path::Path::new(&args[3]));
    let p = match p {
        Ok(p) => p,
        Err(e) => { println!("error\t{}", hex(&e)); return; }
    };
    let index: usize = args[4].parse().unwrap();
    let mode = args[5].as_str();
    let started = Instant::now();
    let job = if mode == "default" {
        p.start_scan_extract(index)
    } else {
        p.start_scan_extract_with_hook(index, std::path::Path::new(&args[3]))
    };
    let job = match job {
        Ok(j) => j,
        Err(e) => { println!("error\t{}", hex(&e)); return; }
    };
    println!("started\t{}", started.elapsed().as_millis());
    if mode == "cancel" || mode == "shutdown-running" {
        let marker = std::path::Path::new(&args[6]);
        let limit = Instant::now();
        while !marker.exists() && limit.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        show(&job.state());
        if mode == "cancel" {
            job.cancel();
        } else {
            archive_extract::finish_all();
        }
        show(&job.wait());
        return;
    }
    show(&job.wait());
    match mode {
        "drop" => drop(job),
        "shutdown" => {
            archive_extract::finish_all();
            show(&job.state());
        }
        "replace" => {
            if let ArchiveScanState::Clean { path, .. } = job.state() {
                std::fs::remove_file(path).unwrap();
            }
            show(&job.state());
        }
        _ => {
            job.cancel();
            show(&job.state());
        }
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class ArchiveScanExtractContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-archive-extract-build-")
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
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-extract-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.home = self.base / "profile"
        self.home.mkdir()
        self.stage = self.home / ".cache/wcos/archive-staging"
        self.archive = self.base / "sample.zip"
        self.special = "-odd; $(touch injected).txt"
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("docs/clean.txt", b"synthetic clean document")
            z.writestr("eicar.com", eicar())
            z.writestr(self.special, b"literal member name")
        self.original = self.archive.read_bytes()

    def tearDown(self):
        self.assertEqual(self.archive.read_bytes(), self.original)

    def run_job(self, index=0, hook=HOOK, mode="run", extra=()):
        r = subprocess.run(
            [str(self.binary), str(self.archive), str(self.home), str(hook),
             str(index), mode, *map(str, extra)],
            capture_output=True, text=True, timeout=40, cwd=self.base,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = []
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if parts[0] in ("clean", "blocked", "error"):
                parts[1] = bytes.fromhex(parts[1]).decode("utf-8")
            rows.append(parts)
        return rows

    def assert_empty(self):
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [])

    def fake(self, body):
        p = self.base / "fake-hook.py"
        p.write_text(
            "import json, os, signal, sys, time\n"
            "from pathlib import Path\n"
            "a = sys.argv[1:]\n"
            "stage = Path(a[a.index('--staging-root') + 1])\n"
            "member = a[-1]\n"
            "d = stage / 'wcos-arc-test'\n"
            "d.mkdir(mode=0o700)\n"
            "f = d / Path(member).name\n"
            "f.write_bytes(b'synthetic clean document')\n"
            "doc = dict(byte_size=24, extracted_path=str(f), member=member,\n"
            " schema='wcos-archive-hook-v1', sha256='0'*64,\n"
            " telemetry_enabled=False, verdict='clean')\n"
            + body,
            encoding="utf-8",
        )
        return p

    def test_01_clean_member_is_staged_then_removed(self):
        self.stage.mkdir(parents=True)
        keep = self.stage / "keep.txt"
        keep.write_text("unrelated", encoding="utf-8")
        for mode in ("run", "drop", "shutdown"):
            with self.subTest(mode=mode):
                rows = self.run_job(mode=mode)
                self.assertEqual(rows[1][0], "clean", rows)
                path = Path(rows[1][1])
                self.assertEqual(path.name, "clean.txt")
                self.assertTrue(path.is_relative_to(self.stage))
                self.assertFalse(path.exists())
                self.assertEqual(list(self.stage.iterdir()), [keep])
        rows = self.run_job(index=2)
        self.assertEqual(rows[1][0], "clean", rows)
        self.assertEqual(Path(rows[1][1]).name, self.special)
        self.assertFalse((self.base / "injected").exists())
        self.assertEqual(keep.read_text(encoding="utf-8"), "unrelated")

    def test_02_eicar_and_missing_hook_remain_blocked(self):
        rows = self.run_job(index=1)
        self.assertEqual(rows[1][0], "blocked", rows)
        self.assertIn("threat", rows[1][1])
        self.assert_empty()
        rows = self.run_job(hook=self.base / "missing.py")
        self.assertEqual(rows[1][0], "blocked", rows)
        self.assertIn("missing", rows[1][1])
        self.assert_empty()
        rows = self.run_job(index=99)
        self.assertEqual(rows[0][0], "error", rows)
        self.assert_empty()

    def test_03_errors_and_invalid_results_remove_staged_files(self):
        cases = [
            "print('not json')\n",
            "doc['member']='other.txt'\nprint(json.dumps(doc))\n",
            "doc['verdict']='malicious'\nprint(json.dumps(doc))\n",
            f"doc['extracted_path']={str(self.archive)!r}\nprint(json.dumps(doc))\n",
            "print(json.dumps(doc))\nsys.exit(1)\n",
            "print(json.dumps(doc))\nsys.exit(2)\n",
            "print(json.dumps(doc))\nsys.exit(3)\n",
            "print('x'*100000)\n",
            "os.kill(os.getpid(), signal.SIGKILL)\n",
        ]
        for body in cases:
            with self.subTest(body=body):
                rows = self.run_job(hook=self.fake(body))
                self.assertEqual(rows[1][0], "blocked", rows)
                self.assert_empty()
        rows = self.run_job(mode="replace")
        self.assertEqual(rows[1][0], "clean", rows)
        self.assertEqual(rows[2][0], "blocked", rows)
        self.assert_empty()

    def test_04_cancel_and_shutdown_stop_running_hook(self):
        marker = self.base / "started"
        terminated = self.base / "terminated"
        for ignore in (False, True):
            for mode in ("cancel", "shutdown-running"):
                with self.subTest(ignore=ignore, mode=mode):
                    marker.unlink(missing_ok=True)
                    terminated.unlink(missing_ok=True)
                    handler = (
                        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n" if ignore else
                        "def stop(*_):\n"
                        f" Path({str(terminated)!r}).write_text('term')\n"
                        " sys.exit(2)\n"
                        "signal.signal(signal.SIGTERM, stop)\n"
                    )
                    hook = self.fake(
                        handler
                        + f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
                        + "time.sleep(30)\n"
                    )
                    start = time.monotonic()
                    rows = self.run_job(hook=hook, mode=mode, extra=(marker,))
                    self.assertLess(time.monotonic() - start, 15)
                    self.assertTrue(marker.exists())
                    self.assertEqual(rows[1][0], "running", rows)
                    self.assertEqual(rows[2][0], "cancelled", rows)
                    self.assertLess(int(rows[0][1]), 10000)
                    if not ignore:
                        self.assertTrue(terminated.exists())
                    pid = int(marker.read_text())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                    self.assert_empty()

    def test_05_symlinked_staging_is_rejected(self):
        outside = self.base / "outside"
        outside.mkdir()
        self.stage.parent.mkdir(parents=True)
        self.stage.symlink_to(outside, target_is_directory=True)
        rows = self.run_job()
        self.assertIn(rows[-1][0], ("blocked", "error"), rows)
        self.assertEqual(list(outside.iterdir()), [])

    def test_06_files_dialog_uses_explicit_installed_hook(self):
        model = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        binary = (SRC / "bin/wcos-explorer.rs").read_text(encoding="utf-8")
        self.assertIn('#[path = "archive_extract.rs"]',
                      (SRC / "files_tabs_archive.rs").read_text(encoding="utf-8"))
        # Full module path: shell/native/src/archive_extract.rs
        self.assertIn("Path::new(ARCHIVE_HOOK_SCRIPT)", model)
        self.assertIn("std::thread::Builder::new()", model)
        self.assertIn('signal("-TERM"', model)
        ui = explorer.split("struct ArchiveScanUi {", 1)[1]
        ui = ui.split("\nimpl Explorer {", 1)[0]
        self.assertIn('gtk::Button::with_label("Scan and extract")', ui)
        self.assertIn("self.preview.start_scan_extract(index)", ui)
        self.assertNotIn("start_scan_extract_with_hook", ui)
        self.assertIn("dialog.connect_close_request", ui)
        self.assertIn("dialog.connect_destroy", ui)
        self.assertIn("parent.connect_close_request", ui)
        self.assertIn("archive_extract::finish_all()", binary)
        preview = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        preview = preview.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        self.assertIn("attach_archive_scan(", preview)
        self.assertNotIn("start_scan_extract", preview)
        for text in (model, ui):
            for pattern in (r"\bunsafe\b", r"std::net", r"wcos_open", r"launch_default",
                            r"show_uri", r"set_markup", r"\.unwrap\s*\(", r"\.expect\s*\("):
                self.assertIsNone(re.search(pattern, text), pattern)
        for path in (SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
