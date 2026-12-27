#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files reveals only clean staged archive members in their folder,
without opening or launching them, and removes staged files afterwards."""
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
use files_tabs_archive::archive_extract::{ArchiveScanJob, ArchiveScanState};
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn reveal(job: &ArchiveScanJob) {
    match job.reveal_target() {
        Ok(t) => println!("reveal\t{}\t{}\t{}", hex(&t.path.to_string_lossy()),
            hex(&t.folder.to_string_lossy()), hex(&t.root.to_string_lossy())),
        Err(e) => println!("denied\t{}", hex(&e)),
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = files_tabs_archive::ArchiveExtractPreview::from_archive_with_hook(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2]),
        std::path::Path::new(&args[3])).unwrap();
    let index: usize = args[4].parse().unwrap();
    let mode = args[5].as_str();
    let job = match p.start_scan_extract_with_hook(index, std::path::Path::new(&args[3])) {
        Ok(j) => j,
        Err(e) => { println!("error\t{}", hex(&e)); return; }
    };
    if mode == "running" {
        let marker = std::path::Path::new(&args[6]);
        let limit = Instant::now();
        while !marker.exists() && limit.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(matches!(job.state(), ArchiveScanState::Running));
        reveal(&job);
        job.cancel();
        job.wait();
        reveal(&job);
        return;
    }
    let state = job.wait();
    if let ArchiveScanState::Clean { path, .. } = &state {
        match mode {
            "delete" => std::fs::remove_file(path).unwrap(),
            "symlink" => {
                std::fs::remove_file(path).unwrap();
                std::os::unix::fs::symlink(&args[1], path).unwrap();
            }
            "directory-symlink" => {
                let folder = path.parent().unwrap();
                let moved = std::path::Path::new(&args[6]);
                std::fs::rename(folder, moved).unwrap();
                std::os::unix::fs::symlink(moved, folder).unwrap();
            }
            "resize" => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::write(path, b"changed contents with a different size").unwrap();
            }
            "cancel" => job.cancel(),
            _ => {}
        }
    }
    reveal(&job);
    if mode == "drop" {
        drop(job);
    } else {
        job.cancel();
        reveal(&job);
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class ArchiveShowInFolderContractTest(unittest.TestCase):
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
            parts[1:] = [bytes.fromhex(p).decode("utf-8") for p in parts[1:]]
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

    def test_01_clean_members_reveal_their_folder_and_are_removed(self):
        for index in (0, 2):
            for mode in ("run", "drop"):
                with self.subTest(index=index, mode=mode):
                    rows = self.run_job(index=index, mode=mode)
                    self.assertEqual(rows[0][0], "reveal", rows)
                    path, folder, root = map(Path, rows[0][1:])
                    self.assertEqual(path.parent, folder)
                    self.assertEqual(folder.parent, root)
                    self.assertEqual(root.parent, self.stage)
                    expected = "clean.txt" if index == 0 else self.special
                    self.assertEqual(path.name, expected)
                    self.assertFalse(path.exists())
                    if mode != "drop":
                        self.assertEqual(rows[1][0], "denied", rows)
                    self.assert_empty()
        self.assertFalse((self.base / "injected").exists())

    def test_02_detected_failed_and_unscanned_members_are_denied(self):
        cases = [
            dict(index=1),
            dict(hook=self.base / "missing.py"),
            dict(index=99),
        ]
        for body in (
            "print('not json')\n",
            "doc['verdict']='malicious'\nprint(json.dumps(doc))\n",
            "doc['verdict']='unscanned'\nprint(json.dumps(doc))\n",
            "del doc['verdict']\nprint(json.dumps(doc))\n",
            "print(json.dumps(doc))\nsys.exit(1)\n",
            f"doc['extracted_path']={str(self.archive)!r}\nprint(json.dumps(doc))\n",
        ):
            cases.append(dict(body=body))
        for case in cases:
            with self.subTest(case=case):
                case = dict(case)
                if "body" in case:
                    case["hook"] = self.fake(case.pop("body"))
                rows = self.run_job(**case)
                self.assertTrue(rows)
                for row in rows:
                    self.assertIn(row[0], ("denied", "error"), rows)
                self.assert_empty()

    def test_03_running_and_cancelled_extractions_are_denied(self):
        marker = self.base / "started"
        hook = self.fake(f"Path({str(marker)!r}).write_text('started')\ntime.sleep(30)\n")
        rows = self.run_job(hook=hook, mode="running", extra=(marker,))
        self.assertTrue(marker.exists())
        self.assertEqual([r[0] for r in rows], ["denied", "denied"], rows)
        self.assert_empty()
        rows = self.run_job(mode="cancel")
        self.assertEqual([r[0] for r in rows], ["denied", "denied"], rows)
        self.assert_empty()

    def test_04_changed_staged_files_are_denied(self):
        for mode in ("delete", "symlink", "resize"):
            with self.subTest(mode=mode):
                rows = self.run_job(mode=mode)
                self.assertEqual([r[0] for r in rows], ["denied", "denied"], rows)
                self.assert_empty()
        moved = self.base / "moved"
        rows = self.run_job(mode="directory-symlink", extra=(moved,))
        self.assertEqual([r[0] for r in rows], ["denied", "denied"], rows)
        self.assertEqual((moved / "clean.txt").read_bytes(), b"synthetic clean document")

    def test_05_files_action_only_navigates_and_selects(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = explorer.split("struct ArchiveScanUi {", 1)[1].split("\nimpl Explorer {", 1)[0]
        # Modules: shell/native/src/archive_extract.rs and shell/native/src/explorer.rs
        show = ui.split("fn show_in_folder(&self)", 1)[1].split("/// Leave the temporary folder", 1)[0]
        self.assertIn("job.reveal_target()", show)
        self.assertLess(show.index("job.reveal_target()"), show.index("explorer.go("))
        self.assertIn("explorer.go(Place::Folder(target.folder), true)", show)
        self.assertIn("explorer.selection.select_item(pos, true)", show)
        self.assertIn("if self.closed.get()", show)
        for pattern in (r"\.activate\s*\(", r"open_selection", r"Command", r"gio::",
                        r"wcos_open", r"launch", r"show_uri", r"std::net",
                        r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, show), pattern)
        self.assertIn('gtk::Button::with_label("Show in folder")', ui)
        self.assertIn("reveal.set_sensitive(false)", ui)
        self.assertIn("matches!(state, ArchiveScanState::Clean { .. })", ui)
        self.assertIn("ui.show_in_folder()", ui)
        close = ui.split("fn close(&self)", 1)[1].split("\nfn attach_archive_scan(", 1)[0]
        self.assertLess(close.index("job.cancel()"), close.index("self.leave_removed_folder(true)"))
        discard = ui.split("fn discard(&self)", 1)[1].split("fn start(&self)", 1)[0]
        self.assertIn("self.leave_removed_folder(true)", discard)
        for path in (SRC / "archive_extract.rs", SRC / "explorer.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
