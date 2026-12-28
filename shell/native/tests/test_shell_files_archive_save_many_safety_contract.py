#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files saves several selected archive members only if all are clean.
Suggested smoke ID: shell.files-archive-save-many-safety-contract
Covers shell/native/src/files_tabs_archive.rs, shell/native/src/archive_extract.rs,
and shell/native/src/explorer.rs."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, CompressedArchive};
use files_tabs_archive::ArchiveExtractPreview;
use std::path::Path;
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let archive = Path::new(&args[1]);
    let home = Path::new(&args[2]);
    let hook = Path::new(&args[3]);
    let destination = Path::new(&args[4]);
    let selected: Vec<&str> = if args[5].is_empty() { vec![] } else { args[5].split('\n').collect() };
    let mode = args[6].as_str();
    let marker = Path::new(&args[7]);
    let result = (|| {
        let find = |entries: &[files_tabs_archive::ArchiveEntry]| -> Vec<usize> {
            selected.iter().map(|name| {
                entries.iter().position(|e| e.name == *name).unwrap_or(usize::MAX)
            }).collect()
        };
        let job = if archive_extract::is_compressed_tar(archive)
            || archive_extract::is_7z_archive(archive)
            || archive_extract::is_cab_archive(archive)
        {
            let listing = CompressedArchive::start_listing_with_hook(archive, home, hook)?;
            let start = Instant::now();
            let listed = loop {
                if let Some(r) = listing.poll() { break r?; }
                if start.elapsed() > Duration::from_secs(30) { return Err("listing timeout".into()); }
                std::thread::sleep(Duration::from_millis(5));
            };
            if mode == "change-before" {
                std::fs::write(archive, b"changed").unwrap();
            }
            listed.start_save_many(&find(listed.entries()), destination)?
        } else {
            let preview = ArchiveExtractPreview::from_archive_with_hook(archive, home, hook)?;
            preview.start_save_many_with_hook(&find(preview.entries()), destination, hook)?
        };
        if mode == "cancel" {
            let start = Instant::now();
            while !marker.exists() && start.elapsed() < Duration::from_secs(15) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(marker.exists(), "hook did not reach cancellation point");
            job.cancel();
        }
        job.wait()
    })();
    match result {
        Ok(saved) => println!("saved\t{}\t{}", saved.count, saved.warning.is_some()),
        Err(e) => println!("error\t{}", hex(&e)),
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class FilesArchiveSaveManyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-save-many-build-")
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
        td = tempfile.TemporaryDirectory(prefix="wcos-save-many-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.home = self.base / "profile"
        self.home.mkdir()
        self.stage = self.home / ".cache/wcos/archive-staging"
        self.output = self.base / "output"
        self.output.mkdir()
        self.marker = self.base / "started"
        self.log = self.base / "calls.jsonl"
        self.files = {
            "docs/readme.txt": "Read me: café\n".encode(),
            "docs/nested/empty.txt": b"",
            "images/same.bin": bytes(range(256)),
            "other/same.bin": b"different content",
            "-odd; $(touch injected).txt": b"literal name",
            "unselected.txt": b"leave this in the archive",
            "z-test.com": eicar(),
        }
        self.selected = list(self.files)[:5]

    def archive(self, name="sample.zip", files=None):
        files = self.files if files is None else files
        path = self.base / name
        if name.endswith(".zip"):
            with zipfile.ZipFile(path, "w") as z:
                for member, data in files.items():
                    z.writestr(member, data)
        else:
            modes = {".tar": "w", ".gz": "w:gz", ".xz": "w:xz", ".bz2": "w:bz2"}
            with tarfile.open(path, modes[path.suffix]) as t:
                for member, data in files.items():
                    info = tarfile.TarInfo(member)
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
        return path

    def wrapper(self, action):
        path = self.base / "wrapper.py"
        path.write_text(
            f"""import json, os, signal, subprocess, sys, time
from pathlib import Path
hook = {str(HOOK)!r}
action = {action!r}
output = Path({str(self.output)!r})
marker = Path({str(self.marker)!r})
log = Path({str(self.log)!r})
args = sys.argv[1:]
with log.open("a") as f:
    f.write(json.dumps(args) + "\\n")
if args[0] != "extract-many":
    os.execv(sys.executable, [sys.executable, "-B", hook, *args])
r = subprocess.run([sys.executable, "-B", hook, *args], capture_output=True)
if action == "delay":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    marker.write_text(str(os.getpid()))
    time.sleep(30)
    sys.exit(2)
if r.returncode:
    sys.stdout.buffer.write(r.stdout)
    sys.stderr.buffer.write(r.stderr)
    sys.exit(r.returncode)
data = json.loads(r.stdout)
last = data["members"][-1]
if action == "unclean":
    last["verdict"] = "unknown"
elif action == "missing":
    data["members"].pop()
elif action == "extra":
    data["members"].append(last)
elif action == "outside":
    last["extracted_path"] = str(output / "outside")
elif action == "hash":
    last["sha256"] = "0" * 64
elif action == "symlink":
    p = Path(last["extracted_path"])
    content = p.read_bytes()
    p.unlink()
    other = output.parent / "outside-source"
    other.write_bytes(content)
    p.symlink_to(other)
elif action == "telemetry":
    data["telemetry_enabled"] = True
elif action == "race":
    p = output / last["member"]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"created during scan")
elif action == "unscannable":
    sys.exit(3)
elif action == "change-archive":
    p = Path(args[args.index("--") + 1])
    with p.open("ab") as f:
        f.write(b"changed")
elif action == "invalid":
    print("not json")
    sys.exit(0)
print(json.dumps(data))
""",
            encoding="utf-8",
        )
        return path

    def run_job(self, archive, selected=None, hook=HOOK, destination=None, mode="run"):
        selected = self.selected if selected is None else selected
        destination = self.output if destination is None else destination
        r = subprocess.run(
            [str(self.binary), str(archive), str(self.home), str(hook),
             str(destination), "\n".join(selected), mode, str(self.marker)],
            capture_output=True, text=True, timeout=60, cwd=self.base,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [], "staging files remain")
        row = r.stdout.strip().split("\t")
        if row[0] == "error":
            return "error", bytes.fromhex(row[1]).decode()
        return row[0], int(row[1])

    def snapshot(self, root=None):
        root = self.output if root is None else root
        result = {}
        for p in sorted(root.rglob("*")):
            key = str(p.relative_to(root))
            if p.is_symlink():
                result[key] = ("link", os.readlink(p))
            elif p.is_dir():
                result[key] = ("dir", None)
            else:
                result[key] = ("file", p.read_bytes())
        return result

    def test_01_saves_selection_with_folders_from_several_formats(self):
        for name in ("sample.zip", "sample.tar", "sample.tar.gz",
                     "sample.tar.xz", "sample.tar.bz2"):
            with self.subTest(name=name):
                destination = self.base / ("out-" + name)
                destination.mkdir()
                hook = self.wrapper("pass")
                self.log.write_text("")
                result = self.run_job(self.archive(name), hook=hook, destination=destination)
                self.assertEqual(result, ("saved", len(self.selected)))
                saved = {
                    key: value[1]
                    for key, value in self.snapshot(destination).items()
                    if value[0] == "file"
                }
                self.assertEqual(saved, {key: self.files[key] for key in self.selected})
                for key in self.selected:
                    mode = stat.S_IMODE((destination / key).stat().st_mode)
                    self.assertEqual(mode & 0o111, 0)
                calls = [json.loads(line) for line in self.log.read_text().splitlines()]
                batches = [call for call in calls if call[0] == "extract-many"]
                self.assertEqual(len(batches), 1)
                self.assertFalse(any(call[0] == "extract" for call in calls))
                self.assertEqual(batches[0][-len(self.selected):], self.selected)
        self.assertFalse((self.base / "injected").exists())

    def test_02_detection_or_invalid_result_saves_nothing(self):
        archive = self.archive()
        (self.output / "keep.txt").write_bytes(b"existing")
        before = self.snapshot()
        result = self.run_job(archive, self.selected + ["z-test.com"])
        self.assertEqual(result[0], "error", result)
        self.assertIn("threat", result[1])
        self.assertEqual(self.snapshot(), before)
        for action in ("unclean", "missing", "extra", "outside", "hash", "symlink",
                       "telemetry", "unscannable", "change-archive", "invalid"):
            with self.subTest(action=action):
                archive = self.archive()
                result = self.run_job(archive, hook=self.wrapper(action))
                self.assertEqual(result[0], "error", result)
                self.assertEqual(self.snapshot(), before)

    def test_03_existing_files_and_links_are_never_overwritten(self):
        archive = self.archive()
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "same.bin").write_bytes(b"outside")
        cases = ("file", "directory", "link", "dangling", "parent-link", "parent-file")
        for case in cases:
            with self.subTest(case=case):
                destination = self.base / ("conflict-" + case)
                destination.mkdir()
                if case == "parent-link":
                    (destination / "images").symlink_to(outside, target_is_directory=True)
                elif case == "parent-file":
                    (destination / "images").write_bytes(b"parent file")
                else:
                    (destination / "images").mkdir()
                    target = destination / "images/same.bin"
                    if case == "file":
                        target.write_bytes(b"original")
                    elif case == "directory":
                        target.mkdir()
                    elif case == "link":
                        target.symlink_to(outside / "same.bin")
                    else:
                        target.symlink_to(outside / "missing")
                before = self.snapshot(destination)
                result = self.run_job(archive, destination=destination)
                self.assertEqual(result[0], "error", result)
                self.assertEqual(self.snapshot(destination), before)
        self.assertEqual((outside / "same.bin").read_bytes(), b"outside")

        link = self.base / "destination-link"
        link.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.run_job(archive, destination=link)[0], "error")

        result = self.run_job(archive, hook=self.wrapper("race"))
        self.assertEqual(result[0], "error", result)
        self.assertEqual(
            self.snapshot(),
            {"-odd; $(touch injected).txt": ("file", b"created during scan")},
        )

    def test_04_existing_folders_are_preserved(self):
        (self.output / "docs").mkdir()
        (self.output / "docs/existing.txt").write_bytes(b"existing")
        result = self.run_job(self.archive(), ["docs/readme.txt", "docs/nested/empty.txt"])
        self.assertEqual(result, ("saved", 2))
        self.assertEqual((self.output / "docs/existing.txt").read_bytes(), b"existing")
        self.assertEqual((self.output / "docs/readme.txt").read_bytes(),
                         self.files["docs/readme.txt"])

    def test_05_invalid_selections_and_cancellation(self):
        archive = self.archive()
        for selected in ([], ["docs/readme.txt", "docs/readme.txt"], ["missing.txt"]):
            with self.subTest(selected=selected):
                self.assertEqual(self.run_job(archive, selected)[0], "error")
        self.assertEqual(self.run_job(archive, destination=Path("relative"))[0], "error")
        result = self.run_job(archive, hook=self.wrapper("delay"), mode="cancel")
        self.assertEqual(result[0], "error", result)
        self.assertIn("cancelled", result[1])
        with self.assertRaises(ProcessLookupError):
            os.kill(int(self.marker.read_text()), 0)
        compressed = self.archive("changed.tar.gz")
        self.assertEqual(self.run_job(compressed, mode="change-before")[0], "error")
        self.assertEqual(self.snapshot(), {})

    def test_06_both_archive_browsers_offer_saving_several_files(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = explorer.split("// BEGIN saving several archive members", 1)[1]
        ui = ui.split("// END saving several archive members", 1)[0]
        self.assertIn("p.start_save_many(indices, destination)", ui)
        self.assertIn("a.start_save_many(indices, destination)", ui)
        self.assertIn("ArchiveManySource::Preview(preview.clone())", explorer)
        self.assertIn("ArchiveManySource::Compressed(archive)", explorer)
        self.assertNotIn("launch_default_for_uri", ui)
        backend = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        section = backend.split("// BEGIN saving several archive members", 1)[1]
        section = section.split("// END saving several archive members", 1)[0]
        self.assertIn('"extract-many"', section)
        for pattern in (r"\bunsafe\b", r"std::net", r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, section))
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs",
                     SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
