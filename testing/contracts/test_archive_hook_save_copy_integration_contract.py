#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: save compressed archive members through the staged hook.

Files lists compressed archives with CompressedArchive. Its underlying extraction
preview is private, so a temporary copy of the module exposes that preview to the
test. Extraction, scanning, and saving use the unchanged product code.
"""
from __future__ import annotations

import bz2
import gzip
import importlib.util
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "wcos_compressed_save_copy_fixture",
    ROOT / "testing/contracts/test_staged_archive_save_copy_integration_contract.py",
)
saved = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(saved)
staged = saved.staged


def xz(data):
    compressor = lzma.LZMACompressor(
        format=lzma.FORMAT_XZ,
        filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096}],
    )
    return compressor.compress(data) + compressor.flush()


CODECS = ((".tar.gz", gzip.compress), (".tar.xz", xz), (".tar.bz2", bz2.compress))
LONG = "docs/" + "a" * 120 + "/" + "long-name.txt"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, ArchiveScanState};
use std::path::Path;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn report(label: &str, result: Result<std::path::PathBuf, String>) {
    match result {
        Ok(p) => println!("{}\tsaved\t{}", label, hex(p.to_string_lossy().as_bytes())),
        Err(e) => println!("{}\tdenied\t{}", label, hex(e.as_bytes())),
    }
}

fn save(job: &archive_extract::ArchiveScanJob, label: &str, folder: &Path, name: &str) {
    report(label, archive_extract::save_destination(folder, name)
        .and_then(|destination| job.start_save_copy(&destination))
        .and_then(|saving| saving.wait()));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let archive = Path::new(&args[1]);
    let folder = Path::new(&args[4]);
    let listing = match archive_extract::CompressedArchive::start_listing(
        archive, Path::new(&args[2])) {
        Ok(j) => j,
        Err(e) => { println!("listing-error\t{}", hex(e.as_bytes())); return; }
    };
    let started = std::time::Instant::now();
    let listed = loop {
        if let Some(result) = listing.poll() {
            break result;
        }
        if started.elapsed() > std::time::Duration::from_secs(30) {
            panic!("listing timed out");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let listed = match listed {
        Ok(p) => p,
        Err(e) => { println!("listing-error\t{}", hex(e.as_bytes())); return; }
    };
    let preview = archive_extract::compressed_preview_for_test(&listed);
    let index = match preview.entries().iter().position(|e| e.name == args[3]) {
        Some(i) => i,
        None => { println!("listing-error\t{}", hex(b"member not listed")); return; }
    };
    if args[7] != "-" {
        std::fs::copy(&args[7], archive).unwrap();
    }
    let job = match preview.start_scan_extract(index) {
        Ok(j) => j,
        Err(e) => { println!("start-error\t{}", hex(e.as_bytes())); return; }
    };
    match job.wait() {
        ArchiveScanState::Clean { path, .. } => {
            let data = std::fs::read(&path).unwrap();
            println!("clean\t{}\t{}", hex(path.to_string_lossy().as_bytes()), hex(&data));
        }
        ArchiveScanState::Blocked(e) => println!("blocked\t{}", hex(e.as_bytes())),
        other => panic!("unexpected extraction state: {:?}", other),
    }
    println!("command\t{}", hex(job.command().unwrap_or_default().as_bytes()));

    save(&job, "existing", folder, "existing.txt");
    report("existing-direct", job.save_copy(&folder.join("existing.txt")));
    report("symlink", job.save_copy(&folder.join("link.txt")));
    report("dangling", job.save_copy(&folder.join("dangling.txt")));

    if args[5] == "race" {
        let destination = archive_extract::save_destination(folder, &args[6]).unwrap();
        std::fs::write(&destination, b"created before saving\n").unwrap();
        report("save", job.start_save_copy(&destination).and_then(|saving| saving.wait()));
    } else {
        save(&job, "save", folder, &args[6]);
        if args[5] == "repeat" {
            save(&job, "repeat", folder, &args[6]);
        }
    }
    job.cancel();
    job.wait();
    println!("remaining\t{}", job.has_staged_files());
    report("after-close", job.save_copy(&folder.join("after-close.bin")));
}
"""


class _Fixture(saved.StagedArchiveSaveCopyIntegrationTest):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory(prefix="wcos-compressed-save-build-")
        cls.addClassCleanup(td.cleanup)
        base = Path(td.name)
        src = staged.SRC
        for tool in ("rustc", "unshare", "mount"):
            if shutil.which(tool) is None:
                raise AssertionError(f"{tool} is required")
        extract = base / "archive_extract.rs"
        extract.write_text(
            (src / "archive_extract.rs").read_text(encoding="utf-8")
            + "\npub fn compressed_preview_for_test("
              "archive: &CompressedArchive) -> &super::ArchiveExtractPreview {\n"
              "    &archive.preview\n}\n",
            encoding="utf-8",
        )
        tabs = (src / "files_tabs_archive.rs").read_text(encoding="utf-8")
        original = '#[path = "archive_extract.rs"]'
        if tabs.count(original) != 1:
            raise AssertionError("archive extraction module declaration changed")
        tabs_path = base / "files_tabs_archive.rs"
        tabs_path.write_text(
            tabs.replace(original, f"#[path = {json.dumps(str(extract))}]"),
            encoding="utf-8",
        )
        paths = {
            "files_tabs_archive": tabs_path,
            "json": src / "json.rs",
            "text": src / "text.rs",
        }
        modules = [
            f"#[path = {json.dumps(str(path))}]\nmod {name};"
            for name, path in paths.items()
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)


def tar_bytes():
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("inner.com", staged.eicar())
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in (
            ("docs/clean.txt", staged.CLEAN),
            (LONG, staged.OTHER),
            ("empty.txt", b""),
            ("eicar.com", staged.eicar()),
            ("nested.zip", zipped.getvalue()),
            ("broken.zip", b"PK\x03\x04broken"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


class ArchiveHookSaveCopyIntegrationContract(_Fixture):
    def setUp(self):
        super().setUp()
        self.counter = 0

    def put(self, data, suffix):
        self.counter += 1
        path = self.base / f"compressed-{self.counter}{suffix}"
        path.write_bytes(data)
        self.archives[f"compressed-{self.counter}"] = (path, data)
        return path

    def run_copy(self, archive, member, name, mode="normal", replacement=None):
        namespace = ["unshare", "--user", "--mount", "--net"]
        if os.geteuid() != 0:
            namespace += ["--map-current-user", "--keep-caps"]
        result = subprocess.run(
            namespace + [
                sys.executable, "-B", "-c", staged.NAMESPACE,
                str(self.rootfs), str(staged.SOURCE),
                str(self.binary), str(archive), str(self.home),
                member, str(self.destination), mode, name,
                str(replacement) if replacement is not None else "-",
            ],
            capture_output=True, text=True, timeout=90, env=self.env, cwd=self.base,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        rows = {}
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            self.assertNotIn(parts[0], rows, result.stdout)
            rows[parts[0]] = parts[1:]
        self.assertTrue(rows, result.stdout)
        if "listing-error" not in rows and "start-error" not in rows:
            self.assertEqual(rows.get("remaining"), ["false"], result.stdout)
            for label in ("existing", "existing-direct", "symlink", "dangling", "after-close"):
                self.assertEqual(rows[label][0], "denied", (label, result.stdout))
        self.assertEqual(list(self.staging.iterdir()), [self.keep])
        expected = {"existing.txt", "link.txt", "dangling.txt"} | set(self.expected_saved)
        if mode == "race" or rows.get("save", [None])[0] == "saved":
            expected.add(name)
        self.assertEqual({p.name for p in self.destination.iterdir()}, expected)
        return rows

    def decoded(self, value):
        return bytes.fromhex(value).decode("utf-8")

    def test_clean_members_are_saved_without_overwriting_existing_files(self):
        raw = tar_bytes()
        for index, (suffix, compress) in enumerate(CODECS):
            with self.subTest(suffix=suffix):
                archive = self.put(compress(raw), suffix)
                for number, (member, data) in enumerate((
                    ("docs/clean.txt", staged.CLEAN),
                    (LONG, staged.OTHER),
                    ("empty.txt", b""),
                )):
                    name = f"copy-{index}-{number}.bin"
                    rows = self.run_copy(archive, member, name, mode="repeat")
                    self.assertIn("clean", rows, rows)
                    self.assertEqual(bytes.fromhex(rows["clean"][1]), data)
                    self.assertEqual(rows["save"][0], "saved", rows)
                    path = self.destination / name
                    self.assertEqual(Path(self.decoded(rows["save"][1])), path)
                    self.assertEqual(path.read_bytes(), data)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o111, 0)
                    self.assertEqual(rows["repeat"][0], "denied", rows)
                    self.expected_saved[name] = data
                    command = self.decoded(rows["command"][0])
                    self.assertIn("/usr/libexec/wcos/archive_scan_hook.py", command)
                    self.assertNotIn(str(staged.SOURCE), command)

                name = f"race-{index}.bin"
                rows = self.run_copy(archive, "docs/clean.txt", name, mode="race")
                self.assertIn("clean", rows, rows)
                self.assertEqual(rows["save"][0], "denied", rows)
                self.assertEqual((self.destination / name).read_bytes(), b"created before saving\n")
                self.expected_saved[name] = b"created before saving\n"

    def test_detections_and_unscannable_members_save_nothing(self):
        raw = tar_bytes()
        for suffix, compress in CODECS:
            archive = self.put(compress(raw), suffix)
            for member in ("eicar.com", "nested.zip", "broken.zip"):
                with self.subTest(suffix=suffix, member=member):
                    rows = self.run_copy(archive, member, "blocked.bin")
                    self.assertIn("blocked", rows, rows)
                    self.assertNotIn("clean", rows)
                    self.assertEqual(rows["save"][0], "denied", rows)
                    if member != "broken.zip":
                        self.assertIn("threat", self.decoded(rows["blocked"][0]))

    def test_damaged_archives_save_nothing(self):
        raw = tar_bytes()
        for suffix, compress in CODECS:
            valid = compress(raw)
            corrupt = bytearray(valid)
            corrupt[-8 if suffix == ".tar.xz" else -5] ^= 0xFF
            cases = {
                "truncated compression": valid[:-4],
                "corrupt checksum": bytes(corrupt),
                "truncated tar": compress(raw[:600]),
                "trailing data": valid + b"unexpected trailing data",
            }
            for label, data in cases.items():
                with self.subTest(suffix=suffix, case=label):
                    damaged = self.put(data, suffix)
                    rows = self.run_copy(damaged, "docs/clean.txt", "blocked.bin")
                    self.assertIn("listing-error", rows, rows)

                    archive = self.put(valid, suffix)
                    rows = self.run_copy(
                        archive, "docs/clean.txt", "blocked.bin", replacement=damaged)
                    key = next(k for k, (path, _) in self.archives.items() if path == archive)
                    self.assertEqual(archive.read_bytes(), data)
                    self.archives[key] = (archive, data)
                    self.assertNotIn("clean", rows, rows)
                    if "start-error" in rows:
                        continue
                    self.assertIn("blocked", rows, rows)
                    self.assertEqual(rows["save"][0], "denied", rows)


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name in sorted(ArchiveHookSaveCopyIntegrationContract.__dict__):
        if name.startswith("test_"):
            suite.addTest(ArchiveHookSaveCopyIntegrationContract(name))
    return suite


if __name__ == "__main__":
    unittest.main()
