#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration: Files extracts archives through the staged desktop hook."""

from __future__ import annotations

import io
import json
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
SRC = ROOT / "shell/native/src"
STAGER = ROOT / "kernel/systemd-image/desktop/stage_archive_hook.py"
SOURCE = ROOT / "security/scanner-proto"
CLEAN = b"synthetic clean document for staged extraction\n"
OTHER = b"synthetic member that was not selected\n"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, ArchiveScanState};
use std::path::Path;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let preview = match files_tabs_archive::ArchiveExtractPreview::from_archive(
        Path::new(&args[1]), Path::new(&args[2])) {
        Ok(p) => p,
        Err(e) => { println!("error\t{}", hex(e.as_bytes())); return; }
    };
    let index = match preview.entries().iter().position(|e| e.name == args[3]) {
        Some(i) => i,
        None => { println!("error\t{}", hex(b"member not listed")); return; }
    };
    let job = match preview.start_scan_extract(index) {
        Ok(j) => j,
        Err(e) => { println!("error\t{}", hex(e.as_bytes())); return; }
    };
    match job.wait() {
        ArchiveScanState::Clean { path, size } => {
            let data = std::fs::read(&path).unwrap_or_default();
            println!("clean\t{}\t{}\t{}", hex(path.to_string_lossy().as_bytes()), size, hex(&data));
        }
        ArchiveScanState::Blocked(e) => println!("blocked\t{}", hex(e.as_bytes())),
        ArchiveScanState::Cancelled => println!("cancelled\t"),
        ArchiveScanState::Running => println!("running\t"),
        ArchiveScanState::Cancelling => println!("cancelling\t"),
    }
    println!("command\t{}", hex(job.command().unwrap_or_default().as_bytes()));
    match args[4].as_str() {
        "close" => {
            job.cancel();
            job.wait();
            println!("remaining\t{}", job.has_staged_files());
        }
        "drop" => drop(job),
        "shutdown" => {
            archive_extract::finish_all();
            println!("remaining\t{}", job.has_staged_files());
        }
        other => panic!("unknown mode: {}", other),
    }
    let staging = Path::new(&args[2]).join(".cache/wcos/archive-staging");
    if staging.is_dir() {
        let mut names: Vec<String> = std::fs::read_dir(staging).unwrap_or_else(|e| panic!("{}", e))
            .map(|e| e.unwrap_or_else(|e| panic!("{}", e)).file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            println!("left\t{}", hex(name.as_bytes()));
        }
    }
}
"""

# Mount the staged directories at their installed locations inside a private
# namespace. Hide the source scanner so a fallback to the source tree fails.
NAMESPACE = r"""
import os, subprocess, sys, tempfile
from pathlib import Path

rootfs = Path(sys.argv[1])
source = sys.argv[2]
command = sys.argv[3:]

def mount(*args):
    result = subprocess.run(["mount", *args], capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise SystemExit("mount failed: " + result.stderr)

mount("--make-rprivate", "/")
with tempfile.TemporaryDirectory(prefix="wcos-archive-mount-", dir=str(rootfs.parent)) as td:
    base = Path(td)
    for index, (parent, relative) in enumerate((
        ("/usr/libexec", "usr/libexec/wcos"),
        ("/usr/lib", "usr/lib/wcos"),
    )):
        destination = "/" + relative
        if not os.path.exists(destination):
            upper = base / f"upper-{index}"
            work = base / f"work-{index}"
            upper.mkdir()
            work.mkdir()
            mount("-t", "overlay", "overlay", "-o",
                  f"lowerdir={parent},upperdir={upper},workdir={work}", parent)
            os.mkdir(destination)
        mount("--bind", str(rootfs / relative), destination)
    mount("-t", "tmpfs", "tmpfs", source)
    result = subprocess.run(command, timeout=60)
    raise SystemExit(result.returncode)
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class StagedArchiveExtractionIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-staged-extract-build-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name)
        for tool in ("rustc", "unshare", "mount"):
            if shutil.which(tool) is None:
                raise AssertionError(f"{tool} is required")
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
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-staged-extract-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.rootfs = self.base / "rootfs"
        self.rootfs.mkdir()
        self.home = self.base / "profile"
        self.home.mkdir()
        self.staging = self.home / ".cache/wcos/archive-staging"
        self.staging.mkdir(parents=True, mode=0o700)
        self.keep = self.staging / "unrelated.txt"
        self.keep.write_bytes(b"keep this unrelated file")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["HOME"] = str(self.home)
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", str(STAGER), str(self.rootfs)],
            capture_output=True, text=True, timeout=30, env=self.env, cwd=self.base,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.hook = self.rootfs / "usr/libexec/wcos/archive_scan_hook.py"
        self.security = self.rootfs / "usr/lib/wcos/security"
        # The launcher's separate client must never be used as a file scanner.
        self.launcher = self.hook.parent / "wcos_scan.py"
        self.launcher.write_text(
            "from pathlib import Path\n"
            f"Path({str(self.base / 'launcher-used')!r}).write_text('used')\n"
            "raise SystemExit(0)\n",
            encoding="utf-8",
        )
        self.launcher_before = self.launcher.read_bytes()
        self.archives = {}
        for kind in ("zip", "tar"):
            path = self.base / f"sample.{kind}"
            members = (
                ("docs/clean.txt", CLEAN),
                ("docs/other.txt", OTHER),
                ("eicar.com", eicar()),
            )
            if kind == "zip":
                with zipfile.ZipFile(path, "w") as archive:
                    for name, data in members:
                        archive.writestr(name, data)
            else:
                with tarfile.open(path, "w") as archive:
                    for name, data in members:
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))
            self.archives[kind] = (path, path.read_bytes())

    def tearDown(self):
        for path, original in self.archives.values():
            self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.base / "launcher-used").exists())
        self.assertEqual(self.launcher.read_bytes(), self.launcher_before)
        self.assertEqual(list(self.staging.iterdir()), [self.keep])
        self.assertEqual(self.keep.read_bytes(), b"keep this unrelated file")

    def extract(self, kind, member, mode="close"):
        archive = self.archives[kind][0]
        namespace = ["unshare", "--user", "--mount", "--net"]
        if os.geteuid() != 0:
            namespace += ["--map-current-user", "--keep-caps"]
        result = subprocess.run(
            namespace + [
                sys.executable, "-B", "-c", NAMESPACE,
                str(self.rootfs), str(SOURCE),
                str(self.binary), str(archive), str(self.home), member, mode,
            ],
            capture_output=True, text=True, timeout=90, env=self.env, cwd=self.base,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = []
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if parts[0] in ("clean", "blocked", "error", "command", "left"):
                parts[1] = bytes.fromhex(parts[1]).decode("utf-8")
            rows.append(parts)
        self.assertTrue(rows, result.stderr)
        self.assertEqual(
            [row[1] for row in rows if row[0] == "left"],
            ["unrelated.txt"],
            rows,
        )
        for row in rows:
            if row[0] == "remaining":
                self.assertEqual(row[1], "false", rows)
        return rows

    def assert_clean(self, kind, mode="close"):
        rows = self.extract(kind, "docs/clean.txt", mode)
        self.assertEqual(rows[0][0], "clean", rows)
        path = Path(rows[0][1])
        self.assertEqual(path.name, "clean.txt")
        self.assertTrue(path.is_relative_to(self.staging))
        self.assertEqual(int(rows[0][2]), len(CLEAN))
        self.assertEqual(bytes.fromhex(rows[0][3]), CLEAN)
        commands = [row[1] for row in rows if row[0] == "command"]
        self.assertEqual(len(commands), 1, rows)
        self.assertIn("/usr/libexec/wcos/archive_scan_hook.py", commands[0])
        self.assertNotIn(str(SOURCE), commands[0])
        self.assertFalse(path.exists())

    def assert_blocked(self, kind, member, reason):
        rows = self.extract(kind, member)
        self.assertEqual(rows[0][0], "blocked", rows)
        self.assertIn(reason, rows[0][1])

    def test_staged_files_match_their_sources(self):
        self.assertEqual(
            self.hook.read_bytes(), (SOURCE / "archive_scan_hook.py").read_bytes()
        )
        for name in ("wcos_scan.py", "archive_scan.py", "rules/wcos-test.yar",
                     "rules/hashes.json"):
            with self.subTest(name=name):
                staged = self.security / name
                self.assertTrue(stat.S_ISREG(staged.lstat().st_mode))
                self.assertEqual(staged.read_bytes(), (SOURCE / name).read_bytes())

    def test_clean_zip_and_tar_members_are_removed_on_close(self):
        for kind in ("zip", "tar"):
            for mode in ("close", "drop", "shutdown"):
                with self.subTest(kind=kind, mode=mode):
                    self.assert_clean(kind, mode)

    def test_generated_eicar_is_blocked_in_zip_and_tar(self):
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_blocked(kind, "eicar.com", "threat")

    def test_missing_staged_scanner_blocks_zip_and_tar(self):
        (self.security / "wcos_scan.py").unlink()
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_blocked(kind, "docs/clean.txt", "file scanner is not installed")

    def test_missing_staged_definitions_block_extraction(self):
        shutil.rmtree(self.security / "rules")
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                rows = self.extract(kind, "docs/clean.txt")
                self.assertEqual(rows[0][0], "blocked", rows)

    def test_missing_staged_hook_blocks_extraction(self):
        self.hook.unlink()
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_blocked(kind, "docs/clean.txt", "missing")

    def test_dialog_close_cancels_the_extraction_job(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = explorer.split("impl ArchiveScanUi {", 1)[1]
        close = ui.split("fn close(&self) -> bool {", 1)[1].split("\n    }\n", 1)[0]
        self.assertIn("job.cancel();", close)
        for event in ("dialog.connect_close_request", "dialog.connect_destroy",
                      "parent.connect_close_request"):
            with self.subTest(event=event):
                handler = explorer.split(event, 1)[1].split("});", 1)[0]
                self.assertIn(".close()", handler)


if __name__ == "__main__":
    unittest.main()
