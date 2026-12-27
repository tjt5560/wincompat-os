#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration: Files saves copies extracted through the staged desktop hook."""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "wcos_staged_archive_save_fixture",
    ROOT / "testing/contracts/test_staged_archive_extraction_integration_contract.py",
)
staged = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(staged)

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
    let result = archive_extract::save_destination(folder, name)
        .and_then(|destination| job.start_save_copy(&destination))
        .and_then(|saving| saving.wait());
    report(label, result);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let preview = files_tabs_archive::ArchiveExtractPreview::from_archive(
        Path::new(&args[1]), Path::new(&args[2])).unwrap();
    let index = preview.entries().iter().position(|e| e.name == args[3]).unwrap();
    let job = preview.start_scan_extract(index).unwrap();
    match job.wait() {
        ArchiveScanState::Clean { path, .. } => {
            let data = std::fs::read(&path).unwrap();
            println!("clean\t{}\t{}", hex(path.to_string_lossy().as_bytes()), hex(&data));
        }
        ArchiveScanState::Blocked(e) => println!("blocked\t{}", hex(e.as_bytes())),
        other => panic!("unexpected extraction state: {:?}", other),
    }
    println!("command\t{}", hex(job.command().unwrap_or_default().as_bytes()));

    let folder = Path::new(&args[4]);
    let mode = args[5].as_str();
    let name = format!("{}-{}.bin", args[6], args[3].replace('/', "-"));
    save(&job, "save", folder, &name);
    save(&job, "existing", folder, "existing.txt");
    report("existing-direct", job.save_copy(&folder.join("existing.txt")));
    report("symlink", job.save_copy(&folder.join("link.txt")));
    report("dangling", job.save_copy(&folder.join("dangling.txt")));

    match mode {
        "close" => {
            job.cancel();
            job.wait();
        }
        "shutdown" => archive_extract::finish_all(),
        other => panic!("unknown mode: {}", other),
    }
    println!("remaining\t{}", job.has_staged_files());
    report("after-close", job.save_copy(&folder.join("after-close.bin")));
}
"""


class _Fixture(staged.StagedArchiveExtractionIntegrationTest):
    @classmethod
    def setUpClass(cls):
        original = staged.HARNESS
        staged.HARNESS = HARNESS
        try:
            super().setUpClass()
        finally:
            staged.HARNESS = original


class StagedArchiveSaveCopyIntegrationTest(_Fixture):
    def setUp(self):
        super().setUp()
        self.destination = self.base / "saved"
        self.destination.mkdir()
        self.existing = self.destination / "existing.txt"
        self.existing.write_bytes(b"existing destination content\n")
        self.existing.chmod(0o640)
        self.existing_stat = self.existing.stat()
        self.link = self.destination / "link.txt"
        self.link.symlink_to(self.existing)
        self.dangling_target = self.destination / "missing-target.txt"
        self.dangling = self.destination / "dangling.txt"
        self.dangling.symlink_to(self.dangling_target)
        self.expected_saved = {}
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

    def tearDown(self):
        super().tearDown()
        self.assertEqual(self.existing.read_bytes(), b"existing destination content\n")
        current = self.existing.stat()
        self.assertEqual(current.st_ino, self.existing_stat.st_ino)
        self.assertEqual(current.st_mtime_ns, self.existing_stat.st_mtime_ns)
        self.assertEqual(stat.S_IMODE(current.st_mode), 0o640)
        self.assertTrue(self.link.is_symlink())
        self.assertEqual(os.readlink(self.link), str(self.existing))
        self.assertTrue(self.dangling.is_symlink())
        self.assertEqual(os.readlink(self.dangling), str(self.dangling_target))
        self.assertEqual(
            {p.name for p in self.destination.iterdir()},
            {"existing.txt", "link.txt", "dangling.txt"} | set(self.expected_saved),
        )
        for name, data in self.expected_saved.items():
            path = self.destination / name
            self.assertTrue(stat.S_ISREG(path.lstat().st_mode))
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).digest(),
                hashlib.sha256(data).digest(),
            )
        self.assertFalse(self.launch_marker.exists())

    def run_save(self, kind, member, mode="close"):
        namespace = ["unshare", "--user", "--mount", "--net"]
        if os.geteuid() != 0:
            namespace += ["--map-current-user", "--keep-caps"]
        result = subprocess.run(
            namespace + [
                sys.executable, "-B", "-c", staged.NAMESPACE,
                str(self.rootfs), str(staged.SOURCE),
                str(self.binary), str(self.archives[kind][0]), str(self.home),
                member, str(self.destination), mode, kind,
            ],
            capture_output=True, text=True, timeout=90, env=self.env, cwd=self.base,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            self.assertNotIn(parts[0], rows, result.stdout)
            rows[parts[0]] = parts[1:]
        self.assertTrue(rows, result.stderr)
        self.assertEqual(rows.get("remaining"), ["false"], result.stdout)
        for label in ("existing", "existing-direct", "symlink", "dangling", "after-close"):
            self.assertEqual(rows[label][0], "denied", (label, result.stdout))
        return rows

    def assert_clean_saved(self, kind, member, data, mode="close"):
        rows = self.run_save(kind, member, mode)
        self.assertIn("clean", rows, rows)
        path = Path(bytes.fromhex(rows["clean"][0]).decode())
        self.assertTrue(path.is_relative_to(self.staging))
        self.assertEqual(bytes.fromhex(rows["clean"][1]), data)
        self.assertFalse(path.exists())
        command = bytes.fromhex(rows["command"][0]).decode()
        self.assertIn("/usr/libexec/wcos/archive_scan_hook.py", command)
        self.assertNotIn(str(staged.SOURCE), command)
        name = f"{kind}-{member.replace('/', '-')}.bin"
        self.assertEqual(rows["save"][0], "saved", rows)
        self.assertEqual(
            Path(bytes.fromhex(rows["save"][1]).decode()), self.destination / name
        )
        self.expected_saved[name] = data

    def assert_denied(self, kind, member, reason):
        rows = self.run_save(kind, member)
        self.assertIn("blocked", rows, rows)
        self.assertIn(reason, bytes.fromhex(rows["blocked"][0]).decode())
        self.assertEqual(rows["save"][0], "denied", rows)

    def test_clean_zip_and_tar_copies_survive_closing_preview(self):
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_clean_saved(kind, "docs/clean.txt", staged.CLEAN)
                self.assert_clean_saved(kind, "docs/other.txt", staged.OTHER, "shutdown")

    def test_generated_eicar_cannot_be_saved(self):
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_denied(kind, "eicar.com", "threat")

    def test_missing_staged_scanner_cannot_save_copy(self):
        scanner = self.security / "wcos_scan.py"
        content = scanner.read_bytes()
        mode = stat.S_IMODE(scanner.stat().st_mode)
        scanner.unlink()
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind):
                self.assert_denied(kind, "docs/clean.txt", "file scanner is not installed")
        scanner.write_bytes(content)
        scanner.chmod(mode)
        for kind in ("zip", "tar"):
            with self.subTest(kind=kind, restored=True):
                self.assert_clean_saved(kind, "docs/clean.txt", staged.CLEAN)

    def test_missing_archive_scanner_definitions_or_hook_cannot_save(self):
        for relative in (
            "usr/lib/wcos/security/archive_scan.py",
            "usr/lib/wcos/security/rules",
            "usr/libexec/wcos/archive_scan_hook.py",
        ):
            target = self.rootfs / relative
            backup = self.base / "backup"
            self.assertTrue(target.exists(), relative)
            target.rename(backup)
            try:
                for kind in ("zip", "tar"):
                    with self.subTest(missing=relative, kind=kind):
                        self.assert_denied(kind, "docs/clean.txt", "")
            finally:
                backup.rename(target)


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for name in sorted(StagedArchiveSaveCopyIntegrationTest.__dict__):
        if name.startswith("test_"):
            suite.addTest(StagedArchiveSaveCopyIntegrationTest(name))
    return suite


if __name__ == "__main__":
    unittest.main()
