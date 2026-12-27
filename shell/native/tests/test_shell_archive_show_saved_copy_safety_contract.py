#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files reveals a saved archive copy only while it is still
available, without opening or launching it."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use std::io::Write;

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn report(job: &files_tabs_archive::archive_extract::ArchiveScanJob) {
    match job.saved_copy_target() {
        Ok((path, folder)) => println!("shown\t{}\t{}", hex(&path.to_string_lossy()),
                                      hex(&folder.to_string_lossy())),
        Err(e) => println!("unavailable\t{}", hex(&e)),
    }
    std::io::stdout().flush().unwrap();
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = files_tabs_archive::ArchiveExtractPreview::from_archive_with_hook(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2]),
        std::path::Path::new(&args[3])).unwrap();
    let index: usize = args[4].parse().unwrap();
    let mode = args[5].as_str();
    let destination = std::path::Path::new(&args[6]);
    let job = p.start_scan_extract_with_hook(index, std::path::Path::new(&args[3])).unwrap();
    let _ = job.wait();
    report(&job);
    assert!(!job.has_saved_copy());
    if mode != "unsaved" {
        let saved = job.save_copy(destination);
        println!("{}", if saved.is_ok() { "saved" } else { "denied" });
        assert_eq!(job.has_saved_copy(), saved.is_ok());
    }
    if mode == "cancel" {
        job.cancel();
    }
    if mode == "second" {
        let second = std::path::Path::new(&args[7]);
        job.save_copy(second).unwrap();
        // A failed later save must keep the previous successful copy.
        assert!(job.save_copy(second).is_err());
    }
    loop {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.trim() == "quit" {
            break;
        }
        report(&job);
    }
    drop(job);
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class ArchiveShowSavedCopyContractTest(unittest.TestCase):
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
        self.out = self.base / "output"
        self.out.mkdir()

    def tearDown(self):
        self.assertEqual(self.archive.read_bytes(), self.original)

    def decode(self, line):
        parts = line.rstrip("\n").split("\t")
        parts[1:] = [bytes.fromhex(p).decode("utf-8") for p in parts[1:]]
        return parts

    def start(self, destination, index=0, mode="run", extra=()):
        proc = subprocess.Popen(
            [str(self.binary), str(self.archive), str(self.home), str(HOOK),
             str(index), mode, str(destination), *map(str, extra)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=self.base,
        )
        self.proc = proc
        self.addCleanup(self.stop)
        initial = self.read()
        saved = None if mode == "unsaved" else self.read()
        return initial, saved

    def read(self):
        line = self.proc.stdout.readline()
        if not line:
            self.fail("harness exited: " + self.proc.stderr.read())
        return self.decode(line)

    def check(self):
        self.proc.stdin.write("check\n")
        self.proc.stdin.flush()
        return self.read()

    def stop(self):
        proc = getattr(self, "proc", None)
        if proc is None:
            return
        self.proc = None
        try:
            out, err = proc.communicate("quit\n", timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        self.assertEqual(proc.returncode, 0, out + err)

    def assert_empty(self):
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [])

    def assert_unavailable(self, row):
        self.assertEqual(row[0], "unavailable", row)

    def assert_shown(self, row, path):
        self.assertEqual(row, ["shown", str(path), str(path.parent)])


    def test_01_saved_copy_can_be_revealed_without_changing_it(self):
        dest = self.out / ".hidden copy.txt"
        initial, saved = self.start(dest)
        self.assert_unavailable(initial)
        self.assertEqual(saved, ["saved"])
        before = dest.stat()
        self.assert_shown(self.check(), dest)
        self.assertEqual(dest.read_bytes(), b"synthetic clean document")
        self.assertEqual(dest.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(dest.stat().st_mode, before.st_mode)
        self.stop()
        self.assert_empty()
        self.assertTrue(dest.is_file())

    def test_02_moved_removed_or_replaced_copy_is_unavailable(self):
        for case in ("moved", "removed", "symlink", "dangling", "directory", "replacement"):
            with self.subTest(case=case):
                dest = self.out / f"{case}.txt"
                _, saved = self.start(dest)
                self.assertEqual(saved, ["saved"])
                self.assert_shown(self.check(), dest)
                moved = self.base / f"moved-{case}.txt"
                dest.rename(moved)
                if case == "removed":
                    moved.unlink()
                elif case == "symlink":
                    dest.symlink_to(moved)
                elif case == "dangling":
                    dest.symlink_to(self.base / "missing")
                elif case == "directory":
                    dest.mkdir()
                elif case == "replacement":
                    dest.write_bytes(b"different file")
                self.assert_unavailable(self.check())
                if case == "replacement":
                    self.assertEqual(dest.read_bytes(), b"different file")
                if case == "symlink":
                    self.assertTrue(dest.is_symlink())
                self.stop()
                self.assert_empty()

    def test_03_moved_or_linked_destination_folder_is_unavailable(self):
        dest = self.out / "saved.txt"
        self.start(dest)
        self.assert_shown(self.check(), dest)
        moved = self.base / "moved-output"
        self.out.rename(moved)
        self.assert_unavailable(self.check())
        self.out.symlink_to(moved, target_is_directory=True)
        self.assert_unavailable(self.check())
        self.out.unlink()
        self.out.mkdir()
        self.assert_unavailable(self.check())
        self.stop()

    def test_04_only_successful_saves_are_revealed(self):
        dest = self.out / "blocked.txt"
        initial, saved = self.start(dest, index=1)
        self.assert_unavailable(initial)
        self.assertEqual(saved, ["denied"])
        self.assert_unavailable(self.check())
        self.stop()
        self.assertFalse(dest.exists())

        existing = self.out / "existing.txt"
        existing.write_bytes(b"keep me")
        _, saved = self.start(existing)
        self.assertEqual(saved, ["denied"])
        self.assert_unavailable(self.check())
        self.stop()
        self.assertEqual(existing.read_bytes(), b"keep me")

        first = self.out / "first.txt"
        second = self.out / self.special
        self.start(first, mode="second", extra=(second,))
        self.assert_shown(self.check(), second)
        self.stop()
        self.assertFalse((self.base / "injected").exists())

        cancelled = self.out / "cancelled-staging.txt"
        self.start(cancelled, mode="cancel")
        self.assert_shown(self.check(), cancelled)
        self.stop()
        self.assert_empty()

    def test_05_files_selects_saved_copy_and_preserves_folder_on_failure(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        model = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        # Modules: shell/native/src/archive_extract.rs and shell/native/src/explorer.rs
        show = explorer.split("    fn show_saved_copy(&self) {", 1)[1]
        show = show.split("    /// Leave the temporary folder", 1)[0]
        check = model.split("    pub fn saved_copy_target(", 1)[1]
        self.assertIn('gtk::Button::with_label("Show saved copy")', explorer)
        self.assertIn("ui.show_saved_copy()", explorer)
        self.assertIn("job.has_saved_copy()", explorer)
        self.assertIn("The saved copy is unavailable.", show)
        navigate = show.index("explorer.go(Place::Folder(folder), true)")
        self.assertLess(show.index("job.saved_copy_target()"), navigate)
        self.assertLess(show.index("fsops::list_dir(&folder)"), navigate)
        self.assertIn("explorer.selection.select_item(pos, true)", show)
        self.assertIn("explorer.go(previous, false)", show)
        self.assertIn("fs::symlink_metadata", check)
        # Going back or forward must release the history borrow before reloading.
        for name, stack in (("go_back", "history"), ("go_forward", "future")):
            body = explorer.split(f"    fn {name}(self: &Rc<Self>) {{", 1)[1]
            body = body.split("\n    fn ", 1)[0]
            self.assertNotIn(f"if let Some(p) = self.{stack}.borrow_mut()", body)
            self.assertLess(body.index(f"self.{stack}.borrow_mut().pop();"),
                            body.index("self.go("))
        for body in (show, check):
            for pattern in (r"\.activate\s*\(", r"open_selection", r"Command", r"wcos_open",
                            r"launch", r"show_uri", r"std::net", r"fs::write", r"remove_file"):
                self.assertIsNone(re.search(pattern, body), pattern)
        for path in (SRC / "archive_extract.rs", SRC / "explorer.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
