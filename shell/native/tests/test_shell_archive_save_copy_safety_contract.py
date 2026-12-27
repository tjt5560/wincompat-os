#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files saves a verified copy of a clean staged archive member
to a new destination chosen by the user, without overwriting files or following links."""
from __future__ import annotations

import hashlib
import json
import stat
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
use files_tabs_archive::archive_extract::ArchiveScanState;

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let p = files_tabs_archive::ArchiveExtractPreview::from_archive_with_hook(
        std::path::Path::new(&args[1]), std::path::Path::new(&args[2]),
        std::path::Path::new(&args[3])).unwrap();
    let index: usize = args[4].parse().unwrap();
    let mode = args[5].as_str();
    let destination = std::path::Path::new(&args[6]);
    let job = match p.start_scan_extract_with_hook(index, std::path::Path::new(&args[3])) {
        Ok(j) => j,
        Err(e) => { println!("error\t{}", hex(&e)); return; }
    };
    let state = job.wait();
    if let ArchiveScanState::Clean { path, .. } = &state {
        match mode {
            "tamper" => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
                let len = std::fs::read(path).unwrap().len();
                std::fs::write(path, vec![b'z'; len]).unwrap();
            }
            "source-symlink" => {
                std::fs::remove_file(path).unwrap();
                std::os::unix::fs::symlink(&args[1], path).unwrap();
            }
            "cancel" => job.cancel(),
            "inside" => {
                let dest = path.parent().unwrap().join("copy.txt");
                match job.save_copy(&dest) {
                    Ok(p) => println!("saved\t{}", hex(&p.to_string_lossy())),
                    Err(e) => println!("denied\t{}", hex(&e)),
                }
                drop(job);
                return;
            }
            "name" => {
                match files_tabs_archive::archive_extract::save_destination(
                    destination, &args[7]) {
                    Ok(p) => println!("saved\t{}", hex(&p.to_string_lossy())),
                    Err(e) => println!("denied\t{}", hex(&e)),
                }
                drop(job);
                return;
            }
            _ => {}
        }
    }
    if mode == "write-limit" {
        use std::io::Write;
        println!("ready");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
    }
    match job.save_copy(destination) {
        Ok(p) => println!("saved\t{}", hex(&p.to_string_lossy())),
        Err(e) => println!("denied\t{}", hex(&e)),
    }
    if mode == "shutdown" {
        files_tabs_archive::archive_extract::finish_all();
    }
    drop(job);
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


class ArchiveSaveCopyContractTest(unittest.TestCase):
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

    def save(self, destination=None, **kwargs):
        destination = self.out / "saved.txt" if destination is None else destination
        extra = (destination, *kwargs.pop("extra", ()))
        return self.run_job(extra=extra, **kwargs)

    def assert_saved(self, rows, destination, content):
        self.assertEqual(rows, [["saved", str(destination)]], rows)
        self.assertFalse(destination.is_symlink())
        self.assertEqual(destination.read_bytes(), content)
        self.assertEqual(
            hashlib.sha256(destination.read_bytes()).hexdigest(),
            hashlib.sha256(content).hexdigest(),
        )
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode) & 0o111, 0)

    def test_01_clean_copy_is_verified_and_survives_cleanup(self):
        for i, mode in enumerate(("run", "shutdown")):
            dest = self.out / f"saved-{i}.txt"
            rows = self.save(dest, mode=mode)
            self.assert_saved(rows, dest, b"synthetic clean document")
            self.assert_empty()
        dest = self.out / self.special
        rows = self.save(dest, index=2)
        self.assert_saved(rows, dest, b"literal member name")
        self.assertFalse((self.base / "injected").exists())

    def test_02_hash_boundaries_and_empty_files(self):
        contents = [b"", b"a", b"b" * 55, b"c" * 56, b"d" * 63,
                    b"e" * 64, b"f" * 65, bytes(range(256)) * 600]
        with zipfile.ZipFile(self.archive, "w") as z:
            for i, data in enumerate(contents):
                z.writestr(f"file-{i}.bin", data)
        self.original = self.archive.read_bytes()
        for i, data in enumerate(contents):
            with self.subTest(size=len(data)):
                dest = self.out / f"file-{i}.bin"
                self.assert_saved(self.save(dest, index=i), dest, data)
                self.assert_empty()

    def test_03_existing_files_and_symlinks_are_never_replaced(self):
        existing = self.out / "existing.txt"
        existing.write_bytes(b"keep me")
        target = self.base / "target.txt"
        target.write_bytes(b"outside")
        link = self.out / "link.txt"
        link.symlink_to(target)
        dangling = self.out / "dangling.txt"
        missing = self.base / "missing-target"
        dangling.symlink_to(missing)
        directory = self.out / "directory"
        directory.mkdir()
        for dest in (existing, link, dangling, directory):
            with self.subTest(dest=dest.name):
                rows = self.save(dest)
                self.assertEqual(rows[0][0], "denied", rows)
                self.assert_empty()
        self.assertEqual(existing.read_bytes(), b"keep me")
        self.assertTrue(link.is_symlink())
        self.assertEqual(target.read_bytes(), b"outside")
        self.assertTrue(dangling.is_symlink())
        self.assertFalse(missing.exists())
        self.assertEqual(list(directory.iterdir()), [])

        linked_dir = self.base / "linked-dir"
        linked_dir.symlink_to(self.out, target_is_directory=True)
        nested = self.out / "nested"
        nested.mkdir()
        for dest in (linked_dir / "new.txt", linked_dir / "nested" / "new.txt"):
            rows = self.save(dest)
            self.assertEqual(rows[0][0], "denied", rows)
        self.assertFalse((self.out / "new.txt").exists())
        self.assertEqual(list(nested.iterdir()), [])
        self.assert_empty()

    def test_04_detected_failed_cancelled_and_changed_files_are_denied(self):
        cases = [
            dict(index=1),
            dict(hook=self.base / "missing.py"),
            dict(index=99),
            dict(mode="cancel"),
            dict(mode="tamper"),
            dict(mode="source-symlink"),
        ]
        for body in (
            "print('not json')\n",
            "doc['verdict']='unscanned'\nprint(json.dumps(doc))\n",
            "print(json.dumps(doc))\n",  # clean verdict with an incorrect SHA-256
        ):
            cases.append(dict(body=body))
        for case in cases:
            with self.subTest(case=case):
                case = dict(case)
                if "body" in case:
                    case["hook"] = self.fake(case.pop("body"))
                rows = self.save(**case)
                self.assertTrue(rows)
                self.assertIn(rows[0][0], ("denied", "error"), rows)
                self.assertEqual(list(self.out.iterdir()), [])
                self.assert_empty()

    def test_05_invalid_destinations_and_write_failure_leave_no_copy(self):
        for dest in (
            Path("relative.txt"),
            self.out / ".." / "escape.txt",
            self.out / "missing-folder" / "new.txt",
        ):
            with self.subTest(dest=str(dest)):
                rows = self.save(dest)
                self.assertEqual(rows[0][0], "denied", rows)
        rows = self.save(mode="inside")
        self.assertEqual(rows[0][0], "denied", rows)
        for name in ("", ".", "..", "../escape.txt", "a/b.txt", "a\\b.txt"):
            rows = self.save(self.out, mode="name", extra=(name,))
            self.assertEqual(rows[0][0], "denied", rows)
        self.assertFalse((self.base / "escape.txt").exists())

        # Limit file size only after extraction, so the save itself fails while writing.
        import resource
        import signal

        def ignore_limit_signal():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

        dest = self.out / "limited.txt"
        proc = subprocess.Popen(
            [str(self.binary), str(self.archive), str(self.home), str(HOOK),
             "0", "write-limit", str(dest)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=self.base, preexec_fn=ignore_limit_signal,
        )
        try:
            ready = proc.stdout.readline()
            self.assertEqual(ready.strip(), "ready")
            resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (4, 4))
            out, err = proc.communicate("go\n", timeout=40)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, err)
        self.assertTrue(out.startswith("denied\t"), out + err)
        reason = bytes.fromhex(out.strip().split("\t")[1]).decode("utf-8")
        self.assertIn("could not write the copy", reason)
        self.assertEqual(list(self.out.iterdir()), [])
        self.assert_empty()

    def test_06_files_offers_explicit_destination_choice(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        model = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        # Modules: shell/native/src/archive_extract.rs and shell/native/src/explorer.rs
        choose = explorer.split("fn choose_save_destination(self: &Rc<Self>)", 1)[1]
        choose = choose.split("\nimpl ArchiveScanUi {", 1)[0]
        self.assertIn("job.reveal_target()", choose)
        self.assertIn("save_destination(", choose)
        self.assertIn("job.start_save_copy(&destination)", choose)
        self.assertIn('gtk::Button::with_label("Save a copy")', explorer)
        self.assertIn("self.save.set_sensitive(false)", explorer)
        self.assertIn("self.save.set_sensitive(clean_state && !saving)", explorer)
        for pattern in (r"\.activate\s*\(", r"open_selection", r"Command", r"wcos_open",
                        r"launch", r"show_uri", r"std::net"):
            self.assertIsNone(re.search(pattern, choose), pattern)
        worker = model.split("fn save_worker(", 1)[1]
        self.assertIn(".create_new(true)", worker)
        self.assertIn("SAVE_NOFOLLOW", worker)
        self.assertIn("saved_hash != request.sha256", worker)
        self.assertIn("copy.rollback()", worker)
        close = explorer.split("    fn close(&self) -> bool {", 1)[1]
        close = close.split("\nfn attach_archive_scan(", 1)[0]
        self.assertIn("job.cancel()", close)
        self.assertIn("self.dismiss_save_dialog()", close)
        for path in (SRC / "archive_extract.rs", SRC / "explorer.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
