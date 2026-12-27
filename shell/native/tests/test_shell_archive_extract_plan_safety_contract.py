#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract for the file manager's read-only archive extraction plan.

Suggested smoke ID: shell.archive-extract-plan-safety-contract
Only this test runs the Security hook, on the host, with synthetic archives.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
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
use std::path::{Path, PathBuf};
use files_tabs_archive::*;

fn enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn dec(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).unwrap());
        i += 2;
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = std::fs::read_to_string(&args[1]).unwrap();
    let fields: Vec<Vec<u8>> = input.split('\n').map(dec).collect();
    let text = |i: usize| String::from_utf8(fields[i].clone()).unwrap();
    let hook = PathBuf::from(text(0));
    let archive = PathBuf::from(text(1));
    let listing = parse_archive_hook_json(&text(2)).unwrap();
    let member = text(3);
    let staging = PathBuf::from(text(4));
    let mut tab = FilesTab::folder(1, PathBuf::from("/"));
    assert!(tab.plan_archive_extract(&hook, &listing, &member, &staging).is_err());
    let plan = match ArchiveExtractPlan::new(&hook, Path::new(&archive), &listing, &member, &staging) {
        Ok(p) => p,
        Err(e) => {
            println!("plan_error\t{}", enc(e.as_bytes()));
            return;
        }
    };
    tab.enter_archive(archive).unwrap();
    assert_eq!(tab.plan_archive_extract(&hook, &listing, &member, &staging).unwrap(), plan);
    for arg in plan.argv() {
        println!("arg\t{}", enc(arg.as_bytes()));
    }
    println!("ready");
    use std::io::Write;
    std::io::stdout().flush().unwrap();

    let mut line = String::new();
    use std::io::BufRead;
    let stdin = std::io::stdin();
    loop {
        line.clear();
        if stdin.lock().read_line(&mut line).unwrap() == 0 {
            break;
        }
        let trimmed = line.trim_end_matches('\n');
        let (code, output) = trimmed.split_once('\t').unwrap();
        let code = if code == "none" { None } else { Some(code.parse::<i32>().unwrap()) };
        match plan.evaluate(code, &dec(output)) {
            ArchiveExtractGate::Allowed { extracted_path, sha256 } => {
                println!("allowed\t{}\t{}", enc(extracted_path.to_str().unwrap().as_bytes()), enc(sha256.as_bytes()));
            }
            ArchiveExtractGate::Blocked { reason } => {
                assert!(!reason.is_empty());
                println!("blocked\t{}", enc(reason.as_bytes()));
            }
        }
        std::io::stdout().flush().unwrap();
    }
}
"""


def eicar() -> bytes:
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


def snapshot(base: Path) -> dict:
    out = {}
    for root, dirs, files in os.walk(base, followlinks=False):
        for name in dirs + files:
            p = Path(root) / name
            rel = str(p.relative_to(base))
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p))
            elif p.is_dir():
                out[rel] = ("dir",)
            elif p.is_file():
                st = p.stat()
                mode = st.st_mode & 0o777
                if mode & 0o444:
                    out[rel] = ("file", mode, p.read_bytes())
                else:
                    out[rel] = ("unreadable", mode, st.st_size, st.st_mtime_ns)
            else:
                out[rel] = ("other",)
    return out


class Session:
    def __init__(self, test, archive=None, member="docs/clean.txt", staging=None,
                 hook=None, listing=None):
        self.test = test
        archive = test.zip if archive is None else Path(archive)
        staging = test.stage if staging is None else Path(staging)
        hook = HOOK if hook is None else Path(hook)
        listing = test.listing if listing is None else listing
        values = [
            str(hook), str(archive), json.dumps(listing), member, str(staging),
        ]
        path = test.base / "harness-input"
        path.write_text("\n".join(v.encode("utf-8").hex() for v in values), encoding="utf-8")
        self.proc = subprocess.Popen(
            [str(test.binary), str(path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8",
        )
        test.addCleanup(self.close)
        self.argv = []
        self.error = None
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError("harness ended: " + self.proc.stderr.read())
            line = line.rstrip("\n")
            if line == "ready":
                break
            kind, value = line.split("\t")
            decoded = bytes.fromhex(value).decode("utf-8")
            if kind == "arg":
                self.argv.append(decoded)
            elif kind == "plan_error":
                self.error = decoded
                break

    def evaluate(self, code, output):
        if isinstance(output, dict):
            output = json.dumps(output)
        if isinstance(output, str):
            output = output.encode("utf-8")
        self.proc.stdin.write(
            ("none" if code is None else str(code)) + "\t" + output.hex() + "\n"
        )
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError("harness ended: " + self.proc.stderr.read())
        parts = line.rstrip("\n").split("\t")
        return parts[0], [bytes.fromhex(p).decode("utf-8") for p in parts[1:]]

    def close(self):
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()


class ShellArchiveExtractPlanSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._build = tempfile.TemporaryDirectory(prefix="wcos-archive-plan-build-")
        cls.addClassCleanup(cls._build.cleanup)
        base = Path(cls._build.name)
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("files_tabs_archive", "json", "text")
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n" + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = base / "harness"
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-plan-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.work = self.base / "work"
        self.work.mkdir()
        self.stage = self.work / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing file")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["HOME"] = str(self.base / "home")
        self.env["XDG_STATE_HOME"] = str(self.base / "state")
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.entries = {
            "docs/clean.txt": b"synthetic clean document",
            "-leading $(touch injected);.txt": b"leading dash",
            "empty.txt": b"",
            "detected.com": eicar(),
            "broken.zip": b"PK\x03\x04broken",
        }
        self.zip = self.work / "-sample archive.zip"
        with zipfile.ZipFile(self.zip, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, data in self.entries.items():
                zf.writestr(name, data)
        self.tar = self.work / "sample.tar"
        with tarfile.open(self.tar, "w") as tf:
            for name, data in self.entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        self.listing = self.inspect(self.zip)

    def inspect(self, archive):
        result = subprocess.run(
            [sys.executable, "-B", str(HOOK), "inspect", str(archive)],
            cwd=str(self.work), env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def run_plan(self, session):
        self.assertIsNone(session.error)
        argv = list(session.argv)
        self.assertEqual(argv[0], "python3")
        argv[0] = sys.executable
        return subprocess.run(
            argv, cwd=str(self.work), env=self.env, capture_output=True, timeout=180,
        )

    def assert_blocked(self, session, code, output):
        before = snapshot(self.work)
        status, values = session.evaluate(code, output)
        self.assertEqual(status, "blocked", values)
        self.assertEqual(snapshot(self.work), before)

    def clean_session(self):
        session = Session(self)
        result = self.run_plan(session)
        self.assertEqual(result.returncode, 0, result.stderr)
        return session, json.loads(result.stdout)

    def test_01_clean_zip_and_tar_members(self):
        for archive in (self.zip, self.tar):
            listing = self.inspect(archive)
            for member in ("docs/clean.txt", "-leading $(touch injected);.txt", "empty.txt"):
                with self.subTest(archive=archive.name, member=member):
                    before = snapshot(self.work)
                    session = Session(self, archive=archive, member=member, listing=listing)
                    self.assertEqual(snapshot(self.work), before)
                    self.assertEqual(session.argv, [
                        "python3", "-B", str(HOOK), "extract", "--staging-root",
                        str(self.stage), "--", str(archive), member,
                    ])
                    result = self.run_plan(session)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    doc = json.loads(result.stdout)
                    before = snapshot(self.work)
                    self.assertEqual(
                        session.evaluate(result.returncode, result.stdout),
                        ("allowed", [
                            doc["extracted_path"],
                            hashlib.sha256(self.entries[member]).hexdigest(),
                        ]),
                    )
                    self.assertEqual(snapshot(self.work), before)
                    self.assertEqual(Path(doc["extracted_path"]).read_bytes(), self.entries[member])
                    shutil.rmtree(Path(doc["extracted_path"]).parent)
        self.assertFalse((self.work / "injected").exists())

    def test_02_planning_does_not_create_missing_staging_directory(self):
        staging = self.work / "new-stage"
        before = snapshot(self.work)
        session = Session(self, staging=staging)
        self.assertIsNone(session.error)
        self.assertEqual(snapshot(self.work), before)
        self.assertFalse(staging.exists())
        result = self.run_plan(session)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(session.evaluate(result.returncode, result.stdout)[0], "allowed")

    def test_03_real_detection_and_scan_errors_are_blocked(self):
        for member, code in (("detected.com", 1), ("broken.zip", 3)):
            with self.subTest(member=member):
                session = Session(self, member=member)
                result = self.run_plan(session)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assert_blocked(session, result.returncode, result.stdout)
                self.assertEqual(list(self.stage.iterdir()), [self.sentinel])

    def test_04_nonclean_verdicts_and_failed_exits_are_blocked(self):
        session, doc = self.clean_session()
        for verdict in ("malicious", "unscannable", "error", "unknown", "", "CLEAN", None, True):
            with self.subTest(verdict=verdict):
                self.assert_blocked(session, 0, dict(doc, verdict=verdict))
        for code in (1, 2, 3, 4, -9, None):
            with self.subTest(code=code):
                self.assert_blocked(session, code, doc)
        self.assertEqual(session.evaluate(0, doc)[0], "allowed")

    def test_05_malformed_results_are_blocked(self):
        session, doc = self.clean_session()
        raw = json.dumps(doc)
        cases = [
            "", " ", "null", "[]", "true", "{", raw + raw, raw + "\x00",
            b"\xff\xfe", raw[:-1] + ', "verdict": "clean"}',
            dict(doc, extra="unexpected"),
        ]
        for key in doc:
            missing = dict(doc)
            del missing[key]
            cases.append(missing)
        for key, values in {
            "schema": ["other", None],
            "member": ["empty.txt", None],
            "sha256": ["", "z" * 64, "a" * 63, None],
            "byte_size": [-1, 0, 999, "24", True, None, 1.5],
            "telemetry_enabled": [True, None, "false"],
            "extracted_path": ["", None, 3, []],
        }.items():
            for value in values:
                cases.append(dict(doc, **{key: value}))
        for case in cases:
            with self.subTest(case=case):
                self.assert_blocked(session, 0, case)
        self.assertEqual(session.evaluate(0, doc)[0], "allowed")

    def test_06_missing_or_unsafe_staged_files_are_blocked(self):
        session, doc = self.clean_session()
        staged = Path(doc["extracted_path"])
        content = staged.read_bytes()

        outside = self.work / "clean.txt"
        outside.write_bytes(content)
        wrong_name = staged.parent / "other.txt"
        wrong_name.write_bytes(content)
        unprefixed = self.stage / "other"
        unprefixed.mkdir()
        (unprefixed / "clean.txt").write_bytes(content)
        empty_suffix = self.stage / "wcos-arc-"
        empty_suffix.mkdir()
        (empty_suffix / "clean.txt").write_bytes(content)

        for path in (
            self.stage / "wcos-arc-missing" / "clean.txt",
            outside,
            wrong_name,
            self.sentinel,
            staged.parent,
            unprefixed / "clean.txt",
            empty_suffix / "clean.txt",
            Path("relative/clean.txt"),
            str(staged.parent) + "/../" + staged.parent.name + "/clean.txt",
            str(staged) + "/",
            Path("/dev/null"),
        ):
            with self.subTest(path=str(path)):
                self.assert_blocked(session, 0, dict(doc, extracted_path=str(path)))

        staged.unlink()
        self.assert_blocked(session, 0, doc)
        staged.mkdir()
        self.assert_blocked(session, 0, doc)
        staged.rmdir()
        staged.symlink_to(outside)
        self.assert_blocked(session, 0, doc)
        staged.unlink()
        os.mkfifo(staged)
        self.assert_blocked(session, 0, doc)
        staged.unlink()
        staged.write_bytes(content + b"!")
        self.assert_blocked(session, 0, doc)
        staged.write_bytes(content)
        staged.chmod(0)
        self.assert_blocked(session, 0, doc)
        staged.chmod(0o400)
        self.assertEqual(session.evaluate(0, doc)[0], "allowed")

        moved = self.work / "moved"
        staged.parent.rename(moved)
        staged.parent.symlink_to(moved, target_is_directory=True)
        self.assert_blocked(session, 0, doc)
        staged.parent.unlink()
        moved.rename(staged.parent)

        moved_stage = self.work / "moved-stage"
        self.stage.rename(moved_stage)
        self.stage.symlink_to(moved_stage, target_is_directory=True)
        self.assert_blocked(session, 0, doc)
        self.stage.unlink()
        moved_stage.rename(self.stage)
        self.assertEqual(session.evaluate(0, doc)[0], "allowed")

    def test_07_preexisting_staging_directory_is_blocked(self):
        first, doc = self.clean_session()
        self.assertEqual(first.evaluate(0, doc)[0], "allowed")
        second = Session(self)
        self.assert_blocked(second, 0, doc)

    def test_08_invalid_plans_are_refused_without_changes(self):
        link = self.work / "link"
        link.symlink_to(self.stage, target_is_directory=True)
        file_link = self.work / "linked.zip"
        file_link.symlink_to(self.zip)
        seven = self.work / "sample.7z"
        seven.write_bytes(b"synthetic")
        duplicate = copy.deepcopy(self.listing)
        duplicate["entries"].append(copy.deepcopy(duplicate["entries"][0]))

        cases = [
            {"member": "../escape.txt"},
            {"member": "/etc/passwd"},
            {"member": ""},
            {"member": "missing.txt"},
            {"member": "bad\x00name"},
            {"member": "docs/clean.txt", "listing": duplicate},
            {"archive": self.work / "missing.zip"},
            {"archive": file_link},
            {"archive": Path("relative.zip")},
            {"archive": seven},
            {"hook": self.work / "missing.py"},
            {"hook": file_link},
            {"staging": link},
            {"staging": link / "child"},
            {"staging": self.sentinel},
            {"staging": Path("relative")},
            {"staging": str(self.stage) + "/../stage"},
            {"staging": Path("/")},
            {"staging": Path("/proc/wcos-stage")},
            {"listing": dict(self.listing, format="7z")},
        ]
        before = snapshot(self.work)
        for case in cases:
            with self.subTest(case=case):
                session = Session(self, **case)
                self.assertIsNotNone(session.error)
                self.assertEqual(session.argv, [])
                session.close()
        self.assertEqual(snapshot(self.work), before)

    def test_09_plan_does_not_execute_or_write(self):
        src = (SRC / "files_tabs_archive.rs").read_text(encoding="utf-8")
        start = src.index("pub struct ArchiveExtractPlan")
        end = src.index("#[cfg(test)]", start)
        plan = src[start:end]
        # The host-only preview opens its input file read-only, without following links.
        read_only = (
            "let file = std::fs::OpenOptions::new()\n"
            "        .read(true)\n"
            "        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)\n"
            "        .open(path)"
        )
        if read_only in plan:
            self.assertEqual(plan.count(read_only), 1)
            preview_start = plan.index("pub const ARCHIVE_PREVIEW_ENV")
            self.assertGreater(plan.index(read_only), preview_start)
            plan = plan.replace(read_only, "", 1)
            plan = plan.replace("use std::os::unix::fs::OpenOptionsExt;", "", 1)
        for forbidden in (
            "std::process", "Command::", "fs::write", "fs::remove", "fs::create_dir",
            "File::create", "OpenOptions", "set_permissions", "std::net",
        ):
            self.assertNotIn(forbidden, plan)


if __name__ == "__main__":
    unittest.main()
