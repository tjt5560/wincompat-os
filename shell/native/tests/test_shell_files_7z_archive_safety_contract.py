#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files browses 7z archives, opens scanned members, and saves copies.
Suggested smoke ID: shell.files-7z-archive-safety-contract
Covers shell/native/src/files_tabs_archive.rs, shell/native/src/archive_extract.rs,
and shell/native/src/explorer.rs."""
from __future__ import annotations

import bz2
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
HOOK = REPO / "security/scanner-proto/archive_scan_hook.py"

HARNESS = r"""
use files_tabs_archive::archive_extract::{self, CompressedArchive};
use std::path::Path;
use std::time::{Duration, Instant};

fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn fail(stage: &str, e: &str) {
    println!("{}\t{}", stage, hex(e));
}
fn wait<T>(poll: impl Fn() -> Option<Result<T, String>>) -> Result<T, String> {
    let start = Instant::now();
    loop {
        if let Some(r) = poll() { return r; }
        if start.elapsed() > Duration::from_secs(30) { return Err("test timeout".into()); }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn wait_marker(marker: &Path) {
    let start = Instant::now();
    while !marker.exists() && start.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(marker.exists(), "hook did not reach cancellation point");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let archive = Path::new(&args[1]);
    let home = Path::new(&args[2]);
    let hook = Path::new(&args[3]);
    let member = args[4].as_str();
    let mode = args[5].as_str();
    let marker = Path::new(&args[6]);
    let destination = Path::new(&args[7]);
    let listing = match CompressedArchive::start_listing_with_hook(archive, home, hook) {
        Ok(j) => j,
        Err(e) => { fail("list-error", &e); return; }
    };
    if mode == "cancel-list" {
        wait_marker(marker);
        listing.cancel();
    }
    let listed = match wait(|| listing.poll()) {
        Ok(l) => l,
        Err(e) => { fail("list-error", &e); return; }
    };
    for e in listed.entries() {
        println!("entry\t{}\t{}", hex(&e.name), e.size);
    }
    if member.is_empty() { return; }
    if mode.starts_with("change-") {
        std::fs::write(archive, std::fs::read(&args[8]).unwrap()).unwrap();
    }
    let index = listed.entries().iter().position(|e| e.name == member).unwrap_or(usize::MAX);
    if mode.contains("save") {
        let job = match listed.start_save_copy(index, destination) {
            Ok(j) => j,
            Err(e) => { fail("save-error", &e); return; }
        };
        if mode == "cancel-save" {
            wait_marker(marker);
            job.cancel();
        }
        match wait(|| job.poll()) {
            Ok(saved) => println!("saved\t{}\t{}", hex(&saved.path.to_string_lossy()), saved.warning.is_some()),
            Err(e) => fail("save-error", &e),
        }
    } else {
        let job = match listed.start_open(index) {
            Ok(j) => j,
            Err(e) => { fail("open-error", &e); return; }
        };
        if mode == "cancel-open" {
            wait_marker(marker);
            job.cancel();
        }
        match wait(|| job.poll()) {
            Ok(c) => println!("open\t{}\t{}", hex(&c.member), hex(&c.text)),
            Err(e) => fail("open-error", &e),
        }
    }
}
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def num(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    return b"\xff" + n.to_bytes(8, "little")


def bits(flags) -> bytes:
    out = bytearray((len(flags) + 7) // 8)
    for i, flag in enumerate(flags):
        if flag:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def prop(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + num(len(body)) + body


def pack(method: str, data: bytes, dictionary: int = 1 << 20):
    if method == "copy":
        return data, b"\x01\x00"
    if method == "lzma":
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": 3, "lp": 0, "pb": 2}]
        props = b"\x5d" + struct.pack("<I", dictionary)
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters), (
            b"\x23\x03\x01\x01" + num(len(props)) + props)
    if method == "lzma2":
        filters = [{"id": lzma.FILTER_LZMA2, "dict_size": dictionary}]
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters), b"\x21\x21\x01\x10"
    if method == "deflate":
        c = zlib.compressobj(wbits=-15)
        return c.compress(data) + c.flush(), b"\x03\x04\x01\x08"
    if method == "bzip2":
        return bz2.compress(data), b"\x03\x04\x02\x02"
    if method == "aes":
        return data, b"\x04\x06\xf1\x07\x01"
    if method == "unsupported":
        return data, b"\x03\x03\x04\x01"
    raise ValueError(method)


def streams(groups, method="lzma", dictionary=1 << 20, checksums=True):
    body = bytearray()
    packed_sizes, coders, unpacked = [], [], []
    for group in groups:
        blob = b"".join(group)
        packed, coder = pack(method, blob, dictionary)
        body += packed
        packed_sizes.append(len(packed))
        coders.append(b"\x01" + coder)
        unpacked.append(len(blob))
    h = b"\x06\x00" + num(len(groups)) + b"\x09"
    h += b"".join(num(n) for n in packed_sizes) + b"\x00"
    h += b"\x07\x0b" + num(len(groups)) + b"\x00" + b"".join(coders)
    h += b"\x0c" + b"".join(num(n) for n in unpacked) + b"\x00"
    h += b"\x08\x0d" + b"".join(num(len(g)) for g in groups)
    h += b"\x09" + b"".join(num(len(d)) for g in groups for d in g[:-1])
    if checksums:
        h += b"\x0a\x01" + b"".join(struct.pack("<I", zlib.crc32(d)) for g in groups for d in g)
    h += b"\x00\x00"
    return bytes(body), h


def assemble(body: bytes, header: bytes) -> bytes:
    start = struct.pack("<QQI", len(body), len(header), zlib.crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + header


def make_7z(entries, method="lzma", solid=True, encoded=False, encoded_method="lzma",
            dictionary=1 << 20, checksums=True, extra=b"", raw_names=None) -> bytes:
    """entries: (name, bytes or None for a directory[, attributes])."""
    content = [e[1] for e in entries if e[1]]
    groups = ([content] if solid else [[c] for c in content]) if content else []
    body = b""
    header = b"\x01"
    if groups:
        body, info = streams(groups, method, dictionary, checksums)
        header += b"\x04" + info
    header += b"\x05" + num(len(entries))
    empty = [not e[1] for e in entries]
    if any(empty):
        header += prop(0x0E, bits(empty))
        header += prop(0x0F, bits([e[1] is not None for e in entries if not e[1]]))
    names = b"".join(e[0].encode("utf-16-le") + b"\x00\x00" for e in entries)
    if raw_names is not None:
        names = raw_names
    header += prop(0x11, b"\x00" + names)
    if any(len(e) > 2 for e in entries):
        attrs = []
        for e in entries:
            if len(e) > 2:
                attrs.append(e[2])
            else:
                attrs.append(0x10 if e[1] is None else 0x20)
        header += prop(0x15, b"\x01\x00" + b"".join(struct.pack("<I", a) for a in attrs))
    header += extra + b"\x00\x00"
    if encoded:
        packed, info = streams([[header]], encoded_method)
        # The encoded header's packed stream follows the file data.
        assert info[:3] == b"\x06\x00\x01"
        info = b"\x06" + num(len(body)) + info[2:]
        body += packed
        header = b"\x17" + info
    return assemble(body, header)



TEXT = "First line\nSecond line: café\n"
SPECIAL = "-odd; $(touch injected).txt"
BINARY = bytes(range(256)) * 4


class Files7zArchiveContractTest(unittest.TestCase):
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

        self.output = self.base / "output"
        self.output.mkdir()
        self.dest = self.output / "copy.bin"

    def entries(self):
        return [
            ("docs", None),
            ("docs/readme.txt", TEXT.encode()),
            (SPECIAL, BINARY),
            ("empty.txt", b""),
            ("eicar.com", eicar()),
        ]

    def make(self, name="sample.7z", entries=None, **kwargs):
        path = self.base / name
        path.write_bytes(make_7z(self.entries() if entries is None else entries, **kwargs))
        return path

    def wrapper(self, action, phase="inspect", message=""):
        path = self.base / "hook_wrapper.py"
        path.write_text(
            f"""import json, os, signal, subprocess, sys, time
from pathlib import Path
hook = {str(HOOK)!r}
marker = Path({str(self.marker)!r})
destination = Path({str(self.dest)!r})
action = {action!r}
phase = {phase!r}
message = {message!r}
args = sys.argv[1:]
if args[0] != phase:
    os.execv(sys.executable, [sys.executable, "-B", hook, *args])
if action == "delay":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    marker.write_text(str(os.getpid()))
    time.sleep(30)
    sys.exit(2)
if action == "error":
    sys.stderr.write(message + "\\n")
    sys.exit(2)
r = subprocess.run([sys.executable, "-B", hook, *args], capture_output=True)
if action == "race":
    destination.write_bytes(b"created during scan")
    sys.stdout.buffer.write(r.stdout)
    sys.stderr.buffer.write(r.stderr)
    sys.exit(r.returncode)
if action in ("tar", "zip"):
    data = json.loads(r.stdout)
    data["format"] = action
    print(json.dumps(data))
    sys.exit(r.returncode)
sys.exit(2)
""",
            encoding="utf-8",
        )
        return path

    def run_job(self, archive, member="", mode="run", hook=HOOK, replacement=None):
        args = [str(self.binary), str(archive), str(self.home), str(hook),
                member, mode, str(self.marker), str(self.dest)]
        if replacement is not None:
            args.append(str(replacement))
        r = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=self.base)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = []
        for line in r.stdout.splitlines():
            p = line.split("\t")
            if p[0] == "entry":
                p = [p[0], bytes.fromhex(p[1]).decode(), int(p[2])]
            elif p[0] == "open":
                p = [p[0], bytes.fromhex(p[1]).decode(), bytes.fromhex(p[2]).decode()]
            elif p[0] == "saved":
                p = [p[0], bytes.fromhex(p[1]).decode(), p[2]]
            elif p[0].endswith("-error"):
                p = [p[0], bytes.fromhex(p[1]).decode()]
            rows.append(p)
        if self.stage.exists():
            self.assertEqual(list(self.stage.iterdir()), [])
        return rows

    def error(self, rows, kind):
        self.assertTrue(rows)
        self.assertEqual(rows[-1][0], kind, rows)
        self.assertTrue(rows[-1][1])
        if kind == "list-error":
            self.assertEqual(len(rows), 1, rows)
        return rows[-1][1]

    def test_01_browse_open_and_save_clean_members(self):
        for method, solid, encoded in (
            ("copy", False, False),
            ("lzma", True, False),
            ("lzma2", True, True),
            ("deflate", False, False),
            ("bzip2", True, False),
        ):
            with self.subTest(method=method):
                archive = self.make(method=method, solid=solid, encoded=encoded)
                original = archive.read_bytes()
                rows = self.run_job(archive)
                self.assertEqual(
                    [r[1] for r in rows],
                    ["docs/readme.txt", SPECIAL, "empty.txt", "eicar.com"],
                )
                if method == "copy":
                    self.assertFalse(self.stage.exists(), "listing must not extract files")
                else:
                    self.assertEqual(list(self.stage.iterdir()), [])
                opened = self.run_job(archive, "docs/readme.txt")
                self.assertEqual(opened[-1], ["open", "docs/readme.txt", TEXT])
                for member, content in (
                    ("docs/readme.txt", TEXT.encode()),
                    (SPECIAL, BINARY),
                    ("empty.txt", b""),
                ):
                    rows = self.run_job(archive, member, "save")
                    self.assertEqual(rows[-1], ["saved", str(self.dest), "false"])
                    self.assertEqual(self.dest.read_bytes(), content)
                    self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
                    self.dest.unlink()
                self.assertEqual(archive.read_bytes(), original)
        upper = self.make("UPPER.7Z")
        self.assertEqual(self.run_job(upper, "docs/readme.txt")[-1][0], "open")
        self.assertEqual(self.run_job(self.make("empty.7z", entries=[])), [])
        self.assertFalse((self.base / "injected").exists())

    def test_02_encrypted_unsupported_and_damaged_archives_explain_failure(self):
        good = self.make()
        data = good.read_bytes()
        corrupt = bytearray(data)
        corrupt[-1] ^= 1
        cases = [
            ("encrypted", self.make("encrypted.7z", method="aes"), "encrypted"),
            ("encrypted-header",
             self.make("encrypted-header.7z", encoded=True, encoded_method="aes"), "encrypted"),
            ("unsupported", self.make("unsupported.7z", method="unsupported"), "unsupported"),
            ("unsupported-header",
             self.make("unsupported-header.7z", encoded=True, encoded_method="unsupported"),
             "unsupported"),
            ("traversal", self.make("traversal.7z", entries=[("../escape", b"x")]),
             "could not be read safely"),
        ]
        for name, content in (
            ("truncated", data[:-5]),
            ("corrupt", bytes(corrupt)),
            ("invalid", b"not a 7z archive"),
            ("zero", b""),
        ):
            path = self.base / (name + ".7z")
            path.write_bytes(content)
            cases.append((name, path, "damaged or incomplete"))
        for name, path, expected in cases:
            with self.subTest(name=name):
                for mode in ("run", "save"):
                    error = self.error(
                        self.run_job(path, "docs/readme.txt", mode), "list-error")
                    self.assertIn(expected, error)
                    self.assertIn("7z", error)
                self.assertEqual(list(self.output.iterdir()), [])

        # Errors reported later, during extraction, use the same explanations.
        for code, expected in (
            ("encrypted: 7z: encrypted data", "encrypted"),
            ("unsupported: 7z: external file metadata", "unsupported"),
            ("corrupt: 7z: data error", "damaged or incomplete"),
            ("limit_memory: 7z: archive exceeds memory limit", "exceeds the limits"),
        ):
            hook = self.wrapper("error", "extract", "archive-scan-hook: 7z: " + code)
            for mode in ("run", "save"):
                with self.subTest(code=code, mode=mode):
                    kind = "save-error" if mode == "save" else "open-error"
                    error = self.error(
                        self.run_job(good, "docs/readme.txt", mode, hook=hook), kind)
                    self.assertIn(expected, error)

    def test_03_mismatched_missing_and_changed_archives_fail_closed(self):
        good = self.make()
        for fmt in ("tar", "zip"):
            self.error(self.run_job(good, hook=self.wrapper(fmt)), "list-error")
        renamed = self.base / "renamed.tar.gz"
        renamed.write_bytes(good.read_bytes())
        self.error(self.run_job(renamed), "list-error")
        link = self.base / "link.7z"
        link.symlink_to(good)
        self.error(self.run_job(link), "list-error")
        self.error(self.run_job(self.base / ".7z"), "list-error")

        isolated = self.base / "isolated"
        isolated.mkdir()
        shutil.copyfile(HOOK, isolated / "archive_scan_hook.py")
        error = self.error(
            self.run_job(good, hook=isolated / "archive_scan_hook.py"), "list-error")
        self.assertIn("reader is not installed", error)

        damaged = self.base / "damaged.7z"
        damaged.write_bytes(good.read_bytes()[:-3])
        for mode, kind in (("change-open", "open-error"), ("change-save", "save-error")):
            good = self.make()
            error = self.error(
                self.run_job(good, "docs/readme.txt", mode, replacement=damaged), kind)
            self.assertIn("changed", error)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_04_detections_and_existing_destinations_save_nothing(self):
        archive = self.make()
        for mode, kind in (("run", "open-error"), ("save", "save-error")):
            error = self.error(self.run_job(archive, "eicar.com", mode), kind)
            self.assertIn("threat", error)
        self.assertEqual(list(self.output.iterdir()), [])

        self.dest.write_bytes(b"original")
        error = self.error(
            self.run_job(archive, "docs/readme.txt", "save"), "save-error")
        self.assertIn("already exists", error)
        self.assertEqual(self.dest.read_bytes(), b"original")
        self.dest.unlink()

        target = self.base / "target"
        target.write_bytes(b"target")
        self.dest.symlink_to(target)
        self.error(self.run_job(archive, "docs/readme.txt", "save"), "save-error")
        self.assertTrue(self.dest.is_symlink())
        self.assertEqual(target.read_bytes(), b"target")
        self.dest.unlink()

        missing = self.base / "missing"
        self.dest.symlink_to(missing)
        self.error(self.run_job(archive, "docs/readme.txt", "save"), "save-error")
        self.assertTrue(self.dest.is_symlink())
        self.assertFalse(missing.exists())
        self.dest.unlink()

        error = self.error(
            self.run_job(archive, "docs/readme.txt", "save",
                         hook=self.wrapper("race", "extract")), "save-error")
        self.assertIn("already exists", error)
        self.assertEqual(self.dest.read_bytes(), b"created during scan")

    def test_05_listing_opening_and_saving_can_be_cancelled(self):
        archive = self.make()
        for mode, phase, kind in (
            ("cancel-list", "inspect", "list-error"),
            ("cancel-open", "extract", "open-error"),
            ("cancel-save", "extract", "save-error"),
        ):
            with self.subTest(mode=mode):
                if self.marker.exists():
                    self.marker.unlink()
                error = self.error(
                    self.run_job(archive, "docs/readme.txt", mode,
                                 hook=self.wrapper("delay", phase)), kind)
                self.assertIn("cancel", error)
                self.assertEqual(list(self.output.iterdir()), [])
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(self.marker.read_text()), 0)

    def test_06_files_routes_7z_to_scanned_archive_browser(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        opening = explorer.split("fn open_file(self: &Rc<Self>, row: &Row)", 1)[1]
        opening = opening.split("\n    fn ", 1)[0]
        menu = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        menu = menu.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        for section in (opening, menu):
            self.assertIn("is_7z_archive(&row.path)", section)
            self.assertIn("self.compressed_archive_browser(&row.path)", section)
        ui = explorer.split("// BEGIN compressed archive browser", 1)[1]
        ui = ui.split("// END compressed archive browser", 1)[0]
        self.assertIn("archive.start_open(index)", ui)
        self.assertIn("archive.start_save_copy(index, &destination)", ui)
        self.assertNotIn("launch_default_for_uri", ui)
        backend = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        section = backend.split("pub fn is_7z_archive", 1)[1]
        section = section.split("struct ArchiveStamp", 1)[0]
        for pattern in (r"\bunsafe\b", r"std::net", r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, section))
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs",
                     SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
