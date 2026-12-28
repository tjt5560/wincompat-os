#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Files browses CAB archives, opens scanned members, and saves copies.
Suggested smoke ID: shell.files-cab-archive-safety-contract
Covers shell/native/src/files_tabs_archive.rs, shell/native/src/archive_extract.rs,
and shell/native/src/explorer.rs."""
from __future__ import annotations

import base64
import json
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


def checksum(data: bytes) -> int:
    value = 0
    for i in range(0, len(data) - len(data) % 4, 4):
        value ^= int.from_bytes(data[i:i + 4], "little")
    rest = 0
    for byte in data[len(data) - len(data) % 4:]:
        rest = rest * 256 + byte
    return value ^ rest


def make_cab(folders, *, method="mszip", checksums=True, reserved=False,
             flags=0, cabinet_index=0) -> bytes:
    """folders: list of lists of (name, content[, attributes])."""
    folder_res = 2 if reserved else 0
    data_res = 3 if reserved else 0
    prefix = b""
    if reserved:
        flags |= 4
        prefix = struct.pack("<HBB", 3, folder_res, data_res) + b"abc"
    file_table = bytearray()
    bodies = []
    count = 0
    for folder_index, files in enumerate(folders):
        content = b"".join(f[1] for f in files)
        offset = 0
        for f in files:
            name, blob = f[0], f[1]
            raw = name if isinstance(name, bytes) else name.encode("utf-8")
            attrs = f[2] if len(f) > 2 else 0xA0
            file_table += struct.pack("<IIHHHH", len(blob), offset, folder_index, 0, 0, attrs)
            file_table += raw + b"\x00"
            offset += len(blob)
            count += 1
        body = bytearray()
        blocks = 0
        window = b""
        for i in range(0, len(content), 32768):
            chunk = content[i:i + 32768]
            if method == "mszip":
                c = (zlib.compressobj(6, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY, window)
                     if window else zlib.compressobj(6, zlib.DEFLATED, -15))
                packed = b"CK" + c.compress(chunk) + c.flush()
            else:
                packed = chunk
            window = (window + chunk)[-32768:]
            sizes = struct.pack("<HH", len(packed), len(chunk)) + b"\x00" * data_res
            value = (checksum(packed) ^ checksum(sizes)) if checksums else 0
            body += struct.pack("<I", value) + sizes + packed
            blocks += 1
        bodies.append((bytes(body), blocks))

    coff_files = 36 + len(prefix) + len(folders) * (8 + folder_res)
    at = coff_files + len(file_table)
    folder_table = bytearray()
    ctype = 1 if method == "mszip" else 0
    for body, blocks in bodies:
        folder_table += struct.pack("<IHH", at, blocks, ctype) + b"\x00" * folder_res
        at += len(body)
    header = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, at, 0, coff_files, 0, 3, 1,
        len(folders), count, flags, 1234, cabinet_index)
    return header + prefix + bytes(folder_table) + bytes(file_table) + b"".join(b for b, _ in bodies)


def patch(data: bytes, offset: int, fmt: str, value: int) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, value)
    return bytes(out)


def lzx_uncompressed(data: bytes) -> bytes:
    # LZX header: no translation, then an uncompressed block (type 3) and its 24-bit size.
    bits = "0" + "011" + format(len(data), "024b")
    bits += "0" * (-len(bits) % 16)
    out = bytearray()
    for i in range(0, len(bits), 16):
        out += int(bits[i:i + 16], 2).to_bytes(2, "little")
    out += struct.pack("<III", 1, 1, 1) + data
    if len(data) % 2:
        out += b"\x00"
    return bytes(out)


def make(entries, method="mszip", **kwargs):
    return make_cab([entries], method=method, **kwargs)


TEXT = "First line\nSecond line: café\n"
SPECIAL = "-odd; $(touch injected).txt"
BINARY = bytes(range(256)) * 4


class FilesCabArchiveContractTest(unittest.TestCase):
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
            ("docs\\readme.txt", TEXT.encode()),
            (SPECIAL, BINARY),
            ("empty.txt", b""),
            ("eicar.com", eicar()),
        ]

    def make(self, name="sample.cab", entries=None, **kwargs):
        path = self.base / name
        path.write_bytes(make(self.entries() if entries is None else entries, **kwargs))
        return path

    def put(self, name, data):
        path = self.base / name
        path.write_bytes(data)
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
if action in ("tar", "zip", "7z"):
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
        for method in ("stored", "mszip"):
            with self.subTest(method=method):
                archive = self.make(method=method)
                original = archive.read_bytes()
                rows = self.run_job(archive)
                self.assertEqual(
                    [r[1] for r in rows],
                    ["docs/readme.txt", SPECIAL, "empty.txt", "eicar.com"],
                )
                if method == "stored":
                    self.assertFalse(self.stage.exists(), "listing must not extract files")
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

        content = TEXT.encode()
        packed = lzx_uncompressed(content)
        data = bytearray(make([("docs/readme.txt", content)], method="stored", checksums=False))
        coff = struct.unpack_from("<I", data, 36)[0]
        data = data[:coff] + struct.pack("<IHH", 0, len(packed), len(content)) + packed
        data = bytearray(patch(bytes(data), 8, "<I", len(data)))
        struct.pack_into("<H", data, 36 + 6, 15 << 8 | 3)
        lzx = self.put("lzx.cab", bytes(data))
        self.assertEqual(self.run_job(lzx, "docs/readme.txt")[-1],
                         ["open", "docs/readme.txt", TEXT])
        self.assertEqual(self.run_job(lzx, "docs/readme.txt", "save")[-1][0], "saved")
        self.assertEqual(self.dest.read_bytes(), content)
        self.dest.unlink()

        independent = self.put("independent.cab", base64.b64decode(
            "TVNDRgAAAACbAAAAAAAAACwAAAAAAAAAAwEBAAIAAAAAAAAAYQAAAAEAAQAoAAAAAAAAAAAAll2VSiAAbVxtLmJpbgB4AAAA"
            "KAAAAAAAll2VSiAAbVxyZWFkbWUudHh0ACUFlT4yAKAAQ0urqFAId/YP1g2O9AvxcA3xdNb1dfQJdwxyBdJB3q5BugYGhgqV"
            "lVwZqTk5+QNAAgA="
        ))
        self.assertEqual([r[1] for r in self.run_job(independent)], ["m/m.bin", "m/readme.txt"])

        upper = self.make("UPPER.CAB")
        self.assertEqual(self.run_job(upper, "docs/readme.txt")[-1][0], "open")
        self.assertFalse((self.base / "injected").exists())

    def test_02_multi_cabinet_unsupported_and_damaged_archives_explain_failure(self):
        good = self.make()
        data = good.read_bytes()
        coff = struct.unpack_from("<I", data, 36)[0]
        multi = "multi-cabinet"
        unsupported = "unsupported feature"
        damaged = "damaged or incomplete"
        cases = [
            ("previous", patch(data, 30, "<H", 1), multi),
            ("next", patch(data, 30, "<H", 2), multi),
            ("index", patch(data, 34, "<H", 1), multi),
            ("concatenated", data + data, multi),
            ("continued", patch(data, struct.unpack_from("<I", data, 16)[0] + 8, "<H", 0xFFFD), multi),
            ("unsupported", patch(data, 42, "<H", 2), unsupported),
            ("version", patch(data, 25, "<B", 2), unsupported),
            ("flags", patch(data, 30, "<H", 8), unsupported),
            ("link", make([("docs/readme.txt", b"x", 0x10)]), unsupported),
            ("truncated", data[:-5], damaged),
            ("checksum", data[:-1] + bytes([data[-1] ^ 1]), damaged),
            ("invalid", b"not a cabinet archive", damaged),
            ("zero", b"", damaged),
            ("compressed-data",
             data[:coff + 8] + b"\x00" * (len(data) - coff - 8), damaged),
            ("traversal", make([("../escape", b"x")]), "could not be read safely"),
            ("named-like-error", make([("../unsupported", b"x")]), "could not be read safely"),
        ]
        seen = {}
        for name, content, expected in cases:
            with self.subTest(name=name):
                path = self.put(name + ".cab", content)
                for mode in ("run", "save"):
                    error = self.error(self.run_job(path, "docs/readme.txt", mode), "list-error")
                    self.assertIn(expected, error)
                    self.assertIn("CAB", error)
                    seen[expected] = error
                self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(len({seen[multi], seen[unsupported], seen[damaged]}), 3)

        # Errors reported later, during extraction, use the same explanations.
        for code, expected in (
            ("multi-cabinet set rejected", multi),
            ("unsupported compression type 0x2", unsupported),
            ("corrupt: cab: MSZIP data error", damaged),
            ("archive exceeds memory limit", "exceeds the limits"),
        ):
            hook = self.wrapper("error", "extract", "archive-scan-hook: cab: " + code)
            for mode in ("run", "save"):
                with self.subTest(code=code, mode=mode):
                    kind = "save-error" if mode == "save" else "open-error"
                    error = self.error(
                        self.run_job(good, "docs/readme.txt", mode, hook=hook), kind)
                    self.assertIn(expected, error)

    def test_03_mismatched_missing_and_changed_archives_fail_closed(self):
        good = self.make()
        for fmt in ("tar", "zip", "7z"):
            self.error(self.run_job(good, hook=self.wrapper(fmt)), "list-error")
        renamed = self.base / "renamed.tar.gz"
        renamed.write_bytes(good.read_bytes())
        self.error(self.run_job(renamed), "list-error")
        link = self.base / "link.cab"
        link.symlink_to(good)
        self.error(self.run_job(link), "list-error")
        self.error(self.run_job(self.base / ".cab"), "list-error")

        isolated = self.base / "isolated"
        isolated.mkdir()
        shutil.copyfile(HOOK, isolated / "archive_scan_hook.py")
        error = self.error(
            self.run_job(good, hook=isolated / "archive_scan_hook.py"), "list-error")
        self.assertIn("reader is not installed", error)

        damaged = self.base / "damaged.cab"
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

    def test_06_files_routes_cab_to_scanned_archive_browser(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        opening = explorer.split("fn open_file(self: &Rc<Self>, row: &Row)", 1)[1]
        opening = opening.split("\n    fn ", 1)[0]
        menu = explorer.split("fn archive_preview_selection(self: &Rc<Self>)", 1)[1]
        menu = menu.split("fn properties_selection(self: &Rc<Self>)", 1)[0]
        for section in (opening, menu):
            self.assertIn("is_cab_archive(&row.path)", section)
            self.assertIn("self.compressed_archive_browser(&row.path)", section)
        ui = explorer.split("// BEGIN compressed archive browser", 1)[1]
        ui = ui.split("// END compressed archive browser", 1)[0]
        self.assertIn("archive.start_open(index)", ui)
        self.assertIn("archive.start_save_copy(index, &destination)", ui)
        self.assertNotIn("launch_default_for_uri", ui)
        backend = (SRC / "archive_extract.rs").read_text(encoding="utf-8")
        section = backend.split("pub fn is_cab_archive", 1)[1]
        section = section.split("struct ArchiveStamp", 1)[0]
        for pattern in (r"\bunsafe\b", r"std::net", r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, section))
        for path in (SRC / "explorer.rs", SRC / "files_tabs_archive.rs",
                     SRC / "archive_extract.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
