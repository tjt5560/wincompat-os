#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Security Status shows read-only app activity receipts as plain
text and hides every receipt when the supplied activity data is degraded or invalid."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
PANEL = SRC / "security_panel.rs"
PROTO = REPO / "security/scanner-proto"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = if args[1] == "--env" {
        app_receipts::from_env()
    } else {
        app_receipts::load(std::path::Path::new(&args[1]))
    };
    match result {
        None => println!("legacy"),
        Some(app_receipts::Section::Error(e)) => println!("error\t{}", hex(e)),
        Some(app_receipts::Section::Activity(a)) => {
            println!("activity");
            println!("{}\t{}\t{}", hex(&a.overview), hex(&a.events), hex(&a.outcomes));
            for r in a.receipts {
                println!("{}\t{}\t{}", hex(&r.title), hex(&r.event), hex(&r.summary));
            }
        }
    }
}
"""


def load_module(name: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SecurityStatusAppReceiptsContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-receipts-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            cls.ar = load_module("app_receipts")
            cls.sc = load_module("security_center_status")
        finally:
            sys.dont_write_bytecode = previous

        cls.entries = [
            cls.ar.build_receipt(
                app_id="org.example.notes", app_name="Notes & Lists",
                event_type="file_touch_summary", resource="notes.txt",
                outcome="allowed", summary="Opened a document",
                timestamp_unix=1798365600),
            cls.ar.build_receipt(
                app_id="org.example.recorder", app_name="<b>Recorder</b>",
                event_type="permission_denied", resource="microphone",
                outcome="denied", summary="Microphone access was blocked",
                timestamp_unix=1798365660),
            cls.ar.build_receipt(
                app_id="org.example.notes", app_name="Notes & Lists",
                event_type="scan_verdict", resource="notes.exe",
                outcome="clean", summary="Scan found no threats",
                timestamp_unix=1798365720),
        ]
        cls.store = cls.base / "receipts.jsonl"
        cls.store.write_text("".join(json.dumps(r) + "\n" for r in cls.entries),
                             encoding="utf-8")
        cls.report = cls.sc.build_status(receipts_store_path=cls.store, now_fn=lambda: 100)
        cls.legacy = cls.sc.build_status(now_fn=lambda: 100)

        src = PANEL.read_text(encoding="utf-8")
        start = src.index("// BEGIN app permissions reader")
        end = src.index("// END app receipts reader")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("json", "text")
        ]
        status = (SRC / "security_status.rs").read_text(encoding="utf-8")
        constant = re.search(r"pub const MAX_DISPLAY_UNIX_SECS:[^\n]+", status).group(0)
        formatter = status[status.index("pub fn format_unix_time"):]
        formatter = formatter[:formatter.index("\n}\n") + 3]
        modules.append("mod security_status {\n" + constant + "\n" + formatter + "\n}")
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + src[start:end] + "\n" + HARNESS,
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the receipts reader")
        cls.binary = cls.base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        self.path = self.base / "status.json"
        if self.path.is_symlink() or self.path.exists():
            self.path.unlink()

    def run_path(self, path, env=None):
        result = subprocess.run([str(self.binary), str(path)], capture_output=True,
                                text=True, timeout=20, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        if lines[0] == "legacy":
            return ("legacy", [])
        if lines[0].startswith("error\t"):
            return ("error", [bytes.fromhex(lines[0].split("\t", 1)[1]).decode("utf-8")])
        self.assertEqual(lines[0], "activity")
        return ("activity", [
            [bytes.fromhex(part).decode("utf-8") for part in line.split("\t")]
            for line in lines[1:]
        ])

    def read(self, data):
        if isinstance(data, bytes):
            self.path.write_bytes(data)
        elif isinstance(data, str):
            self.path.write_text(data, encoding="utf-8")
        else:
            self.path.write_text(json.dumps(data), encoding="utf-8")
        return self.run_path(self.path)

    def assert_error(self, data, contains=None):
        kind, rows = self.read(data)
        self.assertEqual(kind, "error", rows)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].startswith("Error:"), rows)
        self.assertIn("No activity receipts are shown.", rows[0])
        if contains:
            self.assertIn(contains, rows[0])

    def test_01_generated_report_shows_recent_receipts_and_counts(self):
        before = self.store.read_bytes()
        kind, rows = self.read(self.report)
        self.assertEqual(kind, "activity", rows)
        self.assertEqual(rows[0], [
            "Showing 3 activity receipts.",
            "By event type: File access: 1, Permission denied: 1, Scan result: 1",
            "By outcome: Allowed: 1, Clean: 1, Denied: 1",
        ])
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[1][0], "Notes & Lists (org.example.notes)")
        self.assertTrue(rows[1][1].startswith("Scan result · Clean · notes.exe · "), rows[1])
        self.assertTrue(rows[1][1].endswith(" UTC"), rows[1])
        self.assertEqual(rows[1][2], "Scan found no threats")
        self.assertEqual(rows[2][0], "<b>Recorder</b> (org.example.recorder)")
        self.assertEqual(rows[3][2], "Opened a document")
        self.assertEqual(self.store.read_bytes(), before)

    def test_02_truncated_empty_and_optional_fields(self):
        limited = self.sc.build_status(receipts_store_path=self.store, recent_limit=1,
                                       now_fn=lambda: 100)
        kind, rows = self.read(limited)
        self.assertEqual(kind, "activity", rows)
        self.assertEqual(rows[0][0], "Showing the 1 most recent of 3 activity receipts.")
        self.assertEqual(rows[0][2], "By outcome: Allowed: 1, Clean: 1, Denied: 1")
        self.assertEqual(len(rows), 2)

        empty = self.base / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        data = self.sc.build_status(receipts_store_path=empty, now_fn=lambda: 100)
        self.assertEqual(self.read(data), ("activity", [[
            "No app activity has been recorded.",
            "By event type: None",
            "By outcome: None",
        ]]))

        minimal = copy.deepcopy(self.entries[0])
        for key in ("app_name", "resource", "summary"):
            minimal.pop(key)
        minimal["timestamp_unix"] = 0
        path = self.base / "minimal.jsonl"
        path.write_text(json.dumps(minimal) + "\n", encoding="utf-8")
        data = self.sc.build_status(receipts_store_path=path, now_fn=lambda: 100)
        self.assertEqual(self.read(data), ("activity", [
            ["Showing 1 activity receipt.", "By event type: File access: 1",
             "By outcome: Allowed: 1"],
            ["org.example.notes (org.example.notes)",
             "File access · Allowed · unknown · 1970-01-01 00:00 UTC", ""],
        ]))

    def test_03_older_reports_remain_unchanged(self):
        self.assertNotIn("app_receipts", self.legacy)
        self.assertEqual(self.read(self.legacy), ("legacy", []))
        self.assertEqual(self.read({"engine": "ready"}), ("legacy", []))
        data = copy.deepcopy(self.legacy)
        data["reasons"].append("app_permissions_invalid")
        self.assertEqual(self.read(data), ("legacy", []))

    def test_04_degraded_data_hides_all_receipts(self):
        corrupt = self.base / "corrupt.jsonl"
        corrupt.write_text("{broken\n", encoding="utf-8")
        link = self.base / "receipts-link.jsonl"
        if not link.is_symlink():
            link.symlink_to(self.store)
        for source in (self.base / "absent.jsonl", corrupt, link):
            with self.subTest(source=source.name):
                data = self.sc.build_status(receipts_store_path=source, now_fn=lambda: 100)
                self.assertEqual(data["app_receipts"]["status"], "degraded")
                self.assert_error(data, "degraded")

        data = copy.deepcopy(self.report)
        data["app_receipts"]["status"] = "degraded"
        self.assert_error(data, "degraded")
        data = copy.deepcopy(self.report)
        data["reasons"].append("app_receipts_invalid")
        self.assert_error(data, "degraded")
        del data["app_receipts"]
        self.assert_error(data, "degraded")

        oversized = copy.deepcopy(self.report)
        oversized["padding"] = "x" * (64 * 1024)
        fallback = json.loads(self.sc._bounded_desktop_status(oversized))
        self.assertEqual(fallback["app_receipts"]["reason"], "app_receipts_too_large")
        self.assert_error(fallback, "degraded")

    def test_05_malformed_data_hides_all_receipts(self):
        def p(d):
            return d["app_receipts"]

        def last(d):
            return p(d)["receipts"][-1]

        mutations = [
            lambda d: d.update(app_receipts=None),
            lambda d: d.update(app_receipts=[]),
            lambda d: d.update(schema="unknown"),
            lambda d: d.update(schema_version=2),
            lambda d: d.update(overall="unknown"),
            lambda d: d.update(reasons="bad"),
            lambda d: d.update(reasons=[1]),
            lambda d: d.pop("reasons"),
            lambda d: d.update(network_io=True),
            lambda d: d.update(telemetry_enabled=True),
            lambda d: p(d).update(status="unknown"),
            lambda d: p(d).update(read_only=False),
            lambda d: p(d).update(fail_closed=True),
            lambda d: p(d).update(reason="unexpected"),
            lambda d: p(d).update(schema="unknown"),
            lambda d: p(d).update(extra=1),
            lambda d: p(d).pop("receipts"),
            lambda d: p(d).update(receipts={}),
            lambda d: p(d).update(total_count=99),
            lambda d: p(d).update(total_count=-1),
            lambda d: p(d).update(returned_count=True),
            lambda d: p(d).update(returned_count=2),
            lambda d: p(d).update(truncated=True),
            lambda d: p(d).update(truncated=0),
            lambda d: p(d).update(by_event_type=[]),
            lambda d: p(d).update(by_outcome=None),
            lambda d: p(d)["by_event_type"].update(scan_verdict=2),
            lambda d: p(d).update(by_event_type={"unknown": 3}),
            lambda d: p(d).update(by_event_type={"device_access": 3}),
            lambda d: p(d).update(by_outcome={"clean": 3}),
            lambda d: p(d).update(by_outcome={"clean": -1, "denied": 4}),
            lambda d: p(d).update(by_outcome={"clean": True, "denied": 2}),
            lambda d: p(d).update(by_outcome={
                "clean": 9223372036854775807, "denied": 1}),
            lambda d: p(d)["receipts"].__setitem__(2, None),
            lambda d: last(d).update(schema="unknown"),
            lambda d: last(d).update(schema_version=2),
            lambda d: last(d).update(telemetry_enabled=True),
            lambda d: last(d).update(timestamp_unix=-1),
            lambda d: last(d).update(timestamp_unix=9999999999),
            lambda d: last(d).update(app_id="../bad"),
            lambda d: last(d).update(event_type="unknown"),
            lambda d: last(d).update(outcome="unknown"),
            lambda d: last(d).update(app_name=None),
            lambda d: last(d).update(resource=4),
            lambda d: last(d).update(summary="bad\ntext"),
            lambda d: last(d).update(extra="unexpected"),
            lambda d: last(d).pop("app_id"),
        ]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                data = copy.deepcopy(self.report)
                mutate(data)
                self.assert_error(data)

        data = copy.deepcopy(self.report)
        a = data["app_receipts"]
        a["receipts"] = [copy.deepcopy(a["receipts"][0]) for _ in range(101)]
        a.update(total_count=101, returned_count=101,
                 by_event_type={"scan_verdict": 101}, by_outcome={"clean": 101})
        self.assert_error(data)

    def test_06_display_cleaning_and_unsafe_files(self):
        data = copy.deepcopy(self.report)
        r = data["app_receipts"]["receipts"][0]
        r["app_name"] = "Notes\u202e & Lists"
        r["summary"] = "Opened " + "/home/" + "example/notes.txt"
        kind, rows = self.read(data)
        self.assertEqual(kind, "activity", rows)
        self.assertEqual(rows[1][0], "Notes & Lists (org.example.notes)")
        self.assertNotIn("example/notes.txt", rows[1][2])

        self.read(self.report)
        link = self.base / "status-link.json"
        if not link.is_symlink():
            link.symlink_to(self.path)
        fifo = self.base / "fifo"
        if not fifo.exists():
            os.mkfifo(fifo)
        # Unreadable reports already show an error in the app permissions section.
        for path in (link, fifo, self.base, self.base / "missing.json",
                     Path(os.devnull), self.base / ".." / self.base.name / "status.json"):
            with self.subTest(path=str(path)):
                self.assertEqual(self.run_path(path), ("legacy", []))
        raw = json.dumps(self.report)
        for bad in ("{broken", "", "[]", b"\xff\xfe", raw + "\0",
                    raw[:-1] + ', "app_receipts": null}', raw + " " * (64 * 1024)):
            with self.subTest(bad=repr(bad)[:30]):
                self.assertEqual(self.read(bad), ("legacy", []))

    def test_07_environment_input_and_plain_text_read_only_window(self):
        env = dict(os.environ)
        env.pop("WCOS_SECURITY_STATUS_FILE", None)
        self.assertEqual(self.run_path("--env", env=env), ("legacy", []))
        self.read(self.report)
        env["WCOS_SECURITY_STATUS_FILE"] = str(self.path)
        self.assertEqual(self.run_path("--env", env=env)[0], "activity")

        src = PANEL.read_text(encoding="utf-8")
        render = src.split("fn render(&self, state: &ClientState)", 1)[1]
        render = render.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        section = render.split("app_receipts::from_env()", 1)[1]
        self.assertIn("App activity (read-only)", section)
        self.assertIn("plain_label(", section)
        for forbidden in ("gtk::Button", "gtk::Switch", "gtk::CheckButton", "set_markup"):
            self.assertNotIn(forbidden, section)
        label = src.split("fn plain_label", 1)[1].split("pub struct SecurityPanel", 1)[0]
        self.assertIn("l.set_use_markup(false);", label)
        self.assertIn("l.set_text(text);", label)

        reader = src.split("// BEGIN app receipts reader", 1)[1].split(
            "// END app receipts reader", 1)[0]
        for pattern in (r"\bunsafe\b", r"\.unwrap\s*\(", r"\.expect\s*\(", r"\bstd::net\b",
                        r"https?://", r"\.write\s*\(", r"fs::write", r"Command::"):
            self.assertIsNone(re.search(pattern, reader), pattern)
        for path in (PANEL, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
