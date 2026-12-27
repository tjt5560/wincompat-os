#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: the read-only App activity list in shell/native/src/security_panel.rs
can be searched from the keyboard without changing stored receipts."""

from __future__ import annotations

import importlib.util
import json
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

MOCKS = r"""
#[derive(Clone, Default)]
struct Fake {
    text: std::rc::Rc<std::cell::RefCell<String>>,
    visible: std::rc::Rc<std::cell::Cell<bool>>,
}
impl Fake {
    fn set_text(&self, text: &str) { *self.text.borrow_mut() = text.to_string(); }
    fn set_visible(&self, visible: bool) { self.visible.set(visible); }
}

fn unhex(s: &str) -> String {
    let bytes: Vec<u8> = (0..s.len()).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    String::from_utf8(bytes).unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = std::path::Path::new(&args[1]);
    match app_receipts::load(path) {
        Some(app_receipts::Section::Activity(activity)) => {
            let cards: Vec<(app_receipts::Receipt, Fake)> = activity.receipts.into_iter()
                .map(|r| {
                    let card = Fake::default();
                    card.set_visible(true);
                    (r, card)
                }).collect();
            let observed = cards.clone();
            let filter_status = Fake::default();
            let status = filter_status.clone();
            let current_outcome = std::cell::Cell::new(0u32);
            __APPLY__
            for arg in &args[2..] {
                apply(&unhex(arg));
                let visible: String = observed.iter()
                    .map(|(_, c)| if c.visible.get() { '1' } else { '0' }).collect();
                let message = if status.visible.get() {
                    status.text.borrow().clone()
                } else {
                    String::new()
                };
                println!("{}\t{}", visible, message);
            }
        }
        Some(app_receipts::Section::Error(e)) => println!("error\t{}", e),
        None => println!("legacy"),
    }
}
"""


def load_file(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AppActivitySearchContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-app-search-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            proto = REPO / "security/scanner-proto"
            ar = load_file("search_app_receipts", proto / "app_receipts.py")
            sc = load_file("search_security_status", proto / "security_center_status.py")
        finally:
            sys.dont_write_bytecode = previous

        entries = [
            ar.build_receipt(
                app_id="org.example.player", app_name="Media Player",
                event_type="sandbox_run", resource="player.exe", outcome="started",
                summary="Started in the sandbox", timestamp_unix=1798365600),
            ar.build_receipt(
                app_id="org.example.recorder", app_name="Recorder",
                event_type="permission_denied", resource="microphone", outcome="denied",
                summary="Microphone access was blocked", timestamp_unix=1798365660),
            ar.build_receipt(
                app_id="org.example.notes", app_name="ÉDITEUR",
                event_type="scan_verdict", resource="notes.exe", outcome="clean",
                summary="Scan found no threats", timestamp_unix=1798365720),
        ]
        store = cls.base / "receipts.jsonl"
        store.write_text("".join(json.dumps(r) + "\n" for r in entries), encoding="utf-8")
        cls.report = sc.build_status(receipts_store_path=store, now_fn=lambda: 100)
        cls.path = cls.base / "status.json"

        src = PANEL.read_text(encoding="utf-8")
        start = src.index("// BEGIN app permissions reader")
        end = src.index("// END app receipts reader")
        apply_start = src.index("let apply = move |query: &str| {")
        apply_end = src.index("search.set_text(&search_query);", apply_start)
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
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n" + "\n".join(modules)
            + "\n" + src[start:end] + "\n"
            + MOCKS.replace("__APPLY__", src[apply_start:apply_end]),
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the activity search")
        cls.binary = cls.base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def run_queries(self, data, queries=()):
        self.path.write_text(json.dumps(data), encoding="utf-8")
        before = self.path.read_bytes()
        store_before = (self.base / "receipts.jsonl").read_bytes()
        args = [str(self.binary), str(self.path)]
        args += [q.encode("utf-8").hex() for q in queries]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual((self.base / "receipts.jsonl").read_bytes(), store_before)
        return [tuple(line.split("\t", 1)) for line in result.stdout.splitlines()]

    def test_01_matches_each_field_ignoring_case(self):
        # Newest receipt first: Éditeur, Recorder, Media Player.
        cases = [
            ("MEDIA PLAYER", "001"),
            ("media player", "001"),
            ("permission DENIED", "010"),
            ("NO THREATS", "100"),
            ("éditeur", "100"),
            ("  recorder  ", "010"),
        ]
        got = self.run_queries(self.report, [q for q, _ in cases])
        self.assertEqual(
            got,
            [(mask, "Matching activity receipts: 1 of 3.") for _, mask in cases],
        )

    def test_02_no_match_message_and_clearing_restores_all(self):
        none = ("000", "No app activity matches your search. Clear the search to show all activity receipts.")
        got = self.run_queries(
            self.report,
            ["", "missing", "", ".*", "<b>", "   ", "Recorder", ""],
        )
        full = ("111", "")
        self.assertEqual(got, [
            full, none, full, none, none, full,
            ("010", "Matching activity receipts: 1 of 3."), full,
        ])

    def test_03_errors_and_legacy_reports_are_preserved(self):
        degraded = dict(self.report)
        degraded["app_receipts"] = dict(self.report["app_receipts"], status="degraded")
        got = self.run_queries(degraded, ["media"])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], "error")
        self.assertTrue(got[0][1].startswith("Error:"), got)
        self.assertIn("No activity receipts are shown.", got[0][1])

        invalid = dict(self.report, app_receipts="invalid")
        self.assertEqual(self.run_queries(invalid, ["media"]), [(
            "error",
            "Error: App activity could not be read because the activity data is invalid. No activity receipts are shown.",
        )])
        self.path.write_text(json.dumps({"engine": "ready"}), encoding="utf-8")
        result = subprocess.run([str(self.binary), str(self.path)], capture_output=True,
                                text=True, timeout=20)
        self.assertEqual(result.stdout.strip(), "legacy")

        src = PANEL.read_text(encoding="utf-8")
        section = src.split("if let Some(section) = app_receipts::from_env()", 1)[1]
        error = section.split("app_receipts::Section::Error(message) => {", 1)[1]
        error = error.split("app_receipts::Section::Activity", 1)[0]
        self.assertIn('plain_label("wcos-app-note", message)', error)
        self.assertNotIn("search", error)

    def test_04_keyboard_access_and_refresh(self):
        src = PANEL.read_text(encoding="utf-8")
        render = src.split("fn render(&self, state: &ClientState)", 1)[1]
        render = render.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        activity = render.split("app_receipts::Section::Activity(activity) => {", 1)[1]
        for expected in (
            "let search = gtk::Entry::new();",
            "search.set_focusable(true);",
            "search.set_can_focus(true);",
            'gtk::accessible::Property::Label(',
            "search_label.set_mnemonic_widget(Some(&search));",
            "search.connect_changed(move |entry| apply_search(entry.text().as_str()));",
            "let apply_search = apply.clone();",
            "search.set_text(&search_query);",
            "apply(&search_query);",
            "search.grab_focus_without_selecting();",
        ):
            self.assertIn(expected, activity)
        self.assertLess(render.index("previous.text()"), render.index("self.clear_body();"))
        for expected in (
            "gdk::ModifierType::CONTROL_MASK",
            "gdk::Key::f",
            "entry.grab_focus();",
            "entry.select_region(0, -1);",
        ):
            self.assertIn(expected, src)
        self.assertIn("key == gdk::Key::Escape", src)

    def test_05_search_is_read_only_and_offline(self):
        src = PANEL.read_text(encoding="utf-8")
        start = src.index("let search = gtk::Entry::new();")
        end = src.index("search.grab_focus_without_selecting();", start)
        search = src[start:end]
        for pattern in (r"\bfs::", r"\bstd::net\b", r"https?://", r"Command::",
                        r"set_markup", r"gtk::Switch", r"\.unwrap\s*\(", r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, search), pattern)
        for path in (PANEL, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
