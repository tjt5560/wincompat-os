#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: the read-only App activity list in shell/native/src/security_panel.rs
combines keyboard-accessible outcome filters with search without changing stored receipts."""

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
            let current_outcome = std::rc::Rc::new(std::cell::Cell::new(0u32));
            let observed_outcome = current_outcome.clone();
            __APPLY__
            for arg in &args[2..] {
                let (selected, query) = arg.split_once(':').unwrap();
                observed_outcome.set(selected.parse().unwrap());
                apply(&unhex(query));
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


class AppActivityOutcomeFilterContractTest(unittest.TestCase):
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

        outcomes = ["allowed", "clean", "denied", "started", "stopped", "quarantined", "info"]
        entries = []
        for i, outcome in enumerate(outcomes):
            entries.append(ar.build_receipt(
                app_id=f"org.example.app{i}",
                app_name="Shared Notes" if i % 2 == 0 else "Other Notes",
                event_type="file_touch_summary", resource="notes.txt", outcome=outcome,
                # Misleading text must not affect the outcome filter.
                summary="Clean and denied words", timestamp_unix=1798365720 - i))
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

    def run_filters(self, data, filters=()):
        self.path.write_text(json.dumps(data), encoding="utf-8")
        before = self.path.read_bytes()
        store = self.base / "receipts.jsonl"
        store_before = store.read_bytes()
        args = [str(self.binary), str(self.path)]
        args += [f"{selected}:{query.encode('utf-8').hex()}" for selected, query in filters]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(store.read_bytes(), store_before)
        return [tuple(line.split("\t", 1)) for line in result.stdout.splitlines()]

    def test_01_each_outcome_matches_exact_stored_value(self):
        filters = [(0, "")] + [(i, "") for i in range(1, 8)] + [(0, "")]
        got = self.run_filters(self.report, filters)
        expected = [("1111111", "")]
        for i in range(7):
            mask = "".join("1" if j == i else "0" for j in range(7))
            expected.append((mask, "Matching activity receipts: 1 of 7."))
        expected.append(("1111111", ""))
        self.assertEqual(got, expected)

    def test_02_outcome_and_search_combine(self):
        none = ("0000000", "No app activity matches your filters. Clear the search and choose All to show all activity receipts.")
        got = self.run_filters(self.report, [
            (3, "SHARED"),
            (2, "shared"),
            (2, "OTHER"),
            (3, ""),
            (0, "shared"),
            (0, "missing"),
            (99, ""),
            (0, ""),
        ])
        self.assertEqual(got, [
            ("0010000", "Matching activity receipts: 1 of 7."),
            none,
            ("0100000", "Matching activity receipts: 1 of 7."),
            ("0010000", "Matching activity receipts: 1 of 7."),
            ("1010101", "Matching activity receipts: 4 of 7."),
            ("0000000", "No app activity matches your search. Clear the search to show all activity receipts."),
            none,
            ("1111111", ""),
        ])

    def test_03_errors_remain_and_hide_receipts(self):
        degraded = dict(self.report)
        degraded["app_receipts"] = dict(self.report["app_receipts"], status="degraded")
        invalid = dict(self.report, app_receipts="invalid")
        self.assertEqual(self.run_filters(degraded, [(2, "")]), [(
            "error",
            "Error: App activity is unavailable because the activity data is degraded. No activity receipts are shown.",
        )])
        self.assertEqual(self.run_filters(invalid, [(3, "")]), [(
            "error",
            "Error: App activity could not be read because the activity data is invalid. No activity receipts are shown.",
        )])
        src = PANEL.read_text(encoding="utf-8")
        section = src.split("if let Some(section) = app_receipts::from_env()", 1)[1]
        error = section.split("app_receipts::Section::Error(message) => {", 1)[1]
        error = error.split("app_receipts::Section::Activity", 1)[0]
        self.assertIn('plain_label("wcos-app-note", message)', error)
        self.assertNotIn("outcome_", error)

    def test_04_keyboard_access_refresh_and_read_only(self):
        src = PANEL.read_text(encoding="utf-8")
        render = src.split("fn render(&self, state: &ClientState)", 1)[1]
        render = render.split("const MAX_SNAPSHOT_BYTES", 1)[0]
        activity = render.split("app_receipts::Section::Activity(activity) => {", 1)[1]
        controls = activity.split("self.body.append(&search);", 1)[1].split(
            "search.grab_focus_without_selecting();", 1)[0]
        for expected in (
            'let mut outcome_labels = vec!["All"];',
            "let button = gtk::ToggleButton::with_label(label);",
            "button.set_group(Some(first));",
            "button.set_focusable(true);",
            "button.set_can_focus(true);",
            "button.set_active(true);",
            "button.connect_toggled(move |button| {",
            "selected_outcome.set(index);",
            "apply(search.text().as_str());",
            "button.grab_focus();",
        ):
            self.assertIn(expected, controls)
        self.assertLess(render.index("previous_outcome = u32::try_from(index)"),
                        render.index("self.clear_body();"))
        for pattern in (r"\bfs::", r"\bstd::net\b", r"https?://", r"Command::",
                        r"set_markup", r"settings::", r"set_var", r"\.unwrap\s*\(",
                        r"\.expect\s*\("):
            self.assertIsNone(re.search(pattern, controls), pattern)
        for path in (PANEL, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
