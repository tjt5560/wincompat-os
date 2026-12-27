#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract: searching the archive extraction preview in
shell/native/src/explorer.rs filters member names and keeps original entries."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
EXPLORER = REPO / "shell/native/src/explorer.rs"

MOCKS = r"""
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[derive(Clone, Default)]
struct Row {
    id: usize,
    visible: Rc<Cell<bool>>,
}
impl PartialEq for Row {
    fn eq(&self, other: &Self) -> bool { self.id == other.id }
}
impl Row {
    fn get_visible(&self) -> bool { self.visible.get() }
    fn set_visible(&self, visible: bool) { self.visible.set(visible); }
}

#[derive(Default)]
struct List {
    selected: RefCell<Option<Row>>,
    sensitive: Cell<bool>,
}
impl List {
    fn selected_row(&self) -> Option<Row> { self.selected.borrow().clone() }
    fn unselect_all(&self) { *self.selected.borrow_mut() = None; }
    fn is_sensitive(&self) -> bool { self.sensitive.get() }
}

#[derive(Default)]
struct Control { flag: Cell<bool> }
impl Control {
    fn set_sensitive(&self, value: bool) { self.flag.set(value); }
    fn set_visible(&self, value: bool) { self.flag.set(value); }
}

struct Entry { name: String }
struct Preview { entries: Vec<Entry> }
impl Preview {
    fn entries(&self) -> &[Entry] { &self.entries }
}

struct ArchiveScanUi {
    preview: Preview,
    list: List,
    member_rows: Vec<(Row, usize)>,
    member_search_status: Control,
    clearing_search_selection: Cell<bool>,
    scan: Control,
    closed: Cell<bool>,
}
impl ArchiveScanUi {
    fn refresh(&self) {
        self.scan.set_sensitive(self.list.is_sensitive() && self.selected().is_some());
    }
    __METHODS__
}

fn unhex(s: &str) -> String {
    let bytes: Vec<u8> = (0..s.len()).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    String::from_utf8(bytes).unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let names = ["docs/Alpha.txt", "docs/Beta.txt", "images/Gamma.txt",
                 "images/ÉDIT.txt", "eicar.com"];
    let rows: Vec<(Row, usize)> = (0..names.len()).map(|i| {
        let row = Row { id: i, visible: Rc::new(Cell::new(true)) };
        (row, i)
    }).collect();
    let ui = ArchiveScanUi {
        preview: Preview { entries: names.iter().map(|n| Entry { name: n.to_string() }).collect() },
        list: List::default(),
        member_rows: rows,
        member_search_status: Control::default(),
        clearing_search_selection: Cell::new(false),
        scan: Control::default(),
        closed: Cell::new(false),
    };
    ui.list.sensitive.set(true);
    *ui.list.selected.borrow_mut() = Some(ui.member_rows[0].0.clone());
    ui.refresh();
    for arg in &args[1..] {
        let (op, value) = arg.split_once(':').unwrap();
        match op {
            "q" => ui.filter_members(&unhex(value)),
            "s" => {
                let i: usize = value.parse().unwrap();
                *ui.list.selected.borrow_mut() = Some(ui.member_rows[i].0.clone());
                ui.refresh();
            }
            "b" => {
                ui.list.sensitive.set(value == "0");
                ui.refresh();
            }
            "c" => ui.closed.set(true),
            _ => panic!("unknown operation"),
        }
        let visible: String = ui.member_rows.iter()
            .map(|(r, _)| if r.get_visible() { '1' } else { '0' }).collect();
        let selected = ui.selected().map(|i| i.to_string()).unwrap_or_else(|| "-".into());
        let actual = if ui.list.selected_row().is_some() { "1" } else { "0" };
        println!("{} {} {} {} {}", visible, selected, actual,
                 u8::from(ui.scan.flag.get()), u8::from(ui.member_search_status.flag.get()));
        assert!(!ui.clearing_search_selection.get());
    }
}
"""


def section(src: str, begin: str, end: str) -> str:
    return src.split(begin, 1)[1].split(end, 1)[0]


def q(text: str) -> str:
    return "q:" + text.encode("utf-8").hex()


class ArchivePreviewSearchContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-archive-search-")
        cls.addClassCleanup(cls._tmp.cleanup)
        base = Path(cls._tmp.name)
        src = EXPLORER.read_text(encoding="utf-8")
        methods = section(src, "// BEGIN archive member selection",
                          "// END archive member selection")
        matching = section(src, "// BEGIN archive member matching",
                           "// END archive member matching")
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + matching + "\n" + MOCKS.replace("__METHODS__", methods),
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the archive search")
        cls.binary = base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def run_ops(self, *ops):
        result = subprocess.run([str(self.binary), *ops], capture_output=True,
                                text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def test_01_case_insensitive_member_name_search(self):
        # Output: visible rows, selected original index, any selection,
        # scan enabled, no-match message.
        got = self.run_ops(
            q(""), q("ALPHA"), q("docs/"), q("  DOC  "),
            q("édit"), q("TXT"),
        )
        self.assertEqual(got, [
            "11111 0 1 1 0",
            "10000 0 1 1 0",
            "11000 0 1 1 0",
            "11000 0 1 1 0",
            "00010 - 0 0 0",
            "11110 - 0 0 0",
        ])

    def test_02_hidden_selection_stays_cleared_until_reselected(self):
        got = self.run_ops(
            q("images/"), q(""), q("gamma"), "s:2", q("images/"),
            q("eicar"), "s:4", q(""),
        )
        self.assertEqual(got, [
            "00110 - 0 0 0",
            "11111 - 0 0 0",
            "00100 - 0 0 0",
            "00100 2 1 1 0",
            "00110 2 1 1 0",
            "00001 - 0 0 0",
            "00001 4 1 1 0",
            "11111 4 1 1 0",
        ])
        # A hidden row can never be used as the selected member.
        self.assertEqual(
            self.run_ops(q("eicar"), "s:1"),
            ["00001 - 0 0 0", "00001 - 1 0 0"],
        )

    def test_03_no_match_and_literal_queries(self):
        none = "00000 - 0 0 1"
        got = self.run_ops(q("missing"), q(".*"), q("<b>"), q("bytes"),
                           q("   "), q(""))
        self.assertEqual(got, [none] * 4 + ["11111 - 0 0 0"] * 2)

    def test_04_busy_and_closed_dialogs_ignore_search_changes(self):
        got = self.run_ops("b:1", q("eicar"), "b:0", "c:", q("eicar"))
        self.assertEqual(got, [
            "11111 0 1 0 0",
            "11111 0 1 0 0",
            "11111 0 1 1 0",
            "11111 0 1 1 0",
            "11111 0 1 1 0",
        ])

    def test_05_keyboard_access_and_unchanged_extraction(self):
        src = EXPLORER.read_text(encoding="utf-8")
        controls = section(src, "// BEGIN archive member search controls",
                           "// END archive member search controls")
        for expected in (
            "let member_search = gtk::Entry::new();",
            "member_search.set_focusable(true);",
            "member_search.set_can_focus(true);",
            'gtk::accessible::Property::Label(',
            "member_search_label.set_mnemonic_widget(Some(&member_search));",
            "No archive members match your search. Clear the search to show all members.",
            "member_rows.push((row, original));",
        ):
            self.assertIn(expected, controls)
        attach = src.split("fn attach_archive_scan(", 1)[1]
        attach = attach.split("\nimpl Explorer {", 1)[0]
        for expected in (
            "ui.filter_members(entry.text().as_str());",
            "gdk::ModifierType::CONTROL_MASK",
            "gdk::Key::f",
            "ui.member_search.grab_focus();",
            "gdk::Key::Down",
            "row.grab_focus();",
        ):
            self.assertIn(expected, attach)
        self.assertEqual(src.count("self.member_search.set_sensitive(true);"), 1)
        self.assertIn("self.member_search.set_sensitive(!busy && !saving);", src)

        handler = attach.split("list.connect_row_selected(", 1)[1]
        handler = handler.split("member_search.connect_changed", 1)[0]
        clearing = handler.split("if ui.clearing_search_selection.get() {", 1)[1]
        clearing = clearing.split("if ui.discard()", 1)[0]
        self.assertNotIn("discard", clearing)
        self.assertNotIn("cancel", clearing)
        self.assertIn("return;", clearing)
        self.assertIn("ui.show_selection();", handler)

        start = src.split("    fn start(&self) {", 1)[1]
        start = start.split("    fn close(&self)", 1)[0]
        self.assertIn("let Some(index) = self.selected() else", start)
        self.assertIn("self.preview.start_scan_extract(index)", start)

        filtering = section(src, "// BEGIN archive member selection",
                            "// END archive member selection")
        for text in (controls, filtering):
            for pattern in (r"\bfs::", r"\bstd::net\b", r"https?://", r"Command::",
                            r"set_markup", r"\.unwrap\s*\(", r"\.expect\s*\(",
                            r"start_scan_extract", r"\.discard\(", r"\.remove\("):
                self.assertIsNone(re.search(pattern, text), pattern)
        for path in (EXPLORER, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
