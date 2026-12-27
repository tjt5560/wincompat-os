#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract: sorting the archive extraction preview in
shell/native/src/explorer.rs preserves search and original archive entries."""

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
    order: RefCell<Vec<usize>>,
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

struct Entry { name: String, size: u64 }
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

fn main() {
    let data = [
        ("docs/Zeta.txt", 3000u64),
        ("images/Gamma.txt", 14),
        ("docs/alpha.txt", 900),
        ("docs/Alpha.txt", 900),
        ("images/Delta.txt", 1),
        ("docs/Zeta.txt", 3000),
        ("ÉDIT.txt", u64::MAX),
        ("empty.txt", 0),
    ];
    let keys: Vec<ArchiveMemberSortKey> = data.iter().enumerate().map(|(original, (name, size))| {
        ArchiveMemberSortKey {
            lowercase: name.to_lowercase(),
            name: name.to_string(),
            size: *size,
            original,
        }
    }).collect();
    let rows: Vec<(Row, usize)> = (0..data.len()).map(|i| {
        (Row { id: i, visible: Rc::new(Cell::new(true)) }, i)
    }).collect();
    let ui = ArchiveScanUi {
        preview: Preview { entries: data.iter().map(|(name, size)| Entry {
            name: name.to_string(), size: *size
        }).collect() },
        list: List::default(),
        member_rows: rows,
        member_search_status: Control::default(),
        clearing_search_selection: Cell::new(false),
        scan: Control::default(),
        closed: Cell::new(false),
    };
    *ui.list.order.borrow_mut() = (0..data.len()).collect();
    ui.list.sensitive.set(true);
    *ui.list.selected.borrow_mut() = Some(ui.member_rows[0].0.clone());
    let mut mode = ArchiveMemberSort::Archive;
    let mut query = String::new();

    for arg in std::env::args().skip(1) {
        let (op, value) = arg.split_once(':').unwrap();
        match op {
            "sort" => {
                mode = match value {
                    "archive" => ArchiveMemberSort::Archive,
                    "name" => ArchiveMemberSort::Name,
                    "size" => ArchiveMemberSort::Size,
                    _ => panic!("unknown sort"),
                };
                ui.list.order.borrow_mut().sort_by(|a, b| {
                    compare_archive_members(&keys[*a], &keys[*b], mode)
                });
            }
            "q" => {
                query = value.to_lowercase();
                ui.filter_members(&query);
            }
            "s" => {
                let i: usize = value.parse().unwrap();
                *ui.list.selected.borrow_mut() = Some(ui.member_rows[i].0.clone());
            }
            _ => panic!("unknown operation"),
        }
        for a in &keys {
            assert_eq!(compare_archive_members(a, a, mode), std::cmp::Ordering::Equal);
            for b in &keys {
                assert_eq!(
                    compare_archive_members(a, b, mode),
                    compare_archive_members(b, a, mode).reverse()
                );
                if a.original != b.original {
                    assert_ne!(compare_archive_members(a, b, mode), std::cmp::Ordering::Equal);
                }
            }
        }
        let visible: Vec<String> = ui.list.order.borrow().iter()
            .filter(|i| ui.member_rows[**i].0.get_visible())
            .map(|i| i.to_string()).collect();
        let selected = ui.selected().map(|i| i.to_string()).unwrap_or_else(|| "-".into());
        println!("{} {}", if visible.is_empty() { "-".into() } else { visible.join(",") }, selected);
    }
}
"""


def section(src: str, begin: str, end: str) -> str:
    return src.split(begin, 1)[1].split(end, 1)[0]


class ArchivePreviewSortContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-archive-sort-")
        cls.addClassCleanup(cls._tmp.cleanup)
        base = Path(cls._tmp.name)
        src = EXPLORER.read_text(encoding="utf-8")
        parts = [
            section(src, "// BEGIN archive member sorting", "// END archive member sorting"),
            section(src, "// BEGIN archive member matching", "// END archive member matching"),
        ]
        methods = section(src, "// BEGIN archive member selection",
                          "// END archive member selection")
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(parts) + "\n" + MOCKS.replace("__METHODS__", methods),
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the archive sorting")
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

    def test_01_archive_name_and_size_orders(self):
        got = self.run_ops("sort:archive", "sort:name", "sort:size", "sort:archive")
        self.assertEqual(got, [
            "0,1,2,3,4,5,6,7 0",
            "3,2,0,5,7,4,1,6 0",
            "7,4,1,3,2,0,5,6 0",
            "0,1,2,3,4,5,6,7 0",
        ])

    def test_02_sorting_combines_with_search_and_keeps_selection(self):
        got = self.run_ops(
            "s:5", "q:DOCS/", "sort:name", "sort:size", "sort:archive",
            "q:images/", "sort:size", "q:missing", "sort:name",
            "q:", "sort:size", "s:4", "sort:name",
        )
        self.assertEqual(got, [
            "0,1,2,3,4,5,6,7 5",
            "0,2,3,5 5",
            "3,2,0,5 5",
            "3,2,0,5 5",
            "0,2,3,5 5",
            "1,4 -",
            "4,1 -",
            "- -",
            "- -",
            "3,2,0,5,7,4,1,6 -",
            "7,4,1,3,2,0,5,6 -",
            "7,4,1,3,2,0,5,6 4",
            "3,2,0,5,7,4,1,6 4",
        ])

    def test_03_keyboard_controls_and_original_entry_mapping(self):
        src = EXPLORER.read_text(encoding="utf-8")
        controls = section(src, "// BEGIN archive member sort controls",
                           "// END archive member sort controls")
        for expected in (
            '"Archive order"', '"Name"', '"Size"',
            "ArchiveMemberSort::Archive",
            "gtk::ToggleButton::with_label(text)",
            "button.set_focusable(true);",
            "button.set_can_focus(true);",
            "button.set_group(Some(first));",
            "gtk::accessible::Property::Description(description)",
            "if ui.closed.get()",
            "ui.list.invalidate_sort();",
            "list.set_sort_func(",
            "compare_archive_members(a, b, sort_mode.get())",
            'row.set_widget_name(&format!("archive-member-{original}"));',
            "for (row, original) in &ui.member_rows {",
            ".enumerate()",
        ):
            self.assertIn(expected, controls)
        guarded = controls.split("ui.clearing_search_selection.set(true);", 1)[1]
        guarded = guarded.split("ui.clearing_search_selection.set(false);", 1)[0]
        self.assertIn("ui.list.invalidate_sort();", guarded)
        self.assertIn("ui.list.select_row(previous.as_ref());", guarded)

        attach = src.split("fn attach_archive_scan(", 1)[1]
        attach = attach.split("\nimpl Explorer {", 1)[0]
        self.assertIn("member_rows.push((row, original));", attach)
        self.assertLess(attach.index("member_rows.push((row, original));"),
                        attach.index("list.set_sort_func("))
        self.assertIn("ui.filter_members(entry.text().as_str());", attach)
        self.assertIn(".min_by_key(|(row, _)| row.index())", attach)
        selection = section(src, "// BEGIN archive member selection",
                            "// END archive member selection")
        self.assertIn(".find(|(member, _)| *member == row && member.get_visible())", selection)
        self.assertIn(".map(|(_, original)| *original)", selection)
        self.assertNotIn("row.index()", selection)
        start = src.split("    fn start(&self) {", 1)[1]
        start = start.split("    fn close(&self)", 1)[0]
        self.assertIn("let Some(index) = self.selected() else", start)
        self.assertIn("self.preview.start_scan_extract(index)", start)

    def test_04_sorting_only_changes_display_order(self):
        src = EXPLORER.read_text(encoding="utf-8")
        sorting = section(src, "// BEGIN archive member sorting",
                          "// END archive member sorting")
        controls = section(src, "// BEGIN archive member sort controls",
                           "// END archive member sort controls")
        for text in (sorting, controls):
            for pattern in (r"\bfs::", r"\bstd::net\b", r"https?://", r"Command::",
                            r"set_markup", r"\.unwrap\s*\(", r"\.expect\s*\(",
                            r"start_scan_extract", r"\.discard\(", r"\.remove\(",
                            r"\.cancel\(", r"set_visible\(", r"member_search\.set_text",
                            r"\bunsafe\b"):
                self.assertIsNone(re.search(pattern, text), pattern)
        for path in (EXPLORER, Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
