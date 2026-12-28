#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for searching the System Check report comparison.

Suggested smoke ID: shell.system-check-compare-search-safety-contract
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"

HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage as C;
use system_check_view::{ComparisonFilter as F, SystemCheckViewEvent as E, SystemCheckViewModel};

fn enc(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let current = Path::new(&args[1]);
    let saved = Path::new(&args[2]);
    let invalid = Path::new(&args[3]);
    let mode = args[4].as_str();
    let mut view = SystemCheckViewModel::default();
    assert!(view.set_comparison_search(C::Confirmed, "gpu").is_err());
    view.load_file(C::Confirmed, current).unwrap();
    match mode {
        "acknowledged" => { view.dispatch(E::AcknowledgeTrustNotice).unwrap(); }
        "declined" => { view.dispatch(E::DeclineTrustNotice).unwrap(); }
        _ => {}
    }
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    assert_eq!(view.comparison_search(), "");
    let before = view.snapshot();
    let comparison = view.comparison().cloned().unwrap();

    for query in &args[5..] {
        for filter in F::ALL {
            view.set_comparison_filter(C::Confirmed, filter).unwrap();
            for consent in [C::AwaitingConfirmation, C::Cancelled] {
                let unchanged = view.clone();
                assert!(view.set_comparison_search(consent, query).is_err());
                assert_eq!(view, unchanged);
            }
            view.set_comparison_search(C::Confirmed, query).unwrap();
            assert_eq!(view.comparison_filter(), filter);
            assert_eq!(view.comparison_search(), query.chars().take(256).collect::<String>());
            assert_eq!(view.snapshot(), before);
            assert_eq!(view.comparison(), Some(&comparison));
            println!("case\t{}", enc(&format!("{}\n{}", query, filter.label())));
            println!("overall\t{}", enc(&view.comparison().unwrap().overall.display_text()));
            let rows = view.visible_comparison_checks();
            for row in &rows {
                println!("row\t{}", enc(&row.display_text()));
            }
            if rows.is_empty() {
                println!("empty\t{}", enc(view.comparison_empty_message()));
            }
            let searched = view.clone();
            view.compare_saved(C::Confirmed, None).unwrap();
            assert_eq!(view, searched);
        }
    }

    if mode == "acknowledged" {
        assert!(view.dispatch(E::Export).unwrap().is_some());
    } else {
        assert!(view.dispatch(E::Export).is_err());
    }

    view.set_comparison_search(C::Confirmed, "gpu").unwrap();
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    assert_eq!(view.comparison_search(), "");

    view.set_comparison_search(C::Confirmed, "gpu").unwrap();
    view.hide_comparison();
    assert_eq!(view.comparison_search(), "");
    assert!(view.visible_comparison_checks().is_empty());

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.set_comparison_search(C::Confirmed, "gpu").unwrap();
    let current_before = view.snapshot();
    assert!(view.compare_saved(C::Confirmed, Some(invalid)).is_err());
    assert_eq!(view.snapshot(), current_before);
    assert_eq!(view.comparison_search(), "");

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.set_comparison_search(C::Confirmed, "gpu").unwrap();
    view.load_file(C::Confirmed, current).unwrap();
    assert_eq!(view.comparison_search(), "");
    assert!(view.comparison().is_none());

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.set_comparison_search(C::Confirmed, "gpu").unwrap();
    view.dispatch(E::Close).unwrap();
    assert_eq!(view.comparison_search(), "");
    assert!(view.set_comparison_search(C::Confirmed, "gpu").is_err());
    assert!(view.visible_comparison_checks().is_empty());
}
"""


class SystemCheckCompareSearchSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-system-check-compare-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in (
                "geometry", "json", "system_check", "system_check_view",
                "text", "theme", "wallpaper",
            )
        ]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def launcher(self, checks, details=None):
        return {
            "schema": "wcos-system-check-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "pii_scrubbed": True,
            "report_path": str(self.dir / "report.json"),
            "checks": {
                key: {"status": status, "summary": "Synthetic check."}
                for key, status in checks.items()
            },
            "details": details or {},
        }

    def legacy(self, checks):
        return {
            "pii_scrubbed": True,
            "report_path": str(self.dir / "report.json"),
            "checks": [
                {"id": key, "title": key, "status": status, "detail": "Synthetic check."}
                for key, status in checks
            ],
        }

    def write(self, name, report):
        path = self.dir / name
        path.write_text(
            report if isinstance(report, str) else json.dumps(report),
            encoding="utf-8",
        )
        path.chmod(0o600)
        return path

    def run_view(self, current, saved, queries, mode="default"):
        current_path = self.write("current.json", current)
        saved_path = self.write("saved.json", saved)
        invalid_path = self.write("invalid.json", "not json")
        before = {p.name: p.read_bytes() for p in self.dir.iterdir()}
        result = subprocess.run(
            [str(self.binary), str(current_path), str(saved_path),
             str(invalid_path), mode, *queries],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.dir.iterdir()})
        out = {}
        for line in result.stdout.splitlines():
            kind, value = line.split("\t")
            value = bytes.fromhex(value).decode("utf-8")
            if kind == "case":
                key = tuple(value.split("\n", 1))
                out[key] = {"rows": [], "empty": []}
            elif kind == "overall":
                out[key]["overall"] = value
            elif kind == "row":
                out[key]["rows"].append(value)
            elif kind == "empty":
                out[key]["empty"].append(value)
        return out

    def reports(self):
        saved = self.launcher({
            "security_check": "fail",
            "hw_report": "pass",
            "sleep_check": "skip",
            "old_check": "pass",
        })
        current = self.launcher({
            "security_check": "pass",
            "hw_report": "pass",
            "sleep_check": "pass",
            "new_check": "warn",
        })
        return current, saved

    def test_01_search_combines_with_filters_and_preserves_consent(self):
        current, saved = self.reports()
        security = "Security (security_check): saved Failed, current Passed — Changed"
        hardware = "Hardware report (hw_report): saved Passed, current Passed — Unchanged"
        sleep = "Sleep and power (sleep_check): saved Unknown, current Passed — Unknown"
        new = "new_check: saved Unknown, current Warning — Unknown"
        old = "old_check: saved Passed, current Unknown — Unknown"
        everything = {
            "All": [security, hardware, sleep, new, old, "USB interface drivers: saved Unknown, current Unknown — Unknown", "PCI device drivers: saved Unknown, current Unknown — Unknown", "Audio card drivers: saved Unknown, current Unknown — Unknown", "Webcam drivers: saved Unknown, current Unknown — Unknown", "Input device drivers: saved Unknown, current Unknown — Unknown", "Display connectors: saved Unknown, current Unknown — Unknown", "Bluetooth adapter drivers: saved Unknown, current Unknown — Unknown", "Network interface drivers: saved Unknown, current Unknown — Unknown", "Storage device drivers: saved Unknown, current Unknown — Unknown"],
            "Changed": [security],
            "Unknown": [sleep, new, old, "USB interface drivers: saved Unknown, current Unknown — Unknown", "PCI device drivers: saved Unknown, current Unknown — Unknown", "Audio card drivers: saved Unknown, current Unknown — Unknown", "Webcam drivers: saved Unknown, current Unknown — Unknown", "Input device drivers: saved Unknown, current Unknown — Unknown", "Display connectors: saved Unknown, current Unknown — Unknown", "Bluetooth adapter drivers: saved Unknown, current Unknown — Unknown", "Network interface drivers: saved Unknown, current Unknown — Unknown", "Storage device drivers: saved Unknown, current Unknown — Unknown"],
        }
        cases = {
            "": everything,
            "   ": everything,
            "SECURITY": {"All": [security], "Changed": [security], "Unknown": []},
            "security_check": {"All": [security], "Changed": [security], "Unknown": []},
            "  CHECK  ": {
                "All": [security, sleep, new, old],
                "Changed": [security],
                "Unknown": [sleep, new, old],
            },
            "power SLEEP": {"All": [sleep], "Changed": [], "Unknown": [sleep]},
            "hw_report": {"All": [hardware], "Changed": [], "Unknown": []},
        }
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(current, saved, list(cases), mode)
            for query, expected in cases.items():
                for name in ("All", "Changed", "Unknown"):
                    with self.subTest(mode=mode, query=query, filter=name):
                        self.assertEqual(out[(query, name)]["rows"], expected[name])

    def test_02_empty_search_keeps_overall_status(self):
        report = self.legacy([("gpu", "pass"), ("audio", "pass")])
        queries = ["missing", ".*", "[gpu]", "Overall status", "Passed"]
        out = self.run_view(report, report, queries)
        messages = {
            "All": "No checks match this search.",
            "Changed": "No changed checks match this search.",
            "Unknown": "No unknown checks match this search.",
        }
        for query in queries:
            for name, message in messages.items():
                with self.subTest(query=query, filter=name):
                    result = out[(query, name)]
                    self.assertEqual(result["rows"], [])
                    self.assertEqual(result["empty"], [message])
                    self.assertEqual(
                        result["overall"],
                        "Overall status: saved Passed, current Passed — Unchanged",
                    )
        out = self.run_view(report, report, [""])
        self.assertEqual(out[("", "Changed")]["empty"], ["No changed checks match this filter."])

    def test_03_unicode_search_and_bounded_query(self):
        report = self.legacy([("écran", "pass"), ("audio", "pass")])
        long_query = "é" * 300
        out = self.run_view(report, report, ["ÉCRAN", long_query])
        self.assertEqual(
            out[("ÉCRAN", "All")]["rows"],
            ["écran: saved Passed, current Passed — Unchanged"],
        )
        self.assertEqual(out[(long_query, "All")]["rows"], [])

    def test_04_window_search_is_keyboard_accessible_and_read_only(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        view = (SRC / "system_check_view.rs").read_text(encoding="utf-8")
        for expected in (
            'gtk::accessible::Property::Label("Search comparison checks")',
            "comparison_search.set_focusable(true)",
            "comparison_search_label.set_mnemonic_widget(Some(&comparison_search))",
            "gtk::gdk::Key::f",
            "gtk::gdk::Key::Escape",
            "comparison_search.connect_changed",
            "self.comparison_search.grab_focus_without_selecting()",
            "std::iter::once(&comparison.overall)",
            ".chain(visible_checks.iter().copied())",
            "label(state.view.comparison_empty_message())",
        ):
            self.assertIn(expected, window)
        start = view.index("pub fn set_comparison_search(")
        end = view.index("pub fn comparison_empty_message(", start)
        section = view[start:end]
        self.assertIn("require_consent(consent)", section)
        for forbidden in (
            "std::fs", "std::net", "load_report", "dispatch(",
            "self.preview", "self.exported_summary",
        ):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
