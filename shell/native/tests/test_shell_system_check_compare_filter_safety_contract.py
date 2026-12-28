#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for filtering the System Check report comparison.

Suggested smoke ID: shell.system-check-compare-filter-safety-contract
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

    for filter in F::ALL {
        assert!(view.set_comparison_filter(C::Confirmed, filter).is_err());
    }
    view.load_file(C::Confirmed, current).unwrap();
    match mode {
        "acknowledged" => { view.dispatch(E::AcknowledgeTrustNotice).unwrap(); }
        "declined" => { view.dispatch(E::DeclineTrustNotice).unwrap(); }
        _ => {}
    }
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    assert_eq!(view.comparison_filter(), F::All);
    let before = view.snapshot();
    let comparison = view.comparison().cloned().unwrap();

    for filter in F::ALL {
        for consent in [C::AwaitingConfirmation, C::Cancelled] {
            let unchanged = view.clone();
            assert!(view.set_comparison_filter(consent, filter).is_err());
            assert_eq!(view, unchanged);
        }
        view.set_comparison_filter(C::Confirmed, filter).unwrap();
        assert_eq!(view.comparison_filter(), filter);
        assert_eq!(view.snapshot(), before);
        assert_eq!(view.comparison(), Some(&comparison));
        let rows = view.visible_comparison_checks();
        println!("filter\t{}", enc(filter.label()));
        println!("overall\t{}", enc(&view.comparison().unwrap().overall.display_text()));
        for row in &rows {
            println!("row\t{}", enc(&row.display_text()));
        }
        if rows.is_empty() {
            println!("empty\t{}", enc(filter.empty_message()));
        }
        let filtered = view.clone();
        view.compare_saved(C::Confirmed, None).unwrap();
        assert_eq!(view, filtered);
    }

    if mode == "acknowledged" {
        assert!(view.dispatch(E::Export).unwrap().is_some());
    } else {
        assert!(view.dispatch(E::Export).is_err());
    }

    view.set_comparison_filter(C::Confirmed, F::Changed).unwrap();
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    assert_eq!(view.comparison_filter(), F::All);

    view.set_comparison_filter(C::Confirmed, F::Unknown).unwrap();
    view.hide_comparison();
    assert_eq!(view.comparison_filter(), F::All);
    assert!(view.visible_comparison_checks().is_empty());

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.set_comparison_filter(C::Confirmed, F::Changed).unwrap();
    let current_before = view.snapshot();
    assert!(view.compare_saved(C::Confirmed, Some(invalid)).is_err());
    assert_eq!(view.snapshot(), current_before);
    assert_eq!(view.comparison_filter(), F::All);

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.set_comparison_filter(C::Confirmed, F::Unknown).unwrap();
    view.load_file(C::Confirmed, current).unwrap();
    assert_eq!(view.comparison_filter(), F::All);
    assert!(view.comparison().is_none());

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.set_comparison_filter(C::Confirmed, F::Changed).is_err());
    assert!(view.visible_comparison_checks().is_empty());
}
"""


class SystemCheckCompareFilterSafetyContractTest(unittest.TestCase):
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

    def run_view(self, current, saved, mode="default"):
        current_path = self.write("current.json", current)
        saved_path = self.write("saved.json", saved)
        invalid_path = self.write("invalid.json", "not json")
        before = {p.name: p.read_bytes() for p in self.dir.iterdir()}
        result = subprocess.run(
            [str(self.binary), str(current_path), str(saved_path), str(invalid_path), mode],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.dir.iterdir()})
        out = {}
        for line in result.stdout.splitlines():
            kind, value = line.split("\t")
            value = bytes.fromhex(value).decode("utf-8")
            if kind == "filter":
                out[value] = {"rows": [], "empty": []}
            elif kind == "overall":
                out[list(out)[-1]]["overall"] = value
            elif kind == "row":
                out[list(out)[-1]]["rows"].append(value)
            elif kind == "empty":
                out[list(out)[-1]]["empty"].append(value)
        return out

    def test_01_filters_individual_checks_and_preserves_consent(self):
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
        changed = ["Security (security_check): saved Failed, current Passed — Changed"]
        unknown = [
            "Sleep and power (sleep_check): saved Unknown, current Passed — Unknown",
            "new_check: saved Unknown, current Warning — Unknown",
            "old_check: saved Passed, current Unknown — Unknown",
            "USB interface drivers: saved Unknown, current Unknown — Unknown",
            "PCI device drivers: saved Unknown, current Unknown — Unknown",
            "Audio card drivers: saved Unknown, current Unknown — Unknown",
            "Webcam drivers: saved Unknown, current Unknown — Unknown",
            "Input device drivers: saved Unknown, current Unknown — Unknown",
            "Display connectors: saved Unknown, current Unknown — Unknown",
            "Bluetooth adapter drivers: saved Unknown, current Unknown — Unknown",
            "Network interface drivers: saved Unknown, current Unknown — Unknown",
            "Storage device drivers: saved Unknown, current Unknown — Unknown",
        ]
        for mode in ("default", "acknowledged", "declined"):
            with self.subTest(mode=mode):
                out = self.run_view(current, saved, mode)
                self.assertEqual(list(out), ["All", "Changed", "Unknown"])
                self.assertEqual(out["All"]["rows"], [
                    changed[0],
                    "Hardware report (hw_report): saved Passed, current Passed — Unchanged",
                    *unknown,
                ])
                self.assertEqual(out["Changed"]["rows"], changed)
                self.assertEqual(out["Unknown"]["rows"], unknown)
                for result in out.values():
                    self.assertEqual(result["empty"], [])

    def test_02_empty_filters_keep_overall_status(self):
        report = self.legacy([("gpu", "pass"), ("audio", "pass")])
        out = self.run_view(report, report)
        self.assertEqual(len(out["All"]["rows"]), 11)
        self.assertEqual(out["Changed"]["rows"], [])
        self.assertEqual(out["Changed"]["empty"], ["No changed checks match this filter."])
        self.assertEqual(out["Unknown"]["rows"], ["USB interface drivers: saved Unknown, current Unknown — Unknown", "PCI device drivers: saved Unknown, current Unknown — Unknown", "Audio card drivers: saved Unknown, current Unknown — Unknown", "Webcam drivers: saved Unknown, current Unknown — Unknown", "Input device drivers: saved Unknown, current Unknown — Unknown", "Display connectors: saved Unknown, current Unknown — Unknown", "Bluetooth adapter drivers: saved Unknown, current Unknown — Unknown", "Network interface drivers: saved Unknown, current Unknown — Unknown", "Storage device drivers: saved Unknown, current Unknown — Unknown"])
        self.assertEqual(out["Unknown"]["empty"], [])
        for result in out.values():
            self.assertEqual(
                result["overall"],
                "Overall status: saved Passed, current Passed — Unchanged",
            )
        # With known USB, PCI, audio, webcam, input device, display connector, Bluetooth, network interface, and storage device data and no unknown checks, the Unknown filter is empty.
        complete = self.legacy([("gpu", "pass"), ("modules_and_firmware", "pass")])
        complete["details"] = {"modules_and_firmware": {"usb_interface_drivers": {
            "available": True, "informational": True,
            "interfaces": [], "unbound_interfaces": [],
        }, "pci_devices": []}}
        complete["details"]["peripherals"] = {"audio": {"present": True, "card_count": 0, "cards": []}}
        complete["details"]["peripherals"]["webcams"] = {"status": "none_detected", "informational": True, "devices": []}
        complete["details"]["peripherals"]["input_devices"] = {"status": "none_detected", "informational": True, "devices": []}
        complete["details"]["peripherals"]["display_connectors"] = {"status": "none_detected", "informational": True, "devices": []}
        complete["details"]["peripherals"]["bluetooth"] = {"status": "none_detected", "informational": True, "devices": []}
        complete["details"]["peripherals"]["network_interfaces"] = {"status": "none_detected", "informational": True, "devices": []}
        complete["details"]["peripherals"]["storage_devices"] = {"status": "none_detected", "informational": True, "devices": []}
        out = self.run_view(complete, complete)
        self.assertEqual(out["Unknown"]["rows"], [])
        self.assertEqual(out["Unknown"]["empty"], ["No unknown checks match this filter."])
        self.assertEqual(
            out["Unknown"]["overall"],
            "Overall status: saved Passed, current Passed — Unchanged",
        )

    def test_03_overall_status_does_not_determine_individual_filter(self):
        # A skipped check makes the overall comparison unknown, but the
        # individual changed check is still shown only under Changed.
        saved = self.launcher({"hw_report": "pass", "sleep_check": "skip"})
        current = self.launcher({"hw_report": "fail", "sleep_check": "skip"})
        out = self.run_view(current, saved)
        self.assertEqual(out["Changed"]["rows"], [
            "Hardware report (hw_report): saved Passed, current Failed — Changed",
        ])
        self.assertEqual(out["Unknown"]["rows"], [
            "Sleep and power (sleep_check): saved Unknown, current Unknown — Unknown",
            "USB interface drivers: saved Unknown, current Unknown — Unknown",
            "PCI device drivers: saved Unknown, current Unknown — Unknown",
            "Audio card drivers: saved Unknown, current Unknown — Unknown",
            "Webcam drivers: saved Unknown, current Unknown — Unknown",
            "Input device drivers: saved Unknown, current Unknown — Unknown",
            "Display connectors: saved Unknown, current Unknown — Unknown",
            "Bluetooth adapter drivers: saved Unknown, current Unknown — Unknown",
            "Network interface drivers: saved Unknown, current Unknown — Unknown",
            "Storage device drivers: saved Unknown, current Unknown — Unknown",
        ])
        self.assertEqual(
            out["Unknown"]["overall"],
            "Overall status: saved Unknown, current Failed — Unknown",
        )

    def test_04_window_filters_are_keyboard_accessible_and_read_only(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        view = (SRC / "system_check_view.rs").read_text(encoding="utf-8")
        self.assertIn("for filter in ComparisonFilter::ALL", window)
        self.assertIn("gtk::ToggleButton::with_label(filter.label())", window)
        self.assertIn("control.set_focusable(true)", window)
        self.assertIn("gtk::gdk::Key::Left", window)
        self.assertIn("gtk::gdk::Key::Right", window)
        self.assertIn("std::iter::once(&comparison.overall)", window)
        self.assertIn(".chain(visible_checks.iter().copied())", window)
        self.assertIn("label(state.view.comparison_empty_message())", window)
        self.assertIn("self.comparison_filter.empty_message()", view)
        start = view.index("pub fn set_comparison_filter(")
        end = view.index("#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]\npub enum ComparisonFilter", start)
        section = view[start:end]
        self.assertIn("require_consent(consent)", section)
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview", "self.exported_summary"):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
