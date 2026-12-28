#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for input device drivers in the System Check comparison.

Suggested smoke ID: shell.system-check-compare-input-safety-contract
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
    if mode == "rejected" {
        view.compare_saved(C::Confirmed, Some(current)).unwrap();
        let before = view.snapshot();
        assert!(view.compare_saved(C::Confirmed, Some(saved)).is_err());
        assert_eq!(view.snapshot(), before);
        assert!(view.load_file(C::Confirmed, saved).is_err());
        assert!(view.snapshot().overall.is_none());
        assert!(view.comparison().is_none());
        assert!(view.dispatch(E::Export).is_err());
        return;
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


class SystemCheckCompareInputSafetyContractTest(unittest.TestCase):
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

    def device(self, number, driver):
        return {"input": f"input{number}", "driver": driver, "bound": driver is not None}

    def report(self, devices=None):
        report = self.launcher({"modules_and_firmware": "pass", "hw_report": "pass"})
        report["details"] = {
            "modules_and_firmware": {
                "usb_interface_drivers": {
                    "available": True, "informational": True,
                    "interfaces": [], "unbound_interfaces": [],
                },
                "pci_devices": [],
            },
            "peripherals": {"audio": {"present": True, "card_count": 0, "cards": []}},
        }
        report["details"]["peripherals"]["webcams"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        report["details"]["peripherals"]["display_connectors"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        report["details"]["peripherals"]["bluetooth"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        report["details"]["peripherals"]["network_interfaces"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        report["details"]["peripherals"]["storage_devices"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        if devices is not None:
            report["details"]["peripherals"]["input_devices"] = {
                "status": "detected" if devices else "none_detected",
                "informational": True,
                "devices": devices,
            }
        return report

    def test_01_driver_changes_additions_removals_and_filters(self):
        saved = self.report([
            self.device(10, "same_driver"),
            self.device(0, "usbhid"),
            self.device(1, None),
            self.device(2, "removed_driver"),
            self.device(4, "bound_driver"),
        ])
        current = self.report([
            self.device(3, "added_driver"),
            self.device(4, None),
            self.device(1, "i8042"),
            self.device(0, "synthetic_input"),
            self.device(10, "same_driver"),
        ])
        changed = [
            "Input device input0: saved usbhid, current synthetic_input — Changed",
            "Input device input1: saved No driver, current i8042 — Changed",
            "Input device input2: saved removed_driver, current Not present — Changed",
            "Input device input3: saved Not present, current added_driver — Changed",
            "Input device input4: saved bound_driver, current No driver — Changed",
        ]
        same = "Input device input10: saved same_driver, current same_driver — Unchanged"
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(
                current, saved,
                ["Input device", "USBHID", "input0 synthetic", "input10", ".*", ""],
                mode,
            )
            self.assertEqual(out[("Input device", "All")]["rows"], changed + [same])
            self.assertEqual(out[("Input device", "Changed")]["rows"], changed)
            self.assertEqual(out[("Input device", "Unknown")]["rows"], [])
            self.assertEqual(out[("USBHID", "Changed")]["rows"], [changed[0]])
            self.assertEqual(out[("input0 synthetic", "All")]["rows"], [changed[0]])
            self.assertEqual(out[("input10", "All")]["rows"], [same])
            self.assertEqual(out[("input10", "Changed")]["rows"], [])
            self.assertEqual(out[(".*", "All")]["rows"], [])
            self.assertEqual(out[("", "Unknown")]["rows"], [])
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

    def test_02_missing_unavailable_unreadable_and_invalid_data(self):
        known = self.report([self.device(0, "usbhid")])
        missing = self.report()
        variants = [missing]
        for status in ("unavailable", "unreadable", "unknown", "skip", "not_installed", "invalid", None):
            for devices in ([], [self.device(0, "usbhid")]):
                item = self.report([])
                item["details"]["peripherals"]["input_devices"] = {
                    "status": status, "informational": True, "devices": devices,
                }
                variants.append(item)
        for bad in (
            None, {}, "invalid", [None],
            [{"input": "input0"}],
            [self.device(0, 7)],
            [self.device(0, "")],
            [self.device(0, "/home/example/private")],
            [self.device(0, "bad\nname")],
            [{"input": "invalid", "driver": "usbhid"}],
            [{"input": 0, "driver": "usbhid"}],
            [dict(self.device(0, "usbhid"), bound=False)],
            [self.device(0, "a"), self.device(0, "b")],
            [],
        ):
            item = self.report([self.device(0, "usbhid")])
            item["details"]["peripherals"]["input_devices"]["devices"] = bad
            variants.append(item)
        for bad in (None, [], "invalid", {}):
            item = self.report()
            item["details"]["peripherals"]["input_devices"] = bad
            variants.append(item)
        for field, value in (("informational", False), ("status", "none_detected")):
            item = self.report([self.device(0, "usbhid")])
            item["details"]["peripherals"]["input_devices"][field] = value
            variants.append(item)
        for status in ("skip", "skipped", "not_installed", "unknown", "unavailable", "unreadable"):
            item = self.report([self.device(0, "usbhid")])
            item["details"]["peripherals"]["status"] = status
            variants.append(item)
        item = self.report([self.device(0, "usbhid")])
        item["checks"]["peripherals"] = {"status": "skip", "summary": "Synthetic check."}
        variants.append(item)

        for variant in variants:
            with self.subTest(variant=variant):
                out = self.run_view(known, variant, ["Input device"])
                expected = ["Input device input0: saved Unknown, current usbhid — Unknown"]
                self.assertEqual(out[("Input device", "All")]["rows"], expected)
                self.assertEqual(out[("Input device", "Unknown")]["rows"], expected)
                self.assertEqual(out[("Input device", "Changed")]["rows"], [])
                out = self.run_view(variant, known, ["Input device"])
                self.assertEqual(
                    out[("Input device", "Unknown")]["rows"],
                    ["Input device input0: saved usbhid, current Unknown — Unknown"],
                )
        out = self.run_view(missing, missing, ["Input device"])
        self.assertEqual(
            out[("Input device", "Unknown")]["rows"],
            ["Input device drivers: saved Unknown, current Unknown — Unknown"],
        )
        for status in ("unavailable", "unreadable"):
            item = self.report()
            item["details"]["peripherals"]["input_devices"] = {
                "status": status, "informational": True, "devices": [],
            }
            out = self.run_view(self.report([]), item, ["Input device"])
            self.assertEqual(
                out[("Input device", "Unknown")]["rows"],
                ["Input device drivers: saved Unknown, current No input devices detected — Unknown"],
            )

    def test_03_legacy_reordering_empty_and_private_fields(self):
        a = self.device(0, "usbhid")
        b = self.device(1, None)
        a["serial"] = "private-serial-value"
        a["name"] = "private-device-name"
        out = self.run_view(self.report([a, b]), self.report([b, a]), [""])
        self.assertEqual(
            [r for r in out[("", "All")]["rows"] if r.startswith("Input device")],
            [
                "Input device input0: saved usbhid, current usbhid — Unchanged",
                "Input device input1: saved No driver, current No driver — Unchanged",
            ],
        )
        self.assertNotIn("private-", repr(out))
        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = self.report([self.device(0, "i8042")])["details"]
        out = self.run_view(legacy, self.report([a]), ["Input device"])
        self.assertEqual(
            out[("Input device", "Changed")]["rows"],
            ["Input device input0: saved usbhid, current i8042 — Changed"],
        )
        out = self.run_view(self.report([]), self.report([]), ["Input device"])
        self.assertEqual(
            out[("Input device", "All")]["rows"],
            ["Input device drivers: saved No input devices detected, current No input devices detected — Unchanged"],
        )

    def test_04_window_input_device_rows_are_keyboard_accessible(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertTrue((REPO / path).is_file())
        for expected in (
            "if row.usb_interface && column == 0",
            'cell.set_widget_name("wcos-usb-comparison-row")',
            "gtk::accessible::Property::Label(&row.display_text())",
            "cell.set_focusable(true)",
            "usb_comparison_widgets(&me.comparison)",
            "std::iter::once(&comparison.overall)",
            ".chain(visible_checks.iter().copied())",
            "gtk::gdk::Key::Up",
            "gtk::gdk::Key::Down",
        ):
            self.assertIn(expected, window)
        view = (SRC / "system_check_view.rs").read_text(encoding="utf-8")
        self.assertIn("checks.extend(input_device_comparison_rows(saved, current));", view)
        section = view[view.index("fn usb_comparison_rows("):view.index("fn comparison_key(")]
        self.assertIn("fn input_device_comparison_rows(", section)
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview"):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
