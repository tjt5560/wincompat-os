#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for display connectors and Bluetooth adapters in the System Check comparison.

Suggested smoke ID: shell.system-check-compare-display-bluetooth-safety-contract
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


class SystemCheckCompareDisplayBluetoothSafetyContractTest(unittest.TestCase):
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

    def display(self, name, status="connected", enabled=True):
        return {"connector": name, "status": status, "enabled": enabled}

    def adapter(self, number, driver):
        return {"hci": f"hci{number}", "driver": driver, "bound": driver is not None}

    def report(self, displays=None, adapters=None):
        report = self.launcher({"modules_and_firmware": "pass", "hw_report": "pass"})
        empty = lambda: {"status": "none_detected", "informational": True, "devices": []}
        report["details"] = {
            "modules_and_firmware": {
                "usb_interface_drivers": {
                    "available": True, "informational": True,
                    "interfaces": [], "unbound_interfaces": [],
                },
                "pci_devices": [],
            },
            "peripherals": {
                "audio": {"present": True, "card_count": 0, "cards": []},
                "webcams": empty(),
                "input_devices": empty(),
                "network_interfaces": empty(),
                "storage_devices": empty(),
            },
        }
        for section, devices in (("display_connectors", displays), ("bluetooth", adapters)):
            if devices is not None:
                report["details"]["peripherals"][section] = {
                    "status": "detected" if devices else "none_detected",
                    "informational": True,
                    "devices": devices,
                }
        return report

    def test_01_changes_additions_removals_filters_and_search(self):
        saved = self.report(
            [
                self.display("card0-HDMI-A-10"),
                self.display("card0-HDMI-A-2", "disconnected", False),
                self.display("card0-HDMI-A-1"),
                self.display("card0-DP-1"),
                self.display("card0-DP-2"),
            ],
            [self.adapter(10, "btusb"), self.adapter(0, "btusb"), self.adapter(1, None), self.adapter(2, "removed_driver")],
        )
        current = self.report(
            [
                self.display("card0-DP-3"),
                self.display("card0-HDMI-A-1", "connected", False),
                self.display("card0-HDMI-A-2", "connected", False),
                self.display("card0-HDMI-A-10"),
                self.display("card0-DP-2", "unknown", None),
            ],
            [self.adapter(3, "btintel"), self.adapter(1, "btusb"), self.adapter(0, "synthetic_bt"), self.adapter(10, "btusb")],
        )
        display_changed = [
            "Display card0-DP-1: saved Connected, enabled, current Not present — Changed",
            "Display card0-DP-3: saved Not present, current Connected, enabled — Changed",
            "Display card0-HDMI-A-1: saved Connected, enabled, current Connected, disabled — Changed",
            "Display card0-HDMI-A-2: saved Disconnected, disabled, current Connected, disabled — Changed",
        ]
        display_unknown = ["Display card0-DP-2: saved Connected, enabled, current Unknown — Unknown"]
        display_same = ["Display card0-HDMI-A-10: saved Connected, enabled, current Connected, enabled — Unchanged"]
        bt_changed = [
            "Bluetooth hci0: saved btusb, current synthetic_bt — Changed",
            "Bluetooth hci1: saved No driver, current btusb — Changed",
            "Bluetooth hci2: saved removed_driver, current Not present — Changed",
            "Bluetooth hci3: saved Not present, current btintel — Changed",
        ]
        bt_same = ["Bluetooth hci10: saved btusb, current btusb — Unchanged"]
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(
                current, saved,
                ["Display", "Bluetooth", "HDMI-A-2 disconnected", "SYNTHETIC_BT", ".*", ""],
                mode,
            )
            self.assertEqual(
                out[("Display", "All")]["rows"],
                display_changed[:1] + display_unknown + display_changed[1:] + display_same,
            )
            self.assertEqual(out[("Display", "Changed")]["rows"], display_changed)
            self.assertEqual(out[("Display", "Unknown")]["rows"], display_unknown)
            self.assertEqual(out[("Bluetooth", "All")]["rows"], bt_changed + bt_same)
            self.assertEqual(out[("Bluetooth", "Changed")]["rows"], bt_changed)
            self.assertEqual(out[("Bluetooth", "Unknown")]["rows"], [])
            self.assertEqual(out[("HDMI-A-2 disconnected", "Changed")]["rows"], [display_changed[3]])
            self.assertEqual(out[("SYNTHETIC_BT", "Changed")]["rows"], [bt_changed[0]])
            self.assertEqual(out[(".*", "All")]["rows"], [])
            self.assertEqual(out[("", "Unknown")]["rows"], display_unknown)
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

    def test_02_missing_unavailable_and_invalid_sections(self):
        d = self.display("card0-DP-1")
        b = self.adapter(0, "btusb")
        known = self.report([d], [b])
        cases = {
            "display_connectors": (
                "Display", d,
                "Display card0-DP-1", "Connected, enabled",
                [
                    None, {}, "invalid", [None],
                    [self.display("card0")],
                    [self.display("renderD128")],
                    [self.display("card0-DP-1/private")],
                    [self.display("card0--1")],
                    [self.display("card0-DP-1"), self.display("card0-DP-1")],
                    [self.display("card0-DP-1", "invalid")],
                    [self.display("card0-DP-1", "connected", "enabled")],
                    [],
                ],
            ),
            "bluetooth": (
                "Bluetooth", b,
                "Bluetooth hci0", "btusb",
                [
                    None, {}, "invalid", [None],
                    [{"hci": "hci0:1", "driver": "btusb"}],
                    [{"hci": "hci0"}],
                    [self.adapter(0, "btusb"), self.adapter(0, "other")],
                    [dict(b, bound=False)],
                    [self.adapter(0, "/home/example/private")],
                    [],
                ],
            ),
        }
        for section, (query, device, label, value, bad_lists) in cases.items():
            variants = [self.report()]
            for status in ("unavailable", "unreadable", "unknown", "skip", "not_installed", None):
                item = self.report([d], [b])
                item["details"]["peripherals"][section]["status"] = status
                variants.append(item)
            for bad in bad_lists:
                item = self.report([d], [b])
                item["details"]["peripherals"][section]["devices"] = bad
                variants.append(item)
            for bad in (None, [], "invalid", {}):
                item = self.report([d], [b])
                item["details"]["peripherals"][section] = bad
                variants.append(item)
            item = self.report([d], [b])
            item["details"]["peripherals"][section]["informational"] = False
            variants.append(item)
            item = self.report([d], [b])
            item["details"]["peripherals"]["status"] = "skip"
            variants.append(item)

            for variant in variants:
                with self.subTest(section=section, variant=variant):
                    out = self.run_view(known, variant, [query])
                    expected = [f"{label}: saved Unknown, current {value} — Unknown"]
                    self.assertEqual(out[(query, "All")]["rows"], expected)
                    self.assertEqual(out[(query, "Unknown")]["rows"], expected)
                    self.assertEqual(out[(query, "Changed")]["rows"], [])
                    out = self.run_view(variant, known, [query])
                    self.assertEqual(
                        out[(query, "Unknown")]["rows"],
                        [f"{label}: saved {value}, current Unknown — Unknown"],
                    )

        # One unavailable section does not hide the other section.
        independent = self.report([d], [b])
        independent["details"]["peripherals"]["display_connectors"] = {
            "status": "unavailable", "informational": True, "devices": [],
        }
        out = self.run_view(known, independent, ["Bluetooth"])
        self.assertEqual(
            out[("Bluetooth", "All")]["rows"],
            ["Bluetooth hci0: saved btusb, current btusb — Unchanged"],
        )

    def test_03_unknown_connectors_legacy_empty_and_private_fields(self):
        unknown = self.display("card0-DP-1", "unknown", None)
        for other in (unknown, self.display("card0-DP-1")):
            out = self.run_view(self.report([unknown], []), self.report([other], []), ["Display"])
            before = "Unknown" if other is unknown else "Connected, enabled"
            self.assertEqual(
                out[("Display", "Unknown")]["rows"],
                [f"Display card0-DP-1: saved {before}, current Unknown — Unknown"],
            )

        partial = self.display("card0-DP-1", "unknown", True)
        out = self.run_view(
            self.report([partial], []),
            self.report([self.display("card0-DP-1", "connected", True)], []),
            ["Display"],
        )
        self.assertEqual(
            out[("Display", "Unknown")]["rows"],
            ["Display card0-DP-1: saved Connected, enabled, current Unknown, enabled — Unknown"],
        )
        # A definite change in the other field still counts as a change.
        out = self.run_view(
            self.report([self.display("card0-DP-1", "unknown", False)], []),
            self.report([self.display("card0-DP-1", "connected", True)], []),
            ["Display"],
        )
        self.assertEqual(
            out[("Display", "Changed")]["rows"],
            ["Display card0-DP-1: saved Connected, enabled, current Unknown, disabled — Changed"],
        )

        d1 = dict(self.display("card0-DP-1"), edid="private-edid", name="private-monitor", serial="private-serial")
        d2 = self.display("card0-DP-2", "disconnected", False)
        b1 = dict(self.adapter(0, "btusb"), address="private-address", name="private-adapter", paired=["private-paired"])
        b2 = self.adapter(1, None)
        out = self.run_view(self.report([d1, d2], [b1, b2]), self.report([d2, d1], [b2, b1]), [""])
        self.assertEqual(
            [r for r in out[("", "All")]["rows"] if r.startswith(("Display", "Bluetooth"))],
            [
                "Display card0-DP-1: saved Connected, enabled, current Connected, enabled — Unchanged",
                "Display card0-DP-2: saved Disconnected, disabled, current Disconnected, disabled — Unchanged",
                "Bluetooth hci0: saved btusb, current btusb — Unchanged",
                "Bluetooth hci1: saved No driver, current No driver — Unchanged",
            ],
        )
        self.assertNotIn("private-", repr(out))

        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = self.report([self.display("card0-DP-1", "disconnected", False)], [self.adapter(0, "btintel")])["details"]
        out = self.run_view(legacy, self.report([d1], [b1]), [""])
        self.assertEqual(
            out[("", "Changed")]["rows"],
            [
                "Display card0-DP-1: saved Connected, enabled, current Disconnected, disabled — Changed",
                "Bluetooth hci0: saved btusb, current btintel — Changed",
            ],
        )

        out = self.run_view(self.report([], []), self.report([], []), ["Display", "Bluetooth"])
        self.assertEqual(
            out[("Display", "All")]["rows"],
            ["Display connectors: saved No display connectors detected, current No display connectors detected — Unchanged"],
        )
        self.assertEqual(
            out[("Bluetooth", "All")]["rows"],
            ["Bluetooth adapter drivers: saved No Bluetooth adapters detected, current No Bluetooth adapters detected — Unchanged"],
        )
        out = self.run_view(self.report([], []), self.report(), ["Display", "Bluetooth"])
        self.assertEqual(
            out[("Display", "Unknown")]["rows"],
            ["Display connectors: saved Unknown, current No display connectors detected — Unknown"],
        )
        self.assertEqual(
            out[("Bluetooth", "Unknown")]["rows"],
            ["Bluetooth adapter drivers: saved Unknown, current No Bluetooth adapters detected — Unknown"],
        )

    def test_04_window_display_and_bluetooth_rows_are_keyboard_accessible(self):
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
        self.assertIn("checks.extend(display_comparison_rows(saved, current));", view)
        self.assertIn("checks.extend(bluetooth_comparison_rows(saved, current));", view)
        section = view[view.index("fn usb_comparison_rows("):view.index("fn comparison_key(")]
        self.assertIn("fn display_comparison_rows(", section)
        self.assertIn("fn bluetooth_comparison_rows(", section)
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview"):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
