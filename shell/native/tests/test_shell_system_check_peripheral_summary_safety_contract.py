#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the peripheral summary in the main System Check view.

Suggested smoke ID: shell.system-check-peripheral-summary-safety-contract
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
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
fn emit(kind: &str, value: &str) {
    println!("{}\t{}", kind, enc(value));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let current = Path::new(&args[1]);
    let saved = Path::new(&args[2]);
    let invalid = Path::new(&args[3]);
    let mut view = SystemCheckViewModel::default();
    assert!(view.snapshot().peripheral_summary.is_empty());
    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        assert!(view.load_file(consent, current).is_err());
        assert!(view.snapshot().peripheral_summary.is_empty());
    }
    view.load_file(C::Confirmed, current).unwrap();
    let before = view.snapshot();
    assert!(view.comparison().is_none());
    for line in &before.peripheral_summary {
        emit("summary", line);
    }
    emit("overall", &format!("{:?}|{}", before.overall, before.headline));
    emit("subsystems", &format!("{:?}", before.subsystems));
    assert!(!before.export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());

    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    let comparison = view.comparison().cloned().unwrap();
    emit("comparison", &comparison.overall.display_text());
    for row in view.visible_comparison_checks() {
        emit("comparison", &row.display_text());
    }
    for filter in F::ALL {
        view.set_comparison_filter(C::Confirmed, filter).unwrap();
        view.set_comparison_search(C::Confirmed, "Webcams").unwrap();
        assert_eq!(view.snapshot(), before);
        assert_eq!(view.comparison(), Some(&comparison));
    }
    view.hide_comparison();
    assert_eq!(view.snapshot(), before);

    view.dispatch(E::DeclineTrustNotice).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    assert_eq!(view.snapshot().peripheral_summary, before.peripheral_summary);
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    assert!(view.snapshot().export_action.enabled);
    emit("export", &view.dispatch(E::Export).unwrap().unwrap());

    view.load_file(C::Confirmed, saved).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    for line in view.snapshot().peripheral_summary {
        emit("reloaded", &line);
    }
    assert!(view.load_file(C::Confirmed, invalid).is_err());
    assert!(view.snapshot().peripheral_summary.is_empty());
    assert!(!view.snapshot().export_action.enabled);

    view.load_file(C::Confirmed, current).unwrap();
    assert_eq!(view.snapshot().peripheral_summary, before.peripheral_summary);
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().peripheral_summary.is_empty());
}
"""


CATEGORIES = {
    "webcams": "Webcams",
    "input_devices": "Input devices",
    "bluetooth": "Bluetooth adapters",
    "network_interfaces": "Network interfaces",
    "storage_devices": "Storage devices",
    "display_connectors": "Display connectors",
    "hid_devices": "HID devices",
}


class SystemCheckPeripheralSummarySafetyContractTest(unittest.TestCase):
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

    def section(self, devices=None, status=None):
        devices = [] if devices is None else devices
        return {
            "status": status or ("detected" if devices else "none_detected"),
            "informational": True,
            "devices": devices,
        }

    def driver(self, key, name, driver):
        return {
            key: name,
            "driver": driver,
            "bound": driver is not None,
            "serial": "PrivateSerialValue",
            "label": "PrivateLabelValue",
            "address": "02:00:00:00:00:01",
            "uuid": "123e4567-e89b-12d3-a456-426614174000",
        }

    def populated(self):
        return {
            "webcams": self.section([
                self.driver("video", "video0", "private_camera_driver"),
                self.driver("video", "video1", None),
            ]),
            "input_devices": self.section([
                self.driver("input", "input0", "private_input_driver"),
                self.driver("input", "input1", "private_input_driver"),
                self.driver("input", "input2", None),
            ]),
            "bluetooth": self.section([
                self.driver("hci", "hci0", None),
            ]),
            "network_interfaces": self.section([
                self.driver("interface", "private0", "private_network_driver"),
            ]),
            "storage_devices": self.section([
                self.driver("disk", "sda", "private_storage_driver"),
                self.driver("disk", "sdb", None),
            ]),
            "display_connectors": self.section([
                {"connector": "card0-DP-1", "status": "connected", "enabled": True},
                {"connector": "card0-DP-2", "status": "connected", "enabled": True},
                {"connector": "card0-HDMI-A-1", "status": "disconnected", "enabled": False},
                {"connector": "card0-VGA-1", "status": "unknown", "enabled": None},
            ]),
            "hid_devices": self.section([
                self.driver("hidraw", "hidraw0", "private_hid_driver"),
                self.driver("hidraw", "hidraw1", None),
            ]),
        }

    def report(self, peripherals=None):
        details = {} if peripherals is None else {"peripherals": peripherals}
        return self.launcher({"gpu": "pass", "audio": "pass"}, details)

    def assert_report_rejected(self, report):
        current = self.write("current.json", report)
        saved = self.write("saved.json", self.report())
        invalid = self.write("invalid.json", "not json")
        result = subprocess.run(
            [str(self.binary), str(current), str(saved), str(invalid)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The System Check report could not be shown.", result.stderr)
        self.assertEqual(result.stdout, "")

    def run_view(self, current, saved=None):
        if saved is None:
            saved = self.report()
        paths = [
            self.write("current.json", current),
            self.write("saved.json", saved),
            self.write("invalid.json", "not json"),
        ]
        before = {p.name: p.read_bytes() for p in self.dir.iterdir()}
        result = subprocess.run(
            [str(self.binary), *map(str, paths)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.dir.iterdir()})
        out = {}
        for line in result.stdout.splitlines():
            kind, value = line.split("\t")
            out.setdefault(kind, []).append(bytes.fromhex(value).decode("utf-8"))
        return out

    def expected(self, values):
        return [f"{name}: {value}" for name, value in zip(CATEGORIES.values(), values)]

    def test_01_counts_are_shown_without_identifiers(self):
        report = self.report(self.populated())
        expected = [
            "Webcams: 2 detected, 1 without a bound driver",
            "Input devices: 3 detected, 1 without a bound driver",
            "Bluetooth adapters: 1 detected, 1 without a bound driver",
            "Network interfaces: 1 detected, 0 without a bound driver",
            "Storage devices: 2 detected, 1 without a bound driver",
            "Display connectors: 2 connected, 1 disconnected, 1 unknown",
            "HID devices: 2 detected, 1 without a bound driver",
        ]
        out = self.run_view(report)
        self.assertEqual(out["summary"], expected)
        self.assertEqual(out["reloaded"], self.expected(["Missing"] * len(CATEGORIES)))
        text = "\n".join(out["summary"])
        for private in (
            "private", "Private", "video0", "input0", "hci0", "sda", "sdb",
            "card0", "hidraw", "02:00:00:00:00:01", "123e4567",
        ):
            self.assertNotIn(private, text)

        legacy = self.legacy([("gpu", "pass")])
        legacy["details"] = copy.deepcopy(report["details"])
        self.assertEqual(self.run_view(legacy)["summary"], expected)
        self.assertEqual(
            self.run_view(self.report(), report)["reloaded"], expected
        )

    def test_02_no_devices_missing_unavailable_and_unreadable(self):
        self.assertEqual(
            self.run_view(self.report())["summary"], self.expected(["Missing"] * len(CATEGORIES))
        )
        empty = {key: self.section() for key in CATEGORIES}
        self.assertEqual(
            self.run_view(self.report(empty))["summary"],
            self.expected(["None detected"] * len(CATEGORIES)),
        )
        mixed = {
            "webcams": self.section(),
            "bluetooth": self.section(status="unavailable"),
            "network_interfaces": self.section(status="unreadable"),
            "storage_devices": None,
            "display_connectors": self.section(status="unavailable"),
        }
        self.assertEqual(
            self.run_view(self.report(mixed))["summary"],
            self.expected([
                "None detected", "Missing", "Unavailable",
                "Unreadable", "Missing", "Unavailable", "Missing",
            ]),
        )

        for key_index, key in enumerate(CATEGORIES):
            valid = self.populated()[key]["devices"]
            cases = [
                (self.section(valid, "unavailable"), "Unavailable"),
                (self.section(valid, "unreadable"), "Unreadable"),
                (self.section([], "detected"), "Unreadable"),
                (self.section(valid, "none_detected"), "Unreadable"),
                (self.section([None], "detected"), "Unreadable"),
                (self.section(valid + valid), "Unreadable"),
                ("invalid", "Unreadable"),
                ({"status": "detected", "devices": valid}, "Unreadable"),
                (self.section(valid, "unexpected"), "Unreadable"),
            ]
            for data, expected in cases:
                with self.subTest(key=key, data=data):
                    peripherals = self.populated()
                    peripherals[key] = data
                    lines = self.run_view(self.report(peripherals))["summary"]
                    self.assertEqual(
                        lines[key_index], f"{CATEGORIES[key]}: {expected}"
                    )

        for status, expected in (
            ("unavailable", "Unavailable"),
            ("unreadable", "Unreadable"),
            ("skip", "Skipped"),
        ):
            peripherals = self.populated()
            peripherals["status"] = status
            self.assertEqual(
                self.run_view(self.report(peripherals))["summary"],
                self.expected([expected] * len(CATEGORIES)),
            )
            report = self.report(self.populated())
            report["checks"]["peripherals"] = {"status": status, "summary": "Synthetic check."}
            if status == "skip":
                self.assertEqual(
                    self.run_view(report)["summary"], self.expected([expected] * len(CATEGORIES))
                )
            else:
                self.assert_report_rejected(report)

        # The existing report loader rejects a peripherals section that is not an object.
        self.assert_report_rejected(self.report("invalid"))

        peripherals = self.populated()
        peripherals["webcams"]["devices"][0]["bound"] = False
        del peripherals["input_devices"]["devices"][0]["driver"]
        peripherals["display_connectors"]["devices"][0]["status"] = "invalid"
        lines = self.run_view(self.report(peripherals))["summary"]
        self.assertEqual(lines[0], "Webcams: Unreadable")
        self.assertEqual(lines[1], "Input devices: Unreadable")
        self.assertEqual(lines[5], "Display connectors: Unreadable")

    def test_03_status_comparison_and_export_remain_unchanged(self):
        first = self.report(self.populated())
        second = copy.deepcopy(first)
        for key, data in second["details"]["peripherals"].items():
            for device in data["devices"]:
                if key == "display_connectors":
                    device["status"] = "unknown"
                else:
                    device["driver"] = None
                    device["bound"] = False
        a = self.run_view(first, first)
        b = self.run_view(second, second)
        for field in ("overall", "subsystems", "export"):
            self.assertEqual(a[field], b[field])
        for out, source in ((a, first), (b, second)):
            self.assertEqual(
                out["comparison"][0],
                "Overall status: saved Passed, current Passed — Unchanged",
            )
            peripheral_rows = [
                row for row in out["comparison"]
                if row.startswith((
                    "Webcam", "Input device", "Bluetooth",
                    "Network interface", "Storage device", "Display",
                ))
            ]
            self.assertEqual(len(peripheral_rows), 13)
            for row in peripheral_rows:
                unknown_displays = [
                    "Display " + device["connector"] + ":"
                    for device in source["details"]["peripherals"]["display_connectors"]["devices"]
                    if device["status"] == "unknown"
                ]
                expected = (
                    "Unknown"
                    if row.startswith(tuple(unknown_displays))
                    else "Unchanged"
                )
                self.assertTrue(row.endswith(" — " + expected), row)
        self.assertTrue(any(row.endswith("Changed") for row in self.run_view(second, first)["comparison"]))
        self.assertNotIn("Peripherals (informational", a["export"][0])

    def test_04_kernel_collectors_match_summary(self):
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_peripheral_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        sysfs = self.dir / "sysfs"
        sysfs.mkdir()
        for category in ("video4linux", "input", "bluetooth", "drm"):
            (sysfs / "class" / category).mkdir(parents=True)
        (sysfs / "class/net").mkdir()
        (sysfs / "block").mkdir()
        for number in range(2):
            (sysfs / "class/video4linux" / f"video{number}").mkdir()
        for name, status in (
            ("card0-DP-1", "connected"),
            ("card0-HDMI-A-1", "disconnected"),
            ("card0-VGA-1", "unknown"),
        ):
            node = sysfs / "class/drm" / name
            node.mkdir()
            (node / "status").write_text(status + "\n", encoding="utf-8")
            (node / "enabled").write_text("disabled\n", encoding="utf-8")

        peripherals = {
            "webcams": module._inspect_webcams(sysfs),
            "input_devices": module._inspect_class_drivers(sysfs, "input", "input"),
            "bluetooth": module._inspect_class_drivers(sysfs, "bluetooth", "hci", prefer_direct=True),
            "network_interfaces": module._inspect_network_interfaces(sysfs),
            "storage_devices": module._inspect_storage_devices(sysfs),
            "display_connectors": module._inspect_display_connectors(sysfs),
            "hid_devices": module._inspect_class_drivers(sysfs, "hidraw", "hidraw"),
        }
        # Keep the synthetic sysfs outside the report directory checked for changes.
        report_dir = self.dir
        child = report_dir / "reports"
        child.mkdir()
        self.dir = child
        try:
            out = self.run_view(self.report(peripherals))
        finally:
            self.dir = report_dir
        self.assertEqual(
            out["summary"],
            self.expected([
                "2 detected, 2 without a bound driver",
                "None detected", "None detected", "None detected", "None detected",
                "1 connected, 1 disconnected, 1 unknown",
                "Unavailable",
            ]),
        )

    def test_05_window_section_is_keyboard_accessible(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertTrue((REPO / path).is_file())
        start = window.index("let peripheral_lines:")
        end = window.index("clear(&self.hints);", start)
        section = window[start:end]
        for expected in (
            "let peripheral_lines: &[String] = if confirmed",
            'text.set_widget_name("wcos-peripheral-summary-row")',
            "text.set_selectable(true)",
            "text.set_focusable(true)",
            "text.set_can_focus(true)",
            "gtk::accessible::Property::Label(line)",
        ):
            self.assertIn(expected, section)
        self.assertIn("results.append(&peripheral_summary);", window)
        keys = window[window.index("if me.peripheral_summary.is_visible()"):]
        keys = keys[:keys.index("glib::Propagation::Proceed")]
        for key in ("Tab", "ISO_Left_Tab", "Up", "Down", "Home", "End"):
            self.assertIn(f"gtk::gdk::Key::{key}", keys)


if __name__ == "__main__":
    unittest.main()
