#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for temperature and power supplies in System Check.

Suggested smoke ID: shell.system-check-thermal-power-safety-contract
"""
from __future__ import annotations

import copy
import importlib.util
import json
from unittest import mock
import re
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
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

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
    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        assert!(view.load_file(consent, current).is_err());
        assert!(view.snapshot().subsystems.is_empty());
        assert!(view.snapshot().peripheral_summary.is_empty());
        assert!(view.snapshot().thermal_power_inventory.is_empty());
    }
    if args.len() > 4 {
        assert!(view.load_file(C::Confirmed, current).is_err());
        assert!(view.snapshot().thermal_power_inventory.is_empty());
        return;
    }
    view.load_file(C::Confirmed, current).unwrap();
    let before = view.snapshot();
    for row in &before.subsystems {
        emit("subsystem", &format!("{}|{:?}|{}|{}|{}", row.label, row.verdict,
             row.badge, row.detail, row.kernel_log_counts.join(";")));
        emit("accessible", &row.accessible_name);
    }
    for line in &before.peripheral_summary {
        emit("summary", line);
    }
    for line in &before.thermal_power_inventory {
        emit("collection", line);
    }
    emit("overall", &format!("{:?}", before.overall));
    assert!(!before.export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    let comparison = view.comparison().cloned().unwrap();
    emit("comparison", &comparison.overall.display_text());
    for row in view.visible_comparison_checks() {
        emit("comparison", &row.display_text());
    }
    view.hide_comparison();
    assert_eq!(view.snapshot(), before);
    view.dispatch(E::DeclineTrustNotice).unwrap();
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    emit("export", &view.dispatch(E::Export).unwrap().unwrap());

    view.load_file(C::Confirmed, saved).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    for line in view.snapshot().thermal_power_inventory {
        emit("reloaded_collection", &line);
    }
    for row in view.snapshot().subsystems {
        for line in row.kernel_log_counts {
            emit("reloaded", &line);
        }
    }
    view.load_file(C::Confirmed, current).unwrap();
    assert!(view.load_file(C::Confirmed, invalid).is_err());
    assert!(view.snapshot().subsystems.is_empty());
    assert!(view.snapshot().thermal_power_inventory.is_empty());
    view.load_file(C::Confirmed, current).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().subsystems.is_empty());
    assert!(view.snapshot().thermal_power_inventory.is_empty());
}
"""


class SystemCheckThermalPowerSafetyContractTest(unittest.TestCase):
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

    def collect(self, laptop=True):
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_thermal_power_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        self.addCleanup(sys.modules.pop, spec.name, None)
        with mock.patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            root = Path(tmp)
            sysfs, dev = root / "sys", root / "dev"
            sysfs.mkdir()
            dev.mkdir()
            zones = [("45000", "processor"), ("-2500", "external"), ("0", "zero"),
                     (None, "missing"), ("invalid", "invalid")] if laptop else []
            for i, (temp, kind) in enumerate(zones):
                zone = sysfs / "class/thermal" / f"thermal_zone{i}"
                zone.mkdir(parents=True)
                (zone / "type").write_text(kind, encoding="utf-8")
                if temp is not None:
                    (zone / "temp").write_text(temp, encoding="utf-8")
            supplies = {
                "AC": {"type": "Mains", "online": "1"},
                "BAT0-PrivateBatterySerial": {"type": "Battery", "status": "Charging",
                                             "serial_number": "PrivateSerial"},
                "USB": {"type": "USB"},
            } if laptop else {}
            for name, values in supplies.items():
                supply = sysfs / "class/power_supply" / name
                supply.mkdir(parents=True)
                for key, value in values.items():
                    (supply / key).write_text(value, encoding="utf-8")
            return module.inspect_peripherals(sysfs_root=sysfs, dev_root=dev)

    def report(self, peripherals=None):
        details = {} if peripherals is None else {"peripherals": peripherals}
        return self.launcher({"peripherals": "pass"}, details)

    def lines(self, peripherals):
        return self.run_view(self.report(peripherals))["collection"]

    def test_01_collected_laptop_readings_are_informational(self):
        data = self.collect()
        other = copy.deepcopy(data)
        del other["thermal"]
        del other["power_supply"]
        baseline = self.run_view(self.report(other))
        out = self.run_view(self.report(data))
        self.assertEqual(out["collection"], [
            "Temperature, thermal_zone0 (processor): 45 °C",
            "Temperature, thermal_zone1 (external): -2.5 °C",
            "Temperature, thermal_zone2 (zero): 0 °C",
            "Temperature, thermal_zone3 (missing): Unknown",
            "Temperature, thermal_zone4 (invalid): Unknown",
            "Batteries: 1 detected.",
            "External power: Connected",
            "Power supply 1 (AC adapter): Connection: Connected",
            "Power supply 2 (Battery): Status: Charging",
            "Power supply 3 (USB power): Connection: Unknown",
        ])
        for key in ("overall", "subsystem", "comparison"):
            self.assertEqual(out[key], baseline[key])
        self.assertNotIn("Private", "\n".join(out["collection"]))
        self.assertEqual(out["reloaded_collection"], baseline["collection"])

    def test_02_desktop_without_battery_and_older_reports(self):
        empty = self.collect(laptop=False)
        self.assertEqual(self.lines(empty), [
            "Temperatures: Unknown. No temperature sensors were reported.",
            "Batteries: No battery detected.",
            "External power: Unknown",
            "Power supplies: None reported.",
        ])
        data = self.collect()
        ac = data["power_supply"]["supplies"][0]
        ac["online"] = False
        data["power_supply"].update(has_battery=False, battery_count=0,
                                    ac_online=False, supplies=[ac])
        shown = self.lines(data)
        self.assertIn("Batteries: No battery detected.", shown)
        self.assertIn("External power: Not connected", shown)

        missing = [
            "Temperatures: Unknown. Not recorded in this report.",
            "Power supplies: Unknown. Not recorded in this report.",
        ]
        for report in (self.report(), self.report({}),
                       self.legacy([("peripherals", "pass")])):
            with self.subTest(report=report):
                self.assertEqual(self.run_view(report)["collection"], missing)
        partial = self.lines({"thermal": data["thermal"]})
        self.assertEqual(partial[0], "Temperature, thermal_zone0 (processor): 45 °C")
        self.assertEqual(partial[-1], missing[1])

        legacy = self.legacy([("peripherals", "pass")])
        legacy["details"] = {"peripherals": {"thermal": {
            "present": True, "zone_count": 1,
            "zones": [{"zone": "thermal_zone0", "type": "processor", "temp_c": 38}],
        }}}
        self.assertEqual(self.run_view(legacy)["collection"], [
            "Temperature, thermal_zone0 (processor): 38 °C", missing[1]])

    def test_03_preserves_fractional_temperatures_and_unknown_values(self):
        data = self.collect()
        zone = data["thermal"]["zones"][0]
        data["thermal"]["zones"] = [zone]
        data["thermal"]["zone_count"] = 1
        for value, expected in (
            (45.6, "45.6 °C"), (-0.5, "-0.5 °C"), (-273.15, "-273.15 °C"),
            (0, "0 °C"), (0.0, "0 °C"), (-10, "-10 °C"),
            (None, "Unknown"), (True, "Unknown"), ("45.6", "Unknown"),
            ([], "Unknown"), ({}, "Unknown"), (-300, "Unknown"),
            ("#wcos-fractional-measurement:0", "Unknown"),
        ):
            with self.subTest(value=value):
                zone["temp_c"] = value
                report = self.report(data)
                report["details"]["unrelated"] = 1.25
                self.assertEqual(self.run_view(report)["collection"][0],
                                 f"Temperature, thermal_zone0 (processor): {expected}")
        del zone["temp_c"]
        self.assertTrue(self.lines(data)[0].endswith(": Unknown"))
        zone["temp_c"] = 12.3
        raw = json.dumps(self.report(data)).replace('"temp_c": 12.3', '"temp_c": 1.23e1')
        self.assertTrue(self.run_view(raw)["collection"][0].endswith(": 12.3 °C"))

        supply = data["power_supply"]["supplies"][1]
        supply["status"] = None
        data["power_supply"]["ac_online"] = 1.0
        shown = self.lines(data)
        self.assertIn("External power: Unknown", shown)
        self.assertIn("Power supply 2 (Battery): Status: Unknown", shown)

    def test_04_invalid_and_unavailable_sections_are_independent(self):
        data = self.collect()
        for key, field, value in (
            ("thermal", "zone_count", 5.0),
            ("thermal", "zone_count", 99),
            ("thermal", "zones", 1.5),
            ("thermal", "present", False),
            ("power_supply", "battery_count", 1.0),
            ("power_supply", "has_battery", False),
            ("power_supply", "supplies", {}),
        ):
            with self.subTest(key=key, field=field, value=value):
                changed = copy.deepcopy(data)
                changed[key][field] = value
                shown = self.lines(changed)
                title = "Temperatures" if key == "thermal" else "Power supplies"
                self.assertIn(f"{title}: Unknown. The data in this report is unreadable.", shown)
                other = "Batteries:" if key == "thermal" else "Temperature,"
                self.assertTrue(any(line.startswith(other) for line in shown), shown)

        changed = copy.deepcopy(data)
        changed["thermal"]["zones"][0] = None
        self.assertEqual(self.lines(changed)[0], "Temperature sensor 1: Unknown")
        changed = copy.deepcopy(data)
        for supply in changed["power_supply"]["supplies"]:
            if supply["type"] == "battery":
                supply["type"] = "unknown"
        changed["power_supply"].update(has_battery=False, battery_count=0)
        self.assertIn("Batteries: Unknown. Some power supply types could not be read.",
                      self.lines(changed))

        for status in ("skip", "unavailable", "unreadable"):
            changed = copy.deepcopy(data)
            report = self.report(changed)
            if status == "skip":
                report["checks"]["peripherals"]["status"] = status
            else:
                changed["status"] = status
            shown = self.run_view(report)["collection"]
            self.assertEqual(len(shown), 2)
            self.assertTrue(all("Unknown." in line for line in shown), shown)
        changed = copy.deepcopy(data)
        changed["available"] = False
        self.assertTrue(all("Unknown." in line for line in self.lines(changed)))

    def test_05_window_shows_read_only_accessible_readings(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        start = window.index("let thermal_power_lines:")
        section = window[start:window.index("let peripheral_lines:", start)]
        for expected in (
            "let thermal_power_lines: &[String] = if confirmed",
            "Temperature and power supplies (informational, read-only)",
            'text.set_widget_name("wcos-thermal-power-row")',
            "text.set_selectable(true)",
            'text.add_css_class("wcos-firmware-pci-row")',
            "text.set_focusable(true)",
            "gtk::accessible::Property::Label(line)",
        ):
            self.assertIn(expected, section)
        self.assertIn("results.append(&thermal_power_inventory);", window)
        keys = window[window.index("if me.thermal_power_inventory.is_visible()"):]
        keys = keys[:keys.index("glib::Propagation::Proceed")]
        for key in ("Tab", "ISO_Left_Tab", "Up", "Down", "Home", "End"):
            self.assertIn(f"gtk::gdk::Key::{key}", keys)
        for name in ("system_check.rs", "system_check_view.rs", "system_check_window.rs"):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          (SRC / name).read_text(encoding="utf-8").splitlines()[0])


if __name__ == "__main__":
    unittest.main()
