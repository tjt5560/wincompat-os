#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for kernel log error counts and HID device counts.

Suggested smoke ID: shell.system-check-kernel-log-hid-safety-contract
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
    for row in view.snapshot().subsystems {
        for line in row.kernel_log_counts {
            emit("reloaded", &line);
        }
    }
    view.load_file(C::Confirmed, current).unwrap();
    assert!(view.load_file(C::Confirmed, invalid).is_err());
    assert!(view.snapshot().subsystems.is_empty());
    view.load_file(C::Confirmed, current).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().subsystems.is_empty());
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


class SystemCheckKernelLogHidSafetyContractTest(unittest.TestCase):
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

    def logs(self, groups):
        return {"status": "warn", "source": "file", "by_subsystem": groups}

    def cards(self, out):
        result = {}
        for row in out["subsystem"]:
            name, verdict, badge, detail, logs = row.split("|")
            result[name] = {
                "verdict": verdict,
                "badge": badge,
                "detail": detail,
                "logs": logs.split(";") if logs else [],
            }
        return result

    def test_01_categories_appear_in_requested_sections(self):
        groups = {
            "storage": ["PrivateStorageLog"] * 2,
            "bluetooth": ["PrivateBluetoothLog"],
            "usb": ["PrivateUsbLog"] * 3,
            "firmware": ["PrivateFirmwareLog"] * 4,
            "gpu": ["PrivateGpuLog"],
        }
        report = self.launcher(
            {"storage": "pass", "network": "pass", "input": "pass", "acpi": "pass"},
            {"dmesg_errors": self.logs(groups)},
        )
        legacy = self.legacy([
            ("storage", "pass"), ("network", "pass"),
            ("input", "pass"), ("acpi", "pass"),
        ])
        legacy["details"] = copy.deepcopy(report["details"])
        for data in (report, legacy):
            out = self.run_view(data)
            cards = self.cards(out)
            expected = {
                "GPU": [],
                "Wi-Fi/Ethernet": ["Bluetooth kernel log errors: 1"],
                "Audio": [],
                "Storage": ["Storage kernel log errors: 2"],
                "Input": ["USB kernel log errors: 3"],
                "ACPI": ["Firmware kernel log errors: 4"],
            }
            self.assertEqual({k: v["logs"] for k, v in cards.items()}, expected)
            for name in ("Wi-Fi/Ethernet", "Storage", "Input", "ACPI"):
                self.assertEqual(cards[name]["verdict"], "Warn")
                self.assertTrue(any(expected[name][0] in line for line in out["accessible"]))
            self.assertEqual(out["overall"], ["Some(Warn)"])
            self.assertNotIn("reloaded", out)
            displayed = repr(out)
            for private in ("PrivateStorageLog", "PrivateBluetoothLog", "PrivateUsbLog",
                            "PrivateFirmwareLog", "PrivateGpuLog"):
                self.assertNotIn(private, displayed)

    def test_02_existing_details_comparison_and_export_are_preserved(self):
        base = self.launcher({"storage": "fail", "network": "warn", "input": "pass"})
        report = copy.deepcopy(base)
        report["details"]["dmesg_errors"] = self.logs({
            "storage": ["Synthetic storage error"],
            "bluetooth": ["Synthetic Bluetooth error"],
            "usb": ["Synthetic USB error"],
            "firmware": ["Synthetic firmware error"],
        })
        a = self.run_view(base, base)
        b = self.run_view(report, base)
        self.assertEqual(a["comparison"], b["comparison"])
        self.assertEqual(a["export"], b["export"])
        first, second = self.cards(a), self.cards(b)
        for name in ("Storage", "Wi-Fi/Ethernet", "Input"):
            self.assertEqual(first[name]["detail"], second[name]["detail"])
        self.assertEqual(second["Storage"]["verdict"], "Fail")
        self.assertEqual(second["ACPI"]["detail"], "")
        self.assertEqual(second["ACPI"]["logs"], ["Firmware kernel log errors: 1"])

    def test_03_older_empty_and_invalid_log_data(self):
        older = self.run_view(self.report())
        empty = self.run_view(self.launcher(
            {"gpu": "pass", "audio": "pass"},
            {"dmesg_errors": self.logs({
                "storage": [], "bluetooth": [], "usb": [], "firmware": [],
            })},
        ))
        self.assertEqual(older["subsystem"], empty["subsystem"])
        self.assertTrue(all(not card["logs"] for card in self.cards(older).values()))
        self.assertIn("HID devices: Missing", older["summary"])

        report = self.launcher({"gpu": "pass"}, {
            "dmesg_errors": self.logs({"storage": [{"raw": "PrivateLog"}]}),
        })
        out = self.run_view(report)
        self.assertEqual(self.cards(out)["Storage"]["logs"],
                         ["Storage kernel log errors: Unreadable"])
        self.assertNotIn("PrivateLog", repr(out))
        report["details"]["dmesg_errors"]["by_subsystem"]["storage"] = "PrivateLog"
        self.assert_report_rejected(report)

    def test_04_kernel_collectors(self):
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_kernel_log_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        root = self.dir
        log = root / "kernel.log"
        log.write_text(
            "blk_update_request: I/O error, dev sda, sector 123\n"
            "Bluetooth: hci0: command 0x0c03 tx timeout\n"
            "usb 1-2: device descriptor read/64, error -71\n"
            "Direct firmware load for private-fw.bin failed with error -2\n",
            encoding="utf-8",
        )
        dmesg = module.inspect_dmesg_errors(dmesg_file=log, allow_live_dmesg=False)
        sysfs = root / "sysfs"
        hid = sysfs / "class/hidraw"
        hid.mkdir(parents=True)
        empty = module._inspect_class_drivers(sysfs, "hidraw", "hidraw")
        driver = root / "private_hid_driver"
        driver.mkdir()
        (hid / "hidraw0").mkdir()
        (hid / "hidraw0/driver").symlink_to(driver)
        (hid / "hidraw1").mkdir()
        detected = module._inspect_class_drivers(sysfs, "hidraw", "hidraw")

        reports = root / "reports"
        reports.mkdir()
        self.dir = reports
        try:
            out = self.run_view(self.launcher({"dmesg_errors": "warn"}, {
                "dmesg_errors": dmesg,
                "peripherals": {"hid_devices": detected},
            }))
            cards = self.cards(out)
            self.assertEqual(cards["Storage"]["logs"], ["Storage kernel log errors: 1"])
            self.assertEqual(cards["Wi-Fi/Ethernet"]["logs"], ["Bluetooth kernel log errors: 1"])
            self.assertEqual(cards["Input"]["logs"], ["USB kernel log errors: 1"])
            self.assertEqual(cards["ACPI"]["logs"], ["Firmware kernel log errors: 1"])
            self.assertIn("HID devices: 2 detected, 1 without a bound driver", out["summary"])
            for private in ("private", "hidraw", "sector 123", "hci0"):
                self.assertNotIn(private, repr(out))
            for data, expected in (
                (empty, "None detected"),
                (self.section(status="unavailable"), "Unavailable"),
                (self.section(status="unreadable"), "Unreadable"),
                (self.section([self.driver("hidraw", "invalid", None)]), "Unreadable"),
            ):
                out = self.run_view(self.report({"hid_devices": data}))
                self.assertIn(f"HID devices: {expected}", out["summary"])
        finally:
            self.dir = root

    def test_05_window_renders_counts_in_subsystem_cards(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertTrue((REPO / path).is_file())
        start = window.index("for (index, row) in snap.subsystems.iter().enumerate()")
        end = window.index("self.badges.attach(&card", start)
        card = window[start:end]
        self.assertIn("for line in &row.kernel_log_counts", card)
        self.assertIn("card.append(&label(line));", card)


if __name__ == "__main__":
    unittest.main()
