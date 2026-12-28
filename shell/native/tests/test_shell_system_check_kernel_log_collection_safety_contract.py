#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for kernel log collection state in System Check.

Suggested smoke ID: shell.system-check-kernel-log-collection-safety-contract
"""
from __future__ import annotations

import copy
import importlib.util
import json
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
    for line in &before.kernel_log_collection {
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
    for line in view.snapshot().kernel_log_collection {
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
    assert!(view.snapshot().kernel_log_collection.is_empty());
    view.load_file(C::Confirmed, current).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().subsystems.is_empty());
    assert!(view.snapshot().kernel_log_collection.is_empty());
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


class SystemCheckKernelLogCollectionSafetyContractTest(unittest.TestCase):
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

    def collect(self, lines=None):
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_collection_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        if lines is None:
            return module.inspect_dmesg_errors(allow_live_dmesg=False)
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp).resolve() / "kernel.log"
            log.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
            return module.inspect_dmesg_errors(dmesg_file=log, allow_live_dmesg=False)

    def with_log(self, data):
        status = data.get("status", "pass")
        return self.launcher({"dmesg_errors": status}, {"dmesg_errors": data})

    def display(self, out):
        return "\n".join(
            line
            for kind in ("collection", "subsystem", "accessible")
            for line in out.get(kind, [])
        )

    def assert_private(self, out):
        self.assertIsNone(re.search(r"Private[A-Z]\w*", repr(out)))

    def test_01_collected_unavailable_and_disabled(self):
        clean = self.collect([])
        out = self.run_view(self.with_log(clean))
        self.assertEqual(out["collection"], ["Kernel log: Collected. No entries were omitted."])

        errors = self.collect([
            "amdgpu PrivateGpuLog",
            "blk_update_request: I/O error, dev sda, sector 123 PrivateStorageLog",
        ])
        out = self.run_view(self.with_log(errors))
        self.assertEqual(self.cards(out)["GPU"]["detail"], "Kernel log errors reported: 1")
        self.assertEqual(self.cards(out)["Storage"]["logs"], ["Storage kernel log errors: 1"])
        self.assertNotIn("(partial)", self.display(out))
        self.assert_private(out)

        disabled = self.collect()
        self.assertEqual(disabled["collection"], "disabled")
        unavailable = copy.deepcopy(disabled)
        unavailable["source"] = "unavailable"
        unavailable["collection"] = "unavailable"
        a = self.run_view(self.with_log(unavailable))
        b = self.run_view(self.with_log(disabled))
        self.assertEqual(a["collection"], [
            "Kernel log: Unavailable or unreadable. Kernel log errors could not be checked."
        ])
        self.assertEqual(b["collection"], [
            "Kernel log: Disabled. Live kernel log collection was turned off, so kernel log errors were not checked."
        ])
        for data, expected in ((unavailable, a), (disabled, b)):
            legacy = self.legacy([("gpu", "pass")])
            legacy["details"] = {"dmesg_errors": data}
            self.assertEqual(self.run_view(legacy)["collection"], expected["collection"])

    def test_02_category_and_line_limits_mark_counts_partial(self):
        category = self.collect([f"amdgpu PrivateGpuLog {i}" for i in range(23)])
        out = self.run_view(self.with_log(category))
        self.assertEqual(out["collection"], [
            "Kernel log: Collected. Some kernel log entries were omitted. Displayed kernel log counts are partial.",
            "Entries omitted by category limits: GPU 3",
        ])
        self.assertEqual(self.cards(out)["GPU"]["detail"],
                         "Kernel log errors reported: 20 (partial)")
        self.assertIn("Kernel log errors reported: 20 (partial)", out["export"][0])
        self.assert_private(out)

        lines = (
            ["blk_update_request: I/O error, dev sda, sector 123 PrivateStorageLog"]
            + ["Bluetooth: hci0 PrivateBluetoothLog"]
            + ["usb 1-2: PrivateUsbLog"]
            + ["Direct firmware load for private-fw.bin failed with error -2"]
            + ["amdgpu PrivateGpuLog"]
            + ["alsa PrivateAudioLog"]
            + ["iwlwifi PrivateNetworkLog"]
            + ["thermal_zone0 PrivateThermalLog"]
        )
        lines += ["PrivateOtherLog"] * (85 - len(lines))
        data = self.collect(lines)
        out = self.run_view(self.with_log(data))
        self.assertIn("Lines omitted beyond the kernel log limit: 5", out["collection"])
        self.assertIn(
            "Entries omitted by category limits: Other 52", out["collection"]
        )
        cards = self.cards(out)
        for name in ("GPU", "Wi-Fi/Ethernet", "Audio", "ACPI"):
            self.assertEqual(cards[name]["detail"], "Kernel log errors reported: 1 (partial)")
        self.assertEqual(cards["Storage"]["logs"], ["Storage kernel log errors: 1 (partial)"])
        self.assertEqual(cards["Input"]["logs"], ["USB kernel log errors: 1 (partial)"])
        self.assertIn("Bluetooth kernel log errors: 1 (partial)", cards["Wi-Fi/Ethernet"]["logs"])
        self.assertIn("Firmware kernel log errors: 1 (partial)", cards["ACPI"]["logs"])
        self.assert_private(out)
        self.assertNotIn("private-fw", repr(out))

        reloaded = self.run_view(self.with_log(data), self.with_log(self.collect([])))
        self.assertEqual(reloaded["reloaded_collection"],
                         ["Kernel log: Collected. No entries were omitted."])
        self.assertNotIn("reloaded", reloaded)

    def test_03_older_reports_remain_readable(self):
        self.assertEqual(self.run_view(self.report())["collection"], [
            "Kernel log: Collection state was not recorded in this report."
        ])
        old = self.collect(["amdgpu PrivateGpuLog"])
        del old["collection"]
        del old["truncation"]
        out = self.run_view(self.with_log(old))
        self.assertEqual(out["collection"], [
            "Kernel log: Collected. This report does not record whether any entries were omitted."
        ])
        self.assertEqual(self.cards(out)["GPU"]["detail"], "Kernel log errors reported: 1")

        for source, phrase in (("unavailable", "Unavailable or unreadable"), ("none", "Disabled")):
            old["source"] = source
            old["status"] = "pass"
            old["by_subsystem"] = {}
            out = self.run_view(self.with_log(old))
            self.assertIn(phrase, out["collection"][0])
            self.assert_private(out)

    def test_04_invalid_metadata_does_not_expose_text(self):
        base = self.collect(["amdgpu PrivateGpuLog"])
        cases = []
        for key, value in (
            ("collection", "PrivateInvalidCollection"),
            ("collection", None),
            ("truncation", "PrivateInvalidTruncation"),
            ("truncation", None),
        ):
            data = copy.deepcopy(base)
            data[key] = value
            cases.append(data)
        for key, value in (
            ("truncated", "PrivateInvalidFlag"),
            ("omitted_line_count", -1),
            ("omitted_line_count", True),
            ("omitted_by_category", {"gpu": "PrivateInvalidCount"}),
        ):
            data = copy.deepcopy(base)
            data["truncation"][key] = value
            cases.append(data)
        for data in cases:
            with self.subTest(data=data):
                out = self.run_view(self.with_log(data))
                self.assertEqual(out["collection"], [
                    "Kernel log: Collection information is unreadable. Displayed kernel log counts are partial."
                ])
                self.assertEqual(self.cards(out)["GPU"]["detail"],
                                 "Kernel log errors reported: 1 (partial)")
                self.assert_private(out)

        data = copy.deepcopy(base)
        data["truncation"]["omitted_by_category"] = {"PrivateCategory": 2}
        out = self.run_view(self.with_log(data))
        self.assertIn("Entries omitted by category limits: Other 2", out["collection"])
        self.assert_private(out)

    def test_05_window_shows_collection_state_after_consent(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertTrue((REPO / path).is_file())
        start = window.index("clear(&self.kernel_log_collection);")
        end = window.index("while let Some(child) = self.badges.first_child()", start)
        section = window[start:end]
        self.assertIn("if confirmed {", section)
        self.assertIn("for line in &snap.kernel_log_collection", section)
        self.assertIn(
            "self.kernel_log_collection\n            .set_visible(confirmed && !snap.kernel_log_collection.is_empty())",
            section,
        )
        self.assertLess(
            window.index("results.append(&kernel_log_collection);"),
            window.index("results.append(&badges);"),
        )


if __name__ == "__main__":
    unittest.main()
