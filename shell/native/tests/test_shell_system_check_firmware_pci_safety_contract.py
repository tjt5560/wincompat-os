#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for firmware and additional PCI devices in System Check.

Suggested smoke ID: shell.system-check-firmware-pci-safety-contract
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
        assert!(view.snapshot().firmware_pci_inventory.is_empty());
    }
    if args.len() > 4 {
        assert!(view.load_file(C::Confirmed, current).is_err());
        assert!(view.snapshot().firmware_pci_inventory.is_empty());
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
    for line in &before.firmware_pci_inventory {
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
    for line in view.snapshot().firmware_pci_inventory {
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
    assert!(view.snapshot().firmware_pci_inventory.is_empty());
    view.load_file(C::Confirmed, current).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().subsystems.is_empty());
    assert!(view.snapshot().firmware_pci_inventory.is_empty());
}
"""


class SystemCheckFirmwarePciSafetyContractTest(unittest.TestCase):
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


    def report(self, modules=None):
        details = {} if modules is None else {"modules_and_firmware": modules}
        return self.launcher({"modules_and_firmware": "pass"}, details)

    def inventory(self, status="complete", count=2, errors=0, capped=False, pci=None):
        if pci is None:
            pci = self.pci([
                self.device(),
                self.device(),
                self.device(cls="0x060400", vendor="0x8086", device="0x1234", driver=None),
            ])
        return {
            "status": "pass",
            "firmware_root": None if status in ("missing", "skipped") else "/usr/lib/firmware",
            "firmware_file_count": count,
            "firmware_inventory": {
                "status": status, "informational": True,
                "unreadable_directory_count": errors, "capped": capped,
            },
            "other_pci_devices": pci,
        }

    def device(self, cls="0x080501", vendor="0x10ec", device="0x5227", driver="rtsx_pci"):
        return {
            "class": cls, "vendor": vendor, "device": device,
            "driver": driver, "bound": driver is not None,
            "serial": "PrivatePCISerial", "address": "0000:7a:01.0",
        }

    def pci(self, devices=None, status=None):
        devices = [] if devices is None else devices
        return {
            "status": status or ("detected" if devices else "none_detected"),
            "informational": True,
            "devices": devices,
        }

    def lines(self, modules):
        return self.run_view(self.report(modules))["collection"]

    def test_01_distinguishes_firmware_inventory_states(self):
        cases = [
            (self.inventory("complete", 2), ["Firmware inventory: Complete. 2 files counted."]),
            (self.inventory("complete", 0), ["Firmware inventory: Complete. 0 files counted."]),
            (self.inventory("complete", 1), ["Firmware inventory: Complete. 1 file counted."]),
            (self.inventory("missing", 0), ["Firmware inventory: Missing. No firmware directory was found."]),
            (self.inventory("unreadable", 3, errors=2),
             ["Firmware inventory: Unreadable.", "could not be read: 2", "Partial count: 3 files."]),
            (self.inventory("unreadable", 50000, errors=1, capped=True),
             ["Firmware inventory: Unreadable.", "Partial count: 50000 files.", "also capped"]),
            (self.inventory("capped", 50000, capped=True),
             ["Firmware inventory: Capped.", "50000-file limit", "The count is partial."]),
            (self.inventory("skipped", 0),
             ["Firmware inventory: Skipped.", "symbolic link or not a directory"]),
        ]
        baseline = self.run_view(self.report({}))
        for modules, expected in cases:
            with self.subTest(status=modules["firmware_inventory"]["status"]):
                out = self.run_view(self.report(modules))
                shown = "\n".join(out["collection"])
                for text in expected:
                    self.assertIn(text, shown)
                self.assertNotIn("/usr/lib/firmware", shown)
                self.assertEqual(out["overall"], baseline["overall"])
                self.assertEqual(out["subsystem"], baseline["subsystem"])
                self.assertEqual(out["comparison"], baseline["comparison"])
        root_unreadable = self.inventory("unreadable", 0, errors=1)
        root_unreadable["firmware_root"] = None
        self.assertIn("number of firmware files is unknown", "\n".join(self.lines(root_unreadable)))

    def test_02_shows_and_groups_additional_pci_devices(self):
        out = self.run_view(self.report(self.inventory()))
        self.assertEqual(out["collection"][1:], [
            "Additional PCI devices: 3 detected.",
            "PCI class 0x080501, vendor 0x10ec, device 0x5227: 2 devices. Driver rtsx_pci.",
            "PCI class 0x060400, vendor 0x8086, device 0x1234: 1 device. No bound driver.",
        ])
        for private in ("PrivatePCISerial", "0000:7a:01.0"):
            self.assertNotIn(private, repr(out))

        different = self.pci([self.device(), self.device(driver=None)])
        self.assertEqual(len(self.lines(self.inventory(pci=different))), 4)
        for status, expected in (
            ("none_detected", "None detected."),
            ("unavailable", "Unavailable."),
            ("unreadable", "Unreadable."),
            ("skip", "Skipped."),
        ):
            with self.subTest(status=status):
                shown = self.lines(self.inventory(pci=self.pci([], status)))[1:]
                self.assertEqual(len(shown), 1)
                self.assertTrue(shown[0].startswith("Additional PCI devices: " + expected), shown)

        unknown = self.device(cls="unknown", vendor="unknown", device="unknown", driver=None)
        unknown["bound"] = None
        shown = self.lines(self.inventory(pci=self.pci([self.device(), unknown], "unreadable")))
        self.assertIn("This list is partial.", shown[1])
        self.assertIn("PCI class unknown, vendor unknown, device unknown: 1 device. Driver unknown.", shown)

        many = [self.device(device=f"0x{i:04x}") for i in range(70)]
        shown = self.lines(self.inventory(pci=self.pci(many)))
        self.assertEqual(shown[1], "Additional PCI devices: 70 detected.")
        self.assertEqual(sum(line.startswith("PCI class ") for line in shown), 64)
        self.assertIn("Additional PCI devices not displayed: 6.", shown[-1])

    def test_03_older_reports_remain_readable(self):
        missing = [
            "Firmware inventory: Not recorded in this report.",
            "Additional PCI devices: Not recorded in this report.",
        ]
        old = self.inventory()
        del old["firmware_inventory"]
        del old["other_pci_devices"]
        reports = [
            self.report(),
            self.report(old),
            self.legacy([("modules_and_firmware", "pass")]),
        ]
        for report in reports:
            with self.subTest(report=report):
                out = self.run_view(report)
                self.assertEqual(out["collection"], missing)
                self.assertEqual(out["reloaded_collection"], missing)

        partial = self.inventory()
        del partial["other_pci_devices"]
        shown = self.lines(partial)
        self.assertEqual(shown, ["Firmware inventory: Complete. 2 files counted.", missing[1]])

        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = {"modules_and_firmware": self.inventory()}
        self.assertEqual(self.run_view(legacy)["collection"][0],
                         "Firmware inventory: Complete. 2 files counted.")

        out = self.run_view(self.report(self.inventory()), saved=self.report(old))
        self.assertEqual(out["reloaded_collection"], missing)

    def test_04_malformed_private_and_skipped_data(self):
        bad_firmware = [
            "/home/privateperson/firmware",
            [],
            {"status": ["unexpected"]},
            {"status": "complete", "unreadable_directory_count": 1, "capped": False},
            {"status": "complete", "unreadable_directory_count": 0, "capped": True},
            {"status": "complete", "unreadable_directory_count": False, "capped": False},
            {"status": "capped", "unreadable_directory_count": 0, "capped": False},
            {"status": "complete", "unreadable_directory_count": -1, "capped": False},
        ]
        for value in bad_firmware:
            with self.subTest(firmware=value):
                modules = self.inventory()
                modules["firmware_inventory"] = value
                shown = self.lines(modules)
                self.assertTrue(shown[0].startswith("Firmware inventory: Unreadable."), shown)
                self.assertIn("Additional PCI devices: 3 detected.", shown)
                self.assertNotIn("privateperson", repr(shown))
        for count in (-1, True, "3", 1.5):
            with self.subTest(count=count):
                self.assertTrue(self.lines(self.inventory(count=count))[0].startswith(
                    "Firmware inventory: Unreadable."))

        modules = self.inventory()
        modules["firmware_inventory"]["unreadable_directory_count"] = 1.5
        self.assertTrue(self.lines(modules)[0].startswith("Firmware inventory: Unreadable."))
        for field in ("firmware_inventory", "other_pci_devices"):
            with self.subTest(fractional_field=field):
                modules = self.inventory()
                modules[field] = 1.5
                shown = self.lines(modules)
                index = 0 if field == "firmware_inventory" else 1
                self.assertIn(": Unreadable.", shown[index])
        for field in ("details", "modules_and_firmware"):
            with self.subTest(fractional_parent=field):
                report = self.report(self.inventory())
                if field == "details":
                    report["details"] = 1.5
                else:
                    report["details"]["modules_and_firmware"] = 1.5
                path = self.write("rejected.json", report)
                result = subprocess.run(
                    [str(self.binary), str(path), str(path), str(path), "reject"],
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

        report = self.report(self.inventory())
        report["unrelated_measurement"] = 1.5
        self.assertEqual(
            self.run_view(report)["collection"][0],
            "Firmware inventory: Complete. 2 files counted.",
        )

        for driver in ("/home/privateperson/driver", "bad\ndriver"):
            with self.subTest(driver=driver):
                shown = self.lines(self.inventory(pci=self.pci([self.device(), self.device(driver=driver)])))
                self.assertTrue(shown[1].startswith("Additional PCI devices: Unreadable."), shown)
                self.assertIn("entries that could not be read: 1", shown[-1])
                self.assertNotIn("privateperson", repr(shown))

        private = self.device(driver="02:00:00:00:00:01")
        shown = self.lines(self.inventory(pci=self.pci([private])))
        self.assertIn("Driver name hidden for privacy", "\n".join(shown))
        self.assertNotIn("02:00:00:00:00:01", repr(shown))

        inconsistent = self.device()
        inconsistent["bound"] = False
        for pci in (
            "invalid",
            self.pci([], "detected"),
            self.pci([self.device()], "none_detected"),
            self.pci([inconsistent]),
            self.pci(["invalid"]),
        ):
            with self.subTest(pci=pci):
                shown = self.lines(self.inventory(pci=pci))
                self.assertTrue(shown[1].startswith("Additional PCI devices: Unreadable."), shown)

        for status in ("skip", "not_installed"):
            report = self.report(self.inventory())
            report["checks"]["modules_and_firmware"]["status"] = status
            shown = self.run_view(report)["collection"]
            self.assertEqual(len(shown), 2)
            self.assertTrue(all("Skipped." in line for line in shown), shown)

    def test_05_displays_data_from_synthetic_system_fixtures(self):
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_firmware_pci_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            root = Path(tmp).resolve()
            sysfs, proc, firmware = root / "sys", root / "proc", root / "firmware"
            pci = sysfs / "bus/pci/devices"
            for path in (pci, proc, firmware):
                path.mkdir(parents=True)
            (proc / "modules").write_text("", encoding="utf-8")
            (firmware / "private-firmware.bin").write_bytes(b"")
            node = pci / "0000:7a:01.0"
            node.mkdir()
            for key, value in (("class", "0x080501"), ("vendor", "0x10ec"), ("device", "0x5227")):
                (node / key).write_text(value, encoding="utf-8")

            def inspect(fw=firmware):
                return module.inspect_modules_and_firmware(
                    sysfs_root=sysfs, proc_root=proc, firmware_root=fw)

            shown = self.lines(inspect())
            self.assertEqual(shown, [
                "Firmware inventory: Complete. 1 file counted.",
                "Additional PCI devices: 1 detected.",
                "PCI class 0x080501, vendor 0x10ec, device 0x5227: 1 device. No bound driver.",
            ])
            link = root / "link"
            link.symlink_to(firmware, target_is_directory=True)
            self.assertTrue(self.lines(inspect(link))[0].startswith("Firmware inventory: Skipped."))
            self.assertTrue(self.lines(inspect(root / "absent"))[0].startswith("Firmware inventory: Missing."))

            def denied(*args, **kwargs):
                kwargs["onerror"](PermissionError("synthetic denial"))
                yield str(firmware), [], []

            with mock.patch.object(module.os, "walk", side_effect=denied):
                data = inspect()
            self.assertTrue(self.lines(data)[0].startswith("Firmware inventory: Unreadable."))

            with mock.patch.object(module.os, "walk", return_value=iter([
                (str(firmware), [], ["synthetic"] * 50000)
            ])):
                data = inspect()
            self.assertTrue(self.lines(data)[0].startswith("Firmware inventory: Capped."))

            original = module.os.listdir

            def listdir(path="."):
                if not isinstance(path, int) and os.fsdecode(path) == str(pci):
                    raise PermissionError("synthetic denial")
                return original(path)

            with mock.patch.object(module.os, "listdir", side_effect=listdir):
                data = inspect()
            self.assertTrue(self.lines(data)[1].startswith("Additional PCI devices: Unreadable."))

    def test_06_window_shows_read_only_accessible_inventory(self):
        theme = (SRC / "theme.rs").read_text(encoding="utf-8")
        self.assertIn("label.wcos-firmware-pci-row { padding: 4px 6px; }", theme)
        self.assertIn("label.wcos-firmware-pci-row:focus", theme)
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          (REPO / path).read_text(encoding="utf-8").splitlines()[0])
        start = window.index("let firmware_pci_lines:")
        section = window[start:window.index("let peripheral_lines:", start)]
        for expected in (
            "let firmware_pci_lines: &[String] = if confirmed",
            'text.set_widget_name("wcos-firmware-pci-row")',
            "text.set_selectable(true)",
            'text.add_css_class("wcos-firmware-pci-row")',
            "text.set_focusable(true)",
            "gtk::accessible::Property::Label(line)",
        ):
            self.assertIn(expected, section)
        self.assertIn("results.append(&firmware_pci_inventory);", window)
        keys = window[window.index("if me.firmware_pci_inventory.is_visible()"):]
        keys = keys[:keys.index("glib::Propagation::Proceed")]
        for key in ("Tab", "ISO_Left_Tab", "Up", "Down", "Home", "End"):
            self.assertIn(f"gtk::gdk::Key::{key}", keys)


if __name__ == "__main__":
    unittest.main()
