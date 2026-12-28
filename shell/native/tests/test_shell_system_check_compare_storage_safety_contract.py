#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for storage device drivers in the System Check comparison.

Suggested smoke ID: shell.system-check-compare-storage-safety-contract
"""
from __future__ import annotations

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


class SystemCheckCompareStorageSafetyContractTest(unittest.TestCase):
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
        return {"disk": f"nvme{number}n1", "driver": driver, "bound": driver is not None}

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
        report["details"]["peripherals"]["input_devices"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        report["details"]["peripherals"]["network_interfaces"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        if devices is not None:
            report["details"]["peripherals"]["storage_devices"] = {
                "status": "detected" if devices else "none_detected",
                "informational": True,
                "devices": devices,
            }
        return report

    def test_01_driver_changes_additions_removals_and_filters(self):
        saved = self.report([
            self.device(10, "same_driver"),
            self.device(0, "ahci"),
            self.device(1, None),
            self.device(2, "removed_driver"),
            self.device(4, "bound_driver"),
        ])
        current = self.report([
            self.device(3, "added_driver"),
            self.device(4, None),
            self.device(1, "nvme"),
            self.device(0, "synthetic_storage"),
            self.device(10, "same_driver"),
        ])
        changed = [
            "Storage device nvme0n1: saved ahci, current synthetic_storage — Changed",
            "Storage device nvme1n1: saved No driver, current nvme — Changed",
            "Storage device nvme2n1: saved removed_driver, current Not present — Changed",
            "Storage device nvme3n1: saved Not present, current added_driver — Changed",
            "Storage device nvme4n1: saved bound_driver, current No driver — Changed",
        ]
        same = "Storage device nvme10n1: saved same_driver, current same_driver — Unchanged"
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(
                current, saved,
                ["Storage device", "AHCI", "nvme0n1 synthetic", "nvme10n1", ".*", ""],
                mode,
            )
            self.assertEqual(out[("Storage device", "All")]["rows"], changed + [same])
            self.assertEqual(out[("Storage device", "Changed")]["rows"], changed)
            self.assertEqual(out[("Storage device", "Unknown")]["rows"], [])
            self.assertEqual(out[("AHCI", "Changed")]["rows"], [changed[0]])
            self.assertEqual(out[("nvme0n1 synthetic", "All")]["rows"], [changed[0]])
            self.assertEqual(out[("nvme10n1", "All")]["rows"], [same])
            self.assertEqual(out[("nvme10n1", "Changed")]["rows"], [])
            self.assertEqual(out[(".*", "All")]["rows"], [])
            self.assertEqual(out[("", "Unknown")]["rows"], [])
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

    def test_02_missing_unavailable_unreadable_and_invalid_data(self):
        known = self.report([self.device(0, "ahci")])
        missing = self.report()
        variants = [missing]
        for status in ("unavailable", "unreadable", "unknown", "skip", "not_installed", "invalid", None):
            for devices in ([], [self.device(0, "ahci")]):
                item = self.report([])
                item["details"]["peripherals"]["storage_devices"] = {
                    "status": status, "informational": True, "devices": devices,
                }
                variants.append(item)
        for bad in (
            None, {}, "invalid", [None],
            [{"disk": "nvme0n1"}],
            [self.device(0, 7)],
            [self.device(0, "")],
            [self.device(0, "/home/example/private")],
            [self.device(0, "bad\nname")],
            [{"disk": "", "driver": "ahci"}],
            [{"disk": "..", "driver": "ahci"}],
            [{"disk": "sda 0", "driver": "ahci"}],
            [{"disk": "sda/0", "driver": "ahci"}],
            [{"disk": "a" * 65, "driver": "ahci"}],
            [{"disk": "\u00e9" * 8, "driver": "ahci"}],
            [{"disk": "sda\u202e0", "driver": "ahci"}],
            [{"disk": 0, "driver": "ahci"}],
            [dict(self.device(0, "ahci"), bound=False)],
            [self.device(0, "a"), self.device(0, "b")],
            [],
        ):
            item = self.report([self.device(0, "ahci")])
            item["details"]["peripherals"]["storage_devices"]["devices"] = bad
            variants.append(item)
        for bad in (None, [], "invalid", {}):
            item = self.report()
            item["details"]["peripherals"]["storage_devices"] = bad
            variants.append(item)
        for field, value in (("informational", False), ("status", "none_detected")):
            item = self.report([self.device(0, "ahci")])
            item["details"]["peripherals"]["storage_devices"][field] = value
            variants.append(item)
        for status in ("skip", "skipped", "not_installed", "unknown", "unavailable", "unreadable"):
            item = self.report([self.device(0, "ahci")])
            item["details"]["peripherals"]["status"] = status
            variants.append(item)
        item = self.report([self.device(0, "ahci")])
        item["checks"]["peripherals"] = {"status": "skip", "summary": "Synthetic check."}
        variants.append(item)

        for variant in variants:
            with self.subTest(variant=variant):
                out = self.run_view(known, variant, ["Storage device"])
                expected = ["Storage device nvme0n1: saved Unknown, current ahci — Unknown"]
                self.assertEqual(out[("Storage device", "All")]["rows"], expected)
                self.assertEqual(out[("Storage device", "Unknown")]["rows"], expected)
                self.assertEqual(out[("Storage device", "Changed")]["rows"], [])
                out = self.run_view(variant, known, ["Storage device"])
                self.assertEqual(
                    out[("Storage device", "Unknown")]["rows"],
                    ["Storage device nvme0n1: saved ahci, current Unknown — Unknown"],
                )
        out = self.run_view(missing, missing, ["Storage device"])
        self.assertEqual(
            out[("Storage device", "Unknown")]["rows"],
            ["Storage device drivers: saved Unknown, current Unknown — Unknown"],
        )
        for status in ("unavailable", "unreadable"):
            item = self.report()
            item["details"]["peripherals"]["storage_devices"] = {
                "status": status, "informational": True, "devices": [],
            }
            out = self.run_view(self.report([]), item, ["Storage device"])
            self.assertEqual(
                out[("Storage device", "Unknown")]["rows"],
                ["Storage device drivers: saved Unknown, current No storage devices detected — Unknown"],
            )

    def test_03_legacy_reordering_empty_and_private_fields(self):
        a = self.device(0, "ahci")
        b = self.device(1, None)
        a["serial"] = "private-serial-value"
        a["name"] = "private-device-name"
        out = self.run_view(self.report([a, b]), self.report([b, a]), [""])
        self.assertEqual(
            [r for r in out[("", "All")]["rows"] if r.startswith("Storage device")],
            [
                "Storage device nvme0n1: saved ahci, current ahci — Unchanged",
                "Storage device nvme1n1: saved No driver, current No driver — Unchanged",
            ],
        )
        self.assertNotIn("private-", repr(out))
        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = self.report([self.device(0, "nvme")])["details"]
        out = self.run_view(legacy, self.report([a]), ["Storage device"])
        self.assertEqual(
            out[("Storage device", "Changed")]["rows"],
            ["Storage device nvme0n1: saved ahci, current nvme — Changed"],
        )
        out = self.run_view(self.report([]), self.report([]), ["Storage device"])
        self.assertEqual(
            out[("Storage device", "All")]["rows"],
            ["Storage device drivers: saved No storage devices detected, current No storage devices detected — Unchanged"],
        )

    def test_04_private_storage_details_are_not_displayed(self):
        private = {
            "serial": "PrivateDiskSerial",
            "label": "PrivateDiskLabel",
            "uuid": "123e4567-e89b-12d3-a456-426614174000",
        }
        a = dict(self.device(0, "ahci"), **private)
        b = dict(self.device(0, "nvme"), **private)
        saved = self.report([a])
        current = self.report([b])
        current["details"]["peripherals"]["storage_devices"]["partuuid"] = "AnotherPrivateId"
        queries = [*private.values(), "AnotherPrivateId"]
        out = self.run_view(current, saved, ["", "Storage device", *queries])
        self.assertEqual(
            out[("Storage device", "Changed")]["rows"],
            ["Storage device nvme0n1: saved ahci, current nvme — Changed"],
        )
        for value in queries:
            self.assertNotIn(value, repr(list(out.values())))
            self.assertEqual(out[(value, "All")]["rows"], [])

        names = [*private.values(), "1234-ABCD"]
        saved = self.report([
            {"disk": name, "driver": name, "bound": True} for name in names
        ])
        saved["details"]["peripherals"]["storage_devices"].update(private)
        current = self.report([
            {"disk": name, "driver": "AnotherPrivateId", "bound": True} for name in names
        ])
        current["details"]["peripherals"]["storage_devices"]["partuuid"] = "AnotherPrivateId"
        out = self.run_view(current, saved, ["Storage device", *names, "AnotherPrivateId"])
        self.assertEqual(
            out[("Storage device", "Changed")]["rows"],
            [
                f"Storage device (redacted {i}): saved Redacted, current Redacted — Changed"
                for i in range(1, 5)
            ],
        )
        for value in [*names, "AnotherPrivateId"]:
            self.assertNotIn(value, repr(list(out.values())))

        common = ["sda", "nvme0n1", "mmcblk0", "vda", "cciss!c0d0"]
        report = self.report([
            {"disk": name, "driver": "virtio_blk", "bound": True} for name in common
        ])
        out = self.run_view(report, report, ["Storage device"])
        self.assertEqual(
            sorted(out[("Storage device", "All")]["rows"]),
            sorted(
                f"Storage device {name}: saved virtio_blk, current virtio_blk — Unchanged"
                for name in common
            ),
        )

        # Use the kernel's collector to verify the actual report format.
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_storage_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        sys_tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(sys_tmp.cleanup)
        sysfs = Path(sys_tmp.name) / "sysfs"
        block = sysfs / "block"
        block.mkdir(parents=True)
        bus = sysfs / "bus/pci"
        bus.mkdir(parents=True)
        for name, driver in (("sda", "ahci"), ("nvme0n1", "nvme")):
            controller = sysfs / "devices/pci0000" / ("controller-" + name)
            node = controller / "block" / name
            node.mkdir(parents=True)
            (controller / "subsystem").symlink_to(bus, target_is_directory=True)
            target = bus / "drivers" / driver
            target.mkdir(parents=True)
            (controller / "driver").symlink_to(target, target_is_directory=True)
            (node / "device").symlink_to(controller, target_is_directory=True)
            for key, value in private.items():
                (node / key).write_text(value, encoding="utf-8")
            (block / name).symlink_to(node, target_is_directory=True)
        saved = self.report([])
        saved["details"]["peripherals"]["storage_devices"] = module._inspect_storage_devices(sysfs)
        (sysfs / "devices/pci0000/controller-sda/driver").unlink()
        current = self.report([])
        current["details"]["peripherals"]["storage_devices"] = module._inspect_storage_devices(sysfs)
        out = self.run_view(current, saved, ["Storage device"])
        self.assertEqual(
            out[("Storage device", "All")]["rows"],
            [
                "Storage device nvme0n1: saved nvme, current nvme — Unchanged",
                "Storage device sda: saved ahci, current No driver — Changed",
            ],
        )

    def test_05_window_storage_device_rows_are_keyboard_accessible(self):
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
        self.assertIn("checks.extend(storage_comparison_rows(saved, current));", view)
        section = view[view.index("fn usb_comparison_rows("):view.index("fn comparison_key(")]
        self.assertIn("fn storage_comparison_rows(", section)
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview"):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
