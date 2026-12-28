#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for network interface drivers in the System Check comparison.

Suggested smoke ID: shell.system-check-compare-network-safety-contract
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


class SystemCheckCompareNetworkSafetyContractTest(unittest.TestCase):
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
        return {"interface": f"eth{number}", "driver": driver, "bound": driver is not None}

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
        report["details"]["peripherals"]["storage_devices"] = {
            "status": "none_detected", "informational": True, "devices": [],
        }
        if devices is not None:
            report["details"]["peripherals"]["network_interfaces"] = {
                "status": "detected" if devices else "none_detected",
                "informational": True,
                "devices": devices,
            }
        return report

    def test_01_driver_changes_additions_removals_and_filters(self):
        saved = self.report([
            self.device(10, "same_driver"),
            self.device(0, "virtio_net"),
            self.device(1, None),
            self.device(2, "removed_driver"),
            self.device(4, "bound_driver"),
        ])
        current = self.report([
            self.device(3, "added_driver"),
            self.device(4, None),
            self.device(1, "e1000e"),
            self.device(0, "synthetic_net"),
            self.device(10, "same_driver"),
        ])
        changed = [
            "Network interface eth0: saved virtio_net, current synthetic_net — Changed",
            "Network interface eth1: saved No driver, current e1000e — Changed",
            "Network interface eth2: saved removed_driver, current Not present — Changed",
            "Network interface eth3: saved Not present, current added_driver — Changed",
            "Network interface eth4: saved bound_driver, current No driver — Changed",
        ]
        same = "Network interface eth10: saved same_driver, current same_driver — Unchanged"
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(
                current, saved,
                ["Network interface", "VIRTIO_NET", "eth0 synthetic", "eth10", ".*", ""],
                mode,
            )
            self.assertEqual(out[("Network interface", "All")]["rows"], changed + [same])
            self.assertEqual(out[("Network interface", "Changed")]["rows"], changed)
            self.assertEqual(out[("Network interface", "Unknown")]["rows"], [])
            self.assertEqual(out[("VIRTIO_NET", "Changed")]["rows"], [changed[0]])
            self.assertEqual(out[("eth0 synthetic", "All")]["rows"], [changed[0]])
            self.assertEqual(out[("eth10", "All")]["rows"], [same])
            self.assertEqual(out[("eth10", "Changed")]["rows"], [])
            self.assertEqual(out[(".*", "All")]["rows"], [])
            self.assertEqual(out[("", "Unknown")]["rows"], [])
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

    def test_02_missing_unavailable_unreadable_and_invalid_data(self):
        known = self.report([self.device(0, "virtio_net")])
        missing = self.report()
        variants = [missing]
        for status in ("unavailable", "unreadable", "unknown", "skip", "not_installed", "invalid", None):
            for devices in ([], [self.device(0, "virtio_net")]):
                item = self.report([])
                item["details"]["peripherals"]["network_interfaces"] = {
                    "status": status, "informational": True, "devices": devices,
                }
                variants.append(item)
        for bad in (
            None, {}, "invalid", [None],
            [{"interface": "eth0"}],
            [self.device(0, 7)],
            [self.device(0, "")],
            [self.device(0, "/home/example/private")],
            [self.device(0, "bad\nname")],
            [{"interface": "", "driver": "virtio_net"}],
            [{"interface": "..", "driver": "virtio_net"}],
            [{"interface": "eth 0", "driver": "virtio_net"}],
            [{"interface": "eth:0", "driver": "virtio_net"}],
            [{"interface": "a" * 16, "driver": "virtio_net"}],
            [{"interface": "\u00e9" * 8, "driver": "virtio_net"}],
            [{"interface": "eth\u202e0", "driver": "virtio_net"}],
            [{"interface": 0, "driver": "virtio_net"}],
            [dict(self.device(0, "virtio_net"), bound=False)],
            [self.device(0, "a"), self.device(0, "b")],
            [],
        ):
            item = self.report([self.device(0, "virtio_net")])
            item["details"]["peripherals"]["network_interfaces"]["devices"] = bad
            variants.append(item)
        for bad in (None, [], "invalid", {}):
            item = self.report()
            item["details"]["peripherals"]["network_interfaces"] = bad
            variants.append(item)
        for field, value in (("informational", False), ("status", "none_detected")):
            item = self.report([self.device(0, "virtio_net")])
            item["details"]["peripherals"]["network_interfaces"][field] = value
            variants.append(item)
        for status in ("skip", "skipped", "not_installed", "unknown", "unavailable", "unreadable"):
            item = self.report([self.device(0, "virtio_net")])
            item["details"]["peripherals"]["status"] = status
            variants.append(item)
        item = self.report([self.device(0, "virtio_net")])
        item["checks"]["peripherals"] = {"status": "skip", "summary": "Synthetic check."}
        variants.append(item)

        for variant in variants:
            with self.subTest(variant=variant):
                out = self.run_view(known, variant, ["Network interface"])
                expected = ["Network interface eth0: saved Unknown, current virtio_net — Unknown"]
                self.assertEqual(out[("Network interface", "All")]["rows"], expected)
                self.assertEqual(out[("Network interface", "Unknown")]["rows"], expected)
                self.assertEqual(out[("Network interface", "Changed")]["rows"], [])
                out = self.run_view(variant, known, ["Network interface"])
                self.assertEqual(
                    out[("Network interface", "Unknown")]["rows"],
                    ["Network interface eth0: saved virtio_net, current Unknown — Unknown"],
                )
        out = self.run_view(missing, missing, ["Network interface"])
        self.assertEqual(
            out[("Network interface", "Unknown")]["rows"],
            ["Network interface drivers: saved Unknown, current Unknown — Unknown"],
        )
        for status in ("unavailable", "unreadable"):
            item = self.report()
            item["details"]["peripherals"]["network_interfaces"] = {
                "status": status, "informational": True, "devices": [],
            }
            out = self.run_view(self.report([]), item, ["Network interface"])
            self.assertEqual(
                out[("Network interface", "Unknown")]["rows"],
                ["Network interface drivers: saved Unknown, current No network interfaces detected — Unknown"],
            )

    def test_03_legacy_reordering_empty_and_private_fields(self):
        a = self.device(0, "virtio_net")
        b = self.device(1, None)
        a["serial"] = "private-serial-value"
        a["name"] = "private-device-name"
        out = self.run_view(self.report([a, b]), self.report([b, a]), [""])
        self.assertEqual(
            [r for r in out[("", "All")]["rows"] if r.startswith("Network interface")],
            [
                "Network interface eth0: saved virtio_net, current virtio_net — Unchanged",
                "Network interface eth1: saved No driver, current No driver — Unchanged",
            ],
        )
        self.assertNotIn("private-", repr(out))
        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = self.report([self.device(0, "e1000e")])["details"]
        out = self.run_view(legacy, self.report([a]), ["Network interface"])
        self.assertEqual(
            out[("Network interface", "Changed")]["rows"],
            ["Network interface eth0: saved virtio_net, current e1000e — Changed"],
        )
        out = self.run_view(self.report([]), self.report([]), ["Network interface"])
        self.assertEqual(
            out[("Network interface", "All")]["rows"],
            ["Network interface drivers: saved No network interfaces detected, current No network interfaces detected — Unchanged"],
        )

    def test_04_private_network_details_are_not_displayed(self):
        private = {
            "address": "02:00:00:00:00:01",
            "mac_address": "02-00-00-00-00-02",
            "ip_address": "192.0.2.10",
            "ipv6": "2001:db8::1",
            "ssid": "PrivateWifi",
        }
        a = dict(self.device(0, "virtio_net"), **private)
        b = dict(self.device(0, "e1000e"), **private)
        saved = self.report([a])
        current = self.report([b])
        current["details"]["peripherals"]["network_interfaces"]["ssid"] = "AnotherPrivateWifi"
        out = self.run_view(current, saved, ["", "Network interface", *private.values(), "AnotherPrivateWifi"])
        self.assertEqual(
            out[("Network interface", "Changed")]["rows"],
            ["Network interface eth0: saved virtio_net, current e1000e — Changed"],
        )
        for value in [*private.values(), "AnotherPrivateWifi"]:
            self.assertNotIn(value, repr(list(out.values())))
            self.assertEqual(out[(value, "All")]["rows"], [])

        names = ["enx020000000001", "wlx020000000002", "192.0.2.10", "PrivateWifi"]
        saved = self.report([
            {"interface": name, "driver": driver, "bound": True}
            for name, driver in zip(names, [
                "02:00:00:00:00:01", "192.0.2.10", "2001:db8::1", "PrivateWifi",
            ])
        ])
        saved["details"]["peripherals"]["network_interfaces"]["ssid"] = "PrivateWifi"
        current = self.report([
            {"interface": name, "driver": "02-00-00-00-00-02", "bound": True}
            for name in names
        ])
        out = self.run_view(current, saved, ["Network interface", *names, "02-00-00-00-00-02"])
        rows = out[("Network interface", "Changed")]["rows"]
        self.assertEqual(len(rows), 4)
        for i, row in enumerate(rows, 1):
            self.assertEqual(
                row,
                f"Network interface (redacted {i}): saved Redacted, current Redacted — Changed",
            )
        for value in [*names, "02:00:00:00:00:01", "02-00-00-00-00-02", "2001:db8::1"]:
            self.assertNotIn(value, repr(list(out.values())))

        # Use the kernel's collector to verify the actual report format.
        source = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_network_system_check", source)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        sys_tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(sys_tmp.cleanup)
        sysfs = Path(sys_tmp.name) / "sysfs"
        net = sysfs / "class/net"
        net.mkdir(parents=True)
        for name in ("enp3s0", "wlp2s0"):
            parent = sysfs / "devices/pci0000" / name
            node = parent / "net" / name
            node.mkdir(parents=True)
            (node / "device").symlink_to(parent, target_is_directory=True)
            (node / "address").write_text(private["address"], encoding="utf-8")
            (node / "ssid").write_text(private["ssid"], encoding="utf-8")
            (net / name).symlink_to(node, target_is_directory=True)
            driver = sysfs / "bus/pci/drivers" / ("r8169" if name == "enp3s0" else "iwlwifi")
            driver.mkdir(parents=True)
            (parent / "driver").symlink_to(driver, target_is_directory=True)
        saved = self.report([])
        saved["details"]["peripherals"]["network_interfaces"] = module._inspect_network_interfaces(sysfs)
        link = sysfs / "devices/pci0000/enp3s0/driver"
        link.unlink()
        current = self.report([])
        current["details"]["peripherals"]["network_interfaces"] = module._inspect_network_interfaces(sysfs)
        out = self.run_view(current, saved, ["Network interface"])
        self.assertEqual(
            out[("Network interface", "All")]["rows"],
            [
                "Network interface enp3s0: saved r8169, current No driver — Changed",
                "Network interface wlp2s0: saved iwlwifi, current iwlwifi — Unchanged",
            ],
        )

    def test_05_window_network_interface_rows_are_keyboard_accessible(self):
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
        self.assertIn("checks.extend(network_comparison_rows(saved, current));", view)
        section = view[view.index("fn usb_comparison_rows("):view.index("fn comparison_key(")]
        self.assertIn("fn network_comparison_rows(", section)
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview"):
            self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
