#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for USB and PCI device drivers in the System Check comparison.

Suggested smoke ID: shell.system-check-compare-usb-safety-contract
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


class SystemCheckCompareUsbSafetyContractTest(unittest.TestCase):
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

    def usb(self, driver="driver_a", vendor="1234", product="5678", interface="1.0", cls="03"):
        return {
            "vendor": vendor,
            "product": product,
            "interface": interface,
            "interface_class": cls,
            "driver": driver,
            "bound": driver is not None,
        }

    def report(self, interfaces=None, available=True):
        report = self.launcher({"modules_and_firmware": "pass", "hw_report": "pass"})
        if interfaces is not None:
            report["details"] = {
                "modules_and_firmware": {
                    "usb_interface_drivers": {
                        "available": available,
                        "informational": True,
                        "interfaces": interfaces,
                        "unbound_interfaces": [
                            item for item in interfaces
                            if isinstance(item, dict) and item.get("bound") is False
                        ],
                    }
                }
            }
        return report

    def usb_rows(self, result):
        return [row for row in result["rows"] if row.startswith("USB ")]

    def test_01_driver_changes_additions_removals_and_filters(self):
        saved = self.report([
            self.usb("driver_a"),
            self.usb("same_driver", interface="1.1"),
            self.usb(None, interface="1.2"),
            self.usb("removed_driver", interface="1.3"),
        ])
        current = self.report([
            self.usb("added_driver", vendor="abcd", product="ef01"),
            self.usb("new_driver", interface="1.2"),
            self.usb("same_driver", interface="1.1"),
            self.usb("driver_b"),
        ])
        for item in (saved, current):
            item["details"]["modules_and_firmware"]["pci_devices"] = []
            item["details"]["peripherals"] = {"audio": {"present": True, "card_count": 0, "cards": []}}
            item["details"]["peripherals"]["webcams"] = {"status": "none_detected", "informational": True, "devices": []}
            item["details"]["peripherals"]["input_devices"] = {"status": "none_detected", "informational": True, "devices": []}
            item["details"]["peripherals"]["display_connectors"] = {"status": "none_detected", "informational": True, "devices": []}
            item["details"]["peripherals"]["bluetooth"] = {"status": "none_detected", "informational": True, "devices": []}
            item["details"]["peripherals"]["network_interfaces"] = {"status": "none_detected", "informational": True, "devices": []}
            item["details"]["peripherals"]["storage_devices"] = {"status": "none_detected", "informational": True, "devices": []}
        changed = [
            "USB vendor 1234, product 5678, interface 1.0: saved driver_a, current driver_b — Changed",
            "USB vendor 1234, product 5678, interface 1.2: saved No driver, current new_driver — Changed",
            "USB vendor 1234, product 5678, interface 1.3: saved removed_driver, current Not present — Changed",
            "USB vendor abcd, product ef01, interface 1.0: saved Not present, current added_driver — Changed",
        ]
        same = "USB vendor 1234, product 5678, interface 1.1: saved same_driver, current same_driver — Unchanged"
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(
                current, saved,
                ["", "usb", "1234 DRIVER_B", "abcd ef01", "1.1", ".*"],
                mode,
            )
            self.assertEqual(
                sorted(self.usb_rows(out[("", "All")])),
                sorted(changed + [same]),
            )
            self.assertEqual(sorted(self.usb_rows(out[("", "Changed")])), sorted(changed))
            self.assertEqual(out[("", "Unknown")]["rows"], [])
            self.assertEqual(self.usb_rows(out[("1234 DRIVER_B", "All")]), [changed[0]])
            self.assertEqual(self.usb_rows(out[("abcd ef01", "Changed")]), [changed[3]])
            self.assertEqual(self.usb_rows(out[("1.1", "All")]), [same])
            self.assertEqual(out[("1.1", "Changed")]["rows"], [])
            self.assertEqual(out[(".*", "All")]["rows"], [])
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

    def test_02_missing_unavailable_and_invalid_data_are_unknown(self):
        known = self.report([self.usb("driver_a")])
        missing = self.report()
        variants = [
            missing,
            self.report([], available=False),
            self.report([self.usb("driver_a")], available=False),
        ]
        for bad in (None, [], "invalid", {"available": True}):
            report = self.report([])
            report["details"]["modules_and_firmware"]["usb_interface_drivers"] = bad
            variants.append(report)
        for field, value in (
            ("vendor", None),
            ("driver", 7),
            ("driver", "/home/example/private"),
            ("bound", False),
            ("interface", "invalid"),
        ):
            item = self.usb()
            item[field] = value
            variants.append(self.report([item]))
        for status in ("skip", "not_installed"):
            report = self.report([self.usb()])
            report["checks"]["modules_and_firmware"]["status"] = status
            variants.append(report)
        report = self.report([self.usb()])
        report["details"]["modules_and_firmware"]["status"] = "unknown"
        variants.append(report)
        report = self.report([self.usb()])
        del report["checks"]["modules_and_firmware"]
        variants.append(report)

        label = "USB vendor 1234, product 5678, interface 1.0"
        for variant in variants:
            with self.subTest(variant=variant):
                out = self.run_view(known, variant, ["USB"])
                expected = f"{label}: saved Unknown, current driver_a — Unknown"
                self.assertEqual(out[("USB", "All")]["rows"], [expected])
                self.assertEqual(out[("USB", "Unknown")]["rows"], [expected])
                self.assertEqual(out[("USB", "Changed")]["rows"], [])
        out = self.run_view(missing, known, ["USB"])
        self.assertEqual(
            out[("USB", "Unknown")]["rows"],
            [f"{label}: saved driver_a, current Unknown — Unknown"],
        )
        out = self.run_view(missing, missing, ["USB"])
        self.assertEqual(
            out[("USB", "Unknown")]["rows"],
            ["USB interface drivers: saved Unknown, current Unknown — Unknown"],
        )
        out = self.run_view(self.report([]), missing, ["USB"])
        self.assertEqual(
            out[("USB", "Unknown")]["rows"],
            ["USB interface drivers: saved Unknown, current No USB interfaces — Unknown"],
        )

    def test_03_duplicate_interfaces_reordering_and_legacy_reports(self):
        a = self.usb("driver_a")
        b = self.usb("driver_b")
        c = self.usb("driver_c")
        out = self.run_view(self.report([b, a]), self.report([a, b]), ["USB"])
        self.assertEqual(len(out[("USB", "All")]["rows"]), 2)
        self.assertTrue(all(row.endswith("— Unchanged") for row in out[("USB", "All")]["rows"]))
        out = self.run_view(self.report([c, b]), self.report([a, b]), ["USB"])
        self.assertEqual(
            out[("USB", "Changed")]["rows"],
            ["USB vendor 1234, product 5678, interface 1.0: saved driver_a, current driver_c — Changed"],
        )
        out = self.run_view(self.report([a, b]), self.report([a]), ["USB"])
        self.assertEqual(
            out[("USB", "Changed")]["rows"],
            ["USB vendor 1234, product 5678, interface 1.0: saved Not present, current driver_b — Changed"],
        )
        out = self.run_view(
            self.report([a, self.usb("driver_b", cls="08")]),
            self.report([a, self.usb("driver_b", cls="08")]),
            ["USB"],
        )
        self.assertEqual(len(out[("USB", "All")]["rows"]), 2)
        self.assertTrue(all(", class " in row for row in out[("USB", "All")]["rows"]))

        private = self.usb()
        private["serial"] = "private-serial-value"
        private["description"] = "private-device-description"
        out = self.run_view(self.report([private]), self.report([private]), [""])
        self.assertNotIn("private-", repr(out))

        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = self.report([a])["details"]
        out = self.run_view(legacy, self.report([b]), ["USB"])
        self.assertEqual(
            out[("USB", "Changed")]["rows"],
            ["USB vendor 1234, product 5678, interface 1.0: saved driver_b, current driver_a — Changed"],
        )
        out = self.run_view(self.report([]), self.report([]), ["USB"])
        self.assertEqual(
            out[("USB", "All")]["rows"],
            ["USB interface drivers: saved No USB interfaces, current No USB interfaces — Unchanged"],
        )

    def test_04_window_usb_rows_are_keyboard_accessible(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        for path in (
            "shell/native/src/system_check.rs",
            "shell/native/src/system_check_view.rs",
            "shell/native/src/system_check_window.rs",
        ):
            self.assertTrue((REPO / path).is_file())
        for expected in (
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
        section = view[view.index("fn usb_comparison_rows("):view.index("fn comparison_key(")]
        for forbidden in ("std::fs", "std::net", "load_report", "dispatch(", "self.preview"):
            self.assertNotIn(forbidden, section)


    def test_05_pci_driver_changes_independent_of_check_status(self):
        def pci(driver, subsystem="gpu", vendor="0x1234", device="0x0001"):
            return {
                "subsystem": subsystem,
                "vendor": vendor,
                "device": device,
                "driver": driver,
                "bound": driver is not None,
            }

        def report(devices):
            result = self.report([])
            if devices is not None:
                result["details"]["modules_and_firmware"]["pci_devices"] = devices
            return result

        saved = report([
            pci("synthetic_gpu"),
            pci("old_audio_driver", "audio", "0x2345", "0x0002"),
            pci("same_driver", "storage", "0x3456", "0x0003"),
            pci("removed_driver", "network", "0x4567", "0x0004"),
        ])
        current = report([
            pci("synthetic_gpu_alt"),
            pci("audio_driver", "audio", "0x2345", "0x0002"),
            pci("same_driver", "storage", "0x3456", "0x0003"),
            pci("added_driver", "usb", "0x5678", "0x0005"),
        ])
        gpu = "PCI gpu, vendor 0x1234, device 0x0001"
        changed = [
            f"{gpu}: saved synthetic_gpu, current synthetic_gpu_alt — Changed",
            "PCI audio, vendor 0x2345, device 0x0002: saved old_audio_driver, current audio_driver — Changed",
            "PCI network, vendor 0x4567, device 0x0004: saved removed_driver, current Not present — Changed",
            "PCI usb, vendor 0x5678, device 0x0005: saved Not present, current added_driver — Changed",
        ]
        same = "PCI storage, vendor 0x3456, device 0x0003: saved same_driver, current same_driver — Unchanged"
        for mode in ("default", "acknowledged", "declined"):
            out = self.run_view(current, saved, ["PCI", "SYNTHETIC_GPU_ALT", ""], mode)
            self.assertEqual(sorted(out[("PCI", "All")]["rows"]), sorted(changed + [same]))
            self.assertEqual(sorted(out[("PCI", "Changed")]["rows"]), sorted(changed))
            self.assertEqual(out[("PCI", "Unknown")]["rows"], [])
            self.assertEqual(out[("SYNTHETIC_GPU_ALT", "Changed")]["rows"], [changed[0]])
            for result in out.values():
                self.assertEqual(
                    result["overall"],
                    "Overall status: saved Passed, current Passed — Unchanged",
                )

        known = report([pci("synthetic_gpu")])
        variants = [report(None)]
        for bad in (None, {}, "invalid", [None]):
            item = report([])
            item["details"]["modules_and_firmware"]["pci_devices"] = bad
            with self.subTest(rejected=bad):
                self.run_view(known, item, ["PCI"], "rejected")
        for bad in ([pci("x", vendor="/home/example")],
                    [dict(pci("x"), bound=False)]):
            item = report([])
            item["details"]["modules_and_firmware"]["pci_devices"] = bad
            variants.append(item)
        skipped = report([pci("synthetic_gpu")])
        skipped["checks"]["modules_and_firmware"]["status"] = "skip"
        variants.append(skipped)
        for variant in variants:
            with self.subTest(variant=variant):
                out = self.run_view(known, variant, ["PCI"])
                self.assertEqual(
                    out[("PCI", "Unknown")]["rows"],
                    [f"{gpu}: saved Unknown, current synthetic_gpu — Unknown"],
                )
                self.assertEqual(out[("PCI", "Changed")]["rows"], [])
        out = self.run_view(report(None), known, ["PCI"])
        self.assertEqual(
            out[("PCI", "Unknown")]["rows"],
            [f"{gpu}: saved synthetic_gpu, current Unknown — Unknown"],
        )
        out = self.run_view(report(None), report(None), ["PCI"])
        self.assertEqual(
            out[("PCI", "Unknown")]["rows"],
            ["PCI device drivers: saved Unknown, current Unknown — Unknown"],
        )
        out = self.run_view(report([]), report([]), ["PCI"])
        self.assertEqual(
            out[("PCI", "All")]["rows"],
            ["PCI device drivers: saved No PCI devices, current No PCI devices — Unchanged"],
        )

        legacy = self.legacy([("modules_and_firmware", "pass")])
        legacy["details"] = known["details"]
        out = self.run_view(legacy, known, ["PCI"])
        self.assertEqual(
            out[("PCI", "All")]["rows"],
            [f"{gpu}: saved synthetic_gpu, current synthetic_gpu — Unchanged"],
        )

if __name__ == "__main__":
    unittest.main()
