#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated PCI and USB reports to desktop driver rows."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "testing/contracts" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DESKTOP = load("driver_bindings_desktop_fixture",
               "test_desktop_system_check_compare_integration_contract.py")
USB = load("driver_bindings_usb_fixture",
           "test_usb_system_check_compare_integration_contract.py")


PCI = "PCI gpu, vendor 0x1234, device 0x0001"
USB_CHANGED = "USB vendor 1234, product 5678, interface 1.1"
USB_OTHER = {
    "USB vendor 1234, product 5678, interface 1.0": "synthetic_hid",
    "USB vendor abcd, product 0001, interface 1.0": "synthetic_storage",
}


class DesktopDriverBindingsIntegrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        desktop = DESKTOP.DesktopSystemCheckCompareIntegrationContract
        cls.addClassCleanup(desktop.doClassCleanups)
        desktop.setUpClass()
        cls.binary = desktop.binary

    def setUp(self):
        self.usb = USB.UsbSystemCheckCompareIntegrationContract(
            "test_replacing_unbinding_and_rebinding_one_interface")
        self.addCleanup(self.usb.doCleanups)
        self.usb.setUp()
        self.f = self.usb.fixture
        self.pci = self.f.sysfs / "bus/pci/devices/0000:00:02.0"
        self.interface = self.usb.composite / "1-1:1.1"
        self.desktop_fixture = DESKTOP.DesktopSystemCheckCompareIntegrationContract(
            "test_driver_unbinding_and_rebinding_are_shown")
        self.desktop_fixture.fixture = self.f
        self.desktop_fixture.binary = self.binary

    def bind_pci(self, driver):
        self.usb.bind(self.pci, driver)

    def generate(self):
        path = self.usb.generate()
        report = self.report(path)
        self.assertEqual(report["checks"]["modules_and_firmware"]["status"], "pass")
        details = report["details"]["modules_and_firmware"]
        for device in details["pci_devices"] + details["usb_interface_drivers"]["interfaces"]:
            self.assertIs(device["bound"], True)
            self.assertTrue(device["driver"])
        return path

    def report(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def legacy(self, path, field):
        report = self.report(path)
        del report["details"]["modules_and_firmware"][field]
        target = self.f.reports / f"legacy-{field}-{path.parent.name}.json"
        target.write_text(json.dumps(report), encoding="utf-8")
        return target

    def compare(self, before, after, expected):
        rows = self.desktop_fixture.desktop(before, after)
        changed = {label: values for label, values in rows.items()
                   if values[2] == "Changed"}
        self.assertEqual(changed, expected, rows)
        for label in ("Drivers and firmware (modules_and_firmware)",
                      "Graphics drivers (gpu-details)"):
            self.assertEqual(rows[label], ("Passed", "Passed", "Unchanged"))
        self.assertEqual(rows["Overall status"][2], "Unchanged")
        for label in (PCI, USB_CHANGED, *USB_OTHER):
            self.assertIn(label, rows)
        rendered = json.dumps(rows)
        for value in USB.PRIVATE:
            self.assertNotIn(value, rendered)
        return rows

    def test_pci_switch_between_bound_drivers(self):
        before = self.generate()
        self.bind_pci("synthetic_gpu_alt")
        after = self.generate()
        rows = self.compare(before, after, {
            PCI: ("synthetic_gpu", "synthetic_gpu_alt", "Changed")})
        for label in (USB_CHANGED, *USB_OTHER):
            self.assertEqual(rows[label][2], "Unchanged")
        self.compare(after, before, {
            PCI: ("synthetic_gpu_alt", "synthetic_gpu", "Changed")})
        cli = self.f.compare(before, after)
        self.assertEqual(cli["drivers"]["pci_devices"]["change"], "changed")

    def test_usb_switch_between_bound_drivers(self):
        before = self.generate()
        self.usb.bind(self.interface, "synthetic_audio_alt")
        after = self.generate()
        rows = self.compare(before, after, {
            USB_CHANGED: ("synthetic_audio", "synthetic_audio_alt", "Changed")})
        self.assertEqual(rows[PCI], ("synthetic_gpu", "synthetic_gpu", "Unchanged"))
        for label, driver in USB_OTHER.items():
            self.assertEqual(rows[label], (driver, driver, "Unchanged"))
        self.compare(after, before, {
            USB_CHANGED: ("synthetic_audio_alt", "synthetic_audio", "Changed")})
        cli = self.f.compare(before, after)
        self.assertEqual(cli["drivers"]["usb_interface_drivers"]["change"], "changed")

    def test_simultaneous_switches_and_restoration(self):
        before = self.generate()
        self.bind_pci("synthetic_gpu_alt")
        self.usb.bind(self.interface, "synthetic_audio_alt")
        after = self.generate()
        self.compare(before, after, {
            PCI: ("synthetic_gpu", "synthetic_gpu_alt", "Changed"),
            USB_CHANGED: ("synthetic_audio", "synthetic_audio_alt", "Changed"),
        })
        self.bind_pci("synthetic_gpu")
        self.usb.bind(self.interface, "synthetic_audio")
        restored = self.generate()
        rows = self.compare(before, restored, {})
        self.assertEqual(rows[PCI], ("synthetic_gpu", "synthetic_gpu", "Unchanged"))
        self.assertEqual(rows[USB_CHANGED],
                         ("synthetic_audio", "synthetic_audio", "Unchanged"))

    def test_missing_driver_data_is_unknown_only_for_that_bus(self):
        before = self.generate()
        self.bind_pci("synthetic_gpu_alt")
        self.usb.bind(self.interface, "synthetic_audio_alt")
        after = self.generate()
        for field, present, values in (
            ("pci_devices", USB_CHANGED,
             ("synthetic_audio", "synthetic_audio_alt", "Changed")),
            ("usb_interface_drivers", PCI,
             ("synthetic_gpu", "synthetic_gpu_alt", "Changed")),
        ):
            old = self.legacy(before, field)
            for saved, current in ((old, after), (after, old)):
                with self.subTest(field=field, legacy_saved=saved == old):
                    rows = self.desktop_fixture.desktop(saved, current)
                    driver_rows = [label for label in rows
                                   if label.startswith("PCI " if field == "pci_devices"
                                                       else "USB vendor")]
                    self.assertTrue(driver_rows, rows)
                    for label in driver_rows:
                        self.assertEqual(rows[label][2], "Unknown", rows)
                    expected = values if saved == old else (values[1], values[0], "Changed")
                    self.assertEqual(rows[present], expected)


if __name__ == "__main__":
    unittest.main()
