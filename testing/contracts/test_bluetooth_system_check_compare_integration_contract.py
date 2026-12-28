#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated Bluetooth reports to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("PrivateBluetoothName", "02:00:00:00:00:01",
           "PrivateBluetoothPaired", "PrivateBluetoothSerial")


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("bluetooth_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def binding(driver):
    return {"driver": driver, "bound": driver is not None}


class BluetoothSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.bluetooth = self.fixture.sysfs / "class/bluetooth"
        self.bluetooth.mkdir(parents=True)
        self.nodes = {
            0: self.add_adapter(0, "btusb"),
            1: self.add_adapter(1, "synthetic_bluetooth_other"),
        }
        connection = self.bluetooth / "hci0:1"
        connection.mkdir()
        (connection / "address").write_text(PRIVATE[1] + "\n", encoding="utf-8")

    def add_adapter(self, index, driver):
        parent = self.fixture.sysfs / "devices" / f"synthetic-bluetooth-{index}"
        node = parent / "bluetooth" / f"hci{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        (node / "name").write_text(PRIVATE[0] + "\n", encoding="utf-8")
        (node / "address").write_text(PRIVATE[1] + "\n", encoding="utf-8")
        (node / "paired_devices").write_text(PRIVATE[2] + "\n", encoding="utf-8")
        (parent / "serial").write_text(PRIVATE[3] + "\n", encoding="utf-8")
        (self.bluetooth / f"hci{index}").symlink_to(node, target_is_directory=True)
        self.bind(parent, driver)
        return node

    def bind(self, device, driver):
        link = device / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = self.fixture.sysfs / "bus/usb/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def parent(self, index):
        return self.fixture.sysfs / "devices" / f"synthetic-bluetooth-{index}"

    def assert_private(self, content):
        for value in PRIVATE:
            self.assertNotIn(value.encode(), content)

    def generate(self):
        path = self.fixture.generate(0)
        for saved in path.parent.rglob("*"):
            if saved.is_file():
                self.assert_private(saved.read_bytes())
        return path

    def report(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def adapters(self, path):
        return self.report(path)["details"]["peripherals"]["bluetooth"]

    def legacy(self, path, missing):
        report = self.report(path)
        peripherals = report["details"]["peripherals"]
        if missing == "bluetooth":
            del peripherals["bluetooth"]
        elif missing == "peripherals":
            del report["details"]["peripherals"]
        else:
            del peripherals["bluetooth"]["devices"][0]["driver"]
        target = self.fixture.reports / f"legacy-{missing}-{path.parent.name}.json"
        target.write_text(json.dumps(report), encoding="utf-8")
        return target

    def compare(self, before, after):
        f = self.fixture
        saved = f.snapshot(f.reports, f.sysfs, f.proc, f.dev)
        result = f.ok(f.run_cmd(
            "wcos_system_check_compare.py", "--before", before, "--after", after))
        self.assertEqual(result.stderr, "")
        self.assertEqual(saved, f.snapshot(f.reports, f.sysfs, f.proc, f.dev))
        self.assert_private((result.stdout + result.stderr).encode())
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unchanged")
        self.assertEqual(doc["drivers"]["input_devices"]["change"], "unknown")
        return doc["drivers"]["bluetooth"]

    def assert_change(self, before, after, old, new):
        self.assertEqual(self.compare(before, after), {
            "change": "changed",
            "informational": True,
            "devices": [{
                "device": {"hci": "hci0"},
                "change": "changed",
                "before": binding(old),
                "after": binding(new),
            }],
        })

    def test_parent_and_direct_bluetooth_driver_changes(self):
        initial = self.generate()
        self.assertEqual(self.adapters(initial), {
            "status": "detected",
            "informational": True,
            "devices": [
                {"hci": "hci0", "driver": "btusb", "bound": True},
                {"hci": "hci1", "driver": "synthetic_bluetooth_other", "bound": True},
            ],
        })
        self.bind(self.parent(0), "synthetic_bluetooth_alt")
        changed = self.generate()
        self.bind(self.nodes[0], "hci_uart")
        direct = self.generate()
        self.bind(self.nodes[0], None)
        self.bind(self.parent(0), None)
        unbound = self.generate()
        self.bind(self.parent(0), "btusb")
        restored = self.generate()

        self.assert_change(initial, changed, "btusb", "synthetic_bluetooth_alt")
        self.assert_change(changed, direct, "synthetic_bluetooth_alt", "hci_uart")
        self.assert_change(direct, unbound, "hci_uart", None)
        self.assert_change(unbound, restored, None, "btusb")
        self.assertEqual(self.compare(initial, restored),
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_without_bluetooth_data_are_unknown(self):
        before = self.generate()
        self.bind(self.parent(0), "synthetic_bluetooth_alt")
        after = self.generate()
        for missing in ("bluetooth", "peripherals", "driver"):
            old = self.legacy(before, missing)
            for saved, current, left, right in (
                (old, after, "unknown", "detected"),
                (after, old, "detected", "unknown"),
                (old, old, "unknown", "unknown"),
            ):
                with self.subTest(missing=missing, before=left, after=right):
                    self.assertEqual(self.compare(saved, current), {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_connection_changes_and_missing_bluetooth_data(self):
        present = self.generate()
        (self.bluetooth / "hci0:1/address").unlink()
        (self.bluetooth / "hci0:1").rmdir()
        (self.bluetooth / "hci1:2").mkdir()
        reconnected = self.generate()
        self.assertEqual(self.compare(present, reconnected),
                         {"change": "unchanged", "informational": True, "devices": []})

        (self.bluetooth / "hci0").unlink()
        (self.bluetooth / "hci1").unlink()
        empty = self.generate()
        self.assertEqual(self.adapters(empty),
                         {"status": "none_detected", "informational": True, "devices": []})
        removed = self.compare(present, empty)
        self.assertEqual(removed["change"], "changed")
        self.assertIs(removed["informational"], True)
        self.assertEqual(
            [(entry["device"]["hci"], entry["change"]) for entry in removed["devices"]],
            [("hci0", "removed"), ("hci1", "removed")])

        (self.bluetooth / "hci1:2").rmdir()
        self.bluetooth.rmdir()
        unavailable = self.generate()
        self.assertEqual(self.adapters(unavailable)["status"], "unavailable")

        self.bluetooth.mkdir()
        (self.bluetooth / "hci2").symlink_to(
            self.fixture.sysfs / "devices/disconnected", target_is_directory=True)
        unreadable = self.generate()
        self.assertEqual(self.adapters(unreadable),
                         {"status": "unreadable", "informational": True, "devices": []})

        for path, status in ((unavailable, "unavailable"), (unreadable, "unreadable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, path), {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })


if __name__ == "__main__":
    unittest.main()
