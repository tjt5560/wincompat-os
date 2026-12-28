#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from synthetic HID and PCI sysfs data to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = (
    "PrivateHIDSerial", "PrivateHIDUnique", "PrivateHIDName",
    "PrivatePCISerial", "PrivatePCILabel", "PrivatePCIName", "PrivatePCIConfig",
    "0003:1234:5678", "0000:7a:",
)


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("hid_pci_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def binding(driver):
    return {"driver": driver, "bound": driver is not None}


def hid_entry(index, driver):
    return {"hidraw": f"hidraw{index}", **binding(driver)}


def pci_entry(cls, vendor, device, driver):
    return {"class": cls, "vendor": vendor, "device": device, **binding(driver)}


def inventory(status, devices=()):
    return {"status": status, "informational": True, "devices": list(devices)}


class HIDPCISystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.sysfs = self.fixture.sysfs
        self.hidraw = self.sysfs / "class/hidraw"
        self.hidraw.mkdir(parents=True)
        self.pci = self.sysfs / "bus/pci/devices"
        self.hids = {}
        self.pcis = {}
        self.variants = 0

    def private_attributes(self, node, attributes):
        for key, value in attributes:
            (node / key).write_text(value + "\n", encoding="utf-8")

    def bind(self, node, bus, driver):
        link = node / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = self.sysfs / "bus" / bus / "drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def add_hid(self, index, driver="hid-generic"):
        parent = self.sysfs / "devices/usb1" / f"0003:1234:5678.{index + 1:04X}"
        node = parent / "hidraw" / f"hidraw{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        self.private_attributes(parent, (
            ("serial", "PrivateHIDSerial"),
            ("uniq", "PrivateHIDUnique"),
            ("name", "PrivateHIDName"),
            ("uevent", "HID_NAME=PrivateHIDName\nHID_UNIQ=PrivateHIDUnique"),
        ))
        (self.hidraw / f"hidraw{index}").symlink_to(node, target_is_directory=True)
        (self.fixture.dev / f"hidraw{index}").write_text("PrivateHIDName", encoding="utf-8")
        self.hids[index] = parent
        self.bind(parent, "hid", driver)
        return parent

    def remove_hid(self, index):
        (self.hidraw / f"hidraw{index}").unlink()
        shutil.rmtree(self.hids.pop(index))

    def add_pci(self, index, cls="0x080501", vendor="0x10ec", device="0x5227",
                driver="rtsx_pci"):
        name = f"0000:7a:{index:02x}.0"
        node = self.sysfs / "devices" / name
        node.mkdir(parents=True)
        self.private_attributes(node, (
            ("class", cls), ("vendor", vendor), ("device", device),
            ("serial", "PrivatePCISerial"), ("label", "PrivatePCILabel"),
            ("name", "PrivatePCIName"), ("config", "PrivatePCIConfig"),
        ))
        (self.pci / name).symlink_to(node, target_is_directory=True)
        self.pcis[index] = node
        self.bind(node, "pci", driver)
        return node

    def remove_pci(self, index):
        node = self.pcis.pop(index)
        (self.pci / node.name).unlink()
        shutil.rmtree(node)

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

    def hid(self, path):
        return self.report(path)["details"]["peripherals"]["hid_devices"]

    def other(self, path):
        return self.report(path)["details"]["modules_and_firmware"]["other_pci_devices"]

    def save_variant(self, report):
        self.variants += 1
        target = self.fixture.reports / f"variant-{self.variants}.json"
        target.write_text(json.dumps(report), encoding="utf-8")
        return target

    def compare(self, before, after, informational=True):
        f = self.fixture
        saved = f.snapshot(f.reports, f.sysfs, f.proc, f.dev)
        outputs = {}
        for fmt in ("json", "text"):
            result = f.ok(f.run_cmd(
                "wcos_system_check_compare.py", "--before", before, "--after", after,
                "--format", fmt))
            self.assertEqual(result.stderr, "")
            self.assert_private((result.stdout + result.stderr).encode())
            outputs[fmt] = result.stdout
        self.assertEqual(saved, f.snapshot(f.reports, f.sysfs, f.proc, f.dev))
        doc = json.loads(outputs["json"])
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        if informational:
            self.assertEqual(doc["overall_status"]["change"], "unchanged")
            self.assertEqual(doc["checks"], {})
            self.assertEqual(doc["drivers"]["change"], "unchanged")
            self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unchanged")
        return doc["drivers"]["hid_devices"], doc

    def assert_unknown(self, before, after, left, right, informational=True):
        hid, _ = self.compare(before, after, informational=informational)
        self.assertEqual(hid, {
            "change": "unknown", "informational": True, "devices": [],
            "before": left, "after": right,
        })

    def test_added_removed_and_rebound_devices(self):
        empty = self.generate()
        self.assertEqual(self.hid(empty), inventory("none_detected"))
        self.assertEqual(self.other(empty), inventory("none_detected"))

        self.add_hid(2, None)
        self.add_hid(0, "hid-generic")
        self.add_pci(1, "0x080501", "0x10EC", "0x5227", "rtsx_pci")
        self.add_pci(2, "0x060400", "0x8086", "0x1234", None)
        present = self.generate()
        self.assertEqual(self.hid(present), inventory("detected", [
            hid_entry(0, "hid-generic"), hid_entry(2, None)]))
        self.assertEqual(self.other(present), inventory("detected", [
            pci_entry("0x060400", "0x8086", "0x1234", None),
            pci_entry("0x080501", "0x10ec", "0x5227", "rtsx_pci"),
        ]))
        self.assertEqual(self.report(present)["details"]["modules_and_firmware"]["pci_devices"],
                         self.report(empty)["details"]["modules_and_firmware"]["pci_devices"])

        added = [
            {"device": {"hidraw": "hidraw0"}, "change": "added",
             "before": None, "after": binding("hid-generic")},
            {"device": {"hidraw": "hidraw2"}, "change": "added",
             "before": None, "after": binding(None)},
        ]
        self.assertEqual(self.compare(empty, present)[0], {
            "change": "changed", "informational": True, "devices": added})

        self.bind(self.hids[0], "hid", "usbhid")
        self.bind(self.hids[2], "hid", "hid-multitouch")
        self.bind(self.pcis[1], "pci", None)
        self.bind(self.pcis[2], "pci", "pcieport")
        rebound = self.generate()
        self.assertEqual(self.other(rebound), inventory("detected", [
            pci_entry("0x060400", "0x8086", "0x1234", "pcieport"),
            pci_entry("0x080501", "0x10ec", "0x5227", None),
        ]))
        self.assertEqual(self.compare(present, rebound)[0], {
            "change": "changed", "informational": True,
            "devices": [
                {"device": {"hidraw": "hidraw0"}, "change": "changed",
                 "before": binding("hid-generic"), "after": binding("usbhid")},
                {"device": {"hidraw": "hidraw2"}, "change": "changed",
                 "before": binding(None), "after": binding("hid-multitouch")},
            ],
        })

        self.remove_hid(0)
        self.remove_pci(2)
        partial = self.generate_without_snapshot()
        self.assertEqual(self.hid(partial), inventory("detected", [
            hid_entry(2, "hid-multitouch")]))
        self.assertEqual(self.other(partial), inventory("detected", [
            pci_entry("0x080501", "0x10ec", "0x5227", None)]))
        self.assertEqual(self.compare(rebound, partial)[0], {
            "change": "changed", "informational": True,
            "devices": [
                {"device": {"hidraw": "hidraw0"}, "change": "removed",
                 "before": binding("usbhid"), "after": None},
            ],
        })

        self.remove_hid(2)
        self.remove_pci(1)
        removed = self.generate()
        self.assertEqual(self.hid(removed), inventory("none_detected"))
        self.assertEqual(self.other(removed), inventory("none_detected"))
        self.assertEqual(self.compare(partial, removed)[0], {
            "change": "changed", "informational": True,
            "devices": [
                {"device": {"hidraw": "hidraw2"}, "change": "removed",
                 "before": binding("hid-multitouch"), "after": None},
            ],
        })
        self.assertEqual(self.compare(empty, removed)[0], inventory_unchanged())

    def test_unavailable_and_unreadable_data(self):
        hid = self.add_hid(0, "hid-generic")
        pci = self.add_pci(1)
        present = self.generate()

        hid_saved = self.sysfs / "saved-hidraw"
        pci_saved = self.sysfs / "saved-pci"
        self.hidraw.rename(hid_saved)
        self.pci.rename(pci_saved)
        try:
            unavailable = self.generate()
        finally:
            hid_saved.rename(self.hidraw)
            pci_saved.rename(self.pci)
        self.assertEqual(self.hid(unavailable), inventory("unavailable"))
        self.assertEqual(self.other(unavailable), inventory("unavailable"))

        self.hidraw.rename(hid_saved)
        self.pci.rename(pci_saved)
        try:
            self.hidraw.symlink_to(hid_saved, target_is_directory=True)
            self.pci.symlink_to(pci_saved, target_is_directory=True)
            linked = self.generate()
        finally:
            if self.hidraw.is_symlink():
                self.hidraw.unlink()
            if self.pci.is_symlink():
                self.pci.unlink()
            hid_saved.rename(self.hidraw)
            pci_saved.rename(self.pci)
        self.assertEqual(self.hid(linked), inventory("unavailable"))
        self.assertEqual(self.other(linked), inventory("unavailable"))

        # Deny HID directory reads as a non-root user, then restore access for cleanup.
        self.assertNotEqual(os.geteuid(), 0, "permission checks require a non-root user")
        modes = {self.hidraw: self.hidraw.stat().st_mode & 0o777}
        try:
            for path in modes:
                path.chmod(0)
            denied = self.generate_without_snapshot()
        finally:
            for path, mode in modes.items():
                path.chmod(mode)
        self.assertEqual(self.hid(denied), inventory("unreadable"))
        self.assertEqual(self.other(denied), self.other(present))

        disconnected_link = self.pci / "0000:7a:09.0"
        disconnected_link.symlink_to(self.sysfs / "devices/disconnected", target_is_directory=True)
        try:
            disconnected = self.generate()
        finally:
            disconnected_link.unlink()
        self.assertEqual(self.hid(disconnected), self.hid(present))
        self.assertEqual(self.other(disconnected), inventory("unreadable", [
            pci_entry("0x080501", "0x10ec", "0x5227", "rtsx_pci"),
            {"class": "unknown", "vendor": "unknown", "device": "unknown",
             "driver": None, "bound": None},
        ]))
        self.assertEqual(self.compare(present, disconnected)[0], inventory_unchanged())

        device_link = self.hidraw / "hidraw0/device"
        device_link.unlink()
        device_link.symlink_to(self.sysfs / "devices/disconnected", target_is_directory=True)
        vendor = pci / "vendor"
        vendor.chmod(0)
        try:
            partial = self.generate_without_snapshot()
        finally:
            vendor.chmod(0o644)
        self.assertEqual(self.hid(partial), inventory("unreadable"))
        self.assertEqual(self.other(partial), inventory("unreadable", [
            pci_entry("0x080501", "unknown", "0x5227", "rtsx_pci")]))

        device_link.unlink()
        device_link.symlink_to(hid, target_is_directory=True)
        (pci / "vendor").write_text("PrivatePCIName\n", encoding="utf-8")
        invalid = self.generate()
        self.assertEqual(self.hid(invalid), self.hid(present))
        self.assertEqual(self.other(invalid), self.other(partial))

        for path, status in ((unavailable, "unavailable"), (linked, "unavailable"),
                             (denied, "unreadable")):
            with self.subTest(status=status, report=path.parent.name):
                self.assert_unknown(present, path, "detected", status, informational=False)
                self.assert_unknown(path, present, status, "detected", informational=False)
        self.assert_unknown(present, partial, "detected", "unreadable")
        self.assert_unknown(partial, present, "unreadable", "detected")
        self.assertEqual(self.compare(present, invalid)[0], inventory_unchanged())

        (pci / "vendor").write_text("0x10ec\n", encoding="utf-8")
        restored = self.generate()
        self.assertEqual(self.hid(restored), self.hid(present))
        self.assertEqual(self.other(restored), self.other(present))
        self.assertEqual(self.compare(present, restored)[0], inventory_unchanged())

    def generate_without_snapshot(self):
        # The shared fixture snapshots sysfs before and after generation. An unreadable
        # directory cannot be traversed, so compare only the saved reports here.
        f = self.fixture
        original = f.snapshot

        def snapshot(*directories):
            return original(*[d for d in directories if d != f.sysfs])

        f.snapshot = snapshot
        try:
            return self.generate()
        finally:
            del f.snapshot

    def test_older_reports_and_private_fields_in_saved_reports(self):
        self.add_hid(0, "hid-generic")
        self.add_pci(1)
        before = self.generate()
        self.bind(self.hids[0], "hid", None)
        self.bind(self.pcis[1], "pci", None)
        after = self.generate()

        for missing in ("hid_devices", "other_pci_devices", "both", "parents"):
            report = self.report(before)
            details = report["details"]
            if missing in ("hid_devices", "both"):
                del details["peripherals"]["hid_devices"]
            if missing in ("other_pci_devices", "both"):
                del details["modules_and_firmware"]["other_pci_devices"]
            if missing == "parents":
                del details["peripherals"]
                del details["modules_and_firmware"]
            old = self.save_variant(report)
            with self.subTest(missing=missing):
                if missing == "other_pci_devices":
                    self.assertEqual(self.compare(old, after)[0], self.compare(before, after)[0])
                    self.assertEqual(self.compare(after, old)[0], self.compare(after, before)[0])
                else:
                    informational = missing != "parents"
                    self.assert_unknown(old, after, "unknown", "detected", informational)
                    self.assert_unknown(after, old, "detected", "unknown", informational)
                    self.assert_unknown(old, old, "unknown", "unknown", informational)

        report = self.report(after)
        extra = {
            "serial": "PrivateHIDSerial", "name": "PrivateHIDName",
            "label": "PrivatePCILabel",
        }
        report["details"]["peripherals"]["hid_devices"]["devices"][0].update(extra)
        report["details"]["modules_and_firmware"]["other_pci_devices"]["devices"][0].update({
            "serial": "PrivatePCISerial", "name": "PrivatePCIName",
            "label": "PrivatePCILabel",
        })
        variant = self.save_variant(report)
        self.assertEqual(self.compare(after, variant)[0], inventory_unchanged())
        self.assertEqual(self.compare(before, variant)[0], self.compare(before, after)[0])
        self.assertEqual(self.compare(variant, before)[0], self.compare(after, before)[0])

    def test_comparison_includes_additional_pci_devices(self):
        ident = {"class": "0x080501", "vendor": "0x10ec", "device": "0x5227"}

        def group(*drivers):
            return {"count": len(drivers), "drivers": [binding(d) for d in drivers]}

        def pci(before, after, informational=True):
            return self.compare(before, after, informational=informational)[1]["drivers"]["other_pci_devices"]

        def changed(change, before, after):
            return {"change": "changed", "informational": True, "devices": [
                {"device": ident, "change": change, "before": before, "after": after}]}

        def text(before, after):
            f = self.fixture
            result = f.ok(f.run_cmd(
                "wcos_system_check_compare.py", "--before", before, "--after", after,
                "--format", "text"))
            self.assertEqual(result.stderr, "")
            self.assert_private(result.stdout.encode())
            return result.stdout

        empty = self.generate()
        self.add_pci(1)
        before = self.generate()
        self.assertEqual(pci(empty, before), changed("added", None, group("rtsx_pci")))

        self.bind(self.pcis[1], "pci", None)
        after = self.generate()
        self.assertEqual(pci(before, after),
                         changed("changed", group("rtsx_pci"), group(None)))
        self.assertIn(
            "class=0x080501 vendor=0x10ec device=0x5227: changed "
            "(1 device(s) [rtsx_pci x1] -> 1 device(s) [unbound x1])",
            text(before, after))

        self.add_pci(2)
        duplicate = self.generate()
        both = group(None, "rtsx_pci")
        self.assertEqual(pci(after, duplicate), changed("changed", group(None), both))
        self.assertEqual(pci(duplicate, empty), changed("removed", both, None))

        report = self.report(duplicate)
        report["details"]["modules_and_firmware"]["other_pci_devices"]["devices"].reverse()
        reordered = self.save_variant(report)
        self.assertEqual(pci(duplicate, reordered), inventory_unchanged())

        report = self.report(duplicate)
        del report["details"]["modules_and_firmware"]["other_pci_devices"]
        old = self.save_variant(report)
        report = self.report(duplicate)
        del report["details"]["modules_and_firmware"]["other_pci_devices"]["devices"][0]["driver"]
        incomplete = self.save_variant(report)
        for unknown in (old, incomplete):
            self.assertEqual(pci(unknown, duplicate), {
                "change": "unknown", "informational": True, "devices": [],
                "before": "unknown", "after": "detected"})
            self.assertEqual(pci(duplicate, unknown), {
                "change": "unknown", "informational": True, "devices": [],
                "before": "detected", "after": "unknown"})
            self.assertIn("Additional PCI devices: unknown", text(unknown, duplicate))

        report = self.report(duplicate)
        report["details"]["modules_and_firmware"]["other_pci_devices"]["status"] = "unreadable"
        unreadable = self.save_variant(report)
        self.assertEqual(pci(duplicate, unreadable), {
            "change": "unknown", "informational": True, "devices": [],
            "before": "detected", "after": "unreadable"})

    def test_comparison_includes_firmware_inventory(self):
        self.add_pci(1)
        base = self.generate()

        def firmware(value=None, missing=False):
            report = self.report(base)
            modules = report["details"]["modules_and_firmware"]
            if missing:
                modules.pop("firmware_inventory", None)
            else:
                modules["firmware_inventory"] = value
            return self.save_variant(report)

        def state(status, errors=0, capped=False):
            return {"status": status, "unreadable_directory_count": errors, "capped": capped}

        complete_state = state("complete")
        complete = firmware({"informational": True, **complete_state})
        same = firmware({"informational": True, **complete_state})
        unreadable_state = state("unreadable", errors=1)
        unreadable = firmware({"informational": True, **unreadable_state})
        old = firmware(missing=True)
        incomplete = firmware({"informational": True, "status": "complete"})

        def compared(left, right):
            doc = self.compare(left, right)[1]
            self.assertEqual(doc["firmware"]["change"], "unchanged")
            return doc["firmware"]["firmware_inventory"]

        self.assertEqual(compared(complete, same), {
            "change": "unchanged", "informational": True,
            "before": complete_state, "after": complete_state,
            "state_change": "unchanged"})
        self.assertEqual(compared(complete, unreadable), {
            "change": "unknown", "informational": True,
            "before": complete_state, "after": unreadable_state,
            "state_change": "changed"})
        for unknown in (old, incomplete):
            self.assertEqual(compared(unknown, complete), {
                "change": "unknown", "informational": True,
                "before": "unknown", "after": complete_state,
                "state_change": "unknown"})
            self.assertEqual(compared(complete, unknown), {
                "change": "unknown", "informational": True,
                "before": complete_state, "after": "unknown",
                "state_change": "unknown"})

        f = self.fixture
        result = f.ok(f.run_cmd(
            "wcos_system_check_compare.py", "--before", complete, "--after", unreadable,
            "--format", "text"))
        self.assertEqual(result.stderr, "")
        self.assert_private(result.stdout.encode())
        self.assertIn(
            "Firmware inventory: unknown (cannot compare) (complete -> unreadable [1 unreadable])",
            result.stdout)


def inventory_unchanged():
    return {"change": "unchanged", "informational": True, "devices": []}


if __name__ == "__main__":
    unittest.main()
