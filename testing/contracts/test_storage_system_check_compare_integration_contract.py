#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated storage device reports to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("PrivateDiskSerial", "PrivateDiskUUID", "PrivateDiskLabel", "PrivateDiskContent")


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("storage_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def binding(driver):
    return {"driver": driver, "bound": driver is not None}


class StorageSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.sysfs = self.fixture.sysfs
        self.block = self.sysfs / "block"
        self.block.mkdir(parents=True)
        self.controllers = {}
        sda = self.add_disk("sda", "ahci")
        self.add_disk("nvme0n1", "nvme", "nvme")
        self.add_disk("sdb", "usb-storage", "usb")
        partition = sda / "sda1"
        partition.mkdir()
        (partition / "partition").write_text("1\n", encoding="utf-8")
        (self.block / "sda1").symlink_to(partition, target_is_directory=True)
        for name in ("loop0", "dm-0", "zram0"):
            self.add_virtual(name)

    def attach(self, node, bus, driver=None):
        node.mkdir(parents=True, exist_ok=True)
        subsystem = self.sysfs / "bus" / bus
        subsystem.mkdir(parents=True, exist_ok=True)
        if not (node / "subsystem").is_symlink():
            (node / "subsystem").symlink_to(subsystem, target_is_directory=True)
        link = node / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = subsystem / "drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def add_disk(self, name, driver, kind="sata"):
        controller = self.sysfs / "devices/pci0000" / ("synthetic-" + name)
        if kind == "sata":
            self.attach(controller, "pci", driver)
            disk = controller / "ata1/host0/target0:0:0/0:0:0:0"
            self.attach(disk, "scsi", "sd")
            node = disk / "block" / name
        elif kind == "nvme":
            self.attach(controller, "pci", driver)
            disk = controller / "nvme/nvme0"
            self.attach(disk, "nvme")
            node = disk / name
        elif kind == "usb":
            self.attach(controller, "pci", "xhci_hcd")
            controller = controller / "usb1/1-1/1-1:1.0"
            self.attach(controller, "usb", driver)
            disk = controller / "host1/target1:0:0/1:0:0:0"
            self.attach(disk, "scsi", "sd")
            node = disk / "block" / name
        else:
            raise ValueError(kind)
        node.mkdir(parents=True)
        (node / "device").symlink_to(disk, target_is_directory=True)
        for directory in (node, disk):
            for key, value in zip(("serial", "uuid", "label"), PRIVATE):
                (directory / key).write_text(value + "\n", encoding="utf-8")
        (self.fixture.dev / name).write_text(PRIVATE[-1], encoding="utf-8")
        (self.block / name).symlink_to(node, target_is_directory=True)
        self.controllers[name] = (controller, "usb" if kind == "usb" else "pci")
        return node

    def add_virtual(self, name):
        node = self.sysfs / "devices/virtual/block" / name
        node.mkdir(parents=True)
        (self.block / name).symlink_to(node, target_is_directory=True)

    def bind(self, name, driver):
        controller, bus = self.controllers[name]
        self.attach(controller, bus, driver)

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

    def storage(self, path):
        return self.report(path)["details"]["peripherals"]["storage_devices"]

    def save_variant(self, path, label, report):
        target = self.fixture.reports / f"{label}-{path.parent.name}.json"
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
        return doc["drivers"]["storage_devices"]

    def assert_changes(self, before, after, changes):
        self.assertEqual(self.compare(before, after), {
            "change": "changed",
            "informational": True,
            "devices": [
                {
                    "device": {"disk": name},
                    "change": "changed",
                    "before": binding(old),
                    "after": binding(new),
                }
                for name, old, new in changes
            ],
        })

    def test_changed_unbound_and_restored_storage_drivers(self):
        initial = self.generate()
        self.assertEqual(self.storage(initial), {
            "status": "detected",
            "informational": True,
            "devices": [
                {"disk": "sda", "driver": "ahci", "bound": True},
                {"disk": "sdb", "driver": "usb-storage", "bound": True},
                {"disk": "nvme0n1", "driver": "nvme", "bound": True},
            ],
        })
        self.bind("sda", "synthetic_storage_alt")
        self.bind("sdb", "uas")
        changed = self.generate()
        self.bind("sda", None)
        self.bind("nvme0n1", None)
        unbound = self.generate()
        self.bind("sda", "ahci")
        self.bind("sdb", "usb-storage")
        self.bind("nvme0n1", "nvme")
        restored = self.generate()

        self.assert_changes(initial, changed, [
            ("sda", "ahci", "synthetic_storage_alt"),
            ("sdb", "usb-storage", "uas"),
        ])
        self.assert_changes(changed, unbound, [
            ("sda", "synthetic_storage_alt", None),
            ("nvme0n1", "nvme", None),
        ])
        self.assert_changes(unbound, restored, [
            ("sda", None, "ahci"),
            ("sdb", "uas", "usb-storage"),
            ("nvme0n1", None, "nvme"),
        ])
        self.assertEqual(self.compare(initial, restored),
                         {"change": "unchanged", "informational": True, "devices": []})

        report = self.report(changed)
        devices = report["details"]["peripherals"]["storage_devices"]["devices"]
        devices[0].update(dict(zip(("serial", "uuid", "label"), PRIVATE)))
        devices.reverse()
        variant = self.save_variant(changed, "extra-fields", report)
        self.assertEqual(self.compare(changed, variant),
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_without_storage_data_are_unknown(self):
        before = self.generate()
        self.bind("sda", None)
        after = self.generate()
        for missing in ("storage_devices", "peripherals", "driver"):
            report = self.report(before)
            if missing == "storage_devices":
                del report["details"]["peripherals"]["storage_devices"]
            elif missing == "peripherals":
                del report["details"]["peripherals"]
            else:
                del report["details"]["peripherals"]["storage_devices"]["devices"][0]["driver"]
            old = self.save_variant(before, "legacy-" + missing, report)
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

    def test_disk_removal_ignored_devices_and_missing_storage_data(self):
        present = self.generate()
        (self.block / "sda1").unlink()
        (self.block / "loop0").unlink()
        self.add_virtual("ram0")
        ignored = self.generate()
        self.assertEqual(self.compare(present, ignored),
                         {"change": "unchanged", "informational": True, "devices": []})

        driver = self.controllers["sda"][0] / "driver"
        driver.unlink()
        driver.write_text("invalid", encoding="utf-8")
        invalid = self.generate()
        self.assertEqual(self.storage(invalid),
                         {"status": "unreadable", "informational": True, "devices": []})
        driver.unlink()
        self.bind("sda", "ahci")

        for name in ("sda", "sdb", "nvme0n1"):
            (self.block / name).unlink()
        empty = self.generate()
        self.assertEqual(self.storage(empty),
                         {"status": "none_detected", "informational": True, "devices": []})
        disks = [("sda", "ahci"), ("sdb", "usb-storage"), ("nvme0n1", "nvme")]
        self.assertEqual(self.compare(present, empty), {
            "change": "changed", "informational": True,
            "devices": [
                {"device": {"disk": name}, "change": "removed",
                 "before": binding(driver_name), "after": None}
                for name, driver_name in disks
            ],
        })
        self.assertEqual(self.compare(empty, present), {
            "change": "changed", "informational": True,
            "devices": [
                {"device": {"disk": name}, "change": "added",
                 "before": None, "after": binding(driver_name)}
                for name, driver_name in disks
            ],
        })

        shutil.rmtree(self.block)
        unavailable = self.generate()
        self.assertEqual(self.storage(unavailable)["status"], "unavailable")

        self.block.mkdir()
        (self.block / "sdc").symlink_to(
            self.sysfs / "devices/disconnected", target_is_directory=True)
        disconnected = self.generate()
        self.assertEqual(self.storage(disconnected),
                         {"status": "unreadable", "informational": True, "devices": []})

        for path, status in (
            (unavailable, "unavailable"),
            (invalid, "unreadable"),
            (disconnected, "unreadable"),
        ):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, path), {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })
                self.assertEqual(self.compare(path, empty), {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": status, "after": "none_detected",
                })


if __name__ == "__main__":
    unittest.main()
