# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational storage device driver diagnostics."""
from __future__ import annotations

import builtins
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("storage_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("storage_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckStorageDevicesContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.block = self.sysfs / "block"
        self.block.mkdir(parents=True)
        self.dev.mkdir()
        self.controllers = {}

    def attach(self, node, bus, driver=None):
        node.mkdir(parents=True, exist_ok=True)
        subsystem = self.sysfs / "bus" / bus
        subsystem.mkdir(parents=True, exist_ok=True)
        if not (node / "subsystem").is_symlink():
            (node / "subsystem").symlink_to(subsystem, target_is_directory=True)
        link = node / "driver"
        if link.is_symlink():
            link.unlink()
        if driver:
            target = subsystem / "drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def add_disk(self, name, driver="ahci", kind="sata"):
        bridge = self.sysfs / "devices" / "pci0000:00" / ("bridge-" + name)
        self.attach(bridge, "pci", "pcieport")
        controller = bridge / "controller"
        if kind == "sata":
            self.attach(controller, "pci", driver)
            disk = controller / "ata1/host0/target0:0:0/0:0:0:0"
            self.attach(disk, "scsi", "sd")
            node = disk / "block" / name
        elif kind == "usb":
            self.attach(controller, "pci", "xhci_hcd")
            usb = controller / "usb1/1-1"
            self.attach(usb, "usb", "usb")
            controller = usb / "1-1:1.0"
            self.attach(controller, "usb", driver)
            disk = controller / "host1/target1:0:0/1:0:0:0"
            self.attach(disk, "scsi", "sd")
            node = disk / "block" / name
        elif kind == "nvme":
            self.attach(controller, "pci", driver)
            disk = controller / "nvme" / "nvme0"
            self.attach(disk, "nvme")
            node = disk / name
        elif kind == "mmc":
            self.attach(controller, "platform", driver)
            disk = controller / "mmc_host/mmc0/mmc0:0001"
            self.attach(disk, "mmc", "mmcblk")
            node = disk / "block" / name
        elif kind == "virtio":
            self.attach(controller, "pci", "virtio-pci")
            controller = controller / "virtio1"
            self.attach(controller, "virtio", driver)
            disk = controller
            node = disk / "block" / name
        else:
            raise ValueError(kind)
        node.mkdir(parents=True)
        (node / "device").symlink_to(disk, target_is_directory=True)
        for directory in (node, disk):
            for attribute, value in (
                ("serial", "PrivateDiskSerial"),
                ("uuid", "PrivateDiskUUID"),
                ("label", "PrivateDiskLabel"),
            ):
                (directory / attribute).write_text(value + "\n", encoding="utf-8")
        (self.block / name).symlink_to(node, target_is_directory=True)
        self.controllers[name] = controller
        return node

    def bind(self, name, driver):
        controller = self.controllers[name]
        bus = Path(os.readlink(controller / "subsystem")).name
        self.attach(controller, bus, driver)

    def add_other(self, name, location="devices/virtual/block"):
        node = self.sysfs / location / name
        node.mkdir(parents=True)
        (self.block / name).symlink_to(node, target_is_directory=True)
        return node

    def add_virtuals(self):
        for name in ("loop0", "ram0", "zram0", "dm-0", "md0", "nbd0", "renamed-virtual"):
            self.add_other(name)

    def inspect(self):
        return SC.inspect_peripherals(sysfs_root=self.sysfs, dev_root=self.dev)

    def storage(self):
        return self.inspect()["storage_devices"]

    def report(self):
        report = FIXTURE.synthetic()
        report["details"]["peripherals"] = self.inspect()
        return report

    def run_cli(self, before, after):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(before), encoding="utf-8")
        b.write_text(json.dumps(after), encoding="utf-8")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(CLI),
             "--before", str(a), "--after", str(b)],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.root,
        )

    def compare(self, before, after):
        result = self.run_cli(before, after)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def test_records_hardware_disks_and_controller_drivers_without_opening_files(self):
        self.add_virtuals()
        sda = self.add_disk("sda", "ahci")
        self.add_disk("sdb", "usb-storage", "usb")
        self.add_disk("nvme0n1", "nvme", "nvme")
        self.add_disk("mmcblk0", "sdhci-pci", "mmc")
        self.add_disk("vda", "virtio_blk", "virtio")
        self.add_disk("sdc", None)

        partition = sda / "sda1"
        partition.mkdir()
        (partition / "partition").write_text("1\n", encoding="utf-8")
        (self.block / "sda1").symlink_to(partition, target_is_directory=True)
        other_partition = self.add_other("partition-alias", "devices/other")
        (other_partition / "partition").write_text("2\n", encoding="utf-8")
        self.add_other("loop9", "devices/other")
        self.add_other("mmcblk0boot0", "devices/other")

        def forbidden(*args, **kwargs):
            raise AssertionError("storage inspection must not open files or mount devices")

        with mock.patch.object(builtins, "open", side_effect=forbidden), \
             mock.patch.object(os, "open", side_effect=forbidden), \
             mock.patch.object(Path, "open", side_effect=forbidden), \
             mock.patch.object(subprocess, "run", side_effect=forbidden), \
             mock.patch.object(subprocess, "Popen", side_effect=forbidden):
            data = SC._inspect_storage_devices(self.sysfs)

        expected_pairs = [
            ("sda", "ahci"), ("sdb", "usb-storage"), ("sdc", None),
            ("vda", "virtio_blk"), ("mmcblk0", "sdhci-pci"), ("nvme0n1", "nvme"),
        ]
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [{"disk": n, "driver": d, "bound": d is not None} for n, d in expected_pairs],
        }
        self.assertEqual(data, expected)
        self.assertEqual(self.storage(), expected)

    def test_nvme_multipath_disk_uses_underlying_controller(self):
        node = self.add_other("nvme1n1", "devices/virtual/nvme-subsystem/nvme-subsys1")
        controller = self.sysfs / "devices/pci0000:00/0000:01:00.0"
        self.attach(controller, "pci", "nvme")
        path = controller / "nvme/nvme1/nvme1c1n1"
        path.mkdir(parents=True)
        (node / "multipath").mkdir()
        (node / "multipath/nvme1c1n1").symlink_to(path, target_is_directory=True)
        self.assertEqual(self.storage()["devices"],
                         [{"disk": "nvme1n1", "driver": "nvme", "bound": True}])

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        self.add_virtuals()
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["storage_devices"],
                         {"status": "none_detected", "informational": True, "devices": []})
        original = os.listdir

        def denied(path):
            if Path(path) == self.block:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["storage_devices"]["status"], "unreadable")

        shutil.rmtree(self.block)
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["storage_devices"]["status"], "unavailable")

        other = self.root / "other"
        other.mkdir()
        self.block.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.storage()["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["storage_devices"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["storage_devices"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_or_disconnected_disk_is_not_unbound(self):
        node = self.add_disk("sda")
        driver = self.controllers["sda"] / "driver"
        driver.unlink()
        driver.write_text("invalid", encoding="utf-8")
        self.assertEqual(self.storage()["status"], "unreadable")
        driver.unlink()
        (node / "device").unlink()
        (node / "device").symlink_to(self.sysfs / "missing", target_is_directory=True)
        self.assertEqual(self.storage()["status"], "unreadable")
        shutil.rmtree(node)
        self.assertEqual(self.storage(),
                         {"status": "unreadable", "informational": True, "devices": []})

    def test_comparison_reports_changes_additions_and_removals(self):
        self.add_disk("sda", "ahci")
        self.add_disk("sdb", None)
        self.add_disk("sdc", "ahci")
        before = self.report()
        self.bind("sda", None)
        self.bind("sdb", "ahci")
        (self.block / "sdc").unlink()
        self.add_disk("vda", "virtio_blk", "virtio")
        after = self.report()
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["storage_devices"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"disk": "sda"}, "change": "changed",
                 "before": {"driver": "ahci", "bound": True},
                 "after": {"driver": None, "bound": False}},
                {"device": {"disk": "sdb"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "ahci", "bound": True}},
                {"device": {"disk": "sdc"}, "change": "removed",
                 "before": {"driver": "ahci", "bound": True}, "after": None},
                {"device": {"disk": "vda"}, "change": "added",
                 "before": None, "after": {"driver": "virtio_blk", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["storage_devices"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["storage_devices"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_are_unknown(self):
        self.add_disk("sda")
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["storage_devices"]
        missing_driver = copy.deepcopy(current)
        del missing_driver["details"]["peripherals"]["storage_devices"]["devices"][0]["driver"]
        for legacy in (old, missing_driver, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["storage_devices"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_full_system_check_is_private_and_informational(self):
        proc = self.root / "proc"
        firmware = self.root / "firmware"
        output = self.root / "output"
        for path in (proc, firmware, output):
            path.mkdir()
        (proc / "modules").write_text("", encoding="utf-8")

        def run(timestamp):
            return SC.run_system_check(
                out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=self.root,
                tmp_dir=self.root, timestamp_utc=timestamp, sysfs_root=self.sysfs,
                proc_root=proc, dev_root=self.dev, firmware_root=firmware,
                allow_live_dmesg=False,
            )

        empty = run("20261227T120000Z")["report"]
        self.add_disk("sda", None)
        result = run("20261227T120001Z")
        present = result["report"]
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["storage_devices"]["devices"],
                         [{"disk": "sda", "driver": None, "bound": False}])

        before = self.report()
        self.bind("sda", "ahci")
        after = self.report()
        after["details"]["peripherals"]["storage_devices"]["devices"][0].update({
            "serial": "PrivateDiskSerial", "uuid": "PrivateDiskUUID", "label": "PrivateDiskLabel",
        })
        bundle = Path(result["bundle_dir"])
        encoded = json.dumps(self.compare(before, after))
        encoded += (bundle / "report.json").read_text(encoding="utf-8")
        encoded += (bundle / "summary.txt").read_text(encoding="utf-8")
        for value in ("PrivateDiskSerial", "PrivateDiskUUID", "PrivateDiskLabel"):
            self.assertNotIn(value, encoded)

    def test_invalid_storage_data_is_rejected(self):
        self.add_disk("sda")
        valid = self.report()
        device = {"disk": "sda", "driver": "ahci", "bound": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, disk="../PrivateDiskSerial")]},
            {"status": "detected", "devices": [dict(device, disk="")]},
            {"status": "detected", "devices": [dict(device, disk=4)]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, driver=4)]},
            {"status": "detected", "devices": [dict(device, bound=False)]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["storage_devices"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateDiskSerial", result.stderr)


if __name__ == "__main__":
    unittest.main()
