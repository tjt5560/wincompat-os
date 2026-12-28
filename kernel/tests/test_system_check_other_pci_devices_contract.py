# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational inventory of other PCI devices."""
from __future__ import annotations

import builtins
import copy
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SC = load("other_pci_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")
CMP = load("other_pci_compare", ROOT / "kernel/systemd-image/wcos_system_check_compare.py")


class SystemCheckOtherPCIDevicesContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.proc = self.root / "proc"
        self.firmware = self.root / "firmware"
        self.dev = self.root / "dev"
        self.output = self.root / "output"
        self.pci = self.sysfs / "bus/pci/devices"
        for path in (self.pci, self.proc, self.firmware, self.dev, self.output):
            path.mkdir(parents=True)
        (self.proc / "modules").write_text("", encoding="utf-8")
        self.counter = 0

    def add(self, cls="0x080501", vendor="0x10ec", device="0x5227", driver=None):
        self.counter += 1
        name = f"0000:7a:{self.counter:02x}.0"
        node = self.sysfs / "devices" / name
        node.mkdir(parents=True)
        for key, value in (
            ("class", cls), ("vendor", vendor), ("device", device),
            ("serial", "PrivatePCISerial"), ("label", "PrivatePCILabel"),
            ("config", "PrivatePCIConfig"),
        ):
            if value is not None:
                (node / key).write_text(value + "\n", encoding="utf-8")
        (self.pci / name).symlink_to(node, target_is_directory=True)
        if driver:
            target = self.sysfs / "bus/pci/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            (node / "driver").symlink_to(target, target_is_directory=True)
        return node

    def inspect(self):
        return SC.inspect_modules_and_firmware(
            sysfs_root=self.sysfs, proc_root=self.proc, firmware_root=self.firmware
        )

    def other(self):
        return self.inspect()["other_pci_devices"]

    def run_check(self):
        self.counter += 1
        return SC.run_system_check(
            out_dir=self.output, usb_mounts=(), media_roots=(), desktop_dir=self.root,
            tmp_dir=self.root, timestamp_utc=f"20261227T1200{self.counter:02d}Z",
            sysfs_root=self.sysfs, proc_root=self.proc, dev_root=self.dev,
            firmware_root=self.firmware, allow_live_dmesg=False,
        )

    def test_records_remaining_devices_and_preserves_known_devices(self):
        known = []
        classes = list(SC.PCI_CLASS_SUBSYSTEMS.items())
        classes.append(("0x0c", "usb"))
        for index, (prefix, subsystem) in enumerate(classes):
            driver = "known_driver" if index % 2 == 0 else None
            cls = "0x0c0330" if subsystem == "usb" else prefix + "0000"
            self.add(cls, "0x1111", f"0x{index:04x}", driver)
            known.append({
                "subsystem": subsystem, "vendor": "0x1111", "device": f"0x{index:04x}",
                "driver": driver, "bound": driver is not None,
            })
        self.add("0x080501", "0x10EC", "0x5227", "rtsx_pci")
        self.add("0x060400", "0x8086", "0x1234")
        data = self.inspect()
        self.assertEqual(data["pci_devices"], known)
        self.assertEqual(data["unbound_pci_devices"], [d for d in known if not d["bound"]])
        self.assertEqual(data["status"], "warn")
        self.assertEqual(data["other_pci_devices"], {
            "status": "detected",
            "informational": True,
            "devices": [
                {"class": "0x060400", "vendor": "0x8086", "device": "0x1234",
                 "driver": None, "bound": False},
                {"class": "0x080501", "vendor": "0x10ec", "device": "0x5227",
                 "driver": "rtsx_pci", "bound": True},
            ],
        })

    def test_unbound_other_devices_do_not_change_module_status(self):
        self.add("0x030000", driver="amdgpu")
        before = self.inspect()
        self.add("0x060000")
        self.add("0x080501")
        after = self.inspect()
        self.assertEqual(before["status"], "pass")
        self.assertEqual(after["status"], "pass")
        self.assertEqual(
            {k: v for k, v in before.items() if k != "other_pci_devices"},
            {k: v for k, v in after.items() if k != "other_pci_devices"},
        )

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        empty = {"status": "none_detected", "informational": True, "devices": []}
        self.assertEqual(self.other(), empty)
        self.add("0x030000", driver="amdgpu")
        self.assertEqual(self.other(), empty)

        original = os.listdir

        def denied(path):
            if Path(path) == self.pci:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            self.assertEqual(self.other(), {
                "status": "unreadable", "informational": True, "devices": [],
            })

        shutil.rmtree(self.pci)
        unavailable = {"status": "unavailable", "informational": True, "devices": []}
        self.assertEqual(self.other(), unavailable)
        self.pci.write_text("not a directory", encoding="utf-8")
        self.assertEqual(self.other(), unavailable)
        self.pci.unlink()
        target = self.root / "other-pci"
        target.mkdir()
        self.pci.symlink_to(target, target_is_directory=True)
        self.assertEqual(self.other(), unavailable)

    def test_unreadable_or_invalid_attributes_are_unknown(self):
        node = self.add(None, "PrivateVendor", None)
        (node / "class").write_text("0x080501\n", encoding="utf-8")
        (node / "class").chmod(0)
        self.add("PrivateClass", "0x1234", "0x5678", "synthetic_driver")
        data = self.other()
        self.assertEqual(data["status"], "unreadable")
        self.assertTrue(data["informational"])
        self.assertCountEqual(data["devices"], [
            {"class": "unknown", "vendor": "unknown", "device": "unknown",
             "driver": None, "bound": False},
            {"class": "unknown", "vendor": "0x1234", "device": "0x5678",
             "driver": "synthetic_driver", "bound": True},
        ])
        self.assertNotIn("Private", json.dumps(data))

    def test_unreadable_driver_and_disconnected_device_are_not_unbound(self):
        node = self.add(driver="rtsx_pci")
        original = os.readlink

        def denied(path, *args, **kwargs):
            if Path(path) == self.pci / node.name / "driver":
                raise PermissionError("synthetic denial")
            return original(path, *args, **kwargs)

        with mock.patch.object(SC.os, "readlink", side_effect=denied):
            data = self.other()
        self.assertEqual(data["status"], "unreadable")
        self.assertIsNone(data["devices"][0]["driver"])
        self.assertIsNone(data["devices"][0]["bound"])

        shutil.rmtree(node)
        data = self.other()
        self.assertEqual(data["status"], "unreadable")
        self.assertEqual(data["devices"], [{
            "class": "unknown", "vendor": "unknown", "device": "unknown",
            "driver": None, "bound": None,
        }])

    def test_inventory_reads_only_selected_attributes_without_writing(self):
        node = self.add(driver="rtsx_pci")
        opened = []
        original = os.open

        def tracking(path, flags, *args, **kwargs):
            opened.append((Path(path), flags))
            return original(path, flags, *args, **kwargs)

        with mock.patch.object(SC.os, "open", side_effect=tracking), \
                mock.patch.object(builtins, "open", side_effect=AssertionError("unexpected open")):
            data = SC._inspect_other_pci_devices(self.pci)
        self.assertEqual(data["status"], "detected")
        self.assertEqual(
            {p.name for p, _ in opened},
            {"class", "vendor", "device"},
        )
        for path, flags in opened:
            self.assertEqual(path.parent, self.pci / node.name)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            self.assertFalse(flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND))

    def test_saved_reports_are_private_informational_and_comparable(self):
        baseline = self.run_check()["report"]
        self.add("0x080501", driver=None)
        self.add("0x060400", "0x8086", "0x1234", "pcieport")
        result = self.run_check()
        saved = json.loads((Path(result["bundle_dir"]) / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved, result["report"])
        inventory = saved["details"]["modules_and_firmware"]["other_pci_devices"]
        self.assertEqual(inventory["status"], "detected")
        self.assertEqual(len(inventory["devices"]), 2)
        self.assertEqual(saved["overall_status"], baseline["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in saved["checks"].items()},
            {k: v["status"] for k, v in baseline["checks"].items()},
        )
        self.assertEqual(saved["remediation_hints"], baseline["remediation_hints"])
        encoded = json.dumps(inventory)
        for value in ("PrivatePCISerial", "PrivatePCILabel", "PrivatePCIConfig", "0000:7a:"):
            self.assertNotIn(value, encoded)

        older = copy.deepcopy(saved)
        del older["details"]["modules_and_firmware"]["other_pci_devices"]
        comparison = CMP.compare(older, saved)
        self.assertEqual(comparison["drivers"]["pci_devices"]["change"], "unchanged")
        SC.render_summary_text(older, bundle_dir_display="synthetic-bundle")


if __name__ == "__main__":
    unittest.main()
