# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational USB interface driver diagnostics."""
from __future__ import annotations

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


SC = load("usb_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")
FIXTURE = load("usb_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")


class SystemCheckUsbDriversContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.proc = self.root / "proc"
        self.firmware = self.root / "firmware"
        self.bus = self.sysfs / "bus/usb/devices"
        for path in (self.bus, self.proc, self.firmware):
            path.mkdir(parents=True)
        (self.proc / "modules").write_text("", encoding="utf-8")

    def device(self, name, vendor="1234", product="5678", interfaces=()):
        dev = self.sysfs / "devices" / name
        dev.mkdir(parents=True)
        values = {
            "idVendor": vendor,
            "idProduct": product,
            "bDeviceClass": "00",
            "serial": "PrivateSerialValue",
            "manufacturer": "PrivateManufacturerValue",
            "product": "PrivateProductValue",
        }
        for key, value in values.items():
            (dev / key).write_text(value + "\n", encoding="utf-8")
        (self.bus / name).symlink_to(dev, target_is_directory=True)
        for index, cls, driver in interfaces:
            prefix = name[3:] + "-0" if name.startswith("usb") else name
            iface_name = f"{prefix}:{index}"
            iface = dev / iface_name
            iface.mkdir()
            (iface / "bInterfaceClass").write_text(cls + "\n", encoding="utf-8")
            (iface / "interface").write_text("PrivateInterfaceValue\n", encoding="utf-8")
            (self.bus / iface_name).symlink_to(iface, target_is_directory=True)
            if driver:
                self.bind(iface, driver)
        return dev

    def bind(self, iface, driver):
        link = iface / "driver"
        if link.is_symlink():
            link.unlink()
        if driver:
            target = self.sysfs / "bus/usb/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def inspect(self):
        return SC.inspect_modules_and_firmware(
            sysfs_root=self.sysfs, proc_root=self.proc, firmware_root=self.firmware
        )

    def report(self, inspected=None):
        report = FIXTURE.synthetic()
        data = self.inspect() if inspected is None else inspected
        report["details"]["modules_and_firmware"] = copy.deepcopy(data)
        report["details"]["modules_and_firmware"]["firmware_root"] = "/usr/lib/firmware"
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
        return json.loads(result.stdout)

    def composite(self):
        return self.device("1-1", interfaces=(
            ("1.0", "03", "usbhid"),
            ("1.1", "ff", None),
        ))

    def test_records_each_interface_driver_and_skips_root_hubs(self):
        dev = self.composite()
        self.bind(dev, "usb")
        self.device("usb1", vendor="1d6b", product="0002", interfaces=(("1.0", "09", None),))
        self.device("usb2", vendor="4321", product="0003", interfaces=(("1.0", "09", None),))
        self.device("1-2", vendor="abcd", product="0001", interfaces=(("1.0", "09", "hub"),))
        data = self.inspect()["usb_interface_drivers"]
        bound = {"vendor": "1234", "product": "5678", "interface": "1.0",
                 "interface_class": "03", "driver": "usbhid", "bound": True}
        unbound = {"vendor": "1234", "product": "5678", "interface": "1.1",
                   "interface_class": "ff", "driver": None, "bound": False}
        hub = {"vendor": "abcd", "product": "0001", "interface": "1.0",
               "interface_class": "09", "driver": "hub", "bound": True}
        self.assertEqual(data, {
            "available": True,
            "informational": True,
            "interfaces": [bound, unbound, hub],
            "unbound_interfaces": [unbound],
        })

    def test_unbound_interfaces_do_not_change_status(self):
        dev = self.composite()
        before = self.inspect()
        self.bind(dev / "1-1:1.1", "synthetic_usb")
        after = self.inspect()
        self.assertEqual(before["status"], "pass")
        self.assertEqual(after["status"], "pass")
        self.assertEqual(after["usb_interface_drivers"]["unbound_interfaces"], [])
        self.assertEqual(before["usb_devices"], after["usb_devices"])

        pci = self.sysfs / "bus/pci/devices/0000:00:02.0"
        pci.mkdir(parents=True)
        (pci / "class").write_text("0x030000\n", encoding="utf-8")
        (pci / "vendor").write_text("0x1234\n", encoding="utf-8")
        (pci / "device").write_text("0x0001\n", encoding="utf-8")
        self.bind(dev / "1-1:1.1", None)
        self.assertEqual(self.inspect()["status"], "warn")

        doc = self.compare(self.report(before), self.report(after))
        self.assertEqual(doc["overall_status"]["change"], "unchanged")

    def test_full_report_status_is_unaffected(self):
        dev = self.composite()
        output = self.root / "output"
        output.mkdir()
        dev_root = self.root / "dev"
        dev_root.mkdir()

        def run(timestamp):
            return SC.run_system_check(
                out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=self.root,
                tmp_dir=self.root, timestamp_utc=timestamp, sysfs_root=self.sysfs,
                proc_root=self.proc, dev_root=dev_root, firmware_root=self.firmware,
                allow_live_dmesg=False,
            )["report"]

        unbound = run("20261227T120000Z")
        self.bind(dev / "1-1:1.1", "synthetic_usb")
        bound = run("20261227T120001Z")
        self.assertEqual(unbound["overall_status"], bound["overall_status"])
        self.assertEqual(unbound["checks"]["modules_and_firmware"]["status"], "pass")
        self.assertEqual(len(unbound["details"]["modules_and_firmware"]["usb_interface_drivers"]["unbound_interfaces"]), 1)
        doc = self.compare(unbound, bound)
        self.assertEqual(doc["drivers"]["usb_interface_drivers"]["change"], "changed")

    def test_does_not_read_serial_numbers_or_device_strings(self):
        self.composite()
        reads = []
        original = SC._read_small_text

        def record(path, *args, **kwargs):
            reads.append(Path(path).name)
            return original(path, *args, **kwargs)

        with mock.patch.object(SC, "_read_small_text", side_effect=record):
            data = SC._inspect_usb_interface_drivers(self.bus)
        self.assertEqual(set(reads), {"idVendor", "idProduct", "bInterfaceClass"})
        encoded = json.dumps(data)
        for private in ("PrivateSerialValue", "PrivateManufacturerValue",
                        "PrivateProductValue", "PrivateInterfaceValue", str(self.root)):
            self.assertNotIn(private, encoded)

    def test_comparison_shows_binding_changes(self):
        dev = self.composite()
        first = self.report()
        self.bind(dev / "1-1:1.0", "synthetic_usb")
        self.bind(dev / "1-1:1.1", "synthetic_vendor")
        second = self.report()
        doc = self.compare(first, second)
        diff = doc["drivers"]["usb_interface_drivers"]
        self.assertEqual(diff["change"], "changed")
        self.assertEqual(doc["drivers"]["change"], "changed")
        self.assertEqual(doc["drivers"]["usb_devices"]["change"], "unchanged")
        self.assertEqual(
            [(e["device"]["interface"], e["before"]["driver"], e["after"]["driver"])
             for e in diff["interfaces"]],
            [("1.0", "usbhid", "synthetic_usb"), ("1.1", None, "synthetic_vendor")],
        )
        reordered = copy.deepcopy(second)
        reordered["details"]["modules_and_firmware"]["usb_interface_drivers"]["interfaces"].reverse()
        self.assertEqual(self.compare(second, reordered)["drivers"]["usb_interface_drivers"],
                         {"change": "unchanged", "interfaces": []})

    def test_older_reports_are_unknown(self):
        self.composite()
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["modules_and_firmware"]["usb_interface_drivers"]
        for before, after, left, right in (
            (old, old, "unknown", "unknown"),
            (old, current, "unknown", "available"),
            (current, old, "available", "unknown"),
        ):
            with self.subTest(left=left, right=right):
                doc = self.compare(before, after)
                self.assertEqual(doc["drivers"]["usb_interface_drivers"], {
                    "change": "unknown", "interfaces": [], "before": left, "after": right,
                })
                self.assertEqual(doc["drivers"]["usb_devices"]["change"], "unchanged")
        self.assertEqual(self.compare(old, old)["drivers"]["change"], "unchanged")

    def test_missing_sysfs_differs_from_no_devices(self):
        empty = self.report()
        self.assertTrue(empty["details"]["modules_and_firmware"]["usb_interface_drivers"]["available"])
        shutil.rmtree(self.bus)
        missing = self.report()
        self.assertFalse(missing["details"]["modules_and_firmware"]["usb_interface_drivers"]["available"])
        self.assertEqual(self.compare(empty, empty)["drivers"]["usb_interface_drivers"]["change"], "unchanged")
        self.assertEqual(self.compare(empty, missing)["drivers"]["usb_interface_drivers"]["change"], "unknown")

    def test_added_and_removed_interfaces(self):
        empty = self.report()
        self.composite()
        present = self.report()
        added = self.compare(empty, present)["drivers"]["usb_interface_drivers"]
        removed = self.compare(present, empty)["drivers"]["usb_interface_drivers"]
        self.assertEqual(len(added["interfaces"]), 2)
        self.assertEqual(len(removed["interfaces"]), 2)
        self.assertEqual(added["change"], "changed")
        self.assertEqual(removed["change"], "changed")
        self.assertEqual({e["change"] for e in added["interfaces"]}, {"added"})
        self.assertEqual({e["change"] for e in removed["interfaces"]}, {"removed"})

    def test_flat_interfaces_and_devices_beyond_existing_sample(self):
        dev = self.composite()
        # Keep only the bus-level links for these interfaces.
        for index in ("1.0", "1.1"):
            name = f"1-1:{index}"
            moved = self.sysfs / "devices" / name
            (dev / name).rename(moved)
            (self.bus / name).unlink()
            (self.bus / name).symlink_to(moved, target_is_directory=True)
        self.assertEqual(len(self.inspect()["usb_interface_drivers"]["interfaces"]), 2)
        for i in range(2, 36):
            self.device(f"1-{i}", interfaces=(("1.0", "ff", None),))
        data = self.inspect()
        self.assertEqual(len(data["usb_devices"]), 32)
        self.assertEqual(len(data["usb_interface_drivers"]["interfaces"]), 36)

    def test_comparison_omits_extra_fields_and_scrubs_private_values(self):
        self.composite()
        first = self.report()
        second = copy.deepcopy(first)
        entry = second["details"]["modules_and_firmware"]["usb_interface_drivers"]["interfaces"][0]
        entry["serial"] = "PrivateSerialValue"
        entry["driver"] = "PrivateSerialValue"
        doc = self.compare(first, second)
        self.assertNotIn("PrivateSerialValue", json.dumps(doc))
        self.assertNotIn('"serial"', json.dumps(doc))

    def test_invalid_interface_data_is_rejected(self):
        self.composite()
        valid = self.report()
        invalid = []
        for value in (None, [], {"available": True}):
            item = copy.deepcopy(valid)
            item["details"]["modules_and_firmware"]["usb_interface_drivers"] = value
            invalid.append(item)
        item = copy.deepcopy(valid)
        item["details"]["modules_and_firmware"]["usb_interface_drivers"]["interfaces"][0]["bound"] = False
        invalid.append(item)
        for item in invalid:
            with self.subTest(item=item["details"]["modules_and_firmware"]["usb_interface_drivers"]):
                result = self.run_cli(valid, item)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
