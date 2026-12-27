#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration from generated USB System Check reports to saved-report comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ("PrivateSerialValue", "PrivateManufacturerValue",
           "PrivateProductValue", "PrivateInterfaceValue")


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("usb_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


class UsbSystemCheckCompareIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.bus = self.fixture.sysfs / "bus/usb/devices"
        self.bus.mkdir(parents=True)
        self.add_device("usb1", "1d6b", "0002", (("1.0", "09", None),))
        self.composite = self.add_device("1-1", "1234", "5678", (
            ("1.0", "03", "synthetic_hid"),
            ("1.1", "01", "synthetic_audio"),
        ))
        self.other = self.add_device("1-2", "abcd", "0001", (
            ("1.0", "08", "synthetic_storage"),
        ))

    def add_device(self, name, vendor, product, interfaces):
        sysfs = self.fixture.sysfs
        dev = sysfs / "devices" / name
        dev.mkdir(parents=True)
        for key, value in {
            "idVendor": vendor,
            "idProduct": product,
            "bDeviceClass": "00",
            "serial": PRIVATE[0],
            "manufacturer": PRIVATE[1],
            "product": PRIVATE[2],
        }.items():
            (dev / key).write_text(value + "\n", encoding="utf-8")
        (self.bus / name).symlink_to(dev, target_is_directory=True)
        prefix = name[3:] + "-0" if name.startswith("usb") else name
        for index, cls, driver in interfaces:
            iface = dev / f"{prefix}:{index}"
            iface.mkdir()
            (iface / "bInterfaceClass").write_text(cls + "\n", encoding="utf-8")
            (iface / "interface").write_text(PRIVATE[3] + "\n", encoding="utf-8")
            (self.bus / iface.name).symlink_to(iface, target_is_directory=True)
            self.bind(iface, driver)
        return dev

    def bind(self, iface, driver):
        link = iface / "driver"
        if link.is_symlink():
            link.unlink()
        if driver is not None:
            target = self.fixture.sysfs / "bus/usb/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def generate(self):
        f = self.fixture
        path = f.generate(0)
        for saved in path.parent.rglob("*"):
            if saved.is_file():
                content = saved.read_bytes()
                for value in PRIVATE:
                    self.assertNotIn(value.encode(), content, str(saved))
        return path

    def report(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def usb(self, path):
        return self.report(path)["details"]["modules_and_firmware"]["usb_interface_drivers"]

    def legacy(self, path):
        report = self.report(path)
        del report["details"]["modules_and_firmware"]["usb_interface_drivers"]
        target = self.fixture.reports / f"legacy-{path.parent.name}.json"
        target.write_text(json.dumps(report), encoding="utf-8")
        return target

    def files(self):
        root = self.fixture.reports
        result = {}
        for path in [root, *sorted(root.rglob("*"))]:
            st = path.lstat()
            result[str(path)] = (
                st.st_mode, st.st_mtime_ns, st.st_ino,
                path.read_bytes() if path.is_file() else None)
        return result

    def compare(self, before, after, same_devices=True):
        saved = self.files()
        result = self.fixture.ok(self.fixture.run_cmd(
            "wcos_system_check_compare.py", "--before", before, "--after", after))
        self.assertEqual(saved, self.files())
        for value in PRIVATE:
            self.assertNotIn(value, result.stdout + result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema"], "wcos-system-check-compare-v1")
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(self.report(before)["overall_status"],
                         self.report(after)["overall_status"])
        self.assertEqual(doc["drivers"]["pci_devices"]["change"], "unchanged")
        if same_devices:
            self.assertEqual(doc["checks"], {})
            self.assertEqual(doc["drivers"]["usb_devices"]["change"], "unchanged")
        return doc

    def assert_binding_change(self, before, after, old, new):
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["change"], "changed")
        self.assertEqual(doc["drivers"]["usb_interface_drivers"], {
            "change": "changed",
            "interfaces": [{
                "device": {"vendor": "1234", "product": "5678",
                           "interface": "1.1", "interface_class": "01"},
                "before": {"driver": old, "bound": old is not None},
                "after": {"driver": new, "bound": new is not None},
                "change": "changed",
            }],
        })

    def test_replacing_unbinding_and_rebinding_one_interface(self):
        iface = self.composite / "1-1:1.1"
        initial = self.generate()
        data = self.usb(initial)
        self.assertIs(data["available"], True)
        self.assertIs(data["informational"], True)
        self.assertEqual(
            [(e["vendor"], e["product"], e["interface"], e["driver"])
             for e in data["interfaces"]],
            [("1234", "5678", "1.0", "synthetic_hid"),
             ("1234", "5678", "1.1", "synthetic_audio"),
             ("abcd", "0001", "1.0", "synthetic_storage")])
        self.assertEqual(data["unbound_interfaces"], [])

        self.bind(iface, "synthetic_audio_alt")
        replaced = self.generate()
        self.bind(iface, None)
        unbound = self.generate()
        self.bind(iface, "synthetic_audio")
        restored = self.generate()

        self.assert_binding_change(initial, replaced, "synthetic_audio", "synthetic_audio_alt")
        self.assert_binding_change(replaced, unbound, "synthetic_audio_alt", None)
        self.assert_binding_change(unbound, restored, None, "synthetic_audio")
        self.assertEqual(self.usb(unbound)["unbound_interfaces"], [{
            "vendor": "1234", "product": "5678", "interface": "1.1",
            "interface_class": "01", "driver": None, "bound": False,
        }])
        self.assertEqual(self.usb(restored)["unbound_interfaces"], [])
        doc = self.compare(initial, restored)
        self.assertEqual(doc["drivers"]["usb_interface_drivers"],
                         {"change": "unchanged", "interfaces": []})
        self.assertEqual(doc["drivers"]["change"], "unchanged")

    def test_reports_without_usb_interface_data_are_unknown(self):
        before = self.generate()
        self.bind(self.composite / "1-1:1.1", None)
        after = self.generate()
        old_before = self.legacy(before)
        old_after = self.legacy(after)
        cases = (
            (old_before, after, "unknown", "available"),
            (before, old_after, "available", "unknown"),
            (old_before, old_after, "unknown", "unknown"),
        )
        for saved, current, left, right in cases:
            with self.subTest(before=left, after=right):
                doc = self.compare(saved, current)
                self.assertEqual(doc["drivers"]["usb_interface_drivers"], {
                    "change": "unknown", "interfaces": [],
                    "before": left, "after": right,
                })
                self.assertEqual(doc["drivers"]["change"], "unchanged")

    def test_unavailable_usb_data_differs_from_an_empty_inventory(self):
        before = self.generate()
        for dev in (self.composite, self.other):
            for iface in dev.iterdir():
                if ":" in iface.name:
                    (self.bus / iface.name).unlink()
            (self.bus / dev.name).unlink()
            shutil.rmtree(dev)
        empty = self.generate()
        self.assertIs(self.usb(empty)["available"], True)
        self.assertEqual(self.usb(empty)["interfaces"], [])

        removed = self.compare(before, empty, same_devices=False)["drivers"]["usb_interface_drivers"]
        self.assertEqual(removed["change"], "changed")
        self.assertEqual(len(removed["interfaces"]), 3)
        self.assertEqual({e["change"] for e in removed["interfaces"]}, {"removed"})
        added = self.compare(empty, before, same_devices=False)["drivers"]["usb_interface_drivers"]
        self.assertEqual(added["change"], "changed")
        self.assertEqual(len(added["interfaces"]), 3)
        self.assertEqual({e["change"] for e in added["interfaces"]}, {"added"})

        shutil.rmtree(self.bus)
        unavailable = self.generate()
        self.assertIs(self.usb(unavailable)["available"], False)
        f = self.fixture
        saved = self.files()
        result = f.ok(f.run_cmd("wcos_system_check_compare.py",
                                "--before", empty, "--after", unavailable))
        self.assertEqual(saved, self.files())
        self.assertEqual(json.loads(result.stdout)["drivers"]["usb_interface_drivers"], {
            "change": "unknown", "interfaces": [],
            "before": "available", "after": "unknown",
        })

    def test_invalid_usb_data_is_rejected_without_changing_reports(self):
        before = self.generate()
        after = self.generate()
        report = self.report(after)
        report["details"]["modules_and_firmware"]["usb_interface_drivers"][
            "interfaces"][0]["bound"] = False
        invalid = self.fixture.reports / "invalid.json"
        invalid.write_text(json.dumps(report), encoding="utf-8")
        saved = self.files()
        result = self.fixture.run_cmd("wcos_system_check_compare.py",
                                      "--before", before, "--after", invalid)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("SYSTEM-CHECK-COMPARE: ERROR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(saved, self.files())


if __name__ == "__main__":
    unittest.main()
