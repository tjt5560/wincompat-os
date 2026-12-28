# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational HID device driver diagnostics."""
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


FIXTURE = load("hid_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("hid_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckHIDDevicesContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.hidraw = self.sysfs / "class/hidraw"
        self.hidraw.mkdir(parents=True)
        self.dev.mkdir()

    def parent(self, index):
        return self.sysfs / "devices" / "usb1" / f"0003:1234:5678.{index + 1:04X}"

    def add_device(self, index, driver="hid-generic"):
        parent = self.parent(index)
        node = parent / "hidraw" / f"hidraw{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        for attribute, value in (
            ("serial", "PrivateHIDSerial"),
            ("uniq", "PrivateHIDUnique"),
            ("name", "PrivateHIDName"),
            ("uevent", "HID_NAME=PrivateHIDName\nHID_UNIQ=PrivateHIDUnique"),
        ):
            (parent / attribute).write_text(value + "\n", encoding="utf-8")
        (self.hidraw / f"hidraw{index}").symlink_to(node, target_is_directory=True)
        self.bind(index, driver)
        return node

    def bind(self, index, driver):
        link = self.parent(index) / "driver"
        if link.is_symlink():
            link.unlink()
        if driver:
            target = self.sysfs / "bus/hid/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def inspect(self):
        return SC.inspect_peripherals(sysfs_root=self.sysfs, dev_root=self.dev)

    def hid(self):
        return self.inspect()["hid_devices"]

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

    def test_records_hid_devices_and_drivers_without_opening_files(self):
        self.add_device(10, None)
        self.add_device(2, "usbhid")
        self.add_device(0, "hid-generic")
        (self.hidraw / "hidraw-invalid").mkdir()
        (self.dev / "hidraw0").write_bytes(b"synthetic HID device")

        def forbidden(*args, **kwargs):
            raise AssertionError("HID inspection must not open files or devices")

        with mock.patch.object(builtins, "open", side_effect=forbidden), \
             mock.patch.object(os, "open", side_effect=forbidden), \
             mock.patch.object(Path, "open", side_effect=forbidden):
            data = SC._inspect_class_drivers(self.sysfs, "hidraw", "hidraw")
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [
                {"hidraw": "hidraw0", "driver": "hid-generic", "bound": True},
                {"hidraw": "hidraw2", "driver": "usbhid", "bound": True},
                {"hidraw": "hidraw10", "driver": None, "bound": False},
            ],
        }
        self.assertEqual(data, expected)
        peripherals = self.inspect()
        self.assertEqual(peripherals["hid_devices"], expected)
        encoded = json.dumps(peripherals)
        for value in ("PrivateHIDSerial", "PrivateHIDUnique", "PrivateHIDName", "0003:1234:5678"):
            self.assertNotIn(value, encoded)

    def test_does_not_substitute_usb_interface_driver(self):
        self.add_device(0, None)
        interface = self.sysfs / "devices/usb1"
        driver = self.sysfs / "bus/usb/drivers/usbhid"
        driver.mkdir(parents=True)
        (interface / "driver").symlink_to(driver, target_is_directory=True)
        self.assertEqual(self.hid()["devices"],
                         [{"hidraw": "hidraw0", "driver": None, "bound": False}])

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["hid_devices"],
                         {"status": "none_detected", "informational": True, "devices": []})
        original = os.listdir

        def denied(path):
            if Path(path) == self.hidraw:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["hid_devices"]["status"], "unreadable")

        shutil.rmtree(self.hidraw)
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["hid_devices"]["status"], "unavailable")

        other = self.root / "other"
        other.mkdir()
        self.hidraw.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.hid()["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["hid_devices"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["hid_devices"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_or_disconnected_device_is_not_unbound(self):
        node = self.add_device(0)
        with mock.patch.object(SC.os, "readlink", side_effect=PermissionError("synthetic denial")):
            self.assertEqual(self.hid()["status"], "unreadable")
        (node / "device").unlink()
        (node / "device").symlink_to(self.sysfs / "missing", target_is_directory=True)
        self.assertEqual(self.hid()["status"], "unreadable")
        shutil.rmtree(node)
        self.assertEqual(self.hid(),
                         {"status": "unreadable", "informational": True, "devices": []})

    def test_comparison_reports_changes_additions_and_removals(self):
        self.add_device(0, "hid-generic")
        self.add_device(1, None)
        self.add_device(2, "hid-generic")
        before = self.report()
        self.bind(0, None)
        self.bind(1, "hid-multitouch")
        (self.hidraw / "hidraw2").unlink()
        self.add_device(3, "usbhid")
        after = self.report()
        after["details"]["peripherals"]["hid_devices"]["devices"][1].update({
            "serial": "PrivateHIDSerial",
            "uniq": "PrivateHIDUnique",
            "name": "PrivateHIDName",
        })
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["hid_devices"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"hidraw": "hidraw0"}, "change": "changed",
                 "before": {"driver": "hid-generic", "bound": True},
                 "after": {"driver": None, "bound": False}},
                {"device": {"hidraw": "hidraw1"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "hid-multitouch", "bound": True}},
                {"device": {"hidraw": "hidraw2"}, "change": "removed",
                 "before": {"driver": "hid-generic", "bound": True}, "after": None},
                {"device": {"hidraw": "hidraw3"}, "change": "added",
                 "before": None, "after": {"driver": "usbhid", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        encoded = json.dumps(doc)
        for value in ("PrivateHIDSerial", "PrivateHIDUnique", "PrivateHIDName"):
            self.assertNotIn(value, encoded)

        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["hid_devices"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["hid_devices"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_are_unknown(self):
        self.add_device(0)
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["hid_devices"]
        missing_driver = copy.deepcopy(current)
        del missing_driver["details"]["peripherals"]["hid_devices"]["devices"][0]["driver"]
        for legacy in (old, missing_driver, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["hid_devices"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_full_system_check_keeps_hid_private_and_informational(self):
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
        self.add_device(0, None)
        result = run("20261227T120001Z")
        present = result["report"]
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["hid_devices"]["devices"],
                         [{"hidraw": "hidraw0", "driver": None, "bound": False}])
        bundle = Path(result["bundle_dir"])
        encoded = (bundle / "report.json").read_text(encoding="utf-8")
        encoded += (bundle / "summary.txt").read_text(encoding="utf-8")
        for value in ("PrivateHIDSerial", "PrivateHIDUnique", "PrivateHIDName", "0003:1234:5678"):
            self.assertNotIn(value, encoded)

    def test_invalid_hid_data_is_rejected(self):
        self.add_device(0)
        valid = self.report()
        device = {"hidraw": "hidraw0", "driver": "hid-generic", "bound": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, hidraw="../PrivateHIDName")]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, driver=4)]},
            {"status": "detected", "devices": [dict(device, bound=False)]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["hid_devices"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateHIDName", result.stderr)


if __name__ == "__main__":
    unittest.main()
