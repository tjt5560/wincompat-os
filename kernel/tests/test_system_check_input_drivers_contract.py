# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational input diagnostics."""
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


FIXTURE = load("input_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("input_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckInputDevicesContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.input = self.sysfs / "class/input"
        self.input.mkdir(parents=True)
        self.dev.mkdir()

    def add_input(self, index, driver="usbhid"):
        parent = self.sysfs / "devices" / f"synthetic-{index}"
        node = parent / "input" / f"input{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        (node / "name").write_text("PrivateInputName\n", encoding="utf-8")
        (node / "uniq").write_text("PrivateInputUnique\n", encoding="utf-8")
        (node / "phys").write_text("PrivateInputPhysical\n", encoding="utf-8")
        (parent / "serial").write_text("PrivateInputSerial\n", encoding="utf-8")
        (self.input / f"input{index}").symlink_to(node, target_is_directory=True)
        self.bind(index, driver)
        return node

    def bind(self, index, driver):
        link = self.sysfs / "devices" / f"synthetic-{index}" / "driver"
        if link.is_symlink():
            link.unlink()
        if driver:
            target = self.sysfs / "bus/usb/drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target, target_is_directory=True)

    def inspect(self):
        return SC.inspect_peripherals(sysfs_root=self.sysfs, dev_root=self.dev)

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

    def test_records_input_devices_and_drivers_without_opening_files(self):
        self.add_input(10, None)
        self.add_input(2, "usbhid")
        self.add_input(0, "usbhid")
        (self.input / "event0").mkdir()
        (self.input / "mouse0").mkdir()
        (self.input / "input-invalid").mkdir()
        input_node = self.dev / "input0"
        input_node.write_bytes(b"synthetic input device")

        def forbidden(*args, **kwargs):
            raise AssertionError("input inspection must not open files or devices")

        with mock.patch.object(builtins, "open", side_effect=forbidden), \
             mock.patch.object(os, "open", side_effect=forbidden), \
             mock.patch.object(Path, "open", side_effect=forbidden):
            data = SC._inspect_class_drivers(self.sysfs, "input", "input")
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [
                {"input": "input0", "driver": "usbhid", "bound": True},
                {"input": "input2", "driver": "usbhid", "bound": True},
                {"input": "input10", "driver": None, "bound": False},
            ],
        }
        self.assertEqual(data, expected)
        peripherals = self.inspect()
        self.assertEqual(peripherals["input_devices"], expected)
        encoded = json.dumps(peripherals)
        self.assertNotIn("PrivateInputName", encoded)
        self.assertNotIn("PrivateInputSerial", encoded)
        self.assertNotIn("PrivateInputUnique", encoded)
        self.assertNotIn("PrivateInputPhysical", encoded)

    def test_direct_driver_link(self):
        node = self.input / "input0"
        node.mkdir()
        driver = self.sysfs / "drivers/virtio_input"
        driver.mkdir(parents=True)
        (node / "driver").symlink_to(driver, target_is_directory=True)
        self.assertEqual(self.inspect()["input_devices"]["devices"],
                         [{"input": "input0", "driver": "virtio_input", "bound": True}])

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["input_devices"],
                         {"status": "none_detected", "informational": True, "devices": []})

        original = os.listdir

        def denied(path):
            if Path(path) == self.input:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["input_devices"]["status"], "unreadable")

        self.input.rmdir()
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["input_devices"]["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["input_devices"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["input_devices"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_or_disconnected_device_is_not_reported_as_unbound(self):
        node = self.add_input(0)
        with mock.patch.object(SC.os, "readlink", side_effect=PermissionError("synthetic denial")):
            self.assertEqual(self.inspect()["input_devices"]["status"], "unreadable")
        shutil.rmtree(node)
        data = self.inspect()["input_devices"]
        self.assertEqual(data["status"], "unreadable")
        self.assertEqual(data["devices"], [])

    def test_symlinked_class_directory_is_unavailable(self):
        self.input.rmdir()
        other = self.root / "other"
        other.mkdir()
        self.input.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.inspect()["input_devices"]["status"], "unavailable")

    def test_comparison_reports_driver_changes_additions_and_removals(self):
        self.add_input(0, "usbhid")
        self.add_input(1, None)
        before = self.report()
        self.bind(0, None)
        self.bind(1, "synthetic_input")
        self.add_input(2, "usbhid")
        after = self.report()
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["input_devices"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"input": "input0"}, "change": "changed",
                 "before": {"driver": "usbhid", "bound": True},
                 "after": {"driver": None, "bound": False}},
                {"device": {"input": "input1"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "synthetic_input", "bound": True}},
                {"device": {"input": "input2"}, "change": "added",
                 "before": None,
                 "after": {"driver": "usbhid", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        reverse = self.compare(after, before)["drivers"]["input_devices"]["devices"]
        self.assertEqual(reverse[-1]["change"], "removed")

        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["input_devices"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["input_devices"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_are_unknown(self):
        self.add_input(0)
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["input_devices"]
        missing_driver = copy.deepcopy(current)
        del missing_driver["details"]["peripherals"]["input_devices"]["devices"][0]["driver"]
        for legacy in (old, missing_driver, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["input_devices"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_comparison_omits_extra_device_information(self):
        self.add_input(0)
        before = self.report()
        self.bind(0, "PrivateInputSerial")
        after = self.report()
        entry = after["details"]["peripherals"]["input_devices"]["devices"][0]
        entry.update({"name": "PrivateInputName", "serial": "PrivateInputSerial",
                      "uniq": "PrivateInputUnique", "phys": "PrivateInputPhysical"})
        encoded = json.dumps(self.compare(before, after))
        for value in ("PrivateInputName", "PrivateInputSerial", "PrivateInputUnique",
                      "PrivateInputPhysical", '"serial"', '"name"', '"uniq"', '"phys"'):
            self.assertNotIn(value, encoded)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), after)

    def test_full_system_check_keeps_input_devices_informational(self):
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
            )["report"]

        empty = run("20261227T120000Z")
        self.add_input(0, None)
        present = run("20261227T120001Z")
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["input_devices"]["status"], "detected")
        self.assertEqual(self.compare(empty, present)["drivers"]["input_devices"]["change"], "changed")

    def test_invalid_input_data_is_rejected(self):
        self.add_input(0)
        valid = self.report()
        device = {"input": "input0", "driver": "usbhid", "bound": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, input="PrivateInputName")]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, driver=4)]},
            {"status": "detected", "devices": [dict(device, bound=False)]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["input_devices"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateInputName", result.stderr)


if __name__ == "__main__":
    unittest.main()
