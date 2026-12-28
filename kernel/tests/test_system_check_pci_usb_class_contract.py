# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for classifying PCI USB and other serial bus controllers."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "pci_usb_class_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py"
)
SC = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = SC
spec.loader.exec_module(SC)


class SystemCheckPCIUSBClassContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.proc = self.root / "proc"
        self.firmware = self.root / "firmware"
        self.pci = self.sysfs / "bus/pci/devices"
        for path in (self.pci, self.proc, self.firmware):
            path.mkdir(parents=True)
        (self.proc / "modules").write_text("", encoding="utf-8")
        self.counter = 0

    def add(self, cls, driver=None):
        self.counter += 1
        node = self.pci / f"0000:00:{self.counter:02x}.0"
        node.mkdir()
        (node / "class").write_text(cls + "\n", encoding="utf-8")
        (node / "vendor").write_text("0x1111\n", encoding="utf-8")
        (node / "device").write_text(f"0x{self.counter:04x}\n", encoding="utf-8")
        if driver:
            target = self.sysfs / "drivers" / driver
            target.mkdir(parents=True, exist_ok=True)
            (node / "driver").symlink_to(target, target_is_directory=True)
        return f"0x{self.counter:04x}"

    def inspect(self):
        return SC.inspect_modules_and_firmware(
            sysfs_root=self.sysfs, proc_root=self.proc, firmware_root=self.firmware
        )

    def test_usb_controllers_remain_usb(self):
        classes = ("0x0c0300", "0x0c0310", "0x0c0320", "0x0c0330",
                   "0x0c0340", "0x0c03fe", "0x0C0330", "0x0c03")
        for cls in classes:
            self.add(cls, "xhci_hcd")
        unbound = self.add("0x0c0330")
        data = self.inspect()
        self.assertEqual(len(data["pci_devices"]), len(classes) + 1)
        self.assertEqual({d["subsystem"] for d in data["pci_devices"]}, {"usb"})
        self.assertEqual([d["device"] for d in data["unbound_pci_devices"]], [unbound])
        self.assertEqual(data["status"], "warn")
        self.assertEqual(data["other_pci_devices"]["devices"], [])

    def test_other_serial_bus_controllers_are_informational(self):
        self.add("0x0c0500", "i801_smbus")
        self.add("0x0c0500")
        self.add("0x0c0010")
        self.add("0x0c0480")
        self.add("0x0c8000")
        self.add("0x0C0500")
        data = self.inspect()
        self.assertEqual(data["pci_devices"], [])
        self.assertEqual(data["unbound_pci_devices"], [])
        self.assertEqual(data["status"], "pass")
        other = data["other_pci_devices"]
        self.assertEqual(other["status"], "detected")
        self.assertTrue(other["informational"])
        self.assertCountEqual(
            [(d["class"], d["driver"]) for d in other["devices"]],
            [("0x0c0500", "i801_smbus"), ("0x0c0500", None),
             ("0x0c0010", None), ("0x0c0480", None),
             ("0x0c8000", None), ("0x0c0500", None)],
        )

    def test_incomplete_or_malformed_serial_bus_classes_are_not_usb(self):
        for cls in ("0x0c", "0x0c0", "0x0c033", "0x0c033000", "0x0c03zz"):
            self.add(cls)
        data = self.inspect()
        self.assertEqual(data["pci_devices"], [])
        self.assertEqual(len(data["other_pci_devices"]["devices"]), 5)
        self.assertEqual(data["other_pci_devices"]["status"], "unreadable")

    def test_saved_report_records_smbus_separately(self):
        self.add("0x0c0330", "xhci_hcd")
        self.add("0x0c0500")
        self.add("0x010601", "ahci")
        dev = self.root / "dev"
        output = self.root / "output"
        dev.mkdir()
        output.mkdir()
        result = SC.run_system_check(
            out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=self.root,
            tmp_dir=self.root, timestamp_utc="20261228T044100Z",
            sysfs_root=self.sysfs, proc_root=self.proc, dev_root=dev,
            firmware_root=self.firmware, allow_live_dmesg=False,
        )
        saved = json.loads((Path(result["bundle_dir"]) / "report.json").read_text(encoding="utf-8"))
        data = saved["details"]["modules_and_firmware"]
        self.assertEqual([d["subsystem"] for d in data["pci_devices"]], ["usb", "storage"])
        self.assertEqual([d["class"] for d in data["other_pci_devices"]["devices"]], ["0x0c0500"])
        self.assertEqual(data["status"], "pass")


if __name__ == "__main__":
    unittest.main()
