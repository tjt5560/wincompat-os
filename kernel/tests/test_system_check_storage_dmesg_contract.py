# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for storage kernel log diagnostics and HID summary counts."""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import subprocess
import sys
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


HID = load("storage_dmesg_hid_fixture", ROOT / "kernel/tests/test_system_check_hid_devices_contract.py")
SC = HID.SC


class SystemCheckStorageDmesgContract(unittest.TestCase):
    def setUp(self):
        self.f = HID.SystemCheckHIDDevicesContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.log = self.f.root / "dmesg.txt"
        self.counter = 0

    def inspect(self, lines, **kwargs):
        self.log.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return SC.inspect_dmesg_errors(dmesg_file=self.log, allow_live_dmesg=False, **kwargs)

    def hints(self, info):
        return [h for h in SC.build_remediation_hints(
            hw_report={}, mod_fw={}, peripherals={}, dmesg_info=info
        ) if h["subsystem"] == "storage"]

    def run_check(self, lines):
        root = self.f.root
        for name in ("proc", "firmware", "output"):
            (root / name).mkdir(exist_ok=True)
        (root / "proc/modules").write_text("", encoding="utf-8")
        self.log.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        self.counter += 1
        return SC.run_system_check(
            out_dir=root / "output", usb_mounts=(), media_roots=(), desktop_dir=root,
            tmp_dir=root, timestamp_utc=f"20261227T1200{self.counter:02d}Z",
            sysfs_root=self.f.sysfs, proc_root=root / "proc", dev_root=self.f.dev,
            firmware_root=root / "firmware", dmesg_file=self.log, allow_live_dmesg=False,
        )

    def test_recognizes_disk_controller_and_filesystem_errors(self):
        lines = [
            "blk_update_request: I/O error, dev sda, sector 1234",
            "I/O error, dev nvme0n1, sector 1234 op 0x0:(READ)",
            "Buffer I/O error on dev vda1, logical block 0, async page read",
            "critical medium error, dev sdb, sector 0",
            "sd 0:0:0:0: [sda] tag#0 FAILED Result: hostbyte=DID_OK",
            "mmcblk0: error -110 transferring data, sector 0",
            "nvme nvme0: controller is down; will reset: CSTS=0xffffffff",
            "nvme nvme0: I/O 12 QID 1 timeout, aborting",
            "nvme nvme0: Device not ready; aborting initialisation",
            "ata1.00: failed command: READ FPDMA QUEUED",
            "ata1: hard resetting link",
            "ahci 0000:00:1f.2: AHCI controller failed",
            "EXT4-fs (sda1): Remounting filesystem read-only",
            "EXT4-fs error (device sda1): bad inode",
            "XFS (vda1): Filesystem has been shut down due to previous I/O error.",
            "BTRFS: error (device sdb1) in btrfs_run_delayed_refs",
            "SQUASHFS error: Unable to read fragment cache entry",
            "Filesystem was remounted read-only",
        ]
        for line in lines:
            with self.subTest(line=line):
                info = self.inspect([line])
                self.assertEqual(info["by_subsystem"]["storage"], [line])
                self.assertEqual(info["other_errors"], [])
                self.assertEqual(info["status"], "warn")
                hints = self.hints(info)
                self.assertEqual(len(hints), 1)
                self.assertEqual(hints[0]["severity"], "warn")
                self.assertIn("back up", hints[0]["hint"].lower())

    def test_ignores_normal_storage_messages_and_preserves_other_categories(self):
        normal = [
            "EXT4-fs (sda1): mounted filesystem with ordered data mode.",
            "EXT4-fs (sda1): mounted filesystem read-only.",
            "nvme nvme0: pci function 0000:00:04.0",
            "ata1: SATA link up 6.0 Gbps",
        ]
        info = self.inspect(normal)
        self.assertEqual(info["by_subsystem"]["storage"], [])
        self.assertEqual(info["other_errors"], normal)
        self.assertEqual(info["status"], "pass")
        self.assertEqual(self.hints(info), [])

        existing = {
            "gpu": "amdgpu 0000:00:01.0: failed to initialize",
            "network": "iwlwifi: failed to start",
            "bluetooth": "Bluetooth: hci0 command failed",
            "audio": "audio: probe failed",
            "usb": "usb 1-1: device descriptor read/64, error -71",
            "power_thermal": "thermal_zone0: critical temperature",
            "firmware": "Direct firmware load for synthetic.bin failed",
        }
        info = self.inspect(list(existing.values()))
        for name, line in existing.items():
            self.assertIn(line, info["by_subsystem"][name])
        self.assertEqual(info["by_subsystem"]["storage"], [])
        self.assertEqual(info["status"], "warn")
        self.assertEqual(self.hints(info), [])

        empty = self.inspect([])
        self.assertEqual(empty["status"], "pass")
        self.assertEqual(empty["by_subsystem"]["storage"], [])

    def test_preserves_existing_limits(self):
        self.assertEqual(SC.MAX_DMESG_BYTES, 2 * 1024 * 1024)
        self.assertEqual(SC.MAX_DMESG_LINES, 80)
        lines = [f"I/O error, dev sda, sector {i}" for i in range(90)]
        info = self.inspect(lines)
        self.assertEqual(info["error_line_count"], 80)
        self.assertEqual(info["by_subsystem"]["storage"], lines[:20])
        self.assertEqual(len(self.hints(info)), 1)

        late = [f"synthetic unrelated message {i}" for i in range(80)]
        info = self.inspect(late + ["EXT4-fs error (device sda1): bad inode"])
        self.assertEqual(info["error_line_count"], 80)
        self.assertEqual(len(info["other_errors"]), 20)
        self.assertEqual(info["by_subsystem"]["storage"], [])
        self.assertEqual(info["status"], "pass")

        self.log.write_bytes(b"x" * (SC.MAX_DMESG_BYTES + 1))
        with self.assertRaises(SC.SystemCheckError):
            SC.inspect_dmesg_errors(dmesg_file=self.log, allow_live_dmesg=False)

    def test_live_collection_only_reads_existing_dmesg_levels(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="ata1.00: error: { UNC }\n", stderr=""
        )
        with mock.patch.object(SC.subprocess, "run", return_value=completed) as run:
            info = SC.inspect_dmesg_errors(allow_live_dmesg=True)
        run.assert_called_once_with(
            ["dmesg", "--level=err,crit,alert,emerg"],
            capture_output=True, text=True, check=False, timeout=5,
        )
        self.assertEqual(info["status"], "warn")
        self.assertEqual(info["by_subsystem"]["storage"], ["ata1.00: error: { UNC }"])

    def test_scrubs_private_data_from_storage_errors(self):
        private = [
            "PrivateSerial123",
            "12345678-1234-4234-8234-123456789abc",
            "privateperson",
            "person@example.com",
            "PrivateCustomToken",
        ]
        line = (
            "EXT4-fs error (device sda1): serial=PrivateSerial123 "
            "12345678-1234-4234-8234-123456789abc /home/privateperson/file "
            "person@example.com PrivateCustomToken"
        )
        info = self.inspect([line], extra_tokens=("PrivateCustomToken",))
        self.assertEqual(len(info["by_subsystem"]["storage"]), 1)
        encoded = json.dumps(info)
        for value in private:
            self.assertNotIn(value, encoded)

        result = self.run_check([line])
        bundle = Path(result["bundle_dir"])
        encoded = (bundle / "report.json").read_text(encoding="utf-8")
        encoded += (bundle / "summary.txt").read_text(encoding="utf-8")
        for value in private[:-1]:
            self.assertNotIn(value, encoded)

    def test_saved_bundle_warns_and_includes_hint_and_hid_counts(self):
        self.f.add_device(0, "hid-generic")
        self.f.add_device(1, None)
        baseline = self.run_check(["synthetic unrelated message"])["report"]
        self.assertEqual(baseline["checks"]["dmesg_errors"]["status"], "pass")
        self.assertFalse(any(h["subsystem"] == "storage" for h in baseline["remediation_hints"]))

        result = self.run_check(["EXT4-fs (sda1): Remounting filesystem read-only"])
        bundle = Path(result["bundle_dir"])
        saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        text = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertEqual(saved, result["report"])
        self.assertEqual(saved["checks"]["dmesg_errors"]["status"], "warn")
        self.assertEqual(
            saved["overall_status"],
            "fail" if baseline["overall_status"] == "fail" else "warn",
        )
        hints = [h for h in saved["remediation_hints"] if h["subsystem"] == "storage"]
        self.assertEqual(len(hints), 1)
        self.assertIn(f"[WARN] storage: {hints[0]['hint']}", text)
        self.assertIn("  - HID devices: 2 detected, 1 without a bound driver\n", text)
        for value in ("PrivateHIDSerial", "PrivateHIDUnique", "PrivateHIDName", "hid-generic"):
            self.assertNotIn(value, text)
        self.assertEqual({p.name for p in bundle.iterdir()}, {"report.json", "summary.txt"})

    def test_hid_summary_distinguishes_empty_unavailable_and_unreadable(self):
        def render(report):
            return SC.render_summary_text(report, bundle_dir_display="synthetic-bundle")

        self.assertIn("  - HID devices: none detected\n", render(self.f.report()))
        original = SC.os.listdir

        def denied(path):
            if Path(path) == self.f.hidraw:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            self.assertIn("  - HID devices: unreadable\n", render(self.f.report()))
        shutil.rmtree(self.f.hidraw)
        self.assertIn("  - HID devices: unavailable\n", render(self.f.report()))

        report = self.f.report()
        report["details"]["peripherals"]["hid_devices"] = {
            "status": "detected", "devices": [{"hidraw": "PrivateHIDName"}],
        }
        text = render(report)
        self.assertIn(
            "  - HID devices: 1 detected, 0 without a bound driver, 1 with unknown driver\n", text
        )
        self.assertNotIn("PrivateHIDName", text)

    def test_older_reports_remain_readable_without_changes(self):
        current = self.f.report()
        current["details"]["dmesg_errors"] = self.inspect(["I/O error, dev sda, sector 1"])
        older = copy.deepcopy(current)
        del older["details"]["dmesg_errors"]["by_subsystem"]["storage"]
        older["details"]["dmesg_errors"]["status"] = "pass"
        older["details"]["dmesg_errors"]["other_errors"] = ["I/O error, dev sda, sector 1"]
        del older["details"]["peripherals"]["hid_devices"]
        original = copy.deepcopy(older)

        text = SC.render_summary_text(older, bundle_dir_display="synthetic-bundle")
        self.assertIn("  - HID devices: missing\n", text)
        self.assertIn(f"Overall Status: {older['overall_status'].upper()}", text)
        self.assertEqual(self.hints(older["details"]["dmesg_errors"]), [])
        self.assertEqual(self.hints({}), [])
        for before, after in ((older, current), (current, older), (older, older)):
            comparison = self.f.compare(before, after)
            self.assertIsInstance(comparison, dict)
        self.assertEqual(older, original)


if __name__ == "__main__":
    unittest.main()
