# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for storage devices in the peripheral summary."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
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


STORAGE = load("storage_summary_fixture", ROOT / "kernel/tests/test_system_check_storage_devices_contract.py")
SC = STORAGE.SC


class SystemCheckStorageSummaryContract(unittest.TestCase):
    def setUp(self):
        self.fixture = STORAGE.SystemCheckStorageDevicesContract()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.report = STORAGE.FIXTURE.synthetic()
        self.report.setdefault("details", {})

    def render(self, report=None):
        return SC.render_summary_text(
            self.report if report is None else report,
            bundle_dir_display="synthetic-bundle",
        )

    def storage_line(self, report=None):
        lines = [line for line in self.render(report).splitlines()
                 if line.startswith("  - Storage devices:")]
        self.assertEqual(len(lines), 1)
        return lines[0]

    def assert_storage(self, expected, report=None):
        self.assertEqual(self.storage_line(report), "  - Storage devices: " + expected)

    def set_storage(self, data):
        self.report["details"]["peripherals"] = {"storage_devices": data}

    def test_counts_detected_disks_and_disks_without_bound_driver(self):
        f = self.fixture
        f.add_virtuals()
        f.add_disk("sda", "ahci")
        f.add_disk("sdb", None)
        f.add_disk("nvme0n1", None, "nvme")
        report = f.report()
        original = copy.deepcopy(report)
        self.assert_storage("3 detected, 2 without a bound driver", report)
        self.assertEqual(report, original)

        f.bind("sdb", "ahci")
        f.bind("nvme0n1", "nvme")
        self.assert_storage("3 detected, 0 without a bound driver", f.report())

    def test_distinguishes_empty_missing_unavailable_and_unreadable(self):
        f = self.fixture
        f.add_virtuals()
        self.assert_storage("none detected", f.report())

        original = os.listdir

        def denied(path):
            if Path(path) == f.block:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            self.assert_storage("unreadable", f.report())

        shutil.rmtree(f.block)
        self.assert_storage("unavailable", f.report())

        for details in ({}, {"peripherals": {}}, {"peripherals": None},
                        {"peripherals": {"storage_devices": None}}):
            with self.subTest(details=details):
                self.report["details"] = details
                self.assert_storage("missing")

    def test_malformed_data_is_not_reported_as_empty_or_unbound(self):
        for data in (
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "none_detected", "devices": [{"disk": "sda"}]},
            {"status": "detected", "devices": [None]},
        ):
            with self.subTest(data=data):
                self.set_storage(data)
                self.assert_storage("unknown")

        self.set_storage({"status": "detected", "devices": [
            {"disk": "sda"},
            {"disk": "sdb", "driver": None, "bound": True},
            {"disk": "sdc", "driver": None, "bound": False},
        ]})
        self.assert_storage("3 detected, 1 without a bound driver, 2 with unknown driver")

        for status, expected in (("unavailable", "unavailable"), ("unreadable", "unreadable"),
                                 ("skip", "skipped")):
            with self.subTest(parent=status):
                self.report["details"]["peripherals"] = {
                    "status": status,
                    "storage_devices": {"status": "none_detected", "devices": []},
                }
                self.assert_storage(expected)

    def test_summary_omits_disk_identifiers(self):
        private = {
            "disk": "PrivateDiskName",
            "serial": "PrivateDiskSerial",
            "label": "PrivateDiskLabel",
            "uuid": "PrivateDiskUUID",
            "driver": "PrivateStorageDriver",
            "bound": True,
        }
        self.set_storage({"status": "detected", "devices": [private]})
        text = self.render()
        self.assert_storage("1 detected, 0 without a bound driver")
        for key in ("disk", "serial", "label", "uuid", "driver"):
            self.assertNotIn(private[key], text)

        self.set_storage({"status": "PrivateDiskName\nInjected line", "devices": []})
        self.assert_storage("unknown")
        self.assertNotIn("PrivateDiskName", self.render())
        self.assertNotIn("Injected line", self.render())

    def test_saved_bundle_preserves_report_and_status(self):
        f = self.fixture
        f.add_disk("sda", "ahci")
        f.add_disk("sdb", None)
        proc, firmware, output = f.root / "proc", f.root / "firmware", f.root / "output"
        for path in (proc, firmware, output):
            path.mkdir()
        (proc / "modules").write_text("", encoding="utf-8")

        captured = []
        original_scrub = SC.scrub_obj

        def capture(*args, **kwargs):
            report = original_scrub(*args, **kwargs)
            captured.append(copy.deepcopy(report))
            return report

        with mock.patch.object(SC, "scrub_obj", side_effect=capture):
            result = SC.run_system_check(
                out_dir=output, usb_mounts=(), media_roots=(), desktop_dir=f.root,
                tmp_dir=f.root, timestamp_utc="20261227T120000Z", sysfs_root=f.sysfs,
                proc_root=proc, dev_root=f.dev, firmware_root=firmware,
                allow_live_dmesg=False,
            )

        bundle = Path(result["bundle_dir"])
        saved = json.loads((bundle / "report.json").read_text(encoding="utf-8"))
        text = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertEqual(saved, result["report"])
        self.assertEqual(saved, captured[-1])
        self.assertEqual(saved["details"]["peripherals"]["storage_devices"]["devices"], [
            {"disk": "sda", "driver": "ahci", "bound": True},
            {"disk": "sdb", "driver": None, "bound": False},
        ])
        self.assertIn("  - Storage devices: 2 detected, 1 without a bound driver\n", text)
        self.assertIn(f"Overall Status: {saved['overall_status'].upper()}", text)
        for value in ("PrivateDiskSerial", "PrivateDiskUUID", "PrivateDiskLabel"):
            self.assertNotIn(value, text)
        self.assertEqual({p.name for p in bundle.iterdir()}, {"report.json", "summary.txt"})

        without_storage = copy.deepcopy(saved)
        del without_storage["details"]["peripherals"]["storage_devices"]
        original = copy.deepcopy(saved)
        self.assertEqual(
            self.render(saved).replace(
                "  - Storage devices: 2 detected, 1 without a bound driver\n",
                "  - Storage devices: missing\n", 1),
            self.render(without_storage),
        )
        self.assertEqual(saved, original)


if __name__ == "__main__":
    unittest.main()
