# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational firmware inventory state."""
from __future__ import annotations

import copy
import errno
import importlib.util
import json
import os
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


BASE = load("firmware_inventory_fixture", ROOT / "kernel/tests/test_system_check_other_pci_devices_contract.py")
SC = BASE.SC
CMP = BASE.CMP


class SystemCheckFirmwareInventoryContract(unittest.TestCase):
    def setUp(self):
        self.f = BASE.SystemCheckOtherPCIDevicesContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.fw = self.f.firmware

    def inspect(self, root=None):
        return SC.inspect_modules_and_firmware(
            sysfs_root=self.f.sysfs, proc_root=self.f.proc,
            firmware_root=self.fw if root is None else root,
        )

    def saved(self):
        result = self.f.run_check()
        bundle = Path(result["bundle_dir"])
        return (
            json.loads((bundle / "report.json").read_text(encoding="utf-8")),
            (bundle / "summary.txt").read_text(encoding="utf-8"),
        )

    def section(self, text):
        start = text.index("Firmware inventory (informational):\n")
        return text[start:].split("\n\n", 1)[0]

    def test_complete_empty_and_nested_directories(self):
        empty = self.inspect()
        self.assertEqual(empty["firmware_file_count"], 0)
        self.assertEqual(empty["firmware_inventory"], {
            "status": "complete", "informational": True,
            "unreadable_directory_count": 0, "capped": False,
        })
        nested = self.fw / "nested"
        nested.mkdir()
        (self.fw / "one.bin").write_bytes(b"")
        (nested / "two.bin").write_bytes(b"")
        report, text = self.saved()
        self.assertEqual(report["details"]["modules_and_firmware"]["firmware_file_count"], 2)
        self.assertEqual(self.section(text),
                         "Firmware inventory (informational):\n  - 2 file(s) counted, complete")

    def test_missing_directory_differs_from_empty_directory(self):
        empty_report, _ = self.saved()
        self.fw.rmdir()
        data = self.inspect()
        self.assertEqual(data["firmware_file_count"], 0)
        self.assertIsNone(data["firmware_root"])
        self.assertEqual(data["firmware_inventory"]["status"], "missing")
        report, text = self.saved()
        self.assertIn("missing", self.section(text))
        self.assertEqual(report["overall_status"], empty_report["overall_status"])
        self.assertEqual(report["checks"]["modules_and_firmware"],
                         empty_report["checks"]["modules_and_firmware"])

    def test_unreadable_directories_retain_partial_count_and_privacy(self):
        (self.fw / "one.bin").write_bytes(b"")
        blocked = self.fw / "PrivateFirmwareDirectory"
        blocked.mkdir()
        (blocked / "hidden.bin").write_bytes(b"")
        before, _ = self.saved()
        original = os.scandir

        def scandir(path="."):
            if not isinstance(path, int) and os.fsdecode(path) in (str(blocked),):
                raise PermissionError(errno.EACCES, "synthetic denial", os.fsdecode(path))
            return original(path)

        with mock.patch.object(SC.os, "scandir", side_effect=scandir):
            data = self.inspect()
            report, text = self.saved()
        self.assertEqual(data["firmware_file_count"], 1)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["firmware_inventory"], {
            "status": "unreadable", "informational": True,
            "unreadable_directory_count": 1, "capped": False,
        })
        self.assertEqual(report["details"]["modules_and_firmware"]["firmware_inventory"],
                         data["firmware_inventory"])
        self.assertEqual(report["overall_status"], before["overall_status"])
        self.assertEqual(report["checks"]["modules_and_firmware"]["status"], "pass")
        self.assertIn("1 file(s) counted, unreadable", self.section(text))
        for value in ("PrivateFirmwareDirectory", "synthetic denial", str(self.f.root)):
            self.assertNotIn(value, self.section(text))
        self.assertNotIn("PrivateFirmwareDirectory", json.dumps(report) + text)

    def test_actual_permission_denial_on_root(self):
        if os.geteuid() == 0:
            self.skipTest("root can read directories without permission bits")
        self.fw.chmod(0)
        try:
            data = self.inspect()
        finally:
            self.fw.chmod(0o700)
        self.assertEqual(data["firmware_file_count"], 0)
        self.assertEqual(data["firmware_inventory"]["status"], "unreadable")

    def test_cap_preserves_existing_count_and_stops_traversal(self):
        for first, expected, state in (
            (49999, 49999, "complete"),
            (50000, 50000, "capped"),
            (50003, 50003, "capped"),
        ):
            with self.subTest(first=first):
                visited = []

                def walk(top, **kwargs):
                    self.assertIs(kwargs.get("followlinks"), False)
                    self.assertTrue(callable(kwargs.get("onerror")))
                    visited.append(1)
                    yield str(top), [], ["synthetic"] * first
                    if first < 50000:
                        return
                    visited.append(2)
                    yield str(top), [], ["later"]

                with mock.patch.object(SC.os, "walk", side_effect=walk):
                    data = self.inspect()
                self.assertEqual(data["firmware_file_count"], expected)
                self.assertEqual(data["firmware_inventory"]["status"], state)
                self.assertEqual(data["status"], "pass")
                self.assertEqual(visited, [1])

        with mock.patch.object(SC.os, "walk", return_value=iter([
            (str(self.fw), [], ["synthetic"] * 50000)
        ])):
            report, text = self.saved()
        self.assertEqual(report["details"]["modules_and_firmware"]["firmware_inventory"]["status"], "capped")
        self.assertIn("50000 file(s) counted, capped", self.section(text))

    def test_records_both_unreadable_and_capped(self):
        def walk(top, **kwargs):
            kwargs["onerror"](PermissionError(errno.EACCES, "denied", str(top)))
            yield str(top), [], ["synthetic"] * 50000

        with mock.patch.object(SC.os, "walk", side_effect=walk):
            report, text = self.saved()
        inventory = report["details"]["modules_and_firmware"]["firmware_inventory"]
        self.assertEqual(inventory["status"], "unreadable")
        self.assertTrue(inventory["capped"])
        self.assertIn("unreadable", self.section(text))
        self.assertIn("capped", self.section(text))

    def test_preserves_symlink_restrictions(self):
        outside = self.f.root / "outside"
        outside.mkdir()
        (outside / "external.bin").write_bytes(b"")
        (self.fw / "linked-dir").symlink_to(outside, target_is_directory=True)
        (self.fw / "linked-file").symlink_to(outside / "external.bin")
        data = self.inspect()
        # Existing counting includes file symlink entries but does not descend into linked directories.
        self.assertEqual(data["firmware_file_count"], 1)
        self.assertEqual(data["firmware_inventory"]["status"], "complete")

        link = self.f.root / "firmware-link"
        link.symlink_to(outside, target_is_directory=True)
        with mock.patch.object(SC.os, "walk", side_effect=AssertionError("must not walk symlink")):
            data = self.inspect(link)
        self.assertEqual(data["firmware_file_count"], 0)
        self.assertIsNone(data["firmware_root"])
        self.assertEqual(data["firmware_inventory"]["status"], "skipped")
        self.f.firmware = link
        with self.assertRaises(SC.SystemCheckError):
            self.f.run_check()

    def test_default_roots_use_existing_fallback(self):
        first = self.f.root / "first"
        second = self.f.root / "second"
        (self.fw / "one.bin").write_bytes(b"")
        second.symlink_to(self.fw, target_is_directory=True)

        def mapped(value):
            return {
                "/usr/lib/firmware": first,
                "/lib/firmware": second,
            }.get(str(value), Path(value))

        def inspect_default():
            with mock.patch.object(SC, "Path", side_effect=mapped):
                return SC.inspect_modules_and_firmware(
                    sysfs_root=self.f.sysfs, proc_root=self.f.proc
                )

        data = inspect_default()
        self.assertEqual(data["firmware_file_count"], 0)
        self.assertEqual(data["firmware_inventory"]["status"], "skipped")
        second.unlink()
        self.fw.rename(second)
        data = inspect_default()
        self.assertEqual(data["firmware_file_count"], 1)
        self.assertEqual(data["firmware_root"], str(second))
        self.assertEqual(data["firmware_inventory"]["status"], "complete")

    def test_older_reports_and_untrusted_metadata_render_safely(self):
        report, _ = self.saved()
        older = copy.deepcopy(report)
        del older["details"]["modules_and_firmware"]["firmware_inventory"]
        text = SC.render_summary_text(older, bundle_dir_display="synthetic-bundle")
        self.assertNotIn("Firmware inventory", text)
        a = CMP.validate(copy.deepcopy(older), "before report")
        b = CMP.validate(copy.deepcopy(report), "after report")
        CMP.compare(a, b)
        CMP.compare(b, a)

        for value in (
            {"status": "/home/privateperson/firmware"},
            {"status": ["unexpected"]},
            "/home/privateperson/firmware",
        ):
            changed = copy.deepcopy(report)
            changed["details"]["modules_and_firmware"]["firmware_inventory"] = value
            section = self.section(SC.render_summary_text(changed, bundle_dir_display="synthetic-bundle"))
            self.assertIn("unknown", section)
            self.assertNotIn("privateperson", section)


if __name__ == "__main__":
    unittest.main()
