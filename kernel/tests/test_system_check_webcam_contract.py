# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for informational webcam diagnostics."""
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


FIXTURE = load("webcam_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("webcam_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckWebcamContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.video = self.sysfs / "class/video4linux"
        self.video.mkdir(parents=True)
        self.dev.mkdir()

    def camera(self, index, driver="uvcvideo"):
        parent = self.sysfs / "devices" / f"synthetic-{index}"
        node = parent / "video4linux" / f"video{index}"
        node.mkdir(parents=True)
        (node / "device").symlink_to(parent, target_is_directory=True)
        (node / "name").write_text("PrivateCameraName\n", encoding="utf-8")
        (parent / "serial").write_text("PrivateCameraSerial\n", encoding="utf-8")
        (self.video / f"video{index}").symlink_to(node, target_is_directory=True)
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

    def test_records_video_devices_and_drivers_without_opening_files(self):
        self.camera(10, None)
        self.camera(2, "uvcvideo")
        self.camera(0, "uvcvideo")
        (self.video / "vbi0").mkdir()
        (self.video / "v4l-subdev0").mkdir()
        (self.video / "video-invalid").mkdir()
        camera_node = self.dev / "video0"
        camera_node.write_bytes(b"synthetic camera")

        def forbidden(*args, **kwargs):
            raise AssertionError("webcam inspection must not open files or devices")

        with mock.patch.object(builtins, "open", side_effect=forbidden), \
             mock.patch.object(os, "open", side_effect=forbidden), \
             mock.patch.object(Path, "open", side_effect=forbidden):
            data = SC._inspect_webcams(self.sysfs)
        expected = {
            "status": "detected",
            "informational": True,
            "devices": [
                {"video": "video0", "driver": "uvcvideo", "bound": True},
                {"video": "video2", "driver": "uvcvideo", "bound": True},
                {"video": "video10", "driver": None, "bound": False},
            ],
        }
        self.assertEqual(data, expected)
        peripherals = self.inspect()
        self.assertEqual(peripherals["webcams"], expected)
        encoded = json.dumps(peripherals)
        self.assertNotIn("PrivateCameraName", encoded)
        self.assertNotIn("PrivateCameraSerial", encoded)

    def test_direct_driver_link(self):
        node = self.video / "video0"
        node.mkdir()
        driver = self.sysfs / "drivers/vivid"
        driver.mkdir(parents=True)
        (node / "driver").symlink_to(driver, target_is_directory=True)
        self.assertEqual(self.inspect()["webcams"]["devices"],
                         [{"video": "video0", "driver": "vivid", "bound": True}])

    def test_distinguishes_empty_unavailable_and_unreadable(self):
        empty = self.report()
        self.assertEqual(empty["details"]["peripherals"]["webcams"],
                         {"status": "none_detected", "informational": True, "devices": []})

        original = os.listdir

        def denied(path):
            if Path(path) == self.video:
                raise PermissionError("synthetic denial")
            return original(path)

        with mock.patch.object(SC.os, "listdir", side_effect=denied):
            unreadable = self.report()
        self.assertEqual(unreadable["details"]["peripherals"]["webcams"]["status"], "unreadable")

        self.video.rmdir()
        unavailable = self.report()
        self.assertEqual(unavailable["details"]["peripherals"]["webcams"]["status"], "unavailable")

        self.assertEqual(self.compare(empty, empty)["drivers"]["webcams"]["change"], "unchanged")
        for report, status in ((unreadable, "unreadable"), (unavailable, "unavailable")):
            with self.subTest(status=status):
                self.assertEqual(self.compare(empty, report)["drivers"]["webcams"], {
                    "change": "unknown", "informational": True, "devices": [],
                    "before": "none_detected", "after": status,
                })

    def test_unreadable_or_disconnected_device_is_not_reported_as_unbound(self):
        node = self.camera(0)
        with mock.patch.object(SC.os, "readlink", side_effect=PermissionError("synthetic denial")):
            self.assertEqual(self.inspect()["webcams"]["status"], "unreadable")
        shutil.rmtree(node)
        data = self.inspect()["webcams"]
        self.assertEqual(data["status"], "unreadable")
        self.assertEqual(data["devices"], [])

    def test_symlinked_class_directory_is_unavailable(self):
        self.video.rmdir()
        other = self.root / "other"
        other.mkdir()
        self.video.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.inspect()["webcams"]["status"], "unavailable")

    def test_comparison_reports_driver_changes_additions_and_removals(self):
        self.camera(0, "uvcvideo")
        self.camera(1, None)
        before = self.report()
        self.bind(0, None)
        self.bind(1, "synthetic_video")
        self.camera(2, "uvcvideo")
        after = self.report()
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["webcams"], {
            "change": "changed",
            "informational": True,
            "devices": [
                {"device": {"video": "video0"}, "change": "changed",
                 "before": {"driver": "uvcvideo", "bound": True},
                 "after": {"driver": None, "bound": False}},
                {"device": {"video": "video1"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "synthetic_video", "bound": True}},
                {"device": {"video": "video2"}, "change": "added",
                 "before": None,
                 "after": {"driver": "uvcvideo", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"]["change"], "unchanged")
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        reverse = self.compare(after, before)["drivers"]["webcams"]["devices"]
        self.assertEqual(reverse[-1]["change"], "removed")

        reordered = copy.deepcopy(after)
        reordered["details"]["peripherals"]["webcams"]["devices"].reverse()
        self.assertEqual(self.compare(after, reordered)["drivers"]["webcams"],
                         {"change": "unchanged", "informational": True, "devices": []})

    def test_older_reports_are_unknown(self):
        self.camera(0)
        current = self.report()
        old = copy.deepcopy(current)
        del old["details"]["peripherals"]["webcams"]
        missing_driver = copy.deepcopy(current)
        del missing_driver["details"]["peripherals"]["webcams"]["devices"][0]["driver"]
        for legacy in (old, missing_driver, FIXTURE.synthetic()):
            for before, after, left, right in (
                (legacy, legacy, "unknown", "unknown"),
                (legacy, current, "unknown", "detected"),
                (current, legacy, "detected", "unknown"),
            ):
                with self.subTest(left=left, right=right):
                    self.assertEqual(self.compare(before, after)["drivers"]["webcams"], {
                        "change": "unknown", "informational": True, "devices": [],
                        "before": left, "after": right,
                    })

    def test_comparison_omits_extra_device_information(self):
        self.camera(0)
        before = self.report()
        self.bind(0, "PrivateCameraSerial")
        after = self.report()
        entry = after["details"]["peripherals"]["webcams"]["devices"][0]
        entry.update({"name": "PrivateCameraName", "serial": "PrivateCameraSerial"})
        encoded = json.dumps(self.compare(before, after))
        for value in ("PrivateCameraName", "PrivateCameraSerial", '"serial"', '"name"'):
            self.assertNotIn(value, encoded)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), after)

    def test_full_system_check_keeps_webcams_informational(self):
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
        self.camera(0, None)
        present = run("20261227T120001Z")
        self.assertEqual(empty["overall_status"], present["overall_status"])
        self.assertEqual(
            {k: v["status"] for k, v in empty["checks"].items()},
            {k: v["status"] for k, v in present["checks"].items()},
        )
        self.assertEqual(present["details"]["peripherals"]["webcams"]["status"], "detected")
        self.assertEqual(self.compare(empty, present)["drivers"]["webcams"]["change"], "changed")

    def test_invalid_webcam_data_is_rejected(self):
        self.camera(0)
        valid = self.report()
        device = {"video": "video0", "driver": "uvcvideo", "bound": True}
        invalid = [
            None,
            [],
            {"status": "unexpected", "devices": []},
            {"status": "detected", "devices": []},
            {"status": "detected", "devices": [dict(device, video="PrivateCameraName")]},
            {"status": "detected", "devices": [device, device]},
            {"status": "detected", "devices": [dict(device, driver=4)]},
            {"status": "detected", "devices": [dict(device, bound=False)]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["webcams"] = data
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateCameraName", result.stderr)


if __name__ == "__main__":
    unittest.main()
