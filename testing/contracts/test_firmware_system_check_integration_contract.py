#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration from synthetic firmware staging to System Check comparisons."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "kernel/systemd-image"
CATEGORIES = ("gpu", "wifi", "bluetooth", "sof_audio", "ethernet")


class FirmwareSystemCheckIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-firmware-system-check-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.bundle = self.base / "bundle"
        self.rootfs = self.base / "rootfs"
        self.firmware = self.rootfs / "usr/lib/firmware"
        self.reports = self.base / "reports"
        self.sysfs = self.base / "sys"
        self.proc = self.base / "proc"
        self.dev = self.base / "dev"
        for directory in (self.rootfs, self.reports, self.sysfs, self.proc, self.dev,
                          self.bundle / "licenses", self.bundle / "docs",
                          self.bundle / "lib/firmware/synthetic"):
            directory.mkdir(parents=True)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base / "home"),
            "XDG_STATE_HOME": str(self.base / "state"),
            "TMPDIR": str(self.base),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        categories = {}
        for category in CATEGORIES:
            rel = f"synthetic/{category}.bin.zst"
            data = f"synthetic firmware {category}".encode()
            (self.bundle / "lib/firmware" / rel).write_bytes(data)
            license_file = f"licenses/LICENCE.{category}"
            (self.bundle / license_file).write_text(f"Synthetic licence for {category}.\n")
            categories[category] = [{
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "license_file": license_file,
                "redistributable": True,
            }]
        (self.bundle / "docs/WHENCE").write_text("Synthetic firmware sources.\n")
        (self.bundle / "FIRMWARE_MANIFEST.json").write_text(json.dumps({
            "schema": "wcos-firmware-bundle-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "upstream_tag": "synthetic-1",
            "whence_file": "docs/WHENCE",
            "categories": categories,
        }))
        (self.proc / "meminfo").write_text("MemTotal:       8388608 kB\n")
        (self.proc / "cpuinfo").write_text(
            "processor\t: 0\nmodel name\t: Generic x86_64 Test CPU\n"
            "flags\t\t: fpu sse sse2 sse4_2 popcnt cx16 lahf_lm ssse3 sse4_1\n")
        (self.proc / "modules").write_text("synthetic_gpu 12345 1 - Live 0x0\n")
        (self.sysfs / "power").mkdir()
        (self.sysfs / "power/state").write_text("freeze mem\n")
        (self.sysfs / "power/mem_sleep").write_text("[s2idle] deep\n")
        gpu = self.sysfs / "bus/pci/devices/0000:00:02.0"
        gpu.mkdir(parents=True)
        (gpu / "class").write_text("0x030000\n")
        (gpu / "vendor").write_text("0x1234\n")
        (gpu / "device").write_text("0x0001\n")
        driver = self.base / "drivers/synthetic_gpu"
        driver.mkdir(parents=True)
        (gpu / "driver").symlink_to(driver)
        self.dmesg = self.base / "dmesg.log"
        self.dmesg.write_text("")
        self.hook = self.base / "hook.py"
        self.hook.write_text(
            "import json\n"
            "print(json.dumps({'status': 'pass', 'summary': 'Synthetic result'}))\n")
        self.hook.chmod(0o755)
        self.counter = 0

    def run_cmd(self, script, *args):
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(IMAGE / script),
             *map(str, args)],
            cwd=self.base, env=self.env, capture_output=True, text=True, timeout=60)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def firmware_cli(self, command):
        return self.run_cmd("stage_firmware.py", command,
                            "--firmware-dir", self.bundle, "--rootfs", self.rootfs, "--json")

    def snapshot(self, *directories):
        result = {}
        for directory in directories:
            for path in [directory, *sorted(directory.rglob("*"))]:
                key = str(path.relative_to(self.base))
                if path.is_symlink():
                    result[key] = ("link", os.readlink(path))
                elif path.is_file():
                    result[key] = ("file", path.read_bytes())
                else:
                    result[key] = ("dir", None)
        return result

    def generate(self, expected_count):
        self.counter += 1
        timestamp = f"20261227T1200{self.counter:02d}Z"
        before = self.snapshot(self.rootfs, self.bundle, self.sysfs, self.proc, self.dev)
        saved = self.snapshot(self.reports)
        result = self.ok(self.run_cmd(
            "wcos_system_check.py",
            "--out-dir", self.reports,
            "--usb-mount", self.base / "no-usb",
            "--desktop-dir", self.base / "desktop",
            "--tmp-dir", self.base,
            "--timestamp", timestamp,
            "--sysfs-root", self.sysfs,
            "--proc-root", self.proc,
            "--dev-root", self.dev,
            "--firmware-root", self.firmware,
            "--dmesg-file", self.dmesg,
            "--no-live-dmesg",
            "--compat-hook", self.hook,
            "--security-hook", self.hook,
            "--esp-dir", self.base / "no-esp",
            "--json"))
        path = self.reports / f"wcos-system-check-{timestamp}" / "report.json"
        report = json.loads(path.read_text())
        self.assertEqual(json.loads(result.stdout), report)
        self.assertEqual(report["schema"], "wcos-system-check-v1")
        self.assertIs(report["offline_only"], True)
        self.assertIs(report["telemetry_enabled"], False)
        details = report["details"]["modules_and_firmware"]
        self.assertEqual(details["firmware_file_count"], expected_count)
        self.assertIn(f"firmware_files={expected_count}",
                      report["checks"]["modules_and_firmware"]["summary"].split(", "))
        self.assertEqual(details["loaded_modules_sample"], ["synthetic_gpu"])
        self.assertEqual(before, self.snapshot(
            self.rootfs, self.bundle, self.sysfs, self.proc, self.dev))
        after = self.snapshot(self.reports)
        for key, value in saved.items():
            self.assertEqual(after[key], value)
        return path

    def compare(self, before, after):
        saved = self.snapshot(self.reports, self.rootfs, self.bundle)
        result = self.ok(self.run_cmd(
            "wcos_system_check_compare.py", "--before", before, "--after", after))
        self.assertEqual(saved, self.snapshot(self.reports, self.rootfs, self.bundle))
        self.assertEqual(json.loads(result.stdout)["schema"], "wcos-system-check-compare-v1")
        return json.loads(result.stdout)

    def stage_and_verify(self):
        bundle = self.snapshot(self.bundle)
        self.ok(self.firmware_cli("stage"))
        root = self.snapshot(self.rootfs)
        doc = json.loads(self.ok(self.firmware_cli("verify-staged")).stdout)
        self.assertEqual(doc["status"], "pass")
        self.assertEqual(doc["verified_count"], 12)
        self.assertEqual(doc["expected_count"], 12)
        self.assertEqual(root, self.snapshot(self.rootfs))
        self.assertEqual(bundle, self.snapshot(self.bundle))
        for category in CATEGORIES:
            self.assertEqual(
                (self.firmware / f"synthetic/{category}.bin.zst").read_bytes(),
                (self.bundle / f"lib/firmware/synthetic/{category}.bin.zst").read_bytes())

    def assert_firmware_change(self, comparison, before, after):
        self.assertEqual(comparison["firmware"]["change"], "changed")
        self.assertEqual(comparison["firmware"]["fields"]["firmware_file_count"], {
            "before": before, "after": after, "change": "changed"})
        self.assertEqual(set(comparison["checks"]), {"modules_and_firmware"})
        check = comparison["checks"]["modules_and_firmware"]
        self.assertEqual(check["change"], "changed")
        self.assertIn(f"firmware_files={before}", check["before"]["summary"].split(", "))
        self.assertIn(f"firmware_files={after}", check["after"]["summary"].split(", "))
        self.assertEqual(comparison["drivers"]["change"], "unchanged")

    def assert_unchanged(self, comparison):
        self.assertEqual(comparison["firmware"]["change"], "unchanged")
        self.assertEqual(comparison["firmware"]["fields"], {})
        self.assertEqual(comparison["checks"], {})
        self.assertEqual(comparison["drivers"]["change"], "unchanged")
        self.assertEqual(comparison["overall_status"]["change"], "unchanged")

    def test_staging_removal_and_restaging_change_diagnostics(self):
        before = self.generate(0)
        self.assertFalse(self.firmware.exists())
        self.stage_and_verify()
        after = self.generate(5)
        staged = self.compare(before, after)
        self.assert_firmware_change(staged, 0, 5)
        self.assertEqual(staged["firmware"]["fields"]["firmware_root"]["change"], "changed")

        removed = "usr/lib/firmware/synthetic/wifi.bin.zst"
        (self.rootfs / removed).unlink()
        root = self.snapshot(self.rootfs)
        failed = self.firmware_cli("verify-staged")
        self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        doc = json.loads(failed.stdout)
        self.assertEqual(doc["status"], "fail")
        self.assertEqual(doc["missing"], [removed])
        self.assertEqual(root, self.snapshot(self.rootfs))

        missing = self.generate(4)
        removal = self.compare(after, missing)
        self.assert_firmware_change(removal, 5, 4)
        self.assertEqual(set(removal["firmware"]["fields"]), {"firmware_file_count"})
        self.assertEqual(json.loads(after.read_text())["details"]["modules_and_firmware"]
                         ["firmware_file_count"], 5)

        self.stage_and_verify()
        restored = self.generate(5)
        self.assert_firmware_change(self.compare(missing, restored), 4, 5)
        self.assert_unchanged(self.compare(after, restored))

    def test_content_change_fails_verification_without_changing_file_count(self):
        self.stage_and_verify()
        before = self.generate(5)
        changed = "usr/lib/firmware/synthetic/gpu.bin.zst"
        (self.rootfs / changed).write_bytes(b"changed synthetic firmware")
        failed = self.firmware_cli("verify-staged")
        self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        doc = json.loads(failed.stdout)
        self.assertEqual(doc["status"], "fail")
        self.assertEqual(doc["changed"], [changed])
        # System Check counts firmware files; verification checks their contents.
        after = self.generate(5)
        self.assert_unchanged(self.compare(before, after))

    def test_invalid_bundle_does_not_change_diagnostics(self):
        before = self.generate(0)
        (self.bundle / "lib/firmware/synthetic/gpu.bin.zst").write_bytes(b"tampered")
        failed = self.firmware_cli("stage")
        self.assertNotEqual(failed.returncode, 0, failed.stdout + failed.stderr)
        self.assertNotIn("Traceback", failed.stderr)
        self.assertEqual(list(self.rootfs.iterdir()), [])
        after = self.generate(0)
        self.assert_unchanged(self.compare(before, after))


if __name__ == "__main__":
    unittest.main()
