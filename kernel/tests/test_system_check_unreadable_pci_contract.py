# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for System Check with an unreadable PCI directory."""
from __future__ import annotations

from contextlib import contextmanager

import errno
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    loader = SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


BASE = load("unreadable_pci_fixture", ROOT / "kernel/tests/test_system_check_other_pci_devices_contract.py")
HW = load("unreadable_pci_hwcheck", ROOT / "kernel/systemd-image/wcos-hwcheck.py")
CMP = load("unreadable_pci_compare", ROOT / "kernel/systemd-image/wcos_system_check_compare.py")


class SystemCheckUnreadablePCIContract(unittest.TestCase):
    def setUp(self):
        self.f = BASE.SystemCheckOtherPCIDevicesContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.addCleanup(self.restore)
        self.f.add("0x030000", vendor="0x1002", device="0x73ff", driver="amdgpu")
        self.f.add("0x080501", driver="rtsx_pci")

    def restore(self):
        if self.f.pci.exists():
            self.f.pci.chmod(0o755)

    def saved(self, result):
        bundle = Path(result["bundle_dir"])
        return (
            json.loads((bundle / "report.json").read_text(encoding="utf-8")),
            (bundle / "summary.txt").read_text(encoding="utf-8"),
        )

    def assert_unreadable(self, report, summary):
        gpus = report["details"]["hw_report"]["sections"]["hwcheck"]["gpus"]
        self.assertEqual(gpus["pci_directory_status"], "unreadable")
        self.assertEqual(gpus["status"], "warn")
        self.assertEqual(gpus["best_tier"], "unknown")
        self.assertEqual(gpus["devices"], [])
        self.assertEqual(
            report["details"]["modules_and_firmware"]["other_pci_devices"]["status"],
            "unreadable",
        )
        self.assertIn(report["checks"]["hw_preflight"]["status"], ("warn", "fail"))
        self.assertIn(report["overall_status"], ("warn", "fail"))
        self.assertIn("pci_directory=unreadable", report["checks"]["modules_and_firmware"]["summary"])
        self.assertIn("pci_directory=unreadable", summary)

    @contextmanager
    def denied(self, error):
        original_iter = Path.iterdir
        original_list = os.listdir
        original_scan = os.scandir
        pci = self.f.pci

        def blocked(path):
            return isinstance(path, (str, os.PathLike)) and Path(path) == pci

        def iterdir(path):
            if path == pci:
                raise error
            return original_iter(path)

        def listdir(path="."):
            if blocked(path):
                raise error
            return original_list(path)

        def scandir(path="."):
            if blocked(path):
                raise error
            return original_scan(path)

        with mock.patch.object(Path, "iterdir", iterdir), \
                mock.patch.object(os, "listdir", listdir), \
                mock.patch.object(os, "scandir", scandir):
            yield

    def test_readable_and_missing_directories_keep_previous_behavior(self):
        report, summary = self.saved(self.f.run_check())
        gpus = report["details"]["hw_report"]["sections"]["hwcheck"]["gpus"]
        self.assertEqual(gpus["count"], 1)
        self.assertNotIn("pci_directory_status", gpus)
        self.assertNotIn("pci_directory=unreadable", summary)
        self.assertEqual(
            report["details"]["modules_and_firmware"]["other_pci_devices"]["status"], "detected"
        )

        shutil.rmtree(self.f.pci)
        gpus = HW.inspect_gpus(self.f.sysfs)
        self.assertEqual(gpus["count"], 0)
        self.assertEqual(gpus["best_tier"], "none")
        self.assertNotIn("pci_directory_status", gpus)

    def test_listing_errors_produce_saved_report(self):
        before, _ = self.saved(self.f.run_check())
        for code in (errno.EACCES, errno.EIO):
            with self.subTest(code=code):
                error = OSError(code, "SyntheticPCIReadError", str(self.f.pci))
                with self.denied(error):
                    report, summary = self.saved(self.f.run_check())
                    human = HW.format_human(HW.run_preflight(
                        self.f.sysfs, self.f.proc, self.f.dev, self.f.root, 0, 0,
                    ))
                self.assert_unreadable(report, summary)
                self.assertIn("PCI directory unreadable", human)
                self.assertNotIn("SyntheticPCIReadError", json.dumps(report) + summary)
                a = CMP.validate(before, "before report")
                b = CMP.validate(report, "after report")
                comparison = CMP.compare(a, b)
                self.assertEqual(comparison["drivers"]["other_pci_devices"]["change"], "unknown")
                self.assertEqual(comparison["drivers"]["other_pci_devices"]["devices"], [])

    @unittest.skipIf(os.geteuid() == 0, "root can read directories without permission bits")
    def test_cli_saves_report_when_directory_permissions_deny_reading(self):
        drm = self.f.sysfs / "class/drm/card0"
        drm.mkdir(parents=True)
        for index, mode in enumerate((0, 0o111)):
            with self.subTest(mode=oct(mode)):
                self.f.pci.chmod(mode)
                try:
                    proc = subprocess.run(
                        [
                            sys.executable, str(ROOT / "kernel/systemd-image/wcos_system_check.py"),
                            "--out-dir", str(self.f.output),
                            "--desktop-dir", str(self.f.root),
                            "--tmp-dir", str(self.f.root),
                            "--timestamp", f"20261227T15000{index}Z",
                            "--sysfs-root", str(self.f.sysfs),
                            "--proc-root", str(self.f.proc),
                            "--dev-root", str(self.f.dev),
                            "--firmware-root", str(self.f.firmware),
                            "--no-live-dmesg", "--json",
                        ],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                finally:
                    self.restore()
                self.assertEqual(proc.returncode, 0, proc.stderr)
                report = json.loads(proc.stdout)
                bundle = self.f.output / f"wcos-system-check-20261227T15000{index}Z"
                summary = (bundle / "summary.txt").read_text(encoding="utf-8")
                self.assertEqual(json.loads((bundle / "report.json").read_text(encoding="utf-8")), report)
                self.assert_unreadable(report, summary)
                self.assertEqual(
                    report["details"]["hw_report"]["sections"]["hwcheck"]["gpus"]["drm_cards"],
                    ["card0"],
                )


if __name__ == "__main__":
    unittest.main()
