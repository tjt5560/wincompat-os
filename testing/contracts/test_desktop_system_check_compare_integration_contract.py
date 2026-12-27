#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration from generated System Check reports to the desktop comparison."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "shell/native/src"


def load_fixture():
    path = ROOT / "testing/contracts/test_firmware_system_check_integration_contract.py"
    spec = importlib.util.spec_from_file_location("desktop_system_check_firmware_fixture", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()

HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage as C;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn enc(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn blocked(view: &mut SystemCheckViewModel, saved: &Path, consent: C) {
    let before = view.clone();
    assert!(!view.can_compare(consent));
    for path in [saved, Path::new("/nonexistent-system-check-report.json")] {
        let error = view.compare_saved(consent, Some(path)).unwrap_err();
        assert!(error.contains("Confirm the Privacy & Trust notice"), "{}", error);
        assert_eq!(&*view, &before);
    }
    assert!(view.compare_saved(consent, None).is_err());
    assert_eq!(&*view, &before);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let current = Path::new(&args[1]);
    let saved = Path::new(&args[2]);
    let mut view = SystemCheckViewModel::default();

    for consent in [C::default(), C::AwaitingConfirmation, C::Cancelled] {
        assert!(view.load_file(consent, current).is_err());
        blocked(&mut view, saved, consent);
        assert!(view.comparison().is_none());
    }

    view.load_file(C::Confirmed, current).unwrap();
    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        blocked(&mut view, saved, consent);
        assert!(view.comparison().is_none());
    }

    let before = view.snapshot();
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    assert_eq!(view.snapshot(), before);
    assert!(view.comparison_message().is_empty());
    let comparison = view.comparison().expect("comparison");
    for row in std::iter::once(&comparison.overall).chain(comparison.checks.iter()) {
        println!("{}\t{}\t{}\t{}", enc(&row.label), enc(&row.saved),
                 enc(&row.current), enc(row.change));
    }

    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        blocked(&mut view, saved, consent);
    }
    let compared = view.clone();
    view.compare_saved(C::Confirmed, None).unwrap();
    assert_eq!(view, compared);
    assert_eq!(view.snapshot(), before);
    assert_eq!(view.dispatch(E::Export).unwrap_err(),
               "Acknowledge the privacy notice to enable Export.");
}
"""


class DesktopSystemCheckCompareIntegrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="wcos-desktop-system-check-build-")
        cls.addClassCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("geometry", "json", "system_check", "system_check_view",
                         "text", "theme", "wallpaper")
        ]
        harness = base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS, encoding="utf-8")
        cls.binary = base / "harness"
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        self.fixture = FIXTURE.FirmwareSystemCheckIntegrationContract(
            "test_staging_removal_and_restaging_change_diagnostics")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        f = self.fixture
        f.firmware.mkdir(parents=True)
        (f.firmware / "synthetic.bin").write_bytes(b"synthetic firmware")
        self.security_hook = f.base / "security_hook.py"
        self.set_security("pass")
        self.driver = f.sysfs / "bus/pci/devices/0000:00:02.0/driver"

    def set_security(self, status):
        payload = {"status": status, "summary": "Synthetic security result"}
        self.security_hook.write_text(f"print({json.dumps(json.dumps(payload))})\n")

    def generate(self):
        f = self.fixture
        f.counter += 1
        timestamp = f"20261227T1300{f.counter:02d}Z"
        result = f.ok(f.run_cmd(
            "wcos_system_check.py",
            "--out-dir", f.reports,
            "--usb-mount", f.base / "no-usb",
            "--desktop-dir", f.base / "desktop",
            "--tmp-dir", f.base,
            "--timestamp", timestamp,
            "--sysfs-root", f.sysfs,
            "--proc-root", f.proc,
            "--dev-root", f.dev,
            "--firmware-root", f.firmware,
            "--dmesg-file", f.dmesg,
            "--no-live-dmesg",
            "--compat-hook", f.hook,
            "--security-hook", self.security_hook,
            "--esp-dir", f.base / "no-esp",
            "--json"))
        path = f.reports / f"wcos-system-check-{timestamp}" / "report.json"
        self.assertEqual(json.loads(path.read_text()), json.loads(result.stdout))
        return path

    def report(self, path):
        return json.loads(path.read_text())

    def files(self):
        f = self.fixture
        result = {}
        for path in [f.reports, *sorted(f.reports.rglob("*"))]:
            st = path.lstat()
            result[str(path)] = (
                st.st_mode, st.st_mtime_ns, st.st_ino,
                path.read_bytes() if path.is_file() else None)
        return result

    def desktop(self, saved, current):
        before = self.files()
        result = subprocess.run(
            [str(self.binary), str(current), str(saved)],
            cwd=self.fixture.base, env=self.fixture.env,
            capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(before, self.files())
        rows = {}
        for line in result.stdout.splitlines():
            label, *values = [bytes.fromhex(part).decode("utf-8") for part in line.split("\t")]
            self.assertNotIn(label, rows)
            rows[label] = tuple(values)
        return rows

    def pci_label(self, path):
        device = self.report(path)["details"]["modules_and_firmware"]["pci_devices"][0]
        return (
            f'PCI {device["subsystem"]}, vendor {device["vendor"]}, '
            f'device {device["device"]}'
        )

    def assert_changes(self, rows, expected):
        changed = {label: values for label, values in rows.items()
                   if values[2] == "Changed"}
        self.assertEqual(changed, expected, rows)
        self.assertIn("Overall status", rows)

    def test_driver_unbinding_and_rebinding_are_shown(self):
        before = self.generate()
        self.driver.unlink()
        unbound = self.generate()
        self.driver.symlink_to(self.fixture.base / "drivers/synthetic_gpu")
        rebound = self.generate()

        first = self.report(before)["details"]["modules_and_firmware"]["pci_devices"][0]
        second = self.report(unbound)["details"]["modules_and_firmware"]["pci_devices"][0]
        self.assertEqual((first["driver"], first["bound"]), ("synthetic_gpu", True))
        self.assertEqual((second["driver"], second["bound"]), (None, False))

        labels = ("Drivers and firmware (modules_and_firmware)",
                  "Graphics drivers (gpu-details)")
        rows = self.desktop(before, unbound)
        pci = self.pci_label(before)
        expected = {label: ("Passed", "Warning", "Changed") for label in labels}
        expected[pci] = ("synthetic_gpu", "No driver", "Changed")
        self.assert_changes(rows, expected)
        self.assertEqual(rows["Security (security_check)"], ("Passed", "Passed", "Unchanged"))

        rows = self.desktop(unbound, rebound)
        expected = {label: ("Warning", "Passed", "Changed") for label in labels}
        expected[pci] = ("No driver", "synthetic_gpu", "Changed")
        self.assert_changes(rows, expected)
        self.assert_changes(self.desktop(before, rebound), {})

    def test_security_changes_are_shown_in_both_directions(self):
        before = self.generate()
        self.set_security("fail")
        failed = self.generate()
        self.set_security("warn")
        warned = self.generate()
        self.set_security("pass")
        restored = self.generate()

        label = "Security (security_check)"
        cases = (
            (before, failed, "pass", "fail", ("Passed", "Failed", "Changed")),
            (failed, warned, "fail", "warn", ("Failed", "Warning", "Changed")),
            (warned, restored, "warn", "pass", ("Warning", "Passed", "Changed")),
        )
        for saved, current, old, new, expected in cases:
            with self.subTest(saved=old, current=new):
                self.assertEqual(self.report(saved)["checks"]["security_check"]["status"], old)
                self.assertEqual(self.report(current)["checks"]["security_check"]["status"], new)
                rows = self.desktop(saved, current)
                self.assert_changes(rows, {label: expected})
                cli = self.fixture.compare(saved, current)
                self.assertEqual(set(cli["checks"]), {"security_check"})
                expected_cli = {
                        ("pass", "fail"): "regression",
                        ("fail", "warn"): "improved",
                        ("warn", "pass"): "resolved",
                    }[(old, new)]
                self.assertEqual(cli["checks"]["security_check"]["change"], expected_cli)
        self.assert_changes(self.desktop(before, restored), {})

    def test_simultaneous_driver_and_security_changes_are_shown(self):
        before = self.generate()
        self.driver.unlink()
        self.set_security("fail")
        after = self.generate()
        rows = self.desktop(before, after)
        self.assert_changes(rows, {
            self.pci_label(before): ("synthetic_gpu", "No driver", "Changed"),
            "Drivers and firmware (modules_and_firmware)": ("Passed", "Warning", "Changed"),
            "Graphics drivers (gpu-details)": ("Passed", "Warning", "Changed"),
            "Security (security_check)": ("Passed", "Failed", "Changed"),
        })
        self.assertEqual(rows["Overall status"], ("Failed", "Failed", "Unchanged"))

    def test_switching_between_bound_drivers_is_recorded_by_command_line_comparison(self):
        before = self.generate()
        replacement = self.fixture.base / "drivers/synthetic_gpu_alt"
        replacement.mkdir()
        self.driver.unlink()
        self.driver.symlink_to(replacement)
        after = self.generate()
        device = self.report(after)["details"]["modules_and_firmware"]["pci_devices"][0]
        self.assertEqual((device["driver"], device["bound"]), ("synthetic_gpu_alt", True))
        cli = self.fixture.compare(before, after)
        self.assertEqual(cli["drivers"]["change"], "changed")
        # The check statuses stay passed, but the PCI driver itself changed.
        self.assert_changes(self.desktop(before, after), {
            self.pci_label(before): ("synthetic_gpu", "synthetic_gpu_alt", "Changed"),
        })


if __name__ == "__main__":
    unittest.main()
