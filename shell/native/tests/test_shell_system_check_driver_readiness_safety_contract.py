#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract for the read-only driver readiness section of System Check.

Suggested smoke ID: shell.system-check-driver-readiness-safety-contract
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"

def generate(repo: Path, base: Path) -> dict:
    for name in ("out", "sys", "proc", "dev", "fw"):
        (base / name).mkdir(exist_ok=True)
    for slot, cls, driver in (
        ("0000:00:02.0", "0x020000", True),
        ("0000:00:03.0", "0x040300", False),
        ("0000:00:04.0", "0x010802", True),
    ):
        dev = base / "sys/bus/pci/devices" / slot
        dev.mkdir(parents=True, exist_ok=True)
        (dev / "class").write_text(cls)
        (dev / "vendor").write_text("0x1234")
        (dev / "device").write_text("0x5678")
        if driver:
            (dev / "driver").mkdir(exist_ok=True)
    thermal = base / "sys/class/thermal/thermal_zone0"
    thermal.mkdir(parents=True, exist_ok=True)
    (thermal / "type").write_text("acpitz")
    (thermal / "temp").write_text("45500")
    dmesg = base / "dmesg"
    dmesg.write_text("")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [
        sys.executable, "-B", str(repo / "kernel/systemd-image/wcos_system_check.py"),
        "--json", "--out-dir", str(base / "out"),
        "--sysfs-root", str(base / "sys"), "--proc-root", str(base / "proc"),
        "--dev-root", str(base / "dev"), "--firmware-root", str(base / "fw"),
        "--dmesg-file", str(dmesg), "--no-live-dmesg",
        "--timestamp", "20261227T090000Z",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout)
    return json.loads(result.stdout)



HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn enc(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(String::as_str).unwrap_or("");
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut view = SystemCheckViewModel::default();
    assert!(view.load_json(SystemCheckConsentStage::AwaitingConfirmation, &raw).is_err());
    assert!(view.snapshot().driver_readiness.is_none());
    let mut previous = None;
    for file in [false, true] {
        let loaded = if file {
            view.load_file(SystemCheckConsentStage::Confirmed, Path::new(path))
        } else {
            view.load_json(SystemCheckConsentStage::Confirmed, &raw)
        };
        if let Err(e) = loaded {
            println!("error\t{}", enc(&e));
            return;
        }
        let snap = view.snapshot();
        if file {
            assert_eq!(previous, Some(snap.driver_readiness.clone()));
        }
        previous = Some(snap.driver_readiness.clone());
        assert!(!snap.export_action.enabled);
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::DeclineTrustNotice).unwrap();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::ResetTrustNotice).unwrap();
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::AcknowledgeTrustNotice).unwrap();
        assert!(view.snapshot().export_action.enabled);
        let exported = view.dispatch(E::Export).unwrap().unwrap();
        if !file {
            println!("ok");
            println!("headline\t{}", enc(&snap.headline));
            println!("location\t{}", enc(&snap.location));
            for row in &snap.subsystems {
                println!("badge\t{}\t{}\t{}", enc(row.label), enc(row.badge), enc(&row.detail));
            }
            for hint in &snap.remediation_hints {
                println!("hint\t{}", enc(&hint.display_text()));
            }
            if let Some(driver) = &snap.driver_readiness {
                println!("driver_error\t{}", enc(if driver.error { "yes" } else { "no" }));
                for line in &driver.lines {
                    println!("driver\t{}", enc(line));
                }
            }
            println!("export\t{}", enc(&exported));
        }
        view.dispatch(E::DeclineTrustNotice).unwrap();
        assert!(view.dispatch(E::Export).is_err());
    }
    assert!(view.load_json(SystemCheckConsentStage::Confirmed, "{}").is_err());
    assert!(view.snapshot().driver_readiness.is_none());
    view.load_json(SystemCheckConsentStage::Confirmed, &raw).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().driver_readiness.is_none());
}
"""


def verified():
    return {
        "status": "pass",
        "readiness": "verified",
        "mode": "staged",
        "active_slot": "a",
        "inactive_slot": "b",
        "active_driver": "nvidia-open",
        "inactive_driver": "nvidia-open",
        "kernel_release": "7.3.10-wcos",
        "extension": "wcos-nvidia-open-580.1-7.3.10-wcos",
        "verified": True,
        "summary": "Inactive slot B has a verified NVIDIA driver extension matching kernel 7.3.10-wcos.",
        "remediation": None,
    }


class SystemCheckDriverReadinessSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-driver-readiness-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name)
        cls.generated = generate(REPO, cls.base)
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        modules = []
        for name in ("geometry", "json", "system_check", "system_check_view", "text", "theme", "wallpaper"):
            modules.append(f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};")
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n" + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def passing_report(self):
        report = copy.deepcopy(self.generated)
        report["overall_status"] = "pass"
        report["checks"] = {
            key: {"status": "pass", "summary": "Synthetic check passed."}
            for key in report["checks"]
        }
        for key in ("gpu", "network", "audio", "storage", "input", "acpi"):
            report["checks"][key] = {"status": "pass", "summary": "Synthetic check passed."}
        report["details"] = {}
        report["remediation_hints"] = []
        return report

    def with_driver(self, driver):
        report = self.passing_report()
        report["details"] = {"ab_driver_readiness": driver}
        return report

    def view(self, report):
        path = self.base / "input.json"
        path.write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
        path.chmod(0o600)
        result = subprocess.run([str(self.binary), str(path)], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = {}
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            out.setdefault(parts[0], []).append([bytes.fromhex(p).decode("utf-8") for p in parts[1:]])
        return out

    def lines(self, out):
        self.assertIn("ok", out, out)
        return [row[0] for row in out.get("driver", [])]

    def assert_driver_error(self, report):
        out = self.view(report)
        lines = self.lines(out)
        self.assertEqual(out.get("driver_error"), [["yes"]], out)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("Error:"), lines)
        self.assertNotIn("PASS", lines[0])
        self.assertNotEqual(out["headline"], [["All checks passed."]])

    def test_01_generated_launcher_report(self):
        driver = self.generated["details"]["ab_driver_readiness"]
        out = self.view(self.generated)
        lines = self.lines(out)
        self.assertEqual(out["driver_error"], [["no"]])
        self.assertEqual(lines[0], "Status: SKIPPED — Not checked")
        self.assertIn("Active slot: Not reported", lines)
        self.assertIn("Inactive slot: Not reported", lines)
        self.assertIn("Summary: " + driver["summary"], lines)
        self.assertFalse(any(line.startswith("Remediation:") for line in lines))

    def test_02_verified_and_not_required(self):
        out = self.view(self.with_driver(verified()))
        self.assertEqual(out["driver_error"], [["no"]])
        self.assertEqual(
            self.lines(out),
            [
                "Status: PASS — Verified",
                "Active slot (slot A): nvidia-open",
                "Inactive slot (slot B): nvidia-open",
                "Summary: " + verified()["summary"],
            ],
        )
        self.assertEqual(out["headline"], [["All checks passed."]])

        candidate = dict(verified(), mode="candidate", active_slot="b", inactive_slot="a",
                         active_driver="nvidia-580", inactive_driver="nvidia-580")
        lines = self.lines(self.view(self.with_driver(candidate)))
        self.assertIn("Active slot (slot B): nvidia-580", lines)
        self.assertIn("Inactive slot, proposed update (slot A): nvidia-580", lines)

        nouveau = dict(verified(), readiness="not_required", active_driver="nouveau",
                       inactive_driver="nouveau", verified=False, kernel_release=None,
                       extension=None, summary="Both slots use nouveau.")
        out = self.view(self.with_driver(nouveau))
        self.assertEqual(out["driver_error"], [["no"]])
        self.assertEqual(self.lines(out)[0], "Status: PASS — NVIDIA driver extension not required")

    def test_03_warnings_show_remediation(self):
        for readiness, label in (("blocked", "Blocked"), ("unknown", "Unknown"), ("unavailable", "Unavailable")):
            with self.subTest(readiness=readiness):
                driver = dict(verified(), status="warn", readiness=readiness, verified=False,
                              inactive_driver=None, summary="The inactive driver needs attention.",
                              remediation="Stay on the current system.")
                out = self.view(self.with_driver(driver))
                self.assertEqual(out["driver_error"], [["no"]])
                lines = self.lines(out)
                self.assertEqual(lines[0], f"Status: WARN — {label}")
                self.assertIn("Inactive slot (slot B): Not reported", lines)
                self.assertIn("Summary: The inactive driver needs attention.", lines)
                self.assertIn("Remediation: Stay on the current system.", lines)
                self.assertNotEqual(out["headline"], [["All checks passed."]])

    def test_04_malformed_data_is_an_error(self):
        for bad in (None, [], "ready", True, 1, {}):
            with self.subTest(value=bad):
                self.assert_driver_error(self.with_driver(bad))
        for key in verified():
            with self.subTest(missing=key):
                driver = verified()
                del driver[key]
                self.assert_driver_error(self.with_driver(driver))
            with self.subTest(wrong_type=key):
                driver = verified()
                driver[key] = ["unexpected"]
                self.assert_driver_error(self.with_driver(driver))
        changes = [
            ("status", "ready"),
            ("status", "warn"),
            ("readiness", "blocked"),
            ("mode", "other"),
            ("active_slot", "c"),
            ("inactive_slot", "a"),
            ("active_slot", None),
            ("active_driver", "other-driver"),
            ("inactive_driver", None),
            ("verified", False),
            ("verified", "true"),
            ("extension", None),
            ("summary", ""),
            ("summary", "\u202e"),
            ("summary", "x" * 2049),
            ("remediation", 5),
            ("remediation", "Unexpected remediation for a passing check."),
        ]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.assert_driver_error(self.with_driver(dict(verified(), **{key: value})))
        inconsistent = dict(verified(), status="warn", readiness="blocked", verified=True)
        self.assert_driver_error(self.with_driver(inconsistent))

        legacy = {
            "pii_scrubbed": True,
            "report_path": str(self.base / "legacy.json"),
            "items": [{"id": "gpu", "title": "Graphics", "status": "pass", "detail": "Ready"}],
            "details": {"ab_driver_readiness": None},
        }
        self.assert_driver_error(legacy)

        raw = json.dumps(self.with_driver(verified()))
        duplicate = raw.replace('"readiness": "verified"', '"readiness": "blocked", "readiness": "verified"', 1)
        self.assertIn("error", self.view(duplicate))

    def test_05_plain_text_and_privacy(self):
        markup = '<b>Driver</b> & <a href="example">details</a>'
        driver = dict(verified(), status="warn", readiness="blocked", verified=False,
                      summary=markup + " /home/alice/private",
                      remediation="<i>Check</i> /root/private")
        out = self.view(self.with_driver(driver))
        lines = self.lines(out)
        self.assertEqual(out["driver_error"], [["no"]])
        self.assertIn("Summary: " + markup + " /<user-dir>/private", lines)
        self.assertNotIn("alice", "\n".join(lines))
        self.assertNotIn("/root", "\n".join(lines))

        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]
        start = window.index("clear(&self.driver_readiness);")
        end = window.index("clear(&self.hints);", start)
        section = window[start:end]
        self.assertIn("Some(driver) if confirmed", section)
        self.assertIn("let text = label(line);", section)
        self.assertNotIn("button(", section)
        self.assertNotIn("set_markup", section)
        self.assertIn("gtk::Label::new(Some(text))", window)

    def test_06_older_reports_and_export_are_unchanged(self):
        old = self.passing_report()
        baseline = self.view(old)
        self.assertIn("ok", baseline)
        self.assertNotIn("driver", baseline)
        self.assertEqual(baseline["headline"], [["All checks passed."]])
        without_details = copy.deepcopy(old)
        del without_details["details"]
        self.assertEqual(self.view(without_details), baseline)

        current = self.view(self.with_driver(verified()))
        self.assertEqual(current, dict(baseline, driver=current["driver"], driver_error=[["no"]]))

        for key in ("checks", "items"):
            legacy = {
                "pii_scrubbed": True,
                "report_path": str(self.base / "legacy.json"),
                key: [
                    {"id": sub, "title": sub, "status": "pass", "detail": "Ready"}
                    for sub in ("gpu", "network", "audio", "storage", "input", "acpi")
                ],
            }
            out = self.view(legacy)
            self.assertIn("ok", out)
            self.assertNotIn("driver", out)
            self.assertEqual(out["headline"], [["All checks passed."]])
            self.assertEqual(self.view(dict(legacy, details=None)), out)


if __name__ == "__main__":
    unittest.main()
