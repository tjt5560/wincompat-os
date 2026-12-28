#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract: unreadable boot information is shown as unknown in System Check.

Suggested smoke ID: shell.system-check-unknown-boot-safety-contract
Covers shell/native/src/system_check.rs, shell/native/src/system_check_view.rs,
and shell/native/src/system_check_window.rs.
"""
from __future__ import annotations

import errno
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
MESSAGE = (
    "Boot information is unknown because the current user does not have permission "
    "to read the boot partition."
)

HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage as C;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn emit(kind: &str, value: &str) {
    let encoded: String = value.as_bytes().iter().map(|b| format!("{:02x}", b)).collect();
    println!("{}\t{}", kind, encoded);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = Path::new(&args[1]);
    let saved = Path::new(&args[2]);
    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        let mut view = SystemCheckViewModel::default();
        assert!(view.load_file(consent, path).is_err());
        assert!(view.boot_information().is_none());
        assert!(view.dispatch(E::Export).is_err());
    }
    let mut view = SystemCheckViewModel::default();
    if let Err(e) = view.load_file(C::Confirmed, path) {
        emit("error", &e);
        assert!(view.boot_information().is_none());
        return;
    }
    let summary = system_check::load_report_from_path(path).unwrap();
    emit("warnings", &summary.warn_count.to_string());
    emit("failures", &summary.fail_count.to_string());
    let snap = view.snapshot();
    emit("overall", &format!("{:?}", snap.overall));
    emit("headline", &snap.headline);
    if let Some(boot) = view.boot_information() {
        emit("badge", boot.badge);
        emit("detail", &boot.detail);
    }
    if let Some(driver) = &snap.driver_readiness {
        for line in &driver.lines {
            emit("driver", line);
        }
    }
    for row in &snap.subsystems {
        emit("subsystem", &format!("{}|{}", row.label, row.badge));
    }
    assert!(!snap.export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::DeclineTrustNotice).unwrap();
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    emit("export", &view.dispatch(E::Export).unwrap().unwrap());
    view.dispatch(E::ResetTrustNotice).unwrap();
    assert!(view.compare_saved(C::AwaitingConfirmation, Some(saved)).is_err());
    view.compare_saved(C::Confirmed, Some(saved)).unwrap();
    let comparison = view.comparison().unwrap();
    emit("comparison-overall", &comparison.overall.display_text());
    for row in &comparison.checks {
        emit("comparison", &row.display_text());
    }
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    let invalid = saved.with_file_name("invalid.json");
    assert!(view.load_file(C::Confirmed, &invalid).is_err());
    assert!(view.boot_information().is_none());
    view.load_file(C::Confirmed, path).unwrap();
    view.dispatch(E::Close).unwrap();
    assert!(view.boot_information().is_none());
}
"""


class SystemCheckUnknownBootSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-unknown-boot-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required")
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in (
                "geometry", "json", "system_check", "system_check_view",
                "text", "theme", "wallpaper",
            )
        ]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        cmd = [rustc, "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.write("invalid.json", "not json")

    def write(self, name, value):
        path = self.dir / name
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
        path.chmod(0o600)
        return path

    def report(self, status="warn", summary=MESSAGE, details=None, other="pass"):
        checks = {"security_check": {"status": other, "summary": "Synthetic security check."}}
        if status is not None:
            checks["boot_information"] = {"status": status, "summary": summary}
        return {
            "schema": "wcos-system-check-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "pii_scrubbed": True,
            "report_path": str(self.dir / "report.json"),
            "checks": checks,
            "details": details or {},
        }

    def driver(self, status="warn", readiness="unknown", summary=MESSAGE, reason=None):
        data = {
            "status": status,
            "readiness": readiness,
            "mode": "staged",
            "active_slot": None,
            "inactive_slot": None,
            "active_driver": None,
            "inactive_driver": None,
            "kernel_release": None,
            "extension": None,
            "verified": False,
            "summary": summary,
            "remediation": None,
        }
        if reason is not None:
            data["reason"] = reason
        return data

    def run_report(self, report, saved=None):
        current = self.write("current.json", report)
        previous = self.write(
            "saved.json",
            self.report("pass", "Boot information is available.") if saved is None else saved,
        )
        result = subprocess.run(
            [str(self.binary), str(current), str(previous)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            kind, value = line.split("\t", 1)
            rows.setdefault(kind, []).append(bytes.fromhex(value).decode())
        return rows

    def boot_comparison(self, rows):
        matches = [line for line in rows.get("comparison", []) if "(boot_information)" in line]
        self.assertEqual(len(matches), 1, rows)
        return matches[0]

    def test_01_unreadable_boot_information_is_unknown(self):
        for reason in (None, "permission_denied"):
            with self.subTest(reason=reason):
                rows = self.run_report(self.report(details={
                    "ab_driver_readiness": self.driver(reason=reason),
                    "hw_report": {"sections": {
                        "ab_rollback": {"status": "unknown", "reason": "permission_denied"}
                    }},
                }))
                self.assertNotIn("error", rows)
                self.assertEqual(rows["badge"], ["UNKNOWN"])
                self.assertEqual(rows["detail"], [MESSAGE])
                self.assertEqual(rows["warnings"], ["0"])
                self.assertNotIn("Pass", rows["overall"])
                self.assertIn("Status: UNKNOWN — Boot information unreadable", rows["driver"])
                export = rows["export"][0]
                self.assertIn("Overall: UNKNOWN (1 passed, 0 warnings, 0 failed, 1 unknown)", export)
                self.assertIn(f"- Boot information: [UNKNOWN] {MESSAGE}", export)
                self.assertEqual(
                    self.boot_comparison(rows),
                    "Boot information (boot_information): saved Passed, current Unknown — Unknown",
                )
                self.assertIn("current Unknown", rows["comparison-overall"][0])

    def test_02_explicit_unknown_and_permission_details(self):
        cases = [
            self.report("unknown", "No boot data."),
            self.report("unknown", ""),
            self.report("warn", "Cannot read boot data.", {
                "hw_report": {"ab_rollback": {"status": "unknown", "reason": "permission_denied"}}
            }),
            self.report("warn", "Cannot read boot data.", {
                "ab_driver_readiness": self.driver(reason="permission_denied")
            }),
        ]
        for report in cases:
            with self.subTest(report=report):
                rows = self.run_report(report)
                self.assertEqual(rows.get("badge"), ["UNKNOWN"], rows)
                self.assertEqual(rows["warnings"], ["0"])

    def test_03_real_warnings_and_failures_are_preserved(self):
        for status, summary, badge in (
            ("warn", "Boot entries need attention.", "WARN"),
            ("fail", "Boot verification failed.", "FAIL"),
            ("fail", MESSAGE, "FAIL"),
            ("pass", "Boot information is available.", "PASS"),
        ):
            with self.subTest(status=status, summary=summary):
                rows = self.run_report(self.report(status, summary))
                self.assertEqual(rows.get("badge"), [badge], rows)
                self.assertEqual(rows["detail"], [summary])
                self.assertEqual(rows["warnings"], ["1" if status == "warn" else "0"])

        rows = self.run_report(self.report(other="warn"))
        self.assertEqual(rows["badge"], ["UNKNOWN"])
        self.assertEqual(rows["warnings"], ["1"])
        self.assertIn("Overall: WARN (0 passed, 1 warnings, 0 failed, 1 unknown)",
                      rows["export"][0])
        rows = self.run_report(self.report(other="fail"))
        self.assertEqual(rows["overall"], ["Some(Fail)"])
        self.assertEqual(rows["failures"], ["1"])

        rows = self.run_report(self.report(None, details={
            "ab_driver_readiness": self.driver(summary="Driver readiness is unknown.")
        }))
        self.assertNotIn("badge", rows)
        self.assertIn("Status: WARN — Unknown", rows["driver"])
        self.assertNotIn("Boot information:", rows["export"][0])

    def test_04_invalid_status_and_saved_unknown_report(self):
        rows = self.run_report(self.report("unexpected", "Invalid."))
        self.assertIn("error", rows)
        other = self.report(None)
        other["checks"]["security_check"]["status"] = "unknown"
        self.assertIn("error", self.run_report(other))
        rows = self.run_report(
            self.report("pass", "Boot information is available."),
            saved=self.report(),
        )
        self.assertEqual(
            self.boot_comparison(rows),
            "Boot information (boot_information): saved Unknown, current Passed — Unknown",
        )

    def test_05_matches_system_check_permission_result(self):
        path = REPO / "kernel/systemd-image/wcos_system_check.py"
        spec = importlib.util.spec_from_file_location("shell_unknown_boot_system_check", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(module)
        proc = self.dir / "proc"
        proc.mkdir()
        (proc / "cmdline").write_text("ro quiet\n", encoding="utf-8")
        esp = self.dir / "efi"
        esp.mkdir()
        error = PermissionError(errno.EACCES, "Permission denied", str(esp / "loader"))
        with mock.patch.object(module, "_assert_no_traversal_or_symlink", side_effect=error):
            result = module.inspect_ab_driver_readiness(proc_root=proc, esp_dir=esp)
        self.assertEqual(result["status"], "warn")
        self.assertEqual(result["readiness"], "unknown")
        self.assertEqual(result["reason"], "permission_denied")
        self.assertEqual(result["summary"], MESSAGE)
        rows = self.run_report(self.report(
            "warn", result["summary"], {"ab_driver_readiness": result}
        ))
        self.assertEqual(rows.get("badge"), ["UNKNOWN"], rows)
        self.assertIn("Status: UNKNOWN — Boot information unreadable", rows["driver"])

    def test_06_window_shows_boot_card_only_after_consent(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        start = window.index('card.set_widget_name("wcos-boot-information")')
        before = window[max(0, start - 500):start]
        self.assertIn("if confirmed {", before)
        self.assertIn("state.view.boot_information()", before)
        after = window[start:start + 2000]
        self.assertIn('heading("Boot information")', after)
        self.assertIn("gtk::Label::new(Some(boot.badge))", after)
        for name in ("system_check.rs", "system_check_view.rs", "system_check_window.rs"):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join((SRC / name).read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
