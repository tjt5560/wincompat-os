#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for comparing System Check reports with local saved reports.

Suggested smoke ID: shell.system-check-compare-safety-contract
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"

HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage as C;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn enc(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let current = Path::new(&args[1]);
    let saved = Path::new(&args[2]);
    let mode = args[3].as_str();
    let mut view = SystemCheckViewModel::default();

    if mode == "consent" {
        assert!(!view.can_compare(C::Confirmed));
        assert!(view.compare_saved(C::Confirmed, Some(saved)).is_err());
        view.load_file(C::Confirmed, current).unwrap();
        let before = view.clone();
        for consent in [C::AwaitingConfirmation, C::Cancelled] {
            assert!(!view.can_compare(consent));
            assert!(view.compare_saved(consent, Some(saved)).is_err());
            assert!(view.compare_saved(consent, None).is_err());
            assert_eq!(view, before);
        }
        assert!(view.can_compare(C::Confirmed));
        view.compare_saved(C::Confirmed, Some(saved)).unwrap();
        assert!(view.comparison().is_some());
        let revision = view.report_revision();
        view.load_file(C::Confirmed, current).unwrap();
        assert_ne!(view.report_revision(), revision);
        assert!(view.comparison().is_none());
        view.compare_saved(C::Confirmed, Some(saved)).unwrap();
        view.hide_comparison();
        assert!(view.comparison().is_none());
        view.compare_saved(C::Confirmed, Some(saved)).unwrap();
        view.dispatch(E::Close).unwrap();
        assert!(view.comparison().is_none());
        assert!(!view.can_compare(C::Confirmed));
        assert!(view.compare_saved(C::Confirmed, Some(saved)).is_err());
        println!("ok");
        return;
    }

    view.load_file(C::Confirmed, current).unwrap();
    if mode == "acknowledged" {
        view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    } else if mode == "declined" {
        view.dispatch(E::DeclineTrustNotice).unwrap();
    }
    let before = view.snapshot();
    let result = view.compare_saved(C::Confirmed, Some(saved));
    assert_eq!(view.snapshot(), before);
    println!("{}", if result.is_ok() { "ok" } else { "error" });
    if let Some(comparison) = view.comparison() {
        for row in std::iter::once(&comparison.overall).chain(comparison.checks.iter()) {
            println!(
                "row\t{}\t{}\t{}\t{}",
                enc(&row.label), enc(&row.saved), enc(&row.current), enc(row.change)
            );
        }
    }
    println!("message\t{}", enc(view.comparison_message()));

    let compared = view.clone();
    view.compare_saved(C::Confirmed, None).unwrap();
    assert_eq!(view, compared);
    assert_eq!(view.snapshot(), before);
    if mode == "acknowledged" {
        assert!(view.dispatch(E::Export).unwrap().is_some());
    } else {
        assert!(view.dispatch(E::Export).is_err());
    }
}
"""


class SystemCheckCompareSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-system-check-compare-")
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
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=self.base)
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def launcher(self, checks, details=None):
        return {
            "schema": "wcos-system-check-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "pii_scrubbed": True,
            "report_path": str(self.dir / "report.json"),
            "checks": {
                key: {"status": status, "summary": "Synthetic check."}
                for key, status in checks.items()
            },
            "details": details or {},
        }

    def legacy(self, checks):
        return {
            "pii_scrubbed": True,
            "report_path": str(self.dir / "report.json"),
            "checks": [
                {"id": key, "title": key, "status": status, "detail": "Synthetic check."}
                for key, status in checks
            ],
        }

    def write(self, name, report):
        path = self.dir / name
        path.write_text(
            report if isinstance(report, str) else json.dumps(report),
            encoding="utf-8",
        )
        path.chmod(0o600)
        return path

    def run_view(self, current, saved, mode="default"):
        current_path = self.write("current.json", current)
        saved_path = saved if isinstance(saved, Path) else self.write("saved.json", saved)
        before = {
            p.name: p.read_bytes()
            for p in self.dir.iterdir()
            if p.is_file() and not p.is_symlink()
        }
        result = subprocess.run(
            [str(self.binary), str(current_path), str(saved_path), mode],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        after = {
            p.name: p.read_bytes()
            for p in self.dir.iterdir()
            if p.is_file() and not p.is_symlink()
        }
        self.assertEqual(before, after)
        lines = result.stdout.splitlines()
        rows = {}
        message = ""
        for line in lines[1:]:
            parts = line.split("\t")
            values = [bytes.fromhex(p).decode("utf-8") for p in parts[1:]]
            if parts[0] == "row":
                rows[values[0]] = tuple(values[1:])
            elif parts[0] == "message":
                message = values[0]
        return lines[0], rows, message

    def test_01_compares_overall_and_individual_checks(self):
        saved = self.launcher({
            "security_check": "fail",
            "hw_report": "pass",
            "display_caps": "warn",
        })
        current = self.launcher({
            "display_caps": "warn",
            "hw_report": "pass",
            "security_check": "pass",
        })
        for mode in ("default", "acknowledged", "declined"):
            with self.subTest(mode=mode):
                status, rows, message = self.run_view(current, saved, mode)
                self.assertEqual(status, "ok")
                self.assertEqual(message, "")
                self.assertEqual(rows, {
                    "Overall status": ("Failed", "Warning", "Changed"),
                    "Display capabilities (display_caps)": ("Warning", "Warning", "Unchanged"),
                    "Hardware report (hw_report)": ("Passed", "Passed", "Unchanged"),
                    "Security (security_check)": ("Failed", "Passed", "Changed"),
                    "USB interface drivers": ("Unknown", "Unknown", "Unknown"),
            "PCI device drivers": ("Unknown", "Unknown", "Unknown"),
            "Audio card drivers": ("Unknown", "Unknown", "Unknown"),
            "Webcam drivers": ("Unknown", "Unknown", "Unknown"),
            "Input device drivers": ("Unknown", "Unknown", "Unknown"),
            "Display connectors": ("Unknown", "Unknown", "Unknown"),
            "Bluetooth adapter drivers": ("Unknown", "Unknown", "Unknown"),
            "Network interface drivers": ("Unknown", "Unknown", "Unknown"),
            "Storage device drivers": ("Unknown", "Unknown", "Unknown"),
                })

    def test_02_missing_and_skipped_checks_are_unknown(self):
        saved = self.launcher(
            {
                "hw_report": "skip",
                "security_check": "pass",
                "compat_check": "not_installed",
                "sleep_check": "pass",
                "old_check": "pass",
            },
            {"hw_report": {"hwcheck": {
                "gpus": {"status": "skip"},
                "disk": {"status": "pass"},
            }}},
        )
        current = self.launcher(
            {
                "hw_report": "pass",
                "security_check": "skip",
                "compat_check": "not_installed",
                "sleep_check": "pass",
                "new_check": "pass",
            },
            {"hw_report": {"hwcheck": {
                "gpus": {"status": "pass"},
                "disk": {"status": "skip"},
            }}},
        )
        status, rows, _ = self.run_view(current, saved)
        self.assertEqual(status, "ok")
        self.assertEqual(rows, {
            "Overall status": ("Unknown", "Unknown", "Unknown"),
            "Hardware report (hw_report)": ("Unknown", "Passed", "Unknown"),
            "Security (security_check)": ("Passed", "Unknown", "Unknown"),
            "Windows app compatibility (compat_check)": ("Unknown", "Unknown", "Unknown"),
            "Sleep and power (sleep_check)": ("Passed", "Passed", "Unchanged"),
            "Graphics hardware (gpu-details)": ("Unknown", "Passed", "Unknown"),
            "Storage space (storage-details)": ("Passed", "Unknown", "Unknown"),
            "new_check": ("Unknown", "Passed", "Unknown"),
            "old_check": ("Passed", "Unknown", "Unknown"),
            "USB interface drivers": ("Unknown", "Unknown", "Unknown"),
            "PCI device drivers": ("Unknown", "Unknown", "Unknown"),
            "Audio card drivers": ("Unknown", "Unknown", "Unknown"),
            "Webcam drivers": ("Unknown", "Unknown", "Unknown"),
            "Input device drivers": ("Unknown", "Unknown", "Unknown"),
            "Display connectors": ("Unknown", "Unknown", "Unknown"),
            "Bluetooth adapter drivers": ("Unknown", "Unknown", "Unknown"),
            "Network interface drivers": ("Unknown", "Unknown", "Unknown"),
            "Storage device drivers": ("Unknown", "Unknown", "Unknown"),
        })

    def test_03_legacy_reports_and_duplicate_checks(self):
        saved = self.legacy([("gpu", "pass"), ("audio", "fail")])
        current = self.legacy([("audio", "fail"), ("gpu", "warn")])
        status, rows, _ = self.run_view(current, saved)
        self.assertEqual(status, "ok")
        self.assertEqual(rows["Overall status"], ("Failed", "Failed", "Unchanged"))
        self.assertEqual(rows["gpu"], ("Passed", "Warning", "Changed"))
        self.assertEqual(rows["audio"], ("Failed", "Failed", "Unchanged"))

        duplicate = self.legacy([("gpu", "pass"), ("gpu", "fail")])
        status, rows, _ = self.run_view(current, duplicate)
        self.assertEqual(status, "ok")
        self.assertEqual(rows["gpu"], ("Unknown", "Warning", "Unknown"))

        launcher = self.launcher({"gpu": "pass", "audio": "pass"})
        status, rows, _ = self.run_view(current, launcher)
        self.assertEqual(status, "ok")
        self.assertEqual(rows["gpu"], ("Passed", "Warning", "Changed"))

    def test_04_consent_reload_and_close(self):
        report = self.launcher({"hw_report": "pass"})
        status, _, _ = self.run_view(report, report, "consent")
        self.assertEqual(status, "ok")

    def test_05_invalid_files_and_cancellation_keep_current_report(self):
        current = self.launcher({"hw_report": "pass"})
        unscrubbed = self.launcher({"hw_report": "fail"})
        unscrubbed["pii_scrubbed"] = False
        link = self.dir / "link.json"
        target = self.write("target.json", current)
        link.symlink_to(target)
        folder = self.dir / "folder.json"
        folder.mkdir()
        invalid = [
            "not json",
            "{}",
            unscrubbed,
            self.launcher({"hw_report": "unrecognized"}),
            link,
            folder,
            self.dir / "missing.json",
            Path("relative.json"),
            Path("https://example.invalid/report.json"),
        ]
        for index, saved in enumerate(invalid):
            with self.subTest(index=index):
                status, rows, message = self.run_view(current, saved, "acknowledged")
                self.assertEqual(status, "error")
                self.assertEqual(rows, {})
                self.assertIn("current report is unchanged", message)
                self.assertNotIn(str(self.dir), message)

    def test_06_window_is_local_read_only_and_keyboard_accessible(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        view = (SRC / "system_check_view.rs").read_text(encoding="utf-8")
        chooser = window.split("// BEGIN System Check comparison chooser", 1)[1]
        chooser = chooser.split("// END System Check comparison chooser", 1)[0]
        start = view.index("pub fn compare_saved(")
        end = view.index("pub fn hide_comparison(", start)
        model = view[start:end]
        self.assertIn("load_report_from_path(path)", model)
        self.assertLess(model.index("require_consent(consent)"), model.index("load_report_from_path"))

        self.assertIn('button("Compare with saved report")', window)
        self.assertIn("compare.set_focusable(true)", window)
        self.assertIn("me.choose_comparison()", window)
        self.assertIn("gtk::gdk::Key::Escape", chooser)
        self.assertIn("c.finish(None)", chooser)
        self.assertIn("connect_row_activated", chooser)
        self.assertIn("state.view.report_revision() != self.revision", chooser)
        self.assertIn('heading("Comparison with saved report (read-only)")', window)
        for section in (chooser, model):
            for forbidden in (
                "std::net", "TcpStream", "UdpSocket", "Command::new",
                "fs::write", "OpenOptions", "save_export", "AcknowledgeTrustNotice",
                "DeclineTrustNotice", "ResetTrustNotice", ".load_file(",
                "set_markup", "FileDialog",
            ):
                self.assertNotIn(forbidden, section)


if __name__ == "__main__":
    unittest.main()
