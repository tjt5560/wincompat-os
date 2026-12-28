#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional hardware security diagnostics in System Check.

Suggested smoke ID: shell.system-check-hardware-diagnostics-safety-contract
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"

HARNESS = r"""
use std::path::Path;
use system_check::SystemCheckConsentStage as C;
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn emit(kind: &str, value: &str) {
    let encoded: String = value.as_bytes().iter().map(|b| format!("{:02x}", b)).collect();
    println!("{}\t{}", kind, encoded);
}

fn main() {
    let bin = "/usr/bin/wcos-system-check";
    for consent in [C::AwaitingConfirmation, C::Cancelled] {
        for include in [false, true] {
            assert!(system_check::authorized_hardware_diagnostics_argv(
                consent, bin, None, include
            ).is_err());
        }
    }
    let default = system_check::authorized_hardware_diagnostics_argv(
        C::Confirmed, bin, None, false
    ).unwrap();
    assert_eq!(default, system_check::authorized_system_check_argv(C::Confirmed, bin, None).unwrap());
    assert!(!default.iter().any(|a| a == "--hardware-diagnostics"));
    let optional = system_check::authorized_hardware_diagnostics_argv(
        C::Confirmed, bin, None, true
    ).unwrap();
    let mut expected = default.clone();
    expected.push("--hardware-diagnostics".to_string());
    assert_eq!(optional, expected);

    let mut view = SystemCheckViewModel::default();
    for arg in std::env::args().skip(1) {
        emit("begin", "");
        let path = Path::new(&arg);
        for consent in [C::AwaitingConfirmation, C::Cancelled] {
            let mut fresh = SystemCheckViewModel::default();
            assert!(fresh.load_file(consent, path).is_err());
            assert!(fresh.snapshot().hardware_diagnostics.is_empty());
        }
        if let Err(e) = view.load_file(C::Confirmed, path) {
            emit("error", &e);
            assert!(view.snapshot().hardware_diagnostics.is_empty());
            assert!(view.dispatch(E::Export).is_err());
            continue;
        }
        let snap = view.snapshot();
        for line in &snap.hardware_diagnostics {
            emit("line", line);
        }
        emit("overall", &format!("{:?}", snap.overall));
        for row in &snap.subsystems {
            emit("subsystem", &format!("{}|{:?}|{}", row.label, row.verdict, row.detail));
        }
        assert!(!snap.export_action.enabled);
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::DeclineTrustNotice).unwrap();
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::AcknowledgeTrustNotice).unwrap();
        emit("export", &view.dispatch(E::Export).unwrap().unwrap());
        view.dispatch(E::ResetTrustNotice).unwrap();
        assert!(!view.snapshot().export_action.enabled);
        assert!(view.dispatch(E::Export).is_err());
        view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    }
    for line in system_check::missing_hardware_diagnostics() {
        emit("missing", &line);
    }
    view.dispatch(E::Close).unwrap();
    assert!(view.snapshot().hardware_diagnostics.is_empty());
}
"""


class SystemCheckHardwareDiagnosticsSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-hardware-diagnostics-")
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

    def load(self, relative, name):
        spec = importlib.util.spec_from_file_location(name, REPO / relative)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        spec.loader.exec_module(module)
        return module

    def collect(self, mixed=True):
        root = self.dir / ("mixed" if mixed else "full")
        files = {
            "proc/sys/kernel/randomize_va_space": "2",
            "proc/sys/kernel/kptr_restrict": "0" if mixed else "2",
            "proc/sys/kernel/yama/ptrace_scope": "1",
            "sys/kernel/security/lockdown": "none [integrity] confidentiality",
            "sys/devices/system/cpu/vulnerabilities/meltdown": "Mitigation: PrivateDetail",
            "sys/devices/system/cpu/vulnerabilities/spectre_v1": "Not affected",
        }
        if mixed:
            del files["proc/sys/kernel/yama/ptrace_scope"]
        for name, value in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n", encoding="utf-8")
        security = self.load("security/scanner-proto/security_system_check.py",
                             "shell_hardware_security_check")
        kernel = self.load("kernel/systemd-image/wcos_system_check.py",
                           "shell_hardware_kernel_check")
        return kernel.normalize_hardware_diagnostics(security.check_hardware_diagnostics(root))

    def report(self, data=None, legacy=False):
        report = (self.legacy([("storage", "pass")]) if legacy
                  else self.launcher({"storage": "pass"}))
        if data is not None:
            report["hardware_diagnostics"] = data
        return report

    def run_views(self, reports):
        paths = [self.write(f"report-{i}.json", r) for i, r in enumerate(reports)]
        before = {p.name: p.read_bytes() for p in paths}
        result = subprocess.run([str(self.binary), *map(str, paths)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {p.name: p.read_bytes() for p in paths})
        out = []
        for line in result.stdout.splitlines():
            kind, value = line.split("\t")
            if kind == "begin":
                out.append({})
                continue
            out[-1].setdefault(kind, []).append(bytes.fromhex(value).decode("utf-8"))
        self.assertEqual(len(out), len(reports))
        return out

    def lines(self, data):
        out = self.run_views([self.report(data)])[0]
        self.assertNotIn("error", out)
        return out.get("line", [])

    def test_01_collected_diagnostics_are_shown_and_exported_after_acknowledgement(self):
        mixed = self.collect()
        full = self.collect(mixed=False)
        baseline, shown, passed = self.run_views(
            [self.report(), self.report(mixed), self.report(full)])
        self.assertEqual(shown["line"], [
            "Diagnostic status: Warning. 3 passed, 1 warning, 1 unknown.",
            "Address-space randomization: Full (Pass).",
            "Kernel pointer restriction: Unrestricted (Warning).",
            "Process tracing (ptrace) restriction: Unknown (not reported).",
            "Kernel lockdown: Integrity (Pass).",
            "CPU mitigations: Mitigated (Pass).",
            "CPU, Mitigated: meltdown",
            "CPU, Not affected: spectre v1",
        ])
        self.assertEqual(passed["line"][0],
                         "Diagnostic status: Pass. 5 passed, 0 warnings, 0 unknown.")
        for out in (shown, passed):
            self.assertEqual(out["overall"], baseline["overall"])
            self.assertEqual(out["subsystem"], baseline["subsystem"])
            self.assertIn("Hardware security diagnostics:", out["export"][0])
            for line in out["line"]:
                self.assertIn(f"- {line}", out["export"][0])
            self.assertNotIn("PrivateDetail", json.dumps(out))

    def test_02_older_reports_remain_readable(self):
        data = self.collect()
        old, legacy, new_legacy = self.run_views([
            self.report(), self.report(legacy=True), self.report(data, legacy=True)])
        for out in (old, legacy):
            self.assertNotIn("error", out)
            self.assertNotIn("line", out)
            self.assertTrue(out["subsystem"])
            self.assertNotIn("Hardware security diagnostics", out["export"][0])
        self.assertEqual(legacy["subsystem"], new_legacy["subsystem"])
        self.assertEqual(new_legacy["line"], self.lines(data))
        missing = new_legacy["missing"]
        self.assertEqual(missing[0],
                         "Diagnostic status: Unknown. 0 passed, 0 warnings, 5 unknown.")

    def test_03_missing_or_invalid_sections_are_unknown(self):
        data = self.collect(mixed=False)
        variants = [None, [], "invalid", 3, False, {},
                    {"schema": "other", "checks": data["checks"]},
                    {"schema": data["schema"], "checks": "invalid"}]
        reports = []
        for value in variants:
            report = self.report()
            report["hardware_diagnostics"] = value
            reports.append(report)
        for out in self.run_views(reports):
            self.assertNotIn("error", out)
            self.assertEqual(out["line"][0],
                             "Diagnostic status: Unknown. 0 passed, 0 warnings, 5 unknown.")
            self.assertTrue(all("Unknown" in line for line in out["line"][1:]), out)

    def test_04_invalid_individual_checks_do_not_hide_valid_ones(self):
        data = self.collect(mixed=False)
        changed = copy.deepcopy(data)
        changed["checks"][0]["value"] = "PrivateDetail"
        changed["checks"][1]["status"] = "warn"
        changed["checks"].append(copy.deepcopy(changed["checks"][2]))
        changed["checks"][3] = {
            "id": "kernel_lockdown", "status": "unknown", "value": "unknown",
            "reason": "PrivateDetail",
        }
        changed["checks"][4]["vulnerabilities"] = []
        out = self.run_views([self.report(changed)])[0]
        self.assertEqual(out["line"][0],
                         "Diagnostic status: Unknown. 0 passed, 0 warnings, 5 unknown.")
        self.assertNotIn("PrivateDetail", json.dumps(out))

        partial = copy.deepcopy(data)
        del partial["checks"][1]
        lines = self.lines(partial)
        self.assertIn("Kernel pointer restriction: Unknown (not reported).", lines)
        self.assertIn("Address-space randomization: Full (Pass).", lines)
        self.assertTrue(lines[0].startswith("Diagnostic status: Unknown."))

    def test_05_cpu_details_and_fractional_counts_fail_closed(self):
        data = self.collect(mixed=False)
        variants = []
        for state in ("vulnerable", "unknown", "invalid"):
            item = copy.deepcopy(data)
            item["checks"][4]["vulnerabilities"][0]["state"] = state
            variants.append(self.report(item))
        for count in (-1, 129, True, "0", None):
            item = copy.deepcopy(data)
            item["checks"][4]["unrecognized_count"] = count
            variants.append(self.report(item))
        for raw_count in ("0.5", "0.0", "0e0"):
            raw = json.dumps(self.report(data))
            self.assertIn('"unrecognized_count": 0', raw)
            variants.append(raw.replace('"unrecognized_count": 0',
                                        '"unrecognized_count": ' + raw_count))
        duplicate = copy.deepcopy(data)
        duplicate["checks"][4]["vulnerabilities"].append(
            copy.deepcopy(duplicate["checks"][4]["vulnerabilities"][0]))
        variants.append(self.report(duplicate))
        for out in self.run_views(variants):
            self.assertNotIn("error", out)
            cpu = [line for line in out["line"] if line.startswith("CPU mitigations:")]
            self.assertEqual(len(cpu), 1)
            self.assertIn("Unknown", cpu[0])

        vulnerable = copy.deepcopy(data)
        vulnerable["checks"][4].update(
            status="warn", value="vulnerable",
            vulnerabilities=[{"name": "meltdown", "state": "vulnerable"}])
        self.assertIn("CPU mitigations: Vulnerable (Warning).", self.lines(vulnerable))

        unrelated = json.dumps(self.report(data))
        unrelated = unrelated[:-1] + ', "measurement": 1.5}'
        out = self.run_views([unrelated])[0]
        self.assertEqual(out["line"], self.lines(data))

    def test_06_window_offers_optional_accessible_diagnostics(self):
        window = (SRC / "system_check_window.rs").read_text(encoding="utf-8")
        start = window.index("let hardware_diagnostics_lines:")
        section = window[start:window.index("let peripheral_lines:", start)]
        for expected in (
            "let hardware_diagnostics_lines: &[String] = if confirmed",
            "Hardware security diagnostics (informational, read-only)",
            "This information does not affect the overall status.",
            'text.set_widget_name("wcos-hardware-diagnostics-row")',
            "text.set_selectable(true)",
            "text.set_focusable(true)",
            "gtk::accessible::Property::Label(line)",
        ):
            self.assertTrue(expected in section, expected)
        self.assertIn("results.append(&hardware_diagnostics);", window)
        self.assertIn("run_hardware.connect_clicked", window)
        self.assertIn("me.start_check_with_hardware(true)", window)
        self.assertIn("self.start_check_with_hardware(false)", window)
        self.assertIn("run_launcher_with_hardware(consent, include_hardware)", window)
        self.assertTrue("self.run_hardware.set_sensitive(confirmed && !state.running);" in window)
        keys = window[window.index("if me.hardware_diagnostics.is_visible()"):]
        keys = keys[:keys.index("glib::Propagation::Proceed")]
        for key in ("Tab", "ISO_Left_Tab", "Up", "Down", "Home", "End"):
            self.assertIn(f"gtk::gdk::Key::{key}", keys)
        for name in ("system_check.rs", "system_check_view.rs", "system_check_window.rs"):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          (SRC / name).read_text(encoding="utf-8").splitlines()[0])
            self.assertTrue((REPO / "shell/native/src" / name).is_file())


if __name__ == "__main__":
    unittest.main()
