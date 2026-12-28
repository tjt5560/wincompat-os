#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract for launcher reports and the GTK WCOS System Check window.

Generates a report from synthetic hardware with the kernel launcher, compiles
the shell adapter and view model with rustc, and checks the resulting view.
"""

from __future__ import annotations

import ast
import copy
import filecmp
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
WINDOW = SRC / "system_check_window.rs"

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


HARNESS = r'''
use std::path::Path;
use system_check::{parse_system_check_report_json, SystemCheckConsentStage};
use system_check_view::{SystemCheckViewEvent as E, SystemCheckViewModel};

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    let path = args.get(2).map(String::as_str).unwrap_or("");
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut view = SystemCheckViewModel::default();
    if mode == "consent" {
        for consent in [SystemCheckConsentStage::AwaitingConfirmation, SystemCheckConsentStage::Cancelled] {
            assert!(view.load_json(consent, &raw).is_err());
            assert!(view.load_file(consent, Path::new(path)).is_err());
            assert!(view.snapshot().overall.is_none());
            assert!(view.dispatch(E::Export).is_err());
        }
        println!("ok");
        return;
    }
    let summary = match parse_system_check_report_json(&raw) {
        Ok(s) => s,
        Err(e) => {
            println!("error\t{}", enc(&e));
            return;
        }
    };
    let loaded = if mode == "file" {
        view.load_file(SystemCheckConsentStage::Confirmed, Path::new(path))
    } else {
        view.load_json(SystemCheckConsentStage::Confirmed, &raw)
    };
    if let Err(e) = loaded {
        println!("error\t{}", enc(&e));
        return;
    }
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::DeclineTrustNotice).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    assert!(view.snapshot().exported_summary.is_none());
    view.dispatch(E::ResetTrustNotice).unwrap();
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    assert!(view.snapshot().export_action.enabled);
    let exported = view.dispatch(E::Export).unwrap().unwrap();
    let snap = view.snapshot();

    println!("ok");
    println!("overall\t{}", enc(summary.overall.as_badge_label()));
    println!("destination\t{}", enc(summary.destination.plain_english_label()));
    println!("path\t{}", enc(&summary.report_path));
    for item in &summary.items {
        println!("item\t{}\t{}\t{}", enc(&item.id), enc(item.verdict.as_badge_label()), enc(&item.detail));
    }
    for row in &snap.subsystems {
        println!("badge\t{}\t{}\t{}", enc(row.label), enc(row.badge), enc(&row.detail));
    }
    for hint in &snap.remediation_hints {
        println!("hint\t{}\t{}\t{}", enc(&hint.subsystem), enc(&hint.severity), enc(&hint.hint));
    }
    println!("export\t{}", enc(&exported));

    // Declining after an export revokes it; reloading starts unacknowledged.
    view.dispatch(E::DeclineTrustNotice).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.snapshot().exported_summary.is_none());
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    view.load_json(SystemCheckConsentStage::Confirmed, &raw).unwrap();
    assert!(!view.snapshot().export_action.enabled);
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::AcknowledgeTrustNotice).unwrap();
    assert!(view.load_json(SystemCheckConsentStage::Confirmed, "{}").is_err());
    assert!(view.snapshot().overall.is_none());
    assert!(view.snapshot().remediation_hints.is_empty());
    assert!(view.dispatch(E::Export).is_err());
    view.dispatch(E::Close).unwrap();
    assert!(view.load_json(SystemCheckConsentStage::Confirmed, &raw).is_err());
}
'''


def production(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def function_body(src: str, signature: str) -> str:
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    raise AssertionError(f"unterminated function: {signature}")


class SystemCheckLauncherWindowSafetyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sc-contract-", dir="/tmp")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name)
        cls.report = generate(REPO, cls.base)
        rustc = shutil.which("rustc")
        if rustc is None:
            raise AssertionError("rustc is required to compile the System Check adapter")
        modules = []
        for name in ("geometry", "json", "system_check", "system_check_view", "text", "theme", "wallpaper"):
            path = json.dumps(str(SRC / f"{name}.rs"))
            modules.append(f"#[path = {path}]\nmod {name};")
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n" + "\n".join(modules) + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def run_view(self, report, mode="json") -> dict:
        path = self.base / "input.json"
        text = report if isinstance(report, str) else json.dumps(report)
        path.write_text(text, encoding="utf-8")
        result = subprocess.run(
            [str(self.binary), mode, str(path)], capture_output=True, text=True, timeout=20
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        out = {}
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            values = [bytes.fromhex(p).decode("utf-8") for p in parts[1:]]
            out.setdefault(parts[0], []).append(values)
        return out

    def assert_rejected(self, report, mode="json") -> None:
        out = self.run_view(report, mode)
        self.assertIn("error", out, out)
        self.assertNotIn("ok", out)

    def test_01_generated_launcher_report_populates_view_and_hints(self) -> None:
        self.assertEqual(self.report["schema"], "wcos-system-check-v1")
        self.assertIsInstance(self.report["checks"], dict)
        self.assertTrue(self.report.get("remediation_hints"))
        for mode in ("json", "file"):
            with self.subTest(mode=mode):
                out = self.run_view(self.report, mode)
                self.assertIn("ok", out, out)
                items = {row[0]: row[1:] for row in out["item"]}
                for key, check in self.report["checks"].items():
                    expected = {"skip": "WARN", "not_installed": "WARN"}.get(
                        check["status"], check["status"].upper()
                    )
                    self.assertEqual(items[key][0], expected, key)
                badges = {row[0]: row[1] for row in out["badge"]}
                self.assertEqual(
                    list(badges), ["GPU", "Wi-Fi/Ethernet", "Audio", "Storage", "Input", "ACPI"]
                )
                self.assertEqual(badges["Wi-Fi/Ethernet"], "PASS")
                self.assertEqual(badges["Audio"], "WARN")
                self.assertEqual(badges["Storage"], "PASS")
                self.assertEqual(out["overall"], [["FAIL"]])
                expected_hints = [
                    [h["subsystem"], h["severity"], h["hint"]]
                    for h in self.report["remediation_hints"]
                ]
                self.assertEqual(out["hint"], expected_hints)
                exported = out["export"][0][0]
                self.assertIn("How to fix these issues:", exported)
                for hint in self.report["remediation_hints"]:
                    self.assertIn(hint["hint"], exported)

    def test_02_legacy_arrays_and_optional_hints_remain_supported(self) -> None:
        row = {"id": "gpu", "title": "Graphics", "status": "pass", "detail": "Ready"}
        hint = {"subsystem": "gpu", "severity": "info", "hint": "No action needed."}
        for key in ("checks", "items"):
            legacy = {
                "pii_scrubbed": True,
                "telemetry_enabled": False,
                "report_path": str(self.base / "wcos-legacy" / "report.json"),
                key: [row],
            }
            out = self.run_view(legacy)
            self.assertIn("ok", out, out)
            self.assertNotIn("hint", out)
            self.assertEqual(out["overall"], [["PASS"]])
            with_hints = dict(legacy, remediation_hints=[hint])
            self.assertEqual(self.run_view(with_hints)["hint"], [["gpu", "info", "No action needed."]])
            self.assert_rejected(dict(legacy, pii_scrubbed=False))
            self.assert_rejected(dict(legacy, telemetry_enabled=True))
            self.assert_rejected(dict(legacy, measurement=1.5))
        without = copy.deepcopy(self.report)
        without.pop("remediation_hints")
        out = self.run_view(without)
        self.assertIn("ok", out)
        self.assertNotIn("How to fix these issues:", out["export"][0][0])

    def test_03_privacy_flags_fail_closed(self) -> None:
        self.assertIn("ok", self.run_view(self.report, "consent"))
        for key, bad_values in (
            ("pii_scrubbed", (False, None, "true", 1)),
            ("offline_only", (False, None, "true")),
            ("telemetry_enabled", (True, None, "false")),
        ):
            missing = copy.deepcopy(self.report)
            missing.pop(key)
            self.assert_rejected(missing)
            for bad in bad_values:
                with self.subTest(key=key, bad=bad):
                    changed = copy.deepcopy(self.report)
                    changed[key] = bad
                    self.assert_rejected(changed)
                    nested = copy.deepcopy(self.report)
                    nested["details"]["nested_privacy"] = [{key: bad}]
                    self.assert_rejected(nested)
        changed = copy.deepcopy(self.report)
        private = "/" + "home" + "/sampleuser/Desktop/report.json"
        changed["bundle_dir"] = private
        changed["persistence"] = "desktop"
        changed["remediation_hints"] = [
            {"subsystem": "storage", "severity": "warn", "hint": "Check " + private}
        ]
        out = self.run_view(changed)
        self.assertIn("ok", out, out)
        self.assertNotIn("sampleuser", repr(out))
        self.assertEqual(
            out["destination"], [["Saved to Desktop (copy to USB before rebooting Live ISO)"]]
        )

    def test_04_malformed_reports_are_rejected_and_skipped_checks_warn(self) -> None:
        changes = [
            ("schema", "unknown"),
            ("checks", {}),
            ("items", []),
            ("persistence", "cloud"),
            ("bundle_dir", str(self.base) + "/../etc/report"),
            ("bundle_dir", "/proc/self/report"),
            ("overall_status", "unknown"),
            ("details", []),
            ("remediation_hints", "none"),
            ("remediation_hints", [{"subsystem": "gpu", "severity": "unknown", "hint": "x"}]),
            ("remediation_hints", [{"subsystem": "gpu", "severity": "warn"}]),
        ]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                changed = copy.deepcopy(self.report)
                changed[key] = value
                self.assert_rejected(changed)
        changed = copy.deepcopy(self.report)
        changed["checks"]["hw_report"]["status"] = "unknown"
        self.assert_rejected(changed)
        raw = json.dumps(self.report)
        self.assert_rejected('{"pii_scrubbed": true, ' + raw[1:])
        for token in ("NaN", "Infinity", "1e999", "01.5", "1.", "--2.0"):
            with self.subTest(token=token):
                self.assert_rejected('{"measurement": ' + token + ", " + raw[1:])
        for status in ("skip", "not_installed"):
            changed = copy.deepcopy(self.report)
            changed["checks"]["security_check"]["status"] = status
            out = self.run_view(changed)
            items = {row[0]: row[1:] for row in out["item"]}
            self.assertEqual(items["security_check"][0], "WARN")
            self.assertIn("This check did not run.", items["security_check"][1])
        changed = copy.deepcopy(self.report)
        changed["measurement"] = -1.25e-3
        changed["checks"]["security_check"]["summary"] = 'Quoted \\" value 1.25 and 3e4'
        out = self.run_view(changed)
        items = {row[0]: row[1:] for row in out["item"]}
        self.assertEqual(items["security_check"][1], changed["checks"]["security_check"]["summary"])

    def test_05_symlinked_saved_reports_are_rejected(self) -> None:
        target = self.base / "target.json"
        target.write_text(json.dumps(self.report), encoding="utf-8")
        link = self.base / "link.json"
        link.symlink_to(target)
        result = subprocess.run(
            [str(self.binary), "file", str(link)], capture_output=True, text=True, timeout=20
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("error\t"), result.stdout)

    def test_06_gtk_window_is_connected_to_shell_and_start_menu(self) -> None:
        main = (SRC / "main.rs").read_text(encoding="utf-8")
        for name in ("system_check", "system_check_view", "system_check_window"):
            self.assertIn(f"mod {name};", main)
        self.assertIn("system_check_window::launch_mode(&pre_args)", main)
        self.assertIn("return system_check_window::run(requested_run);", main)
        start = (SRC / "start.rs").read_text(encoding="utf-8")
        self.assertIn('entry.app.id == "org.wcos.SystemCheck.desktop"', start)
        self.assertIn("crate::system_check_window::open_from_start()", start)
        desktop = (REPO / "shell/session/applications/org.wcos.SystemCheck.desktop").read_text(
            encoding="utf-8"
        )
        self.assertIn("Exec=/usr/libexec/wcos/wcos-shell --show-system-check", desktop)
        win = production(WINDOW)
        self.assertIn('pub const SHOW_SYSTEM_CHECK_FLAG: &str = "--show-system-check";', win)
        self.assertIn("gtk::ApplicationWindow::builder()", win)
        self.assertIn("SystemCheckViewModel", win)
        self.assertIn("snap.remediation_hints", win)
        self.assertIn("crate::load_settings().theme", win)

    def test_07_gtk_window_requires_consent_and_gates_export(self) -> None:
        win = production(WINDOW)
        default = function_body(win, "fn start_check(")
        self.assertIn("self.start_check_with_hardware(false)", default)
        shared = function_body(win, "fn start_check_with_hardware(")
        self.assertIn("run_launcher_with_hardware(consent, include_hardware)", shared)
        launcher = function_body(win, "fn run_launcher_with_hardware(")
        self.assertLess(
            launcher.index("authorized_hardware_diagnostics_argv("),
            launcher.index("execute_launcher(&argv)"),
        )
        self.assertIn("Command::new(program)", function_body(win, "fn execute_launcher("))
        for signature, action in (
            ("fn start_check_with_hardware(", "run_launcher_with_hardware(consent, include_hardware)"),
            ("fn open_saved(", "state.view.load_file("),
        ):
            body = function_body(win, signature)
            self.assertLess(
                body.index("state.consent != SystemCheckConsentStage::Confirmed"),
                body.index(action),
            )
        self.assertIn(
            "self.start_check_with_hardware(false)",
            function_body(win, "fn start_check("),
        )
        self.assertIn(
            "self.export\n            .set_sensitive(snap.export_action.enabled && !state.running);",
            win,
        )
        save = win.index("save_export(&export_directory(), &summary)")
        gate = win.rindex("state.view.dispatch(SystemCheckViewEvent::Export)", 0, save)
        self.assertLess(gate, win.index("me.window.clipboard().set_text(&summary)"))
        self.assertLess(gate, save)
        saved = function_body(win, "fn save_export(")
        self.assertIn(".create_new(true)", saved)
        self.assertIn(".mode(0o600)", saved)
        self.assertIn("cancel.grab_focus();", win)

    def test_08_window_is_safe_and_offline(self) -> None:
        self.assertEqual(WINDOW.relative_to(REPO).as_posix(), "shell/native/src/system_check_window.rs")
        code = "\n".join(
            line
            for line in production(WINDOW).splitlines()
            if not line.lstrip().startswith("//")
        )
        for pattern in (
            r"\bunsafe\b",
            r"\.unwrap\s*\(",
            r"\.expect\s*\(",
            r"\b(?:panic|unreachable|todo|unimplemented)!\s*\(",
            r"\.split_at(?:_mut)?\s*\(",
            r"\bstd::net\b",
            r"https?://",
            r"/bin/(?:ba)?sh",
            r"set_markup",
        ):
            self.assertIsNone(re.search(pattern, code), pattern)
        self.assertTrue(
            filecmp.cmp(SRC / "json.rs", REPO / "security/rust-verifier/src/json.rs", shallow=False)
        )
        for path in (WINDOW, SRC / "system_check.rs", SRC / "main.rs", SRC / "start.rs", Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
