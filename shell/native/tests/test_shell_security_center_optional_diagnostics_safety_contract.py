#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Security Center shows optional firewall_live and hardware_diagnostics.
Suggested smoke ID: shell.security-center-optional-diagnostics-safety-contract
Covers shell/native/src/security_status.rs and shell/native/src/security_panel.rs."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
STATUS_RS = SRC / "security_status.rs"
PANEL_RS = SRC / "security_panel.rs"
PROTO = REPO / "security/scanner-proto"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn emit(label: &str, section: &Option<optional_diagnostics::Section>) {
    match section {
        None => println!("{label}:none"),
        Some(s) => {
            println!("{label}:{}", s.badge);
            println!("heading:{}", hex(s.heading));
            for line in &s.lines {
                println!("line:{}", hex(line));
            }
        }
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = if args.get(1).map(|s| s.as_str()) == Some("--env") {
        let Some(val) = std::env::var_os("WCOS_SECURITY_STATUS_FILE") else {
            println!("fw:none");
            println!("hw:none");
            return;
        };
        let Some(s) = val.to_str() else {
            println!("fw:none");
            println!("hw:none");
            return;
        };
        match app_permissions::read_report(std::path::Path::new(s)) {
            Some(t) => t,
            None => {
                println!("fw:none");
                println!("hw:none");
                return;
            }
        }
    } else {
        match app_permissions::read_report(std::path::Path::new(&args[1])) {
            Some(t) => t,
            None => {
                println!("fw:none");
                println!("hw:none");
                return;
            }
        }
    };
    let report = optional_diagnostics::parse_report(&text);
    emit("fw", &report.firewall_live);
    emit("hw", &report.hardware_diagnostics);
}
"""


def write_hw_root(root: Path, *, aslr="2", kptr="2", ptrace="1", lockdown="none [integrity] confidentiality", vulns=None):
    sys_kernel = root / "proc/sys/kernel"
    sys_kernel.mkdir(parents=True, exist_ok=True)
    if aslr is not None:
        (sys_kernel / "randomize_va_space").write_text(f"{aslr}\n", encoding="utf-8")
    if kptr is not None:
        (sys_kernel / "kptr_restrict").write_text(f"{kptr}\n", encoding="utf-8")
    yama = sys_kernel / "yama"
    yama.mkdir(parents=True, exist_ok=True)
    if ptrace is not None:
        (yama / "ptrace_scope").write_text(f"{ptrace}\n", encoding="utf-8")
    lsm = root / "sys/kernel/security"
    lsm.mkdir(parents=True, exist_ok=True)
    if lockdown is not None:
        (lsm / "lockdown").write_text(f"{lockdown}\n", encoding="utf-8")
    vuln_dir = root / "sys/devices/system/cpu/vulnerabilities"
    if vulns is not None:
        vuln_dir.mkdir(parents=True, exist_ok=True)
        for name, content in vulns.items():
            (vuln_dir / name).write_text(f"{content}\n", encoding="utf-8")


class SecurityCenterOptionalDiagnosticsContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-optdiag-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.base.chmod(0o700)

        sys.path.insert(0, str(PROTO))
        cls.addClassCleanup(sys.path.remove, str(PROTO))
        spec = importlib.util.spec_from_file_location(
            "security_center_status", PROTO / "security_center_status.py"
        )
        cls.sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.sc)

        status_src = STATUS_RS.read_text(encoding="utf-8")
        panel_src = PANEL_RS.read_text(encoding="utf-8")
        permissions = panel_src[
            panel_src.index("// BEGIN app permissions reader"):
            panel_src.index("// END app permissions reader")
        ]
        opt_diag = status_src[
            status_src.index("// BEGIN optional diagnostics reader"):
            status_src.index("// END optional diagnostics reader")
        ]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            f"#[path = {json.dumps(str(SRC / 'json.rs'))}]\nmod json;\n"
            f"#[path = {json.dumps(str(SRC / 'text.rs'))}]\nmod text;\n"
            + permissions + "\n" + opt_diag + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required")
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise AssertionError(result.stderr)

    def _run(self, doc_or_path, *, via_env=False):
        if isinstance(doc_or_path, Path):
            path = doc_or_path
        else:
            path = self.base / "status.json"
            path.write_text(json.dumps(doc_or_path, indent=2), encoding="utf-8")
            path.chmod(0o600)
        env = dict(os.environ)
        env.pop("WCOS_SECURITY_STATUS_FILE", None)
        if via_env:
            env["WCOS_SECURITY_STATUS_FILE"] = str(path)
            args = [str(self.binary), "--env"]
        else:
            args = [str(self.binary), str(path)]
        res = subprocess.run(args, capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = {"fw": None, "hw": None}
        cur = None
        for raw in res.stdout.splitlines():
            if raw.startswith("fw:"):
                badge = raw.split(":", 1)[1]
                cur = None if badge == "none" else {"badge": badge, "heading": "", "lines": []}
                parsed["fw"] = cur
            elif raw.startswith("hw:"):
                badge = raw.split(":", 1)[1]
                cur = None if badge == "none" else {"badge": badge, "heading": "", "lines": []}
                parsed["hw"] = cur
            elif raw.startswith("heading:") and cur is not None:
                cur["heading"] = bytes.fromhex(raw.split(":", 1)[1]).decode("utf-8")
            elif raw.startswith("line:") and cur is not None:
                cur["lines"].append(bytes.fromhex(raw.split(":", 1)[1]).decode("utf-8"))
        return parsed

    def _base_report(self):
        return {
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "network_io": False,
            "overall": "protected",
            "reasons": [],
        }

    def test_default_omitted_keeps_rendering_unchanged(self):
        out = self._run(self._base_report(), via_env=True)
        self.assertIsNone(out["fw"])
        self.assertIsNone(out["hw"])

    def test_firewall_live_states_and_counts(self):
        zero_counts = {
            "expected_rules": 12,
            "loaded_rules": 12,
            "missing_rules": 0,
            "changed_rules": 0,
            "extra_rules": 0,
            "missing_chains": 0,
            "changed_chains": 0,
            "extra_chains": 0,
            "extra_object_lines": 0,
        }
        matching = self._base_report()
        matching["firewall_live"] = {
            "schema": "wcos.security_firewall_live.v1",
            "status": "pass",
            "state": "matching",
            "reason": "policy_matches",
            "counts": zero_counts,
        }
        out = self._run(matching)
        self.assertEqual(out["fw"]["badge"], "PASS")
        self.assertIsNone(out["hw"])
        self.assertIn("12 of 12", "\n".join(out["fw"]["lines"]))

        fallback = self._base_report()
        fallback["overall"] = "attention"
        fallback["reasons"] = ["firewall_live_fallback"]
        fallback["firewall_live"] = {
            "schema": "wcos.security_firewall_live.v1",
            "status": "warn",
            "state": "fallback",
            "reason": "builtin_fallback",
            "counts": {**zero_counts, "loaded_rules": 4},
        }
        out_fb = self._run(fallback)
        self.assertEqual(out_fb["fw"]["badge"], "WARN")
        self.assertIn("Built-in fallback", "\n".join(out_fb["fw"]["lines"]))

        changed = self._base_report()
        changed["overall"] = "degraded"
        changed["reasons"] = ["firewall_live_changed"]
        changed["firewall_live"] = {
            "schema": "wcos.security_firewall_live.v1",
            "status": "warn",
            "state": "changed",
            "reason": "rules_changed",
            "counts": {
                **zero_counts,
                "loaded_rules": 11,
                "missing_rules": 1,
                "changed_rules": 2,
                "extra_rules": 1,
                "extra_chains": 1,
            },
        }
        out_ch = self._run(changed)
        self.assertEqual(out_ch["fw"]["badge"], "WARN")
        joined = "\n".join(out_ch["fw"]["lines"])
        self.assertIn("1 missing, 2 changed, 1 extra", joined)
        self.assertIn("1 extra chains", joined)

        for reason, expected_phrase in [
            ("collector_missing", "No collected firewall result"),
            ("collector_stale", "stale or from another boot"),
            ("collector_malformed", "malformed"),
            ("collector_untrusted", "permission or ownership"),
            ("permission_denied", "Permission was denied"),
        ]:
            unk = self._base_report()
            unk["overall"] = "degraded"
            unk["reasons"] = ["firewall_live_unknown"]
            unk["firewall_live"] = {
                "schema": "wcos.security_firewall_live.v1",
                "status": "unknown",
                "state": "unknown",
                "reason": reason,
            }
            out_u = self._run(unk)
            self.assertEqual(out_u["fw"]["badge"], "UNKNOWN")
            self.assertIn(expected_phrase, "\n".join(out_u["fw"]["lines"]))

    def test_hardware_diagnostics_live_from_security_center_status(self):
        hw_pass_root = self.base / "hw-pass"
        write_hw_root(
            hw_pass_root,
            vulns={"spectre_v1": "Mitigation: usercopy/swapgs barriers", "meltdown": "Not affected"},
        )
        hw_pass = self.sc.summarize_hardware_diagnostics(hw_pass_root)
        doc_pass = self._base_report()
        doc_pass["hardware_diagnostics"] = hw_pass
        out_pass = self._run(doc_pass)
        self.assertEqual(out_pass["hw"]["badge"], "PASS")
        self.assertIn("5 passed, 0 warnings, 0 unknown", out_pass["hw"]["lines"][0])

        hw_warn_root = self.base / "hw-warn"
        write_hw_root(
            hw_warn_root,
            lockdown="[none] integrity confidentiality",
            vulns={"spectre_v1": "Vulnerable", "meltdown": "Not affected"},
        )
        hw_warn = self.sc.summarize_hardware_diagnostics(hw_warn_root)
        doc_warn = self._base_report()
        doc_warn["overall"] = "attention"
        doc_warn["reasons"] = ["hardware_diagnostics_warn"]
        doc_warn["hardware_diagnostics"] = hw_warn
        out_warn = self._run(doc_warn)
        self.assertEqual(out_warn["hw"]["badge"], "WARN")
        joined_warn = "\n".join(out_warn["hw"]["lines"])
        self.assertIn("Kernel lockdown: None (WARN)", joined_warn)
        self.assertIn("Vulnerable CPU mitigations: spectre_v1.", joined_warn)

        hw_unk_root = self.base / "hw-unk"
        write_hw_root(hw_unk_root, lockdown=None, vulns=None)
        hw_unk = self.sc.summarize_hardware_diagnostics(hw_unk_root)
        doc_unk = self._base_report()
        doc_unk["overall"] = "attention"
        doc_unk["reasons"] = ["hardware_diagnostics_unknown"]
        doc_unk["hardware_diagnostics"] = hw_unk
        out_unk = self._run(doc_unk)
        self.assertEqual(out_unk["hw"]["badge"], "UNKNOWN")
        self.assertIn("Kernel lockdown: Unknown (UNKNOWN)", "\n".join(out_unk["hw"]["lines"]))

        doc_empty = self._base_report()
        doc_empty["overall"] = "attention"
        doc_empty["reasons"] = ["hardware_diagnostics_unknown"]
        doc_empty["hardware_diagnostics"] = {
            "schema": "wcos.security_hardware_diagnostics.v1",
            "status": "unknown",
            "reason": "hardware_module_unavailable",
            "checks": [],
            "counts": {"pass": 0, "warn": 0, "unknown": 0},
        }
        out_empty = self._run(doc_empty)
        self.assertEqual(out_empty["hw"]["badge"], "UNKNOWN")
        self.assertIn("module is unavailable", "\n".join(out_empty["hw"]["lines"]))

    def test_malformed_and_inconsistent_payloads_fail_closed_to_unknown(self):
        bad_fw_cases = [
            {"firewall_live": None},
            {"reasons": ["firewall_live_unknown"]},
            {
                "firewall_live": {
                    "schema": "wcos.security_firewall_live.v1",
                    "status": "pass",
                    "state": "matching",
                    "reason": "policy_matches",
                }
            },
            {
                "firewall_live": {
                    "schema": "wcos.security_firewall_live.v1",
                    "status": "pass",
                    "state": "matching",
                    "reason": "policy_matches",
                    "counts": {
                        "expected_rules": 5,
                        "loaded_rules": 4,
                        "missing_rules": 1,
                        "changed_rules": 0,
                        "extra_rules": 0,
                        "missing_chains": 0,
                        "changed_chains": 0,
                        "extra_chains": 0,
                        "extra_object_lines": 0,
                    },
                }
            },
            {
                "overall": "degraded",
                "reasons": ["firewall_live_unknown"],
                "firewall_live": {
                    "schema": "wcos.security_firewall_live.v1",
                    "status": "unknown",
                    "state": "unknown",
                    "reason": "collector_stale",
                    "extra_key": "injected",
                },
            },
        ]
        for patch in bad_fw_cases:
            doc = copy.deepcopy(self._base_report())
            doc.update(patch)
            out = self._run(doc)
            self.assertEqual(out["fw"]["badge"], "UNKNOWN", f"case failed: {patch}")

        bad_hw_cases = [
            {"hardware_diagnostics": None},
            {"overall": "attention", "reasons": ["hardware_diagnostics_warn"]},
            {
                "hardware_diagnostics": {
                    "schema": "wcos.security_hardware_diagnostics.v1",
                    "status": "pass",
                    "checks": [],
                    "counts": {"pass": 0, "warn": 0, "unknown": 0},
                }
            },
            {
                "hardware_diagnostics": {
                    "schema": "wcos.security_hardware_diagnostics.v1",
                    "status": "pass",
                    "checks": [{"id": "address_space_randomization", "status": "pass", "value": "full"}],
                    "counts": {"pass": 1, "warn": 0, "unknown": 0},
                }
            },
        ]
        for patch in bad_hw_cases:
            doc = copy.deepcopy(self._base_report())
            doc.update(patch)
            out = self._run(doc)
            self.assertEqual(out["hw"]["badge"], "UNKNOWN", f"case failed: {patch}")

    def test_symlink_status_file_fails_closed(self):
        real = self.base / "real-status.json"
        real.write_text(json.dumps(self._base_report()), encoding="utf-8")
        real.chmod(0o600)
        link = self.base / "link-status.json"
        link.symlink_to(real)
        out = self._run(link, via_env=True)
        self.assertIsNone(out["fw"])
        self.assertIsNone(out["hw"])

    def test_panel_wiring_and_no_markup_or_unsafe(self):
        panel_src = PANEL_RS.read_text(encoding="utf-8")
        status_src = STATUS_RS.read_text(encoding="utf-8")
        self.assertIn("optional_diagnostics_from_env()", panel_src)
        self.assertIn("crate::security_status::optional_diagnostics::parse_report", panel_src)
        opt_block = status_src[
            status_src.index("// BEGIN optional diagnostics reader"):
            status_src.index("// END optional diagnostics reader")
        ]
        for forbidden in (".unwrap()", ".expect(", "panic!(", "unsafe", "std::net"):
            self.assertNotIn(forbidden, opt_block)


if __name__ == "__main__":
    unittest.main()
