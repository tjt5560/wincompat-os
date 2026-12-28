#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: Security Center shows optional compiled-pack status.
Suggested smoke ID: shell.security-center-pack-status-safety-contract
Covers shell/native/src/security_status.rs and shell/native/src/security_panel.rs."""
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

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"
STATUS_RS = SRC / "security_status.rs"
PANEL_RS = SRC / "security_panel.rs"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = if args.get(1).map(|s| s.as_str()) == Some("--env") {
        let Some(val) = std::env::var_os("WCOS_SECURITY_STATUS_FILE") else {
            println!("pack:none");
            return;
        };
        let Some(s) = val.to_str() else {
            println!("pack:none");
            return;
        };
        match app_permissions::read_report(std::path::Path::new(s)) {
            Some(t) => t,
            None => {
                println!("pack:none");
                return;
            }
        }
    } else {
        match app_permissions::read_report(std::path::Path::new(&args[1])) {
            Some(t) => t,
            None => {
                println!("pack:none");
                return;
            }
        }
    };
    let report = optional_diagnostics::parse_report(&text);
    match report.pack_status {
        None => println!("pack:none"),
        Some(s) => {
            println!("pack:{}", s.badge);
            println!("heading:{}", hex(s.heading));
            for line in &s.lines {
                println!("line:{}", hex(line));
            }
        }
    }
}
"""


class SecurityCenterPackStatusContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-pack-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.base.chmod(0o700)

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
        out = None
        for raw in res.stdout.splitlines():
            if raw.startswith("pack:"):
                badge = raw.split(":", 1)[1]
                out = None if badge == "none" else {"badge": badge, "heading": "", "lines": []}
            elif raw.startswith("heading:") and out is not None:
                out["heading"] = bytes.fromhex(raw.split(":", 1)[1]).decode("utf-8")
            elif raw.startswith("line:") and out is not None:
                out["lines"].append(bytes.fromhex(raw.split(":", 1)[1]).decode("utf-8"))
        return out

    def _base_report(self):
        return {
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "network_io": False,
            "overall": "protected",
            "reasons": [],
        }

    def test_default_omitted_keeps_view_unchanged(self):
        self.assertIsNone(self._run(self._base_report(), via_env=True))

    def test_valid_absent_skipped_mismatch_invalid_and_unknown_states(self):
        sha = "a" * 64
        valid = self._base_report()
        valid["pack_status"] = {
            "schema": "wcos.defs.pack_status.v1",
            "status": "valid",
            "reason": "ok",
            "active_slot": "a",
            "active_sequence": 3,
            "active_version": "2026.12.28",
            "active_definitions_sha256": sha,
            "local_yara_build": "4.5.0-abcd",
            "pack_yara_build": "4.5.0-abcd",
            "yara_build_match": True,
            "rule_count": 48,
            "pack_sha256": sha,
            "pack_size": 8192,
            "skip_record_checked": True,
            "skipped": False,
        }
        out = self._run(valid)
        self.assertEqual(out["badge"], "PASS")
        self.assertEqual(out["heading"], "Compiled rule pack (read-only)")
        joined = "\n".join(out["lines"])
        self.assertIn("48 compiled rules", joined)
        self.assertIn("matches local engine", joined)

        absent = self._base_report()
        absent["pack_status"] = {
            "schema": "wcos.security_pack_status.v1",
            "status": "absent",
            "reason": "pack_absent",
            "skipped": False,
        }
        out_abs = self._run(absent)
        self.assertEqual(out_abs["badge"], "ABSENT")
        self.assertIn("source rules are used", "\n".join(out_abs["lines"]))

        skipped = self._base_report()
        skipped["pack_status"] = {
            "schema": "wcos.defs.pack_status.v1",
            "status": "skipped",
            "reason": "bad_pack_skipped",
            "rule_count": 48,
            "skipped": True,
        }
        out_skip = self._run(skipped)
        self.assertEqual(out_skip["badge"], "WARN")
        self.assertIn("skipped after a previous load failure", "\n".join(out_skip["lines"]))

        for reason, phrase in [
            ("definitions_mismatch", "does not match the active definitions"),
            ("yara_build_mismatch", "different YARA version"),
        ]:
            mm = self._base_report()
            mm["pack_status"] = {
                "schema": "wcos.defs.pack_status.v1",
                "status": "mismatch",
                "reason": reason,
                "yara_build_match": False,
                "rule_count": 48,
            }
            out_mm = self._run(mm)
            self.assertEqual(out_mm["badge"], "WARN")
            self.assertIn(phrase, "\n".join(out_mm["lines"]))

        for reason, phrase in [
            ("bad_sig", "signature failed verification"),
            ("rules_sha256_mismatch", "hash does not match"),
            ("rules_missing", "rules binary is missing"),
        ]:
            inv = self._base_report()
            inv["pack_status"] = {
                "schema": "wcos.defs.pack_status.v1",
                "status": "invalid",
                "reason": reason,
            }
            out_inv = self._run(inv)
            self.assertEqual(out_inv["badge"], "WARN")
            self.assertIn(phrase, "\n".join(out_inv["lines"]))

        unk = self._base_report()
        unk["pack_status"] = {
            "schema": "wcos.security_pack_status.v1",
            "status": "unknown",
            "reason": "diagnostic_unavailable",
        }
        out_unk = self._run(unk)
        self.assertEqual(out_unk["badge"], "UNKNOWN")
        self.assertIn("currently unavailable", "\n".join(out_unk["lines"]))

    def test_malformed_and_inconsistent_pack_status_fails_closed_to_unknown(self):
        bad_cases = [
            {"pack_status": None},
            {"reasons": ["pack_status_invalid"]},
            {"pack_status": {"schema": "wrong.v1", "status": "valid", "reason": "ok"}},
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "valid",
                    "reason": "ok",
                    "yara_build_match": False,
                }
            },
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "valid",
                    "reason": "ok",
                    "skipped": True,
                }
            },
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "valid",
                    "reason": "ok",
                    "rule_count": 0,
                }
            },
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "mismatch",
                    "reason": "yara_build_mismatch",
                    "yara_build_match": True,
                }
            },
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "valid",
                    "reason": "ok",
                    "pack_sha256": "not-a-sha256",
                }
            },
            {
                "pack_status": {
                    "schema": "wcos.defs.pack_status.v1",
                    "status": "valid",
                    "reason": "ok",
                    "injected": "nope",
                }
            },
        ]
        for patch in bad_cases:
            doc = copy.deepcopy(self._base_report())
            doc.update(patch)
            out = self._run(doc)
            self.assertEqual(out["badge"], "UNKNOWN", f"case failed: {patch}")

    def test_symlink_status_file_fails_closed(self):
        real = self.base / "real-status.json"
        real.write_text(json.dumps(self._base_report()), encoding="utf-8")
        real.chmod(0o600)
        link = self.base / "link-status.json"
        link.symlink_to(real)
        self.assertIsNone(self._run(link, via_env=True))

    def test_panel_wiring_and_no_markup_or_unsafe(self):
        panel_src = PANEL_RS.read_text(encoding="utf-8")
        status_src = STATUS_RS.read_text(encoding="utf-8")
        self.assertIn("opt_diag.pack_status.as_ref()", panel_src)
        opt_block = status_src[
            status_src.index("// BEGIN optional diagnostics reader"):
            status_src.index("// END optional diagnostics reader")
        ]
        for forbidden in (".unwrap()", ".expect(", "panic!(", "unsafe", "std::net"):
            self.assertNotIn(forbidden, opt_block)


if __name__ == "__main__":
    unittest.main()
