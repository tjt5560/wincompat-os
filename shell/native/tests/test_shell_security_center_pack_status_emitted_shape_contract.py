#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract: the Security Center compiled-pack card accepts the exact pack_status shape
that security_center_status.py emits (privacy flags and <arch>:<sha256> YARA builds included).
Suggested smoke ID: shell.security-center-pack-status-emitted-shape-contract
Covers shell/native/src/security_status.rs. Read-only: imports the producer's pure sanitizer
functions only; runs nothing over the network and writes only to a private temp directory."""
from __future__ import annotations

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
PRODUCER = REPO / "security/scanner-proto/security_center_status.py"

YB_LOCAL = "x86_64:" + "f" * 64
YB_OTHER = "x86_64:" + "c" * 64
SHA = "6d150788785b3f8521a97fefbca680fdcacd2bac702dc011143c0da90a503d04"

HARNESS = r"""
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1) else { return; };
    let Ok(text) = std::fs::read_to_string(path) else {
        println!("pack:none");
        return;
    };
    let report = optional_diagnostics::parse_report(&text);
    match report.pack_status {
        None => println!("pack:none"),
        Some(s) => {
            println!("pack:{}", s.badge);
            for line in &s.lines {
                println!("line:{}", hex(line));
            }
        }
    }
}
"""


def _load_producer():
    spec = importlib.util.spec_from_file_location("_wcos_sc_status_for_shell_contract", PRODUCER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(PRODUCER.parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(PRODUCER.parent))
    return mod


class PackStatusEmittedShapeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-sec-pack-shape-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.base.chmod(0o700)
        status_src = STATUS_RS.read_text(encoding="utf-8")
        opt_diag = status_src[
            status_src.index("// BEGIN optional diagnostics reader"):
            status_src.index("// END optional diagnostics reader")
        ]
        harness = cls.base / "harness.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            f"#[path = {json.dumps(str(SRC / 'json.rs'))}]\nmod json;\n"
            f"#[path = {json.dumps(str(SRC / 'text.rs'))}]\nmod text;\n"
            + opt_diag + "\n" + HARNESS,
            encoding="utf-8",
        )
        cls.binary = cls.base / "harness"
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required")
        cmd = ["rustc", "--edition=2021", "-o", str(cls.binary), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if res.returncode:
            raise AssertionError(res.stderr)
        cls.producer = _load_producer()

    def _render(self, pack_status: dict, reasons: list[str], overall: str):
        doc = {
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "network_io": False,
            "overall": overall,
            "reasons": reasons,
            "pack_status": pack_status,
        }
        path = self.base / "status.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        path.chmod(0o600)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"}
        res = subprocess.run([str(self.binary), str(path)], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        badge, lines = None, []
        for raw in res.stdout.splitlines():
            if raw.startswith("pack:"):
                badge = raw.split(":", 1)[1]
            elif raw.startswith("line:"):
                lines.append(bytes.fromhex(raw.split(":", 1)[1]).decode("utf-8"))
        return badge, "\n".join(lines)

    def _emit(self, **report):
        out = self.producer._sanitize_pack_status(report)
        # The emitted shape carries the privacy flags the card must accept.
        self.assertIs(out["telemetry_enabled"], False)
        self.assertIs(out["offline_only"], True)
        self.assertIs(out["network_io"], False)
        return out

    def test_emitted_states_render_their_real_badges(self):
        common = dict(active_slot="A", local_yara_build=YB_LOCAL, pack_sha256=SHA, pack_size=4729, rule_count=1)
        cases = [
            (dict(status="valid", reason="ok", pack_yara_build=YB_LOCAL, yara_build_match=True),
             [], "protected", "PASS", "matches the active definitions"),
            (dict(status="absent", reason="pack_absent", pack_sha256=None, pack_size=None, rule_count=None),
             [], "protected", "ABSENT", "No optional compiled rule pack"),
            (dict(status="skipped", reason="bad_pack_skipped", skipped=True, pack_yara_build=YB_LOCAL),
             ["pack_status_skipped"], "attention", "WARN", "skipped after a previous load failure"),
            (dict(status="mismatch", reason="yara_build_mismatch", pack_yara_build=YB_OTHER, yara_build_match=False),
             ["pack_status_mismatch"], "attention", "WARN", "different YARA version"),
            (dict(status="mismatch", reason="definitions_mismatch", pack_yara_build=YB_LOCAL, yara_build_match=True),
             ["pack_status_mismatch"], "attention", "WARN", "does not match the active definitions"),
            (dict(status="invalid", reason="rules_sha256_mismatch", pack_yara_build=YB_LOCAL, yara_build_match=True),
             ["pack_status_invalid"], "attention", "WARN", "hash does not match"),
        ]
        for extra, reasons, overall, badge, phrase in cases:
            with self.subTest(status=extra["status"], reason=extra["reason"]):
                ps = self._emit(**{**common, **extra})
                got_badge, text = self._render(ps, reasons, overall)
                self.assertEqual(got_badge, badge, text)
                self.assertIn(phrase, text)

    def test_producer_unknown_reasons_have_plain_language_detail(self):
        for reason in (
            "pack_status_unavailable",
            "pack_status_malformed",
            "pack_dir_not_configured",
            "definitions_not_configured",
            "pack_status_module_unavailable",
            "definitions_unavailable",
            "pack_status_error",
        ):
            with self.subTest(reason=reason):
                ps = self.producer._pack_status_unknown(reason)
                badge, text = self._render(ps, ["pack_status_unknown"], "attention")
                self.assertEqual(badge, "UNKNOWN")
                self.assertNotIn("invalid or incomplete", text, reason)

    def test_privacy_flags_and_oversized_builds_fail_closed(self):
        base = self._emit(status="valid", reason="ok", local_yara_build=YB_LOCAL,
                          pack_yara_build=YB_LOCAL, yara_build_match=True, rule_count=1)
        for key, bad in (("network_io", True), ("telemetry_enabled", True), ("offline_only", False),
                         ("network_io", "no"), ("pack_yara_build", "x" * 161)):
            with self.subTest(key=key, value=bad):
                badge, _ = self._render({**base, key: bad}, [], "protected")
                self.assertEqual(badge, "UNKNOWN")
        badge, _ = self._render({**base, "unexpected_key": 1}, [], "protected")
        self.assertEqual(badge, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
