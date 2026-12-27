#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline unit and contract tests for testing/phase6/exit4_feedback_intake.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
INTAKE_SCRIPT = REPO_ROOT / "testing" / "phase6" / "exit4_feedback_intake.py"
CHECK_P6_SCRIPT = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _sample_report(
    *,
    ts: str = "20261227T031500Z",
    overall: str = "pass",
    persistence: str = "usb",
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    checks = {
        "hw_report": {"status": "pass", "summary": "wcos-hw-report schema wcos-hw-report-v1 collected"},
        "hw_preflight": {"status": "pass", "summary": "wcos-hwcheck overall=pass"},
        "display_caps": {"status": "pass", "summary": "wcos_display_caps outputs=1"},
        "sleep_check": {"status": "pass", "summary": "status=ready"},
        "modules_and_firmware": {"status": "pass", "summary": "loaded_modules=42, pci_devices=8, unbound_pci=0, firmware_files=12"},
        "dmesg_errors": {"status": "pass", "summary": "source=file, error_lines=0"},
        "compat_check": {"status": "pass", "summary": "present=true, status=pass"},
        "security_check": {"status": "pass", "summary": "present=true, status=pass"},
    }
    if overall == "warn":
        checks["sleep_check"] = {"status": "warn", "summary": "status=warn (s2idle only)"}
    elif overall == "fail":
        checks["hw_preflight"] = {"status": "fail", "summary": "wcos-hwcheck overall=fail"}
    rep: dict[str, Any] = {
        "schema": "wcos-system-check-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "timestamp_utc": ts,
        "overall_status": overall,
        "persistence": persistence,
        "bundle_dir": f"/<user-dir>/wcos-system-check-{ts}",
        "checks": checks,
        "details": {
            "notes": "checked /rootfs/etc/os-release and /root-cert.pem and /rootfs\\etc on 127.0.0.1",
        },
    }
    if overrides:
        rep.update(overrides)
    return rep


def _render_summary(report: dict[str, Any]) -> str:
    lines = [
        "WCOS System Check Summary",
        "=========================",
        f"Schema: {report['schema']}",
        f"Timestamp (UTC): {report['timestamp_utc']}",
        f"Overall Status: {report['overall_status'].upper()}",
        f"Saved Location: {report['bundle_dir']} ({report['persistence']})",
        "PII Scrubbed: yes (offline only, zero telemetry)",
        "",
        "Checklist:",
    ]
    for key in sorted(report["checks"].keys()):
        item = report["checks"][key]
        lines.append(f"  - [{item['status'].upper()}] {key}: {item['summary']}")
    lines.extend(
        [
            "",
            "Files in this bundle:",
            "  - summary.txt (human-readable checklist)",
            "  - report.json (full PII-scrubbed machine-readable report)",
        ]
    )
    return "\n".join(lines) + "\n"


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return subprocess.run(
        [sys.executable, str(INTAKE_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


class Exit4FeedbackIntakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.intake = _load_module(INTAKE_SCRIPT, "wcos_exit4_feedback_intake_testmod")
        cls.check_p6 = _load_module(CHECK_P6_SCRIPT, "wcos_check_phase6_exits_testmod")

    def test_zero_bundles_fails_closed_pending(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_dir = Path(td) / "empty"
            empty_dir.mkdir()
            triage_out = Path(td) / "triage.json"

            proc = _run_cli(["--input", str(empty_dir), "--json"])
            self.assertEqual(proc.returncode, 1, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["schema"], "wcos-phase6-exit4-intake-v1")
            self.assertFalse(data["ready"])
            self.assertFalse(data["exit4_gate_ready"])
            self.assertEqual(data["status"], "PENDING")
            self.assertEqual(data["counts"]["total_ingested"], 0)
            self.assertEqual(data["counts"]["valid_reports"], 0)

            proc_allow = _run_cli(["--input", str(empty_dir), "--allow-pending"])
            self.assertEqual(proc_allow.returncode, 0, proc_allow.stderr)
            self.assertIn("Status: PENDING (ready=false)", proc_allow.stdout)

            proc_triage = _run_cli(
                ["--input", str(empty_dir), "--write-triage-evidence", str(triage_out), "--json"]
            )
            self.assertEqual(proc_triage.returncode, 2)
            self.assertFalse(triage_out.exists())

    def test_clean_bundle_json_and_text_ready_and_passes_phase6_exit4(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "submissions"
            root.mkdir()
            b1 = root / "wcos-system-check-20261227T031500Z"
            b1.mkdir()
            rep1 = _sample_report(ts="20261227T031500Z", overall="pass", persistence="usb")
            (b1 / "report.json").write_text(json.dumps(rep1, indent=2), encoding="utf-8")
            (b1 / "summary.txt").write_text(_render_summary(rep1), encoding="utf-8")

            rep2 = _sample_report(ts="20261227T031600Z", overall="warn", persistence="desktop")
            (root / "tester2_summary.txt").write_text(_render_summary(rep2), encoding="utf-8")

            triage_out = Path(td) / "exit4_triage.json"
            proc1 = _run_cli(["--input", str(root), "--write-triage-evidence", str(triage_out), "--json"])
            proc2 = _run_cli(["--input", str(root), "--json"])
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(proc1.stdout, proc2.stdout, "intake JSON must be deterministic")

            data = json.loads(proc1.stdout)
            self.assertTrue(data["ready"])
            self.assertEqual(data["status"], "READY")
            self.assertEqual(data["counts"]["total_ingested"], 2)
            self.assertEqual(data["counts"]["valid_reports"], 2)
            self.assertEqual(data["counts"]["rejected_reports"], 0)
            self.assertEqual(data["counts"]["pii_violations"], 0)
            self.assertEqual(data["counts"]["confirmed_works"], 2)
            self.assertEqual(data["counts"]["new_regression"], 0)
            self.assertEqual(data["status_breakdown"], {"pass": 1, "warn": 1, "fail": 0})
            self.assertTrue(triage_out.is_file())

            exit4_res = self.check_p6.check_exit4_tester_feedback(REPO_ROOT, triage_out, dry_run=False)
            self.assertTrue(exit4_res["passed"], f"Exit 4 gate rejected generated triage: {exit4_res}")

    def test_pii_leaks_rejected_fail_closed(self) -> None:
        leaks = [
            ("raw_home", "/home/alice/Desktop/report"),
            ("u005c_home", "/home%u005calice/x"),
            ("entity_dec_home", "/home&#92;alice/x"),
            ("entity_bsol_home", "/home&bsol;alice/x"),
            ("u005c_root", "/root%u005csecret.txt"),
            ("email", "contact tester@example.org"),
            ("ipv4", "lan 192.168.1.42"),
            ("mac", "nic aa:bb:cc:dd:ee:ff"),
            ("uuid", "id 12345678-1234-5678-1234-567812345678"),
            ("serial", "serial: SN987654321"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for tag, payload in leaks:
                fp = Path(td) / f"leak_{tag}.json"
                rep = _sample_report()
                rep["details"]["notes"] = payload
                fp.write_text(json.dumps(rep), encoding="utf-8")
                summary = self.intake.evaluate_intake([fp])
                self.assertFalse(summary["ready"], f"expected fail-closed on {tag}")
                self.assertEqual(summary["status"], "REJECTED", f"expected REJECTED on {tag}")
                self.assertEqual(summary["counts"]["pii_violations"], 1, f"expected pii violation on {tag}")
                self.assertFalse(summary["reports"][0]["pii_clean"], f"expected pii_clean=False on {tag}")

    def test_schema_mismatch_and_regression_handling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Cross-file mismatch between report.json and summary.txt
            b_mis = Path(td) / "wcos-system-check-20261227T031500Z"
            b_mis.mkdir()
            rep_pass = _sample_report(overall="pass")
            rep_warn = _sample_report(overall="warn")
            (b_mis / "report.json").write_text(json.dumps(rep_pass), encoding="utf-8")
            (b_mis / "summary.txt").write_text(_render_summary(rep_warn), encoding="utf-8")
            s_mis = self.intake.evaluate_intake([b_mis])
            self.assertFalse(s_mis["ready"])
            self.assertEqual(s_mis["status"], "REJECTED")
            self.assertTrue(any("mismatch" in e for e in s_mis["reports"][0]["errors"]))

            # 2. Duplicate JSON keys rejected
            dup_fp = Path(td) / "dup.json"
            dup_fp.write_text('{"schema":"wcos-system-check-v1","schema":"wcos-system-check-v1"}', encoding="utf-8")
            s_dup = self.intake.evaluate_intake([dup_fp])
            self.assertFalse(s_dup["ready"])
            self.assertEqual(s_dup["status"], "REJECTED")

            # 3. Valid fail report recorded as regression -> status FAIL, not READY
            fail_fp = Path(td) / "fail_report.json"
            fail_fp.write_text(json.dumps(_sample_report(overall="fail")), encoding="utf-8")
            s_fail = self.intake.evaluate_intake([fail_fp])
            self.assertFalse(s_fail["ready"])
            self.assertEqual(s_fail["status"], "FAIL")
            self.assertEqual(s_fail["counts"]["valid_reports"], 1)
            self.assertEqual(s_fail["counts"]["new_regression"], 1)

    def test_unsafe_paths_refused_and_scrubber_preserves_controls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_fp = Path(td) / "real.json"
            real_fp.write_text(json.dumps(_sample_report()), encoding="utf-8")
            link_fp = Path(td) / "link.json"
            link_fp.symlink_to(real_fp)
            with self.assertRaises(self.intake.IntakeError):
                self.intake.evaluate_intake([link_fp])
            with self.assertRaises(self.intake.IntakeError):
                self.intake.evaluate_intake([Path("/proc/version")])
            with self.assertRaises(self.intake.IntakeError):
                self.intake.evaluate_intake([Path(td) / ".." / "escape.json"])

        for sample in (
            "/home%u005calice/x",
            "/home%u002falice/x",
            "/home&#92;alice/x",
            "/home&bsol;alice/x",
            "/root%u005csecret.txt",
            "/root&#92;secret.txt",
        ):
            out = self.intake._scrub_pii(sample)
            self.assertNotIn("alice", out)
            self.assertNotIn("secret.txt", out)

        for ctrl in ("/rootfs", "/rootfs/etc/os-release", "/root-cert.pem", "/rootfs\\etc"):
            self.assertEqual(self.intake._scrub_pii(ctrl), ctrl)


if __name__ == "__main__":
    unittest.main()
