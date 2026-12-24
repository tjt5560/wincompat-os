#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""End-to-end offline dry-run test for the outside-tester compatibility reporting pipeline.

Exercises the full unmocked chain with zero network and zero PII:
  tester_bundle.py -> staged compat_cli.py report (--opt-in, mode 0600, live redaction)
    -> compat_report.load_and_verify_report_file() (10-key wcos-compat-report-v1)
    -> feedback_triage.py (wcos-compat-feedback-triage-v1 JSON + Markdown)
    -> testing/phase6/check_phase6_exits.py::check_exit4_tester_feedback() (pass & fail-closed regression)
"""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))

import compat_report as cr  # noqa: E402
import feedback_triage as ft  # noqa: E402
import tester_bundle as tb  # noqa: E402
import check_phase6_exits as p6  # noqa: E402

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
    "subprocess",
})

ADVERSARIAL_PII_SNIPPETS = (
    "tester@example.com",
    "/home/alice/private.exe",
    "C:\\Users\\Bob\\secret.txt",
    "192.168.1.42",
)


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReportingPipelineE2ETests(unittest.TestCase):
    def test_full_offline_reporting_pipeline_pass_and_zero_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-e2e-report-") as td:
            base = pathlib.Path(td)
            bundle_dir = base / "tester-bundle"
            reports_dir = base / "reports"
            reports_dir.mkdir()

            # 1. Stage & verify standalone tester bundle
            stage = tb.stage_tester_bundle(bundle_dir)
            self.assertTrue(stage["ok"], stage)
            verify = tb.verify_tester_bundle(bundle_dir)
            self.assertTrue(verify["ok"], verify)

            cli = _load_module("staged_compat_cli_e2e", bundle_dir / "compat_cli.py")
            cc_arg = str(bundle_dir / "compat_center.json")

            # 2a. Refuses to write without --opt-in
            no_opt = reports_dir / "should_not_exist.json"
            err = io.StringIO()
            with redirect_stderr(err):
                rc = cli.main([
                    "--compat-center", cc_arg,
                    "report", "--app", "putty-0.85", "--status", "works",
                    "--comment", "Clean launch", "--save", str(no_opt),
                ])
            self.assertNotEqual(rc, 0)
            self.assertFalse(no_opt.exists())

            # 2b. Export 3 opt-in reports (2 confirmed works with adversarial PII + 1 known unstable)
            specs = [
                (
                    "putty-0.85",
                    "works",
                    "Clean launch by tester@example.com from /home/alice/private.exe on 192.168.1.42",
                    reports_dir / "r1_putty.json",
                ),
                (
                    "sumatrapdf-3.6.1-x64",
                    "works",
                    "Opened PDF from C:\\Users\\Bob\\secret.txt cleanly",
                    reports_dir / "r2_sumatra.json",
                ),
                (
                    "sqlitebrowser-3.13.1-x86",
                    "unstable",
                    "Crashed on startup; switched to sqlite3 CLI",
                    reports_dir / "r3_db4s.json",
                ),
            ]
            for app_id, status, comment, out_file in specs:
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = cli.main([
                        "--compat-center", cc_arg,
                        "report", "--app", app_id, "--status", status,
                        "--comment", comment, "--save", str(out_file), "--opt-in",
                    ])
                self.assertEqual(rc, 0, out.getvalue())
                self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)

                # Verify exact 10-key schema + zero PII leakage
                loaded, errs = cr.load_and_verify_report_file(out_file)
                self.assertEqual(errs, [], f"report validation failed for {out_file.name}: {errs}")
                self.assertIsNotNone(loaded)
                self.assertEqual(len(loaded), 10)
                self.assertEqual(loaded["schema"], "wcos-compat-report-v1")
                raw = out_file.read_text(encoding="utf-8")
                for pii in ADVERSARIAL_PII_SNIPPETS:
                    self.assertNotIn(pii, raw, f"PII leaked into {out_file.name}: {pii}")

            # 3. Triage collected reports offline via feedback_triage.py
            triage_json = base / "triage.json"
            triage_md = base / "triage.md"
            out = io.StringIO()
            with redirect_stdout(out):
                rc = ft.main([
                    str(reports_dir),
                    "--compat-center", cc_arg,
                    "--out-json", str(triage_json),
                    "--out-md", str(triage_md),
                ])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertEqual(stat.S_IMODE(os.lstat(triage_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(triage_md).st_mode), 0o600)

            triage_raw = triage_json.read_text(encoding="utf-8")
            md_raw = triage_md.read_text(encoding="utf-8")
            for pii in ADVERSARIAL_PII_SNIPPETS:
                self.assertNotIn(pii, triage_raw)
                self.assertNotIn(pii, md_raw)

            triage_data = json.loads(triage_raw)
            self.assertEqual(triage_data["schema"], "wcos-compat-feedback-triage-v1")
            self.assertEqual(triage_data["counts"]["confirmed_works"], 2)
            self.assertEqual(triage_data["counts"]["known_unstable"], 1)
            self.assertEqual(triage_data["counts"]["new_regression"], 0)
            self.assertEqual(triage_data["counts"]["unknown_app"], 0)

            # 4. Feed triage JSON (with tester desktop-reached attestation) into Phase 6 Exit 4 checker
            triage_data["outside_tester_desktop_reached"] = True
            triage_json.write_text(json.dumps(triage_data, indent=2) + "\n", encoding="utf-8")
            exit4 = p6.check_exit4_tester_feedback(REPO_ROOT, triage_json, dry_run=False)
            self.assertTrue(exit4["passed"], exit4)

    def test_pipeline_fails_closed_on_new_regression_in_exit4(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-e2e-reg-") as td:
            base = pathlib.Path(td)
            reports_dir = base / "reports"
            reports_dir.mkdir()

            # Write one works report + one regression on a Works app
            r1 = cr.build_report_preview(
                app_id="sumatrapdf-3.6.1-x64",
                app_version="3.6.1",
                observed_status="works",
                wcos_version="live-preview",
                wine_version="10.0",
                comment="Worked cleanly",
            )
            r2 = cr.build_report_preview(
                app_id="putty-0.85",
                app_version="0.85",
                observed_status="not_working",
                wcos_version="live-preview",
                wine_version="10.0",
                comment="Regression test case",
            )
            (reports_dir / "r1.json").write_text(json.dumps(r1, indent=2) + "\n", encoding="utf-8")
            (reports_dir / "r2.json").write_text(json.dumps(r2, indent=2) + "\n", encoding="utf-8")

            triage_json = base / "triage_reg.json"
            out = io.StringIO()
            with redirect_stdout(out):
                rc = ft.main([str(reports_dir), "--out-json", str(triage_json)])
            self.assertEqual(rc, 0)
            triage_data = json.loads(triage_json.read_text(encoding="utf-8"))
            self.assertEqual(triage_data["counts"]["new_regression"], 1)

            # Exit 4 must fail closed when new_regression > 0
            exit4 = p6.check_exit4_tester_feedback(REPO_ROOT, triage_json, dry_run=False)
            self.assertFalse(exit4["passed"], exit4)

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
