#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 5 & 6 / Exit 4: outside-tester feedback roundtrip.

Verifies:
  - End-to-end offline tester bundle staging & verification (`tester_bundle.py`),
    explicit opt-in report export (`compat_report.py`, `wcos-compat-report-v1`),
    and triage intake (`feedback_triage.py`, `wcos-compat-feedback-triage-v1`).
  - Automatic PII/path redaction in `build_report_preview()` and fail-closed
    rejection of unredacted PII/path payloads during intake.
  - Fail-closed rejection of malformed JSON, wrong schema versions, non-dict
    roots, and oversized files, plus deterministic handling of duplicate reports.
  - Dry-run parity between `compat_center.json`, `docs/compat/COMPATIBILITY_LIST.md`,
    and triage Markdown output without mutating any tracked repo files.
  - Static AST checks confirming zero network imports across all roundtrip modules.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"
COMPAT_CENTER_JSON = APPS_DIR / "compat_center.json"
COMPAT_LIST_MD = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"
COMPAT_STATUS_MD = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_STATUS.md"

TESTER_BUNDLE_PY = APPS_DIR / "tester_bundle.py"
COMPAT_REPORT_PY = APPS_DIR / "compat_report.py"
FEEDBACK_TRIAGE_PY = APPS_DIR / "feedback_triage.py"
GEN_COMPAT_CENTER_PY = APPS_DIR / "gen_compat_center.py"

FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class OutsideTesterFeedbackRoundtripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tb = _load_module("tester_bundle_rt_test", TESTER_BUNDLE_PY)
        cls.cr = _load_module("compat_report_rt_test", COMPAT_REPORT_PY)
        cls.ft = _load_module("feedback_triage_rt_test", FEEDBACK_TRIAGE_PY)
        cls.center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

    def test_staged_tester_bundle_roundtrip_and_export_intake(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bundle_dir = tmp_dir / "bundle"
            staged = self.tb.stage_tester_bundle(bundle_dir)
            self.assertTrue(staged["ok"], f"stage_tester_bundle failed: {staged}")

            verified = self.tb.verify_tester_bundle(bundle_dir)
            self.assertTrue(verified["ok"], f"verify_tester_bundle failed: {verified}")

            intake_dir = tmp_dir / "intake"
            intake_dir.mkdir()

            rep_works = self.cr.build_report_preview(
                app_id="7zip-7zr-26.06",
                app_version="26.06",
                wcos_version="0.6.0",
                wine_version="9.0",
                observed_status="works",
                gpu_tier="Desktop-only",
                comment="Extracted archive cleanly offline.",
            )
            # Opt-in is strictly required before exporting to disk
            with self.assertRaises(PermissionError):
                self.cr.export_opt_in_report(rep_works, intake_dir / "r_denied.json", opt_in=False)

            self.cr.export_opt_in_report(rep_works, intake_dir / "r_works.json", opt_in=True)

            rep_unstable = self.cr.build_report_preview(
                app_id="sqlitebrowser-3.13.1-x86",
                app_version="3.13.1",
                wcos_version="0.6.0",
                wine_version="9.0",
                observed_status="unstable",
                gpu_tier="virtual-kms",
                comment="Crashed once on startup.",
            )
            self.cr.export_opt_in_report(rep_unstable, intake_dir / "r_unstable.json", opt_in=True)

            summary = self.ft.triage_feedback([intake_dir], compat_center_path=COMPAT_CENTER_JSON)
            self.assertEqual(summary["schema"], self.ft.SCHEMA_VERSION)
            self.assertEqual(len(summary["buckets"]["confirmed_works"]), 1)
            self.assertEqual(len(summary["buckets"]["known_unstable"]), 1)
            self.assertEqual(len(summary["buckets"]["new_regression"]), 0)
            self.assertEqual(summary["total_reports"], 2)

            md = self.ft.render_triage_markdown(summary)
            self.assertIn("7zip-7zr-26.06", md)
            self.assertIn("sqlitebrowser-3.13.1-x86", md)
            self.assertNotIn("/home/", md.lower())

    def test_pii_and_path_redaction_in_feedback_reports(self) -> None:
        noisy_comment = (
            "Tested by alice@example.com from /home/alice/docs/app.exe and "
            "C:\\Users\\bob\\Downloads\\setup.exe on 192.168.1.42."
        )
        redacted = self.cr.build_report_preview(
            app_id="7zip-7zr-26.06",
            app_version="26.06",
            wcos_version="0.6.0",
            wine_version="9.0",
            observed_status="works",
            gpu_tier="Desktop-only",
            comment=noisy_comment,
        )
        self.assertEqual(self.cr.verify_report_privacy(redacted), [])
        for leaked in ("alice@example.com", "/home/alice", "C:\\Users\\bob", "192.168.1.42"):
            self.assertNotIn(leaked, redacted["comment"])

        # Unredacted manually crafted report must fail privacy validation and triage intake
        unredacted = dict(redacted, comment="Raw path /home/alice/private.txt and alice@example.com")
        self.assertTrue(self.cr.verify_report_privacy(unredacted))

        with tempfile.TemporaryDirectory() as tmp:
            intake_dir = Path(tmp)
            (intake_dir / "unredacted.json").write_text(json.dumps(unredacted), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                self.ft.triage_feedback([intake_dir], compat_center_path=COMPAT_CENTER_JSON)
            self.assertIn("failed verification", str(ctx.exception))

    def test_malformed_and_duplicate_feedback_handling(self) -> None:
        valid = self.cr.build_report_preview(
            app_id="jq-1.8.2",
            app_version="1.8.2",
            wcos_version="0.6.0",
            wine_version="9.0",
            observed_status="works",
            gpu_tier="Desktop-only",
            comment="Parsed JSON cleanly.",
        )
        bad_cases = {
            "truncated.json": '{"schema": "wcos-compat-report-v1"',
            "array.json": "[]",
            "oversized.json": " " * (self.cr.MAX_REPORT_BYTES + 256),
            "bad_schema.json": json.dumps(dict(valid, schema="wcos-compat-report-v99")),
        }
        # Each malformed / hostile file causes fail-closed ValueError during intake
        for fname, content in bad_cases.items():
            with tempfile.TemporaryDirectory() as tmp:
                bad_dir = Path(tmp)
                (bad_dir / fname).write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"{fname} was not rejected fail-closed"):
                    self.ft.triage_feedback([bad_dir], compat_center_path=COMPAT_CENTER_JSON)

        # Duplicate valid reports triage cleanly and deterministically
        with tempfile.TemporaryDirectory() as tmp:
            dup_dir = Path(tmp)
            self.cr.export_opt_in_report(valid, dup_dir / "dup_a.json", opt_in=True)
            self.cr.export_opt_in_report(valid, dup_dir / "dup_b.json", opt_in=True)
            summary = self.ft.triage_feedback([dup_dir], compat_center_path=COMPAT_CENTER_JSON)
            self.assertEqual(summary["total_reports"], 2)
            confirmed_ids = {row["app_id"] for row in summary["buckets"]["confirmed_works"]}
            self.assertEqual(confirmed_ids, {"jq-1.8.2"})

    def test_compatibility_list_dry_run_merge_hygiene_without_mutating_tracked_files(self) -> None:
        tracked = (COMPAT_CENTER_JSON, COMPAT_LIST_MD, COMPAT_STATUS_MD)
        before_hashes = {p: _sha256(p) for p in tracked}

        list_text = COMPAT_LIST_MD.read_text(encoding="utf-8")
        works_apps = [a for a in self.center["apps"] if a["status"] == "works"]
        unstable_apps = [a for a in self.center["apps"] if a["status"] == "unstable"]
        self.assertGreaterEqual(len(works_apps), 20)
        self.assertEqual(len(unstable_apps), 1)

        # Every corpus app name appears in the published COMPATIBILITY_LIST.md
        for app in self.center["apps"]:
            self.assertIn(app["name"], list_text, f"{app['name']} missing from COMPATIBILITY_LIST.md")

        # Dry-run triage rendering does not touch any tracked files
        with tempfile.TemporaryDirectory() as tmp:
            summary = self.ft.triage_feedback([Path(tmp)], compat_center_path=COMPAT_CENTER_JSON)
            _ = self.ft.render_triage_markdown(summary)

        for p, orig in before_hashes.items():
            self.assertEqual(_sha256(p), orig, f"Tracked file mutated during dry-run: {p}")

    def test_zero_network_imports_across_feedback_roundtrip_modules_ast(self) -> None:
        for py_path in (
            TESTER_BUNDLE_PY,
            COMPAT_REPORT_PY,
            FEEDBACK_TRIAGE_PY,
            GEN_COMPAT_CENTER_PY,
            Path(__file__).resolve(),
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")


if __name__ == "__main__":
    unittest.main()
