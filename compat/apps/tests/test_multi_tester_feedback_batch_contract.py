#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only multi-tester feedback batch & deduplication contract test.

Verifies `compat_report.py`, `feedback_triage.py`, and `compat_cli.py triage-bundle`
across multi-tester outside-tester batches:
  - Conflicting app statuses for the same app_id land deterministically in both buckets.
  - Duplicate submission deduplication (`--dedupe` / `deduplicate=True`) collapses exact
    canonical duplicates (even with reordered JSON keys / different filenames) while
    preserving distinct comments or conflicting statuses.
  - Partial `wcos-hw-report-v1` payloads: missing required sections fail closed (exit 2),
    while valid 5-section reports with minimal/unknown optional subfields succeed cleanly.
  - Atomic 0600 outputs for both `feedback_triage.py` and `compat_cli.py triage-bundle`.
  - Zero mutation of `compat/apps/corpus.toml`, `compat/apps/compat_center.json`, or
    `docs/compat/COMPATIBILITY_LIST.md`.
  - Strict MPL-2.0 SPDX and AST zero-network imports.

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import feedback_triage as ft  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_report(
    app_id: str,
    observed_status: str,
    *,
    app_version: str = "1.0",
    gpu_tier: str = "Full",
    comment: str = "",
    failed_checks: list[str] | None = None,
) -> dict[str, object]:
    return {
        "schema": "wcos-compat-report-v1",
        "app_id": app_id,
        "app_version": app_version,
        "wcos_version": "0.1.0-live",
        "wine_version": "10.0",
        "gpu_tier": gpu_tier,
        "observed_status": observed_status,
        "failed_checks": list(failed_checks or []),
        "alternative_installed": False,
        "comment": comment,
    }


class TestMultiTesterFeedbackBatchContract(unittest.TestCase):
    def test_01_conflicting_statuses_and_deduplication_with_zero_repo_mutation(self) -> None:
        """Multi-tester batch handles conflicting statuses, deduplicates exact duplicates, and never mutates corpus/docs."""
        watched = (
            REPO / "compat" / "apps" / "corpus.toml",
            REPO / "compat" / "apps" / "compat_center.json",
            REPO / "docs" / "compat" / "COMPATIBILITY_LIST.md",
        )
        before_hashes = {p: _sha256(p) for p in watched}

        with tempfile.TemporaryDirectory(prefix="wcos-mt-batch-") as td:
            root = Path(td)
            batch = root / "batch"
            batch.mkdir()

            # Tester A & Tester B conflict on putty-0.85 (corpus: works)
            rep_a = _make_report("putty-0.85", "works", app_version="0.85", comment="Clean on AMD Live USB")
            rep_b = _make_report(
                "putty-0.85",
                "not_working",
                app_version="0.85",
                gpu_tier="virtual-kms",
                comment="Window froze on virtual GPU",
                failed_checks=["launch"],
            )
            # Known unstable + unknown app
            rep_u = _make_report("sqlitebrowser-3.13.1-x86", "unstable", app_version="3.13.1", comment="Crashed opening db")
            rep_x = _make_report("custom-cad-2.1", "works_with_issues", app_version="2.1", comment="Toolbar clipped")

            (batch / "01_tester_a.json").write_text(json.dumps(rep_a, sort_keys=True), encoding="utf-8")
            # Exact duplicate of Tester A with reversed key order & different filename
            (batch / "02_tester_a_dup.json").write_text(
                json.dumps(dict(reversed(list(rep_a.items()))), sort_keys=False),
                encoding="utf-8",
            )
            # Second exact duplicate of Tester A
            (batch / "03_tester_a_dup2.json").write_text(json.dumps(rep_a, indent=4), encoding="utf-8")
            (batch / "04_tester_b_conflict.json").write_text(json.dumps(rep_b), encoding="utf-8")
            (batch / "05_known_unstable.json").write_text(json.dumps(rep_u), encoding="utf-8")
            (batch / "06_unknown.json").write_text(json.dumps(rep_x), encoding="utf-8")

            # Default (deduplicate=False) keeps all 6 submissions
            raw_res = ft.triage_feedback([batch])
            self.assertEqual(raw_res["total_reports"], 6)
            self.assertEqual(raw_res["counts"]["confirmed_works"], 3)
            self.assertEqual(raw_res["counts"]["new_regression"], 1)
            self.assertEqual(raw_res["counts"]["known_unstable"], 1)
            self.assertEqual(raw_res["counts"]["unknown_app"], 1)
            self.assertNotIn("duplicates_skipped", raw_res)

            # With --dedupe via CLI: collapses 2 exact duplicates, keeps conflicting putty-0.85 statuses, writes 0600 files
            out_json = root / "triage_dedup.json"
            out_md = root / "triage_dedup.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_APPS / "feedback_triage.py"),
                    str(batch),
                    "--dedupe",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)

            dedup = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(dedup["total_reports"], 4)
            self.assertEqual(dedup["duplicates_skipped"], 2)
            self.assertEqual(dedup["counts"]["confirmed_works"], 1)
            self.assertEqual(dedup["counts"]["new_regression"], 1)
            self.assertEqual(dedup["counts"]["known_unstable"], 1)
            self.assertEqual(dedup["counts"]["unknown_app"], 1)
            # Both conflicting putty-0.85 verdicts preserved cleanly
            self.assertEqual(dedup["buckets"]["confirmed_works"][0]["app_id"], "putty-0.85")
            self.assertEqual(dedup["buckets"]["new_regression"][0]["app_id"], "putty-0.85")

        after_hashes = {p: _sha256(p) for p in watched}
        self.assertEqual(before_hashes, after_hashes)

    def test_02_partial_hw_report_payloads_in_triage_bundle_cli(self) -> None:
        """Missing required hw sections fail closed (exit 2); valid minimal 5-section hw reports succeed with 0600 outputs."""
        with tempfile.TemporaryDirectory(prefix="wcos-mt-hw-") as td:
            root = Path(td)
            cpath = root / "compat.json"
            cpath.write_text(json.dumps(_make_report("putty-0.85", "works", app_version="0.85")), encoding="utf-8")

            # 1. Partial hw_report missing required 'firmware' section -> must fail closed (exit 2)
            missing_sec = {
                "schema": "wcos-hw-report-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "pii_scrubbed": True,
                "sections": {
                    "hwcheck": {"overall": "pass"},
                    "sleep": {"status": "ready"},
                    "display": {"connected_count": 1, "outputs": []},
                    "ab_rollback": {"active_slot": "A", "rollback_available": False},
                },
            }
            p_missing = root / "hw_missing_sec.json"
            p_missing.write_text(json.dumps(missing_sec), encoding="utf-8")
            r_bad = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_APPS / "compat_cli.py"),
                    "triage-bundle",
                    "--compat-report",
                    str(cpath),
                    "--hw-report",
                    str(p_missing),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_bad.returncode, 2)
            self.assertIn("compat-cli:", r_bad.stderr)

            # 2. Valid 5-section hw_report with sparse optional subfields -> succeeds with safe defaults & 0600 outputs
            sparse_hw = {
                "schema": "wcos-hw-report-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "pii_scrubbed": True,
                "sections": {
                    "hwcheck": {"overall": "warn"},
                    "sleep": {},
                    "display": {"outputs": []},
                    "ab_rollback": {},
                    "firmware": {},
                },
            }
            p_sparse = root / "hw_sparse.json"
            p_sparse.write_text(json.dumps(sparse_hw), encoding="utf-8")
            out_json = root / "bridge.json"
            out_md = root / "bridge.md"
            r_ok = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_APPS / "compat_cli.py"),
                    "triage-bundle",
                    "--compat-report",
                    str(cpath),
                    "--hw-report",
                    str(p_sparse),
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)
            merged = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(merged["gpu_tier_match"], "unknown")
            self.assertEqual(merged["hardware"]["gpu_tier"], "unknown")
            self.assertEqual(merged["hardware"]["gpu_driver"], "unknown")
            self.assertEqual(merged["hardware"]["display_count"], 0)
            self.assertEqual(merged["hardware"]["firmware_blob_count"], 0)

    def test_03_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Keep strict MPL-2.0 SPDX and zero network imports."""
        for p in (COMPAT_APPS / "feedback_triage.py", Path(__file__)):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
