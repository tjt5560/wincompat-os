# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only regression-diff contract tests for testing/smoke/trend_report.py.

Verifies that trend_report.py:
- flags newly failed suites across consecutive runs (PF transition, active flake),
- tracks pass/skip/fail deltas cleanly across chronological runs,
- handles timed-out suites and partial/truncated summary.json files without crashing,
- skips symlinked directories (e.g. latest) to avoid double counting.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TREND = REPO_ROOT / "testing" / "smoke" / "trend_report.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


def _write_run(base: Path, name: str, started: str, results: list[dict]) -> Path:
    rdir = base / name
    rdir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 3,
        "run_id": name,
        "runner_label": "box",
        "started": started,
        "finished": started,
        "results": results,
    }
    (rdir / "summary.json").write_text(json.dumps(payload), encoding="utf-8")
    return rdir


def _run_trend(results_dir: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TREND), "--results-dir", str(results_dir), *extra],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=20,
    )


class TrendReportRegressionDiffContractTests(unittest.TestCase):
    def test_flags_newly_failed_suite_and_exits_nonzero_on_active_flaky(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            _write_run(
                r,
                "20261224-100000-box-aaa1",
                "2026-12-24T10:00:00Z",
                [
                    {"name": "suite.steady", "status": "pass", "seconds": 0.2},
                    {"name": "suite.regressed", "status": "pass", "seconds": 0.4},
                ],
            )
            _write_run(
                r,
                "20261224-110000-box-aaa2",
                "2026-12-24T11:00:00Z",
                [
                    {"name": "suite.steady", "status": "pass", "seconds": 0.25},
                    {"name": "suite.regressed", "status": "fail", "seconds": 0.5},
                ],
            )

            res = _run_trend(r, "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            by_name = {t["name"]: t for t in data["tests"]}
            self.assertFalse(by_name["suite.steady"]["flaky"])
            self.assertEqual(by_name["suite.steady"]["recent_sequence"], "PP")

            reg = by_name["suite.regressed"]
            self.assertTrue(reg["flaky"])
            self.assertEqual(reg["flake_status"], "active")
            self.assertIn("suite.regressed", data["active_flaky_tests"])
            self.assertEqual(reg["recent_sequence"], "PF")
            self.assertEqual(reg["transitions"], 1)
            self.assertEqual(reg["pass"], 1)
            self.assertEqual(reg["fail"], 1)

            gate = _run_trend(r, "--format", "json", "--fail-on-active-flaky")
            self.assertEqual(gate.returncode, 1)

    def test_tracks_pass_skip_fail_deltas_across_chronological_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            _write_run(
                r,
                "20261224-100000-box-bbb1",
                "2026-12-24T10:00:00Z",
                [
                    {"name": "suite.alpha", "status": "pass", "seconds": 1.0},
                    {"name": "suite.beta", "status": "skip", "seconds": 0.0},
                ],
            )
            _write_run(
                r,
                "20261224-110000-box-bbb2",
                "2026-12-24T11:00:00Z",
                [
                    {"name": "suite.alpha", "status": "skip", "seconds": 0.0},
                    {"name": "suite.beta", "status": "fail", "seconds": 2.0},
                ],
            )
            _write_run(
                r,
                "20261224-120000-box-bbb3",
                "2026-12-24T12:00:00Z",
                [
                    {"name": "suite.alpha", "status": "pass", "seconds": 1.5},
                    {"name": "suite.beta", "status": "pass", "seconds": 1.2},
                ],
            )

            res_json = _run_trend(r, "--format", "json")
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            data = json.loads(res_json.stdout)
            by_name = {t["name"]: t for t in data["tests"]}
            self.assertEqual(by_name["suite.alpha"]["pass"], 2)
            self.assertEqual(by_name["suite.alpha"]["skip"], 1)
            self.assertEqual(by_name["suite.alpha"]["fail"], 0)
            self.assertEqual(by_name["suite.alpha"]["recent_sequence"], "PSP")
            self.assertFalse(by_name["suite.alpha"]["flaky"])

            self.assertEqual(by_name["suite.beta"]["skip"], 1)
            self.assertEqual(by_name["suite.beta"]["fail"], 1)
            self.assertEqual(by_name["suite.beta"]["pass"], 1)
            self.assertEqual(by_name["suite.beta"]["recent_sequence"], "SFP")
            self.assertTrue(by_name["suite.beta"]["flaky"])

            res_md = _run_trend(r, "--format", "md")
            self.assertEqual(res_md.returncode, 0, res_md.stderr)
            self.assertIn("suite.alpha", res_md.stdout)
            self.assertIn("suite.beta", res_md.stdout)

    def test_handles_timed_out_and_partial_truncated_runs_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            _write_run(
                r,
                "20261224-100000-box-ccc1",
                "2026-12-24T10:00:00Z",
                [{"name": "suite.slow", "status": "pass", "seconds": 3.0}],
            )
            _write_run(
                r,
                "20261224-110000-box-ccc2",
                "2026-12-24T11:00:00Z",
                [{"name": "suite.slow", "status": "timeout", "seconds": 120.0}],
            )
            partial = r / "20261224-120000-box-ccc3"
            partial.mkdir()
            (partial / "summary.json").write_text('{"schema": 3, "results": [', encoding="utf-8")

            res = _run_trend(r, "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            by_name = {t["name"]: t for t in data["tests"]}
            slow = by_name["suite.slow"]
            self.assertEqual(slow["pass"], 1)
            self.assertEqual(slow["other"], 1)
            self.assertEqual(slow["recent_sequence"], "PT")
            self.assertTrue(slow["flaky"])
            self.assertTrue(res.stderr.strip(), "Expected warning on stderr for truncated summary.json")

    def test_ignores_symlinked_latest_dir_to_avoid_double_counting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            run1 = _write_run(
                r,
                "20261224-100000-box-ddd1",
                "2026-12-24T10:00:00Z",
                [{"name": "suite.only", "status": "pass", "seconds": 0.1}],
            )
            os.symlink(run1, r / "latest")

            res = _run_trend(r, "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            by_name = {t["name"]: t for t in data["tests"]}
            self.assertEqual(by_name["suite.only"]["runs"], 1)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
