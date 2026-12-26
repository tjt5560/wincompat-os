#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed negative/edge-case contract test for smoke.py and trend_report.py."""
from __future__ import annotations

import ast
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SMOKE_PY = ROOT / "testing" / "smoke" / "smoke.py"
TREND_PY = ROOT / "testing" / "smoke" / "trend_report.py"
RUST_JSON = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON = ROOT / "shell" / "native" / "src" / "json.rs"

OUTBOUND_NET_IMPORTS = {"urllib", "http", "ssl", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
FORBIDDEN_SOCKET_ATTRS = {"AF_INET", "AF_INET6", "create_connection", "getaddrinfo", "connect", "connect_ex"}


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _run_py(script: pathlib.Path, args: list[str], *, cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(cwd),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class SmokeAndTrendReportFailClosedNegativeContractTest(unittest.TestCase):
    def test_smoke_py_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            results_dir = base / "results"
            results_dir.mkdir()

            valid_suite = base / "valid.toml"
            valid_suite.write_text(
                '[[test]]\n'
                'name = "demo.ok"\n'
                'cmd = "python3 -c \\"print(\'OK\')\\""\n'
                'timeout_sec = 10\n'
                'tags = ["fast", "testing"]\n'
                'expect_stdout = ["OK"]\n',
                encoding="utf-8",
            )

            # 1. Valid minimal suite passes under HOME=/nonexistent and --require-non-root
            r_ok = _run_py(
                SMOKE_PY,
                ["--suite", str(valid_suite), "--results-dir", str(results_dir), "--require-non-root", "--only", "demo.ok"],
                cwd=base,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("PASS  demo.ok", r_ok.stdout)

            # 2. Unknown --only filter fails closed with exit 2
            r_unknown = _run_py(
                SMOKE_PY,
                ["--suite", str(valid_suite), "--results-dir", str(results_dir), "--require-non-root", "--only", "does.not.exist"],
                cwd=base,
            )
            self.assertEqual(r_unknown.returncode, 2, r_unknown.stdout + r_unknown.stderr)
            self.assertIn("matched 0 tests", r_unknown.stderr)

            # 3. Malformed / duplicate-key / symlinked / missing / traversal --suite and --results-dir -> exit 2
            malformed_suite = base / "malformed.toml"
            malformed_suite.write_text("[[test]\nname = 'broken\n", encoding="utf-8")

            dup_suite = base / "dup.toml"
            dup_suite.write_text(
                '[[test]]\nname = "dup"\nname = "dup2"\ncmd = "true"\ntags = ["fast"]\n',
                encoding="utf-8",
            )

            sym_suite = base / "sym.toml"
            sym_suite.symlink_to(valid_suite)

            sym_results = base / "sym_results"
            sym_results.symlink_to(results_dir)

            for args in (
                ["--suite", str(base / "missing.toml"), "--results-dir", str(results_dir)],
                ["--suite", str(malformed_suite), "--results-dir", str(results_dir)],
                ["--suite", str(dup_suite), "--results-dir", str(results_dir)],
                ["--suite", str(sym_suite), "--results-dir", str(results_dir)],
                ["--suite", str(base / ".." / "escape.toml"), "--results-dir", str(results_dir)],
                ["--suite", "/dev/null", "--results-dir", str(results_dir)],
                ["--suite", str(valid_suite), "--results-dir", str(sym_results), "--only", "demo.ok"],
                ["--suite", str(valid_suite), "--results-dir", str(base / ".." / "out"), "--only", "demo.ok"],
                ["--suite", str(valid_suite), "--results-dir", "/proc/smoke-out", "--only", "demo.ok"],
            ):
                r = _run_py(SMOKE_PY, args, cwd=base)
                self.assertEqual(r.returncode, 2, f"{args}: {r.stdout}{r.stderr}")

    def test_trend_report_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            res = base / "results"
            res.mkdir()

            # 1. Missing, symlinked, traversal, /proc --results-dir -> exit 2
            sym_res = base / "sym_results"
            sym_res.symlink_to(res)
            for args in (
                ["--results-dir", str(base / "missing_results")],
                ["--results-dir", str(sym_res)],
                ["--results-dir", str(base / ".." / "escape")],
                ["--results-dir", "/proc"],
                ["--results-dir", str(res), "--since", "not-a-date"],
                ["--results-dir", str(res), "--recent", "-1"],
                ["--results-dir", str(res), "--format", "text"],
            ):
                r = _run_py(TREND_PY, args, cwd=base)
                self.assertEqual(r.returncode, 2, f"{args}: {r.stdout}{r.stderr}")

            # 2. Malformed / duplicate-key / NaN summary.json inputs warn on stderr without crashing
            bad1 = res / "20261226-090000-box-aaaa"
            bad1.mkdir()
            (bad1 / "summary.json").write_text('{"schema": 3, "results": [', encoding="utf-8")

            bad2 = res / "20261226-090100-box-bbbb"
            bad2.mkdir()
            (bad2 / "summary.json").write_text('{"schema": 3, "schema": 3, "results": []}', encoding="utf-8")

            bad3 = res / "20261226-090200-box-cccc"
            bad3.mkdir()
            (bad3 / "summary.json").write_text('{"schema": 3, "results": [{"name": "x", "status": "pass", "seconds": NaN}]}', encoding="utf-8")

            # Valid flaky test across two runs -> --fail-on-flaky exits 1
            good1 = res / "20261226-090300-box-dddd"
            good1.mkdir()
            (good1 / "summary.json").write_text(
                json.dumps({"schema": 3, "started": "2026-12-26T09:03:00-05:00", "results": [{"name": "t.flaky", "status": "pass", "seconds": 0.1}]}),
                encoding="utf-8",
            )
            good2 = res / "20261226-090400-box-eeee"
            good2.mkdir()
            (good2 / "summary.json").write_text(
                json.dumps({"schema": 3, "started": "2026-12-26T09:04:00-05:00", "results": [{"name": "t.flaky", "status": "fail", "seconds": 0.2}]}),
                encoding="utf-8",
            )

            r_flaky = _run_py(TREND_PY, ["--results-dir", str(res), "--format", "json", "--fail-on-flaky"], cwd=base)
            self.assertEqual(r_flaky.returncode, 1, r_flaky.stdout + r_flaky.stderr)
            self.assertIn("warning:", r_flaky.stderr)
            parsed = json.loads(r_flaky.stdout)
            self.assertIn("t.flaky", parsed["flaky_tests"])

            # 3. Symlinked / traversal / /proc --json-out and --md-out fail closed with exit 2 and leave sentinel untouched
            sentinel = base / "sentinel.txt"
            sentinel.write_text("KEEP_ME\n", encoding="utf-8")
            sym_out = base / "sym_out.json"
            sym_out.symlink_to(sentinel)

            for out_args in (
                ["--json-out", str(sym_out)],
                ["--md-out", str(sym_out)],
                ["--json-out", str(base / ".." / "escape.json")],
                ["--md-out", "/proc/escape.md"],
            ):
                r = _run_py(TREND_PY, ["--results-dir", str(res), *out_args], cwd=base)
                self.assertEqual(r.returncode, 2, f"{out_args}: {r.stdout}{r.stderr}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME\n")

    def test_scripts_hygiene_zero_outbound_network_and_json_rs_parity(self) -> None:
        for script in (SMOKE_PY, TREND_PY):
            self.assertTrue(script.is_file(), f"missing {script}")
            mode = stat.S_IMODE(script.stat().st_mode)
            self.assertTrue(mode & stat.S_IXUSR, f"{script} must be executable")
            head = script.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(any("SPDX-License-Identifier:" in line for line in head), f"missing SPDX in {script}")
            py_compile.compile(str(script), doraise=True)
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, OUTBOUND_NET_IMPORTS, str(script))
                        if script == TREND_PY:
                            self.assertNotEqual(top, "socket", str(script))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, OUTBOUND_NET_IMPORTS, str(script))
                    if script == TREND_PY:
                        self.assertNotEqual(top, "socket", str(script))
                elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_SOCKET_ATTRS:
                    self.fail(f"forbidden network attribute {node.attr} in {script}")

        self.assertEqual(RUST_JSON.read_bytes(), SHELL_JSON.read_bytes())


if __name__ == "__main__":
    unittest.main()
