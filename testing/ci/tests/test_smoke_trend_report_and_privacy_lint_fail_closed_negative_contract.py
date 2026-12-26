#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for:
- testing/smoke/smoke.py
- testing/smoke/trend_report.py
- testing/privacy/privacy_lint.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SMOKE = ROOT / "testing" / "smoke" / "smoke.py"
TREND = ROOT / "testing" / "smoke" / "trend_report.py"
PRIVACY = ROOT / "testing" / "privacy" / "privacy_lint.py"

WIN_USER_TOKEN = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run(script: pathlib.Path, args: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(cwd or ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class SmokeTrendReportAndPrivacyLintFailClosedContract(unittest.TestCase):
    def test_smoke_fail_closed_paths_non_dir_ancestor_and_pii_scrubbing(self) -> None:
        mod = _load_module("wcos_smoke_neg_test", SMOKE)
        self.assertEqual(mod._scrub_pii("/HOME/alice/suite.toml"), "/<user-dir>/suite.toml")
        self.assertEqual(mod._scrub_pii("/root/secret/suite.toml"), "/<user-dir>/suite.toml")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-smoke-neg-") as td:
            tmp = pathlib.Path(td)
            blocker = tmp / "blocker"
            blocker.write_text("x", encoding="utf-8")
            sym = tmp / "sym.toml"
            sym.symlink_to(blocker)
            fifo = tmp / "suite.fifo"
            os.mkfifo(fifo)

            for bad in ("", "  ", "bad\npath", str(tmp / ".." / "suite.toml"), "/proc/self/cmdline", str(sym), str(fifo), str(blocker / "child")):
                with self.assertRaises(ValueError):
                    mod._assert_safe_path(bad, label="--suite", allow_missing=True)

            # CLI fails closed (exit 2) on non-directory ancestor, symlink suite, traversal, virtual FS, or 0-match --only
            suite = tmp / "mini.toml"
            suite.write_text(
                '[[test]]\nname = "t.ok"\ncmd = "true"\ntimeout_sec = 10\ntags = ["fast"]\n',
                encoding="utf-8",
            )
            results_dir = tmp / "results"
            results_dir.mkdir()
            for bad_args in (
                ["--suite", str(blocker / "child"), "--list"],
                ["--suite", str(sym), "--list"],
                ["--suite", "/proc/self/cmdline", "--list"],
                ["--suite", str(suite), "--results-dir", str(blocker / "child"), "--only", "t.ok"],
                ["--suite", str(suite), "--results-dir", str(results_dir), "--only", "nonexistent-suite-name"],
            ):
                r = _run(SMOKE, bad_args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_args}: {r.stderr}")

    def test_trend_report_fail_closed_paths_runner_json_and_pii_scrubbing(self) -> None:
        mod = _load_module("wcos_trend_neg_test", TREND)
        self.assertEqual(mod._scrub_pii("/HOME/alice/results"), "/<user-dir>/results")
        self.assertEqual(mod._scrub_pii("/root/results"), "/<user-dir>")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-trend-neg-") as td:
            tmp = pathlib.Path(td)
            blocker = tmp / "blocker"
            blocker.write_text("x", encoding="utf-8")
            sym = tmp / "sym_dir"
            sym.symlink_to(tmp)
            fifo = tmp / "out.fifo"
            os.mkfifo(fifo)
            results = tmp / "results"
            results.mkdir()

            # Non-directory ancestor fails closed with ValueError (not unhandled NotADirectoryError)
            for bad in ("", "  ", "bad\npath", str(tmp / ".." / "results"), "/proc/self/cmdline", sym, fifo, blocker / "child"):
                with self.assertRaises(ValueError):
                    mod._assert_safe_path(bad, label="--results-dir")

            # Strict JSON rejects duplicate keys and NaN
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": NaN}')

            # CLI rejects whitespace-only --runner, non-dir ancestor, regular-file --results-dir, bad --since, bad --json-out
            for bad_args in (
                ["--results-dir", str(results), "--runner", "   "],
                ["--results-dir", str(results), "--runner", "bad\nrunner"],
                ["--results-dir", str(blocker)],
                ["--results-dir", str(blocker / "child")],
                ["--results-dir", str(results), "--since", "not-a-date"],
                ["--results-dir", str(results), "--json-out", str(blocker / "out.json")],
                ["--results-dir", str(results), "--md-out", str(sym / "out.md")],
            ):
                r = _run(TREND, bad_args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_args}: {r.stderr}")

            # Malformed summary.json inside results dir is skipped with warning, exit 0
            bad_run = results / "20261226-000000-box-abcd"
            bad_run.mkdir()
            (bad_run / "summary.json").write_text('{"results": NaN}', encoding="utf-8")
            out_json = tmp / "trend.json"
            r = _run(TREND, ["--results-dir", str(results), "--format", "json", "--json-out", str(out_json)])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(out_json.is_file())
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertIn("warnings", parsed)

    def test_privacy_lint_fail_closed_paths_rev_repo_and_pii_scrubbing(self) -> None:
        mod = _load_module("wcos_privacy_neg_test", PRIVACY)
        self.assertEqual(mod._scrub_pii("/HOME/alice/repo"), "/<user-dir>/repo")
        self.assertEqual(mod._scrub_pii("/root/repo"), "/<user-dir>")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-priv-neg-") as td:
            tmp = pathlib.Path(td)
            blocker = tmp / "blocker"
            blocker.write_text("x", encoding="utf-8")
            pats = tmp / "patterns.txt"
            pats.write_text("demo|plain|NEVER_MATCH_TOKEN_12345\n", encoding="utf-8")
            sym = tmp / "sym_pats.txt"
            sym.symlink_to(pats)
            fifo = tmp / "pats.fifo"
            os.mkfifo(fifo)

            for bad in ("", "  ", "bad\npath", str(tmp / ".." / "x"), "/proc/self/cmdline", str(sym), str(fifo), str(blocker / "child")):
                with self.assertRaises(ValueError):
                    mod._assert_safe_raw_path(bad, label="--patterns")

            for bad_rev in ("", "-HEAD", "--all", "HEAD\n1", "HEAD 1", "a" * 257):
                with self.assertRaises(ValueError):
                    mod._validate_rev(bad_rev)

            # CLI fails closed (exit 2) on regular-file --repo, non-dir ancestor, symlink --patterns, unsafe --rev
            for bad_args in (
                ["--no-gitleaks", "--repo", str(blocker), "--patterns", str(pats)],
                ["--no-gitleaks", "--repo", str(blocker / "child"), "--patterns", str(pats)],
                ["--no-gitleaks", "--repo", str(ROOT), "--patterns", str(sym)],
                ["--no-gitleaks", "--repo", str(ROOT), "--patterns", str(blocker / "child")],
                ["--no-gitleaks", "--repo", str(ROOT), "--patterns", str(pats), "--rev", "--bad"],
            ):
                r = _run(PRIVACY, bad_args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_args}: {r.stderr}")

            # Unreadable mode-0000 --patterns fails closed (non-root)
            if os.geteuid() != 0:
                unreadable = tmp / "unreadable.txt"
                unreadable.write_text("demo|plain|X\n", encoding="utf-8")
                unreadable.chmod(0o000)
                try:
                    r = _run(PRIVACY, ["--no-gitleaks", "--repo", str(ROOT), "--patterns", str(unreadable)])
                    self.assertEqual(r.returncode, 2, r.stderr)
                finally:
                    unreadable.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
