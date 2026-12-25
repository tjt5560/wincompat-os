# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for smoke.py, trend_report.py, and commit_guard.py.

Exercises:
  1. testing/smoke/smoke.py: missing/corrupt suite.toml, invalid --only test ID,
     and 0o555 read-only --results-dir (fail closed, zero traceback, zero
     partial files), plus clean execution on a valid single-entry fixture.
  2. testing/smoke/trend_report.py: empty results dir, truncated/corrupt
     summary.json history, missing --results-dir, and 0o555 read-only
     --json-out/--md-out output paths (fail closed, zero traceback, zero
     partial writes).
  3. testing/hooks/commit_guard.py (and pre-commit privacy guard): isolated
     temp git repo with staged source-only change lacking test/No-Test/DCO
     trailer and disallowed staged privacy pattern.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SMOKE = REPO_ROOT / "testing" / "smoke" / "smoke.py"
TREND = REPO_ROOT / "testing" / "smoke" / "trend_report.py"
COMMIT_GUARD = REPO_ROOT / "testing" / "hooks" / "commit_guard.py"
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
PRIVACY_PATTERNS = REPO_ROOT / "testing" / "privacy" / "patterns.txt"

MINIMAL_SUITE = """[[test]]
name = "sample.ok"
cmd = "python3 -c 'print(chr(79)+chr(75))'"
expect_stdout = ["OK"]
requires = ["python3"]
tags = ["fast"]
timeout = 10
"""


def _run(script: pathlib.Path, *args: str, cwd: pathlib.Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _git(cwd: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=tjt5560",
            "-c",
            "user.email=wcos-dev@localhost",
            *args,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class SmokeTrendAndCommitGuardFailClosedStrictParityContractTest(unittest.TestCase):
    def test_smoke_corrupt_missing_suite_invalid_only_and_readonly_results_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            res_dir = root / "results"
            res_dir.mkdir()

            # 1. Missing suite.toml fails closed.
            r_miss = _run(SMOKE, "--suite", str(root / "no_such.toml"), "--results-dir", str(res_dir))
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)
            self.assertEqual(list(res_dir.iterdir()), [])

            # 2. Corrupt/truncated suite.toml fails closed.
            bad_suite = root / "bad_suite.toml"
            bad_suite.write_text('[[test]\nname = "broken', encoding="utf-8")
            r_bad = _run(SMOKE, "--suite", str(bad_suite), "--results-dir", str(res_dir))
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
            self.assertEqual(list(res_dir.iterdir()), [])

            # 3. Invalid --only test ID fails closed with exit 2 and creates zero run dirs.
            good_suite = root / "suite.toml"
            good_suite.write_text(MINIMAL_SUITE, encoding="utf-8")
            r_only = _run(
                SMOKE,
                "--suite",
                str(good_suite),
                "--results-dir",
                str(res_dir),
                "--only",
                "does.not.exist",
            )
            self.assertEqual(r_only.returncode, 2, f"Expected exit 2 on unmatched --only: {r_only.stdout} {r_only.stderr}")
            self.assertNotIn("Traceback", r_only.stdout + r_only.stderr)
            self.assertEqual(list(res_dir.iterdir()), [])

            # 4. Read-only (0o555) --results-dir fails closed with exit 2 and zero partial files.
            ro_results = root / "ro_results"
            ro_results.mkdir()
            os.chmod(ro_results, 0o555)
            try:
                r_ro = _run(
                    SMOKE,
                    "--suite",
                    str(good_suite),
                    "--results-dir",
                    str(ro_results),
                    "--only",
                    "sample.ok",
                )
                self.assertEqual(r_ro.returncode, 2, f"Expected exit 2 on read-only results dir: {r_ro.stderr}")
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_results.iterdir()), [])
            finally:
                os.chmod(ro_results, 0o755)

            # 5. Clean run on valid fixture succeeds.
            r_ok = _run(
                SMOKE,
                "--suite",
                str(good_suite),
                "--results-dir",
                str(res_dir),
                "--only",
                "sample.ok",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

    def test_trend_report_empty_corrupt_history_and_readonly_out_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --results-dir fails closed with exit 2.
            r_miss = _run(TREND, "--results-dir", str(root / "no_results"))
            self.assertEqual(r_miss.returncode, 2)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # 2. Empty results dir + truncated/corrupt summary.json handles gracefully without traceback.
            res_dir = root / "results"
            res_dir.mkdir()
            r_empty = _run(TREND, "--results-dir", str(res_dir), "--format", "json")
            self.assertEqual(r_empty.returncode, 0, r_empty.stderr)
            self.assertNotIn("Traceback", r_empty.stdout + r_empty.stderr)

            bad_run = res_dir / "20261225-113900-box-bad1"
            bad_run.mkdir()
            (bad_run / "summary.json").write_text('{"schema": 3, "results": [', encoding="utf-8")
            r_corrupt = _run(TREND, "--results-dir", str(res_dir), "--format", "json")
            self.assertEqual(r_corrupt.returncode, 0, r_corrupt.stderr)
            self.assertNotIn("Traceback", r_corrupt.stdout + r_corrupt.stderr)
            self.assertIn("warning:", r_corrupt.stderr.lower())

            # 3. Read-only (0o555) output directory for --json-out and --md-out fails closed with zero partial writes.
            ro_out = root / "ro_out"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                r_ro_json = _run(
                    TREND,
                    "--results-dir",
                    str(res_dir),
                    "--format",
                    "json",
                    "--json-out",
                    str(ro_out / "trend.json"),
                )
                self.assertEqual(r_ro_json.returncode, 2)
                self.assertNotIn("Traceback", r_ro_json.stdout + r_ro_json.stderr)
                self.assertEqual(list(ro_out.iterdir()), [])

                r_ro_md = _run(
                    TREND,
                    "--results-dir",
                    str(res_dir),
                    "--format",
                    "md",
                    "--md-out",
                    str(ro_out / "trend.md"),
                )
                self.assertEqual(r_ro_md.returncode, 2)
                self.assertNotIn("Traceback", r_ro_md.stdout + r_ro_md.stderr)
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

    def test_commit_guard_missing_test_and_disallowed_staged_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            self.assertEqual(_git(repo, "init", "-b", "main").returncode, 0)
            (repo / "README.md").write_text("# fixture\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "README.md").returncode, 0)
            self.assertEqual(_git(repo, "commit", "-s", "-m", "init: seed").returncode, 0)

            # Stage a source-only change without any test or No-Test/Signed-off-by trailer.
            src_dir = repo / "compat" / "apps"
            src_dir.mkdir(parents=True)
            (src_dir / "widget.py").write_text("# SPDX-License-Identifier: MPL-2.0\nX = 1\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "compat/apps/widget.py").returncode, 0)

            msg_no_dco = repo / "COMMIT_EDITMSG_NO_DCO"
            msg_no_dco.write_text("compat: change widget without test or trailer\n", encoding="utf-8")

            spec = importlib.util.spec_from_file_location("wcos_commit_guard", COMMIT_GUARD)
            assert spec is not None and spec.loader is not None
            cg = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cg)

            verdict_fail = cg.check(repo, msg_no_dco.read_text(encoding="utf-8"))
            self.assertEqual(verdict_fail["status"], "fail")

            cli_warn = _run(COMMIT_GUARD, str(msg_no_dco), cwd=repo)
            self.assertEqual(cli_warn.returncode, 0)
            self.assertIn("commit-guard: WARNING:", cli_warn.stderr)
            self.assertNotIn("Traceback", cli_warn.stdout + cli_warn.stderr)

            # Stage a disallowed privacy pattern and verify privacy_lint --staged fails closed.
            bad_staged = repo / "staged_note.txt"
            bad_staged.write_text("".join(["/work", "space/scra", "tch/leak.txt"]) + "\n", encoding="utf-8")
            self.assertEqual(_git(repo, "add", "staged_note.txt").returncode, 0)
            p_res = _run(
                PRIVACY_LINT,
                "--repo",
                str(repo),
                "--patterns",
                str(PRIVACY_PATTERNS),
                "--no-gitleaks",
                "--staged",
            )
            self.assertNotEqual(p_res.returncode, 0, f"Expected staged privacy leak failure: {p_res.stdout}")
            self.assertNotIn("Traceback", p_res.stdout + p_res.stderr)


if __name__ == "__main__":
    unittest.main()
