# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for Phase 7 exit & signoff CLIs.

Exercises testing/phase7/check_phase7_exits.py and
testing/phase7/generate_phase7_signoff.py against:
  1. Read-only (0o555) output directories (fail-closed, zero traceback, zero
     partial or leftover temp files).
  2. Missing / truncated / incomplete exit evidence inputs (fail-closed).
  3. Malformed SPDX header in an isolated temp git repository (check_repo_spdx
     and evaluate_phase7_exits(..., strict_spdx=True) fail Exit 5 closed).
  4. Clean writable round-trip evidence and sign-off generation with zero
     leftover temp files.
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

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CHECK_EXITS = REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py"
GEN_SIGNOFF = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"
PLAN_PATH = REPO_ROOT / "docs" / "roadmap" / "PHASE7_PLAN.md"


def _load_check_exits_module():
    spec = importlib.util.spec_from_file_location("wcos_check_phase7_exits", CHECK_EXITS)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=REPO_ROOT,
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


class Phase7ExitsAndSignoffFailClosedStrictParityContractTest(unittest.TestCase):
    def test_check_phase7_exits_missing_plan_readonly_out_and_malformed_spdx(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --plan input fails closed with zero traceback.
            res_missing = _run(CHECK_EXITS, "--dry-run", "--plan", str(root / "NO_SUCH_PLAN.md"))
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertNotIn("Traceback", res_missing.stdout + res_missing.stderr)

            # 2. Read-only (0o555) output dir for --write-evidence fails closed with zero partial files.
            ro_dir = root / "ro_ev"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                res_ro = _run(
                    CHECK_EXITS,
                    "--dry-run",
                    "--write-evidence",
                    str(ro_dir / "evidence.json"),
                )
                self.assertNotEqual(res_ro.returncode, 0, f"Expected read-only failure: {res_ro.stdout}")
                self.assertNotIn("Traceback", res_ro.stdout + res_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # 3. Malformed SPDX header in an isolated temp git repo fails Exit 5 closed.
            tmp_repo = root / "spdx_repo"
            tmp_repo.mkdir()
            self.assertEqual(_git(tmp_repo, "init", "-b", "main").returncode, 0)
            src_dir = tmp_repo / "testing"
            src_dir.mkdir()
            bad_py = src_dir / "bad_spdx.py"
            bad_py.write_text("# SPDX-License-Identifer: MPL-2.0\nX = 1\n", encoding="utf-8")
            self.assertEqual(_git(tmp_repo, "add", "testing/bad_spdx.py").returncode, 0)
            self.assertEqual(_git(tmp_repo, "commit", "-s", "-m", "test: malformed spdx").returncode, 0)

            mod = _load_check_exits_module()
            covered, total, missing = mod.check_repo_spdx(tmp_repo)
            self.assertEqual(covered, 0)
            self.assertEqual(total, 1)
            self.assertEqual(missing, ["testing/bad_spdx.py"])

            report = mod.evaluate_phase7_exits(
                PLAN_PATH,
                dry_run=True,
                strict_spdx=True,
                repo_root=tmp_repo,
            )
            exit5 = [ex for ex in report["exits"] if ex["id"] == "hardware_driver_matrix_and_spdx"][0]
            self.assertFalse(exit5["passed"], "Exit 5 must fail closed on malformed SPDX header")
            self.assertFalse(report["passed"])

    def test_generate_phase7_signoff_missing_corrupt_incomplete_readonly_and_clean_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --evidence fails closed with zero traceback.
            r_miss = _run(GEN_SIGNOFF, "--evidence", str(root / "missing.json"))
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # 2. Truncated/corrupt evidence JSON fails closed.
            bad_json = root / "corrupt.json"
            bad_json.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "exits": [', encoding="utf-8")
            r_bad = _run(GEN_SIGNOFF, "--evidence", str(bad_json))
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)

            # 3. Incomplete (4/5 exits or dry_run=True) evidence fails closed without --allow-pending.
            incomplete_ev = root / "incomplete.json"
            incomplete_ev.write_text(
                json.dumps(
                    {
                        "schema": "wcos-phase7-exit-evidence-v1",
                        "generated_utc": "2026-12-25T16:36:00Z",
                        "git_commit": "deadbeef",
                        "plan_path": "docs/roadmap/PHASE7_PLAN.md",
                        "dry_run": False,
                        "strict_spdx": True,
                        "passed": False,
                        "passed_count": 4,
                        "total_count": 5,
                        "exits": [
                            {"number": i, "id": f"e{i}", "passed": i < 5, "detail": "ok"}
                            for i in range(1, 6)
                        ],
                    }
                ),
                encoding="utf-8",
            )
            r_inc = _run(GEN_SIGNOFF, "--evidence", str(incomplete_ev), "--out", str(root / "NO_WRITE.md"))
            self.assertNotEqual(r_inc.returncode, 0)
            self.assertNotIn("Traceback", r_inc.stdout + r_inc.stderr)
            self.assertFalse((root / "NO_WRITE.md").exists())

            # Build valid 5/5 live evidence fixture.
            valid_ev = root / "valid.json"
            valid_ev.write_text(
                json.dumps(
                    {
                        "schema": "wcos-phase7-exit-evidence-v1",
                        "generated_utc": "2026-12-25T16:36:00Z",
                        "git_commit": "deadbeef",
                        "plan_path": "docs/roadmap/PHASE7_PLAN.md",
                        "dry_run": False,
                        "strict_spdx": True,
                        "passed": True,
                        "passed_count": 5,
                        "total_count": 5,
                        "exits": [
                            {"number": i, "id": f"exit_{i}", "passed": True, "detail": "PASS"}
                            for i in range(1, 6)
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # 4. Read-only (0o555) output dir fails closed with zero partial files.
            ro_out = root / "ro_signoff"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                r_ro = _run(GEN_SIGNOFF, "--evidence", str(valid_ev), "--out", str(ro_out / "PHASE7_SIGNOFF.md"))
                self.assertNotEqual(r_ro.returncode, 0, f"Expected read-only --out failure: {r_ro.stdout}")
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

            # 5. Clean writable --out succeeds with zero leftover temp files.
            rw_out = root / "rw_signoff"
            rw_out.mkdir()
            dest = rw_out / "PHASE7_SIGNOFF.md"
            r_ok = _run(GEN_SIGNOFF, "--evidence", str(valid_ev), "--out", str(dest))
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(sorted(p.name for p in rw_out.iterdir()), ["PHASE7_SIGNOFF.md"])
            self.assertIn("VERIFIED (5/5 exits PASS, strict SPDX, live mode)", dest.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
