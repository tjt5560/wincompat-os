#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for testing/phase7/generate_phase7_signoff.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"


def _sample_evidence(*, passed: bool, dry_run: bool, strict_spdx: bool) -> dict:
    exits = [
        {"number": i, "id": f"exit_{i}", "passed": passed or i == 1, "detail": f"detail {i}"}
        for i in range(1, 6)
    ]
    pcount = sum(1 for e in exits if e["passed"])
    return {
        "schema": "wcos-phase7-exit-evidence-v1",
        "generated_at_utc": "2026-12-24T20:00:00Z",
        "git_commit": "abc1234",
        "plan": "docs/roadmap/PHASE7_PLAN.md",
        "dry_run": dry_run,
        "strict_spdx": strict_spdx,
        "passed": passed and pcount == 5,
        "passed_count": pcount,
        "total_count": 5,
        "exits": exits,
    }


class GeneratePhase7SignoffTest(unittest.TestCase):
    def test_refuses_dry_run_or_incomplete_evidence_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            out = tmp / "PHASE7_SIGNOFF.md"
            for name, ev in (
                ("dryrun.json", _sample_evidence(passed=True, dry_run=True, strict_spdx=True)),
                ("partial.json", _sample_evidence(passed=False, dry_run=False, strict_spdx=True)),
                ("nospdx.json", _sample_evidence(passed=True, dry_run=False, strict_spdx=False)),
            ):
                p = tmp / name
                p.write_text(json.dumps(ev), encoding="utf-8")
                r = subprocess.run(
                    [sys.executable, str(GEN), "--evidence", str(p), "--out", str(out)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r.returncode, 0, f"{name} should fail closed")
                self.assertFalse(out.exists())

    def test_generates_verified_signoff_when_all_five_live_exits_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ev_path = tmp / "live_pass.json"
            out = tmp / "PHASE7_SIGNOFF.md"
            ev_path.write_text(
                json.dumps(_sample_evidence(passed=True, dry_run=False, strict_spdx=True)),
                encoding="utf-8",
            )
            r = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = out.read_text(encoding="utf-8")
            self.assertIn("**VERIFIED (5/5 exits PASS, strict SPDX, live mode)**", md)
            self.assertIn("`abc1234`", md)

    def test_refuses_symlinks_for_input_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ev_path = tmp / "live_pass.json"
            ev_path.write_text(
                json.dumps(_sample_evidence(passed=True, dry_run=False, strict_spdx=True)),
                encoding="utf-8",
            )
            sym_in = tmp / "sym_in.json"
            sym_in.symlink_to(ev_path)
            r_in = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(sym_in), "--out", str(tmp / "out1.md")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_in.returncode, 0)

            real_out = tmp / "real.md"
            real_out.write_text("keep", encoding="utf-8")
            sym_out = tmp / "sym_out.md"
            sym_out.symlink_to(real_out)
            r_out = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(sym_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_out.returncode, 0)
            self.assertEqual(real_out.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
