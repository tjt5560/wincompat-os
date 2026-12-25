#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / offline fail-closed strict-parity contract for
kernel/baseline/{compare-baselines,measure-hardware-baseline,phase6_constrained_tuning}.py
and kernel/boot/guest/{wcos-diag,wcos-wine-tests}.sh (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BASE = REPO / "kernel" / "baseline"
GUEST = REPO / "kernel" / "boot" / "guest"

COMPARE = BASE / "compare-baselines.py"
MEASURE = BASE / "measure-hardware-baseline.py"
TUNING = BASE / "phase6_constrained_tuning.py"
DIAG_SH = GUEST / "wcos-diag.sh"
WINE_TESTS_SH = GUEST / "wcos-wine-tests.sh"


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )


def _run_sh(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["sh", str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestStaticSpdxAndHygiene(unittest.TestCase):
    def test_all_five_scripts_have_mpl2_spdx_valid_syntax_and_no_trailing_and_jumps(self) -> None:
        for p in (COMPARE, MEASURE, TUNING, DIAG_SH, WINE_TESTS_SH):
            with self.subTest(script=str(p.relative_to(REPO))):
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:300])
                self.assertIsNotNone(m, f"missing SPDX in {p.name}")
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                if p.suffix == ".sh":
                    for helper in (
                        "_scrub_path()",
                        "_reject_readonly_dir()",
                        "_reject_unreadable_file()",
                        "_reject_unsafe_path()",
                    ):
                        self.assertIn(helper, text, f"{p.name} missing {helper}")
                    self.assertNotRegex(text, r"&&\s*(?:break|continue|return)\b")
                    res = subprocess.run(
                        ["sh", "-n", str(p)],
                        text=True,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)


class TestBaselinePythonFailClosed(unittest.TestCase):
    def test_compare_baselines_readonly_unreadable_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_dir = tdp / "ro_out"
            ro_dir.mkdir()
            sample = tdp / "sample.json"
            sample.write_text('{"schema_version":"wcos.hardware_baseline.v1","metrics":{}}\n', encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_ro = _run_py(COMPARE, ["--out", str(ro_dir / "report.md"), str(sample)])
                self.assertEqual(r_ro.returncode, 2, r_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
                self.assertNotIn("Traceback", r_ro.stderr)
            finally:
                os.chmod(ro_dir, 0o755)

            os.chmod(sample, 0o000)
            try:
                r_u = _run_py(COMPARE, [str(sample)])
                self.assertEqual(r_u.returncode, 2, r_u.stderr)
                self.assertNotIn("Traceback", r_u.stderr)
            finally:
                os.chmod(sample, 0o600)

            r_pii = _run_py(COMPARE, ["C:\\Users\\alice_base_secret\\..\\sample.json"])
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("alice_base_secret", r_pii.stderr)
            self.assertNotIn("Traceback", r_pii.stderr)

    def test_measure_hardware_baseline_readonly_unreadable_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_dir = tdp / "ro_out"
            ro_dir.mkdir()
            log = tdp / "serial.log"
            log.write_text("[ 1.000000] WCOS-SYSTEMD-OK\n", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_ro = _run_py(
                    MEASURE,
                    ["--from-log", str(log), "--json-out", str(ro_dir / "out.json")],
                )
                self.assertEqual(r_ro.returncode, 2, r_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
                self.assertNotIn("Traceback", r_ro.stderr)
            finally:
                os.chmod(ro_dir, 0o755)

            os.chmod(log, 0o000)
            try:
                r_u = _run_py(MEASURE, ["--from-log", str(log)])
                self.assertEqual(r_u.returncode, 2, r_u.stderr)
                self.assertNotIn("Traceback", r_u.stderr)
            finally:
                os.chmod(log, 0o600)

            r_pii = _run_py(MEASURE, ["--from-log", "C:\\Users\\bob_base_secret\\..\\serial.log"])
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("bob_base_secret", r_pii.stderr)
            self.assertNotIn("Traceback", r_pii.stderr)

    def test_phase6_constrained_tuning_readonly_unreadable_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bdir = tdp / "bench"
            bdir.mkdir()
            wt = bdir / "wall_times.txt"
            wt.write_text("before_1024 SandyBridge 2 1024 before 0 1000\n", encoding="utf-8")
            os.chmod(wt, 0o000)
            try:
                r_u = _run_py(TUNING, ["--baseline-dir", str(bdir)])
                self.assertEqual(r_u.returncode, 2, r_u.stderr)
                self.assertNotIn("Traceback", r_u.stderr)
            finally:
                os.chmod(wt, 0o600)

            r_pii = _run_py(
                TUNING,
                ["--baseline-dir", "C:\\Users\\carol_base_secret\\..\\bench"],
            )
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("carol_base_secret", r_pii.stderr)
            self.assertNotIn("Traceback", r_pii.stderr)


class TestBootGuestScriptsFailClosed(unittest.TestCase):
    def test_wcos_diag_rejects_unexpected_args(self) -> None:
        r = _run_sh(DIAG_SH, ["--unexpected"])
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_wcos_wine_tests_readonly_home_unreadable_template_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_home = tdp / "home_ro"
            ro_home.mkdir()
            os.chmod(ro_home, 0o555)
            try:
                r_ro = _run_sh(
                    WINE_TESTS_SH,
                    [],
                    env_extra={"HOME": str(ro_home), "WINEPREFIX": str(ro_home / ".wine")},
                )
                self.assertEqual(r_ro.returncode, 2, r_ro.stderr)
                self.assertIn("read-only", r_ro.stderr.lower())
                self.assertEqual(list(ro_home.iterdir()), [])
            finally:
                os.chmod(ro_home, 0o755)

            unr_tpl = tdp / "tpl_unreadable"
            unr_tpl.write_text("dummy", encoding="utf-8")
            os.chmod(unr_tpl, 0o000)
            try:
                r_u = _run_sh(
                    WINE_TESTS_SH,
                    [],
                    env_extra={
                        "HOME": str(ro_home),
                        "WINEPREFIX": str(ro_home / ".wine"),
                        "WCOS_WINE_TEMPLATE": str(unr_tpl),
                    },
                )
                self.assertEqual(r_u.returncode, 2, r_u.stderr)
                self.assertIn("unreadable", r_u.stderr.lower())
            finally:
                os.chmod(unr_tpl, 0o600)

            r_pii = _run_sh(
                WINE_TESTS_SH,
                [],
                env_extra={"HOME": "C:\\Users\\dave_guest_secret\\..\\home"},
            )
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("dave_guest_secret", r_pii.stderr)


if __name__ == "__main__":
    unittest.main()
