#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/baseline/compare-baselines.py
  - kernel/baseline/measure-hardware-baseline.py
  - kernel/baseline/phase6_constrained_tuning.py
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPARE_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "compare-baselines.py"
MEASURE_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "measure-hardware-baseline.py"
PHASE6_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "phase6_constrained_tuning.py"

SAMPLE_SERIAL_LOG = """\
[    4.812000] wcos-selftest[260]: WCOS-SELFTEST: loader=systemd-boot 257.13 entry=wcos-a.conf
[    4.835000] wcos-selftest[260]: WCOS-SELFTEST: kernel=7.3.9-wcos cmdline=console=ttyS0
[    5.120400] wcos-selftest[260]: WCOS-SELFTEST: multi-user.target=active
[    5.400000] wcos-selftest[260]: WCOS-BASELINE: mem_total_kb=4096000 mem_available_kb=3788800 mem_used_kb=307200
[    6.200100] wcos-selftest[260]: WCOS-SELFTEST: boot-assessment entry=wcos-a.conf boot-complete=active bless=good
[    6.500000] wcos-selftest[260]: WCOS-SELFTEST: phase1-slot3 firewall=active bless=good
[    7.900000] reboot: Power down
"""

SAMPLE_BEFORE_BENCH = """\
BENCH-META: mode=before uptime_s=3.40 mem_total_kb=987728 mem_avail_kb=949228 mem_used_kb=38500
BENCH-PREFIX: mode=before elapsed_ms=10200
BENCH-APP: mode=before app=7zip-7zr-26.06 rc=0 elapsed_ms=280
BENCH-POST: mode=before mem_avail_post_kb=864112
BENCH-DONE: mode=before rc=0
"""

SAMPLE_AFTER_BENCH = """\
BENCH-META: mode=after uptime_s=0.80 mem_total_kb=987728 mem_avail_kb=949228 mem_used_kb=38500
BENCH-PREFIX: mode=after elapsed_ms=200
BENCH-APP: mode=after app=7zip-7zr-26.06 rc=0 elapsed_ms=250
BENCH-POST: mode=after mem_avail_post_kb=829152
BENCH-DONE: mode=after rc=0
"""


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _valid_baseline_report(runner: str = "box", idle_mib: float = 340.0) -> dict:
    return {
        "schema_version": "wcos.hardware_baseline.v1",
        "target": {"ram_min_mib": 2048, "storage_min_gib": 32, "cpu": "x86_64"},
        "budgets": {
            "idle_ram_max_mib": 1024,
            "disk_apparent_max_gib": 16,
            "boot_multi_user_kvm_max_s": 15,
        },
        "environment": {
            "runner": runner,
            "accel": "tcg",
            "vm_mem_mib": 2048,
            "vm_smp": 2,
            "non_root": True,
        },
        "metrics": {
            "boot_time": {
                "multi_user_guest_s": 4.25,
                "boot_complete_guest_s": 5.5,
            },
            "idle_ram": {
                "measured_mib": idle_mib,
                "source": "guest_meminfo",
            },
            "disk_footprint": {
                "path": "wcos-preview.img",
                "format": "raw",
                "footprint_gib": 2.5,
                "allocated_mib": 512.0,
            },
            "guest": {
                "kernel_version": "7.3.9-wcos",
                "bless_state": "good",
                "selftest_ok": True,
            },
        },
        "checks": {
            "boot_time": {"status": "pass", "note": "ok"},
            "idle_ram": {"status": "pass", "pct_of_min_target": 16.6, "note": "ok"},
            "disk_footprint": {"status": "pass", "pct_of_min_target": 7.8, "note": "ok"},
        },
        "overall_status": "pass",
    }


class TestBaselineScriptsFailClosedContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_compare_baselines_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cmp-neg-") as td:
            root = Path(td)
            good_a = root / "a.json"
            good_b = root / "b.json"
            good_a.write_text(json.dumps(_valid_baseline_report("box-a", 320.0)), encoding="utf-8")
            good_b.write_text(json.dumps(_valid_baseline_report("box-b", 350.0)), encoding="utf-8")

            # Unknown flag & missing input
            self.assertNotEqual(_run_py(COMPARE_SCRIPT, "--bogus-flag").returncode, 0)
            self.assertNotEqual(_run_py(COMPARE_SCRIPT).returncode, 0)
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(root / "missing.json")).returncode, 2)

            # Empty / control-char --title and LABEL
            self.assertEqual(_run_py(COMPARE_SCRIPT, "--title", "   ", str(good_a)).returncode, 2)
            self.assertEqual(_run_py(COMPARE_SCRIPT, "--title", "Bad\nTitle", str(good_a)).returncode, 2)
            self.assertEqual(_run_py(COMPARE_SCRIPT, f"Bad\nLbl={good_a}").returncode, 2)

            # Symlink input & symlinked ancestor
            sym_in = root / "sym.json"
            sym_in.symlink_to(good_a)
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(sym_in)).returncode, 2)
            real_sub = root / "real_sub"
            real_sub.mkdir()
            (real_sub / "x.json").write_text(good_a.read_text(encoding="utf-8"), encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_sub)
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(sym_dir / "x.json")).returncode, 2)

            # FIFO input
            fifo_in = root / "in.fifo"
            os.mkfifo(fifo_in)
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(fifo_in)).returncode, 2)

            # Duplicate JSON key, non-finite NaN, boolean numeric field, missing required section
            dup_json = root / "dup.json"
            dup_json.write_text('{"metrics": {}, "metrics": {}}', encoding="utf-8")
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(dup_json)).returncode, 2)

            nan_json = root / "nan.json"
            nan_json.write_text(
                good_a.read_text(encoding="utf-8").replace("320.0", "NaN"),
                encoding="utf-8",
            )
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(nan_json)).returncode, 2)

            bool_num = _valid_baseline_report("box-bool", 320.0)
            bool_num["metrics"]["idle_ram"]["measured_mib"] = True
            bool_json = root / "bool.json"
            bool_json.write_text(json.dumps(bool_num), encoding="utf-8")
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(bool_json)).returncode, 2)

            bad_schema = root / "bad_schema.json"
            bad_schema.write_text('{"environment": {}}', encoding="utf-8")
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(bad_schema)).returncode, 2)

            wrong_ver = _valid_baseline_report("box-ver", 320.0)
            wrong_ver["schema_version"] = "wcos.hardware_baseline.v999"
            wrong_ver_json = root / "wrong_ver.json"
            wrong_ver_json.write_text(json.dumps(wrong_ver), encoding="utf-8")
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(wrong_ver_json)).returncode, 2)

            # Symlink --out, directory --out, read-only parent --out, symlink --check
            out_target = root / "out_target.md"
            out_target.write_text("keep", encoding="utf-8")
            sym_out = root / "sym_out.md"
            sym_out.symlink_to(out_target)
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(good_a), "--out", str(sym_out)).returncode, 2)
            self.assertEqual(out_target.read_text(encoding="utf-8"), "keep")

            out_dir = root / "out_dir"
            out_dir.mkdir()
            self.assertEqual(_run_py(COMPARE_SCRIPT, str(good_a), "--out", str(out_dir)).returncode, 2)

            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                self.assertEqual(_run_py(COMPARE_SCRIPT, str(good_a), "--out", str(ro_dir / "r.md")).returncode, 2)
            finally:
                ro_dir.chmod(0o700)

            self.assertEqual(_run_py(COMPARE_SCRIPT, str(good_a), "--check", str(sym_out)).returncode, 2)

            # Positive smoke + --check match & drift
            out_md = root / "compare.md"
            ok = _run_py(COMPARE_SCRIPT, f"Run A={good_a}", f"Run B={good_b}", "--out", str(out_md))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(stat.S_IMODE(out_md.stat().st_mode), 0o600)
            self.assertEqual(
                _run_py(COMPARE_SCRIPT, f"Run A={good_a}", f"Run B={good_b}", "--check", str(out_md)).returncode,
                0,
            )
            out_md.write_text("# drifted\n", encoding="utf-8")
            drift = _run_py(COMPARE_SCRIPT, f"Run A={good_a}", f"Run B={good_b}", "--check", str(out_md))
            self.assertEqual(drift.returncode, 1)

    def test_measure_hardware_baseline_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-mhb-neg-") as td:
            root = Path(td)
            log_file = root / "serial.log"
            log_file.write_text(SAMPLE_SERIAL_LOG, encoding="utf-8")
            img_file = root / "disk.img"
            img_file.write_bytes(b"\x00" * 4096)

            # Missing source, unknown flag, mutually exclusive flags
            self.assertNotEqual(_run_py(MEASURE_SCRIPT).returncode, 0)
            self.assertNotEqual(_run_py(MEASURE_SCRIPT, "--bogus-flag").returncode, 0)
            self.assertNotEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--bundle", str(root)).returncode,
                0,
            )

            # Out-of-bounds --mem / --smp / --timeout and invalid --runner
            for bad_args in (
                ("--from-log", str(log_file), "--mem", "0"),
                ("--from-log", str(log_file), "--mem", "-128"),
                ("--from-log", str(log_file), "--mem", "9999999"),
                ("--from-log", str(log_file), "--smp", "0"),
                ("--from-log", str(log_file), "--smp", "-2"),
                ("--from-log", str(log_file), "--timeout", "0"),
                ("--from-log", str(log_file), "--timeout", "-10"),
                ("--from-log", str(log_file), "--runner", "   "),
                ("--from-log", str(log_file), "--runner", "bad\nrunner"),
            ):
                res = _run_py(MEASURE_SCRIPT, *bad_args)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {bad_args}, got {res.returncode}")

            # Missing/symlink/FIFO/directory --from-log
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--from-log", str(root / "missing.log")).returncode, 2)
            sym_log = root / "sym.log"
            sym_log.symlink_to(log_file)
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--from-log", str(sym_log)).returncode, 2)
            fifo_log = root / "log.fifo"
            os.mkfifo(fifo_log)
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--from-log", str(fifo_log)).returncode, 2)
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--from-log", str(root)).returncode, 2)

            # Directory, symlink, missing, and unreadable (0000) --disk-image
            self.assertEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--disk-image", str(root)).returncode,
                2,
            )
            sym_img = root / "sym.img"
            sym_img.symlink_to(img_file)
            self.assertEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--disk-image", str(sym_img)).returncode,
                2,
            )
            self.assertEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--disk-image", str(root / "nope.img")).returncode,
                2,
            )
            unreadable_img = root / "no_read.img"
            unreadable_img.write_bytes(b"\x00" * 1024)
            unreadable_img.chmod(0o000)
            try:
                self.assertEqual(
                    _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--disk-image", str(unreadable_img)).returncode,
                    2,
                )
            finally:
                unreadable_img.chmod(0o600)

            # Regular file --bundle & missing --image
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--bundle", str(log_file)).returncode, 2)
            self.assertEqual(_run_py(MEASURE_SCRIPT, "--image", str(root / "missing.qcow2")).returncode, 2)

            # Symlink --json-out, directory --summary-out, read-only output parent
            out_target = root / "keep.json"
            out_target.write_text("keep", encoding="utf-8")
            sym_out = root / "sym.json"
            sym_out.symlink_to(out_target)
            self.assertEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--json-out", str(sym_out)).returncode,
                2,
            )
            self.assertEqual(out_target.read_text(encoding="utf-8"), "keep")
            self.assertEqual(
                _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--summary-out", str(root)).returncode,
                2,
            )

            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                self.assertEqual(
                    _run_py(MEASURE_SCRIPT, "--from-log", str(log_file), "--json-out", str(ro_dir / "x.json")).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o700)

            # Positive offline smoke
            json_out = root / "report.json"
            sum_out = root / "summary.txt"
            ok = _run_py(
                MEASURE_SCRIPT,
                "--from-log",
                str(log_file),
                "--disk-image",
                str(img_file),
                "--mem",
                "2048",
                "--smp",
                "2",
                "--runner",
                "offline-smoke",
                "--json-out",
                str(json_out),
                "--summary-out",
                str(sum_out),
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(stat.S_IMODE(json_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(sum_out.stat().st_mode), 0o600)
            rep = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["environment"]["runner"], "offline-smoke")
            self.assertEqual(rep["metrics"]["disk_footprint"]["file_apparent_bytes"], 4096)

    def test_phase6_constrained_tuning_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-neg-") as td:
            root = Path(td)

            # Unknown flag, missing --baseline-dir, regular file --baseline-dir, symlink --baseline-dir
            self.assertNotEqual(_run_py(PHASE6_SCRIPT, "--bogus-flag").returncode, 0)
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(root / "missing")).returncode, 2)
            not_a_dir = root / "plain_file"
            not_a_dir.write_text("x", encoding="utf-8")
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(not_a_dir)).returncode, 2)

            base_dir = root / "good_base"
            base_dir.mkdir()
            (base_dir / "wall_times.txt").write_text(
                "sb-1024m-before SandyBridge 2 1024 before 0 23000\n"
                "sb-1024m-after SandyBridge 2 1024 after 0 4900\n",
                encoding="utf-8",
            )
            (base_dir / "sb-1024m-before.log").write_text(SAMPLE_BEFORE_BENCH, encoding="utf-8")
            (base_dir / "sb-1024m-after.log").write_text(SAMPLE_AFTER_BENCH, encoding="utf-8")

            sym_base = root / "sym_base"
            sym_base.symlink_to(base_dir)
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(sym_base)).returncode, 2)

            # Malformed wall_times.txt edge cases
            bad_cases = [
                ("bad_cols", "only-two cols\n"),
                ("bad_int", "sb-before SandyBridge two 1024 before 0 1000\n"),
                ("zero_vcpu", "sb-before SandyBridge 0 1024 before 0 1000\n"),
                ("neg_ram", "sb-before SandyBridge 2 -512 before 0 1000\n"),
                ("neg_wall", "sb-before SandyBridge 2 1024 before 0 -1\n"),
                ("bad_mode", "sb-mid SandyBridge 2 1024 middle 0 1000\n"),
                (
                    "dup_name",
                    "sb-before SandyBridge 2 1024 before 0 1000\n"
                    "sb-before SandyBridge 2 1024 before 0 1000\n",
                ),
                (
                    "traversal",
                    "../escape-before SandyBridge 2 1024 before 0 1000\n"
                    "../escape-after SandyBridge 2 1024 after 0 500\n",
                ),
            ]
            for idx, (label, wt_text) in enumerate(bad_cases):
                d = root / f"case_{idx}_{label}"
                d.mkdir()
                (d / "wall_times.txt").write_text(wt_text, encoding="utf-8")
                res = _run_py(PHASE6_SCRIPT, "--baseline-dir", str(d))
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {label}, got {res.returncode}")

            # Symlink wall_times.txt, symlink paired log, FIFO paired log
            d_sym_wt = root / "sym_wt"
            d_sym_wt.mkdir()
            (d_sym_wt / "wall_times.txt").symlink_to(base_dir / "wall_times.txt")
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(d_sym_wt)).returncode, 2)

            d_sym_log = root / "sym_log"
            d_sym_log.mkdir()
            (d_sym_log / "wall_times.txt").write_text((base_dir / "wall_times.txt").read_text(encoding="utf-8"), encoding="utf-8")
            (d_sym_log / "sb-1024m-before.log").symlink_to(base_dir / "sb-1024m-before.log")
            (d_sym_log / "sb-1024m-after.log").write_text(SAMPLE_AFTER_BENCH, encoding="utf-8")
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(d_sym_log)).returncode, 2)

            d_fifo_log = root / "fifo_log"
            d_fifo_log.mkdir()
            (d_fifo_log / "wall_times.txt").write_text((base_dir / "wall_times.txt").read_text(encoding="utf-8"), encoding="utf-8")
            os.mkfifo(d_fifo_log / "sb-1024m-before.log")
            (d_fifo_log / "sb-1024m-after.log").write_text(SAMPLE_AFTER_BENCH, encoding="utf-8")
            self.assertEqual(_run_py(PHASE6_SCRIPT, "--baseline-dir", str(d_fifo_log)).returncode, 2)

            # Symlink --out, directory --out, read-only --out parent
            out_keep = root / "keep_p6.json"
            out_keep.write_text("keep", encoding="utf-8")
            sym_out = root / "sym_p6.json"
            sym_out.symlink_to(out_keep)
            self.assertEqual(
                _run_py(PHASE6_SCRIPT, "--baseline-dir", str(base_dir), "--out", str(sym_out)).returncode,
                2,
            )
            self.assertEqual(out_keep.read_text(encoding="utf-8"), "keep")
            self.assertEqual(
                _run_py(PHASE6_SCRIPT, "--baseline-dir", str(base_dir), "--out", str(root)).returncode,
                2,
            )

            ro_dir = root / "ro_p6"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                self.assertEqual(
                    _run_py(PHASE6_SCRIPT, "--baseline-dir", str(base_dir), "--out", str(ro_dir / "r.json")).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o700)

            # Positive smoke
            out_json = root / "p6_report.json"
            ok = _run_py(PHASE6_SCRIPT, "--baseline-dir", str(base_dir), "--out", str(out_json))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(data["all_profiles_passed"])
            self.assertEqual(len(data["profiles"]), 1)


if __name__ == "__main__":
    unittest.main()
