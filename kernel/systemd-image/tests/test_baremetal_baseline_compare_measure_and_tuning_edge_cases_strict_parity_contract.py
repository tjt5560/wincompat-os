#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed edge-case contract tests for
compare-baselines.py, measure-hardware-baseline.py, and phase6_constrained_tuning.py.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPARE_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "compare-baselines.py"
MEASURE_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "measure-hardware-baseline.py"
TUNING_SCRIPT = REPO_ROOT / "kernel" / "baseline" / "phase6_constrained_tuning.py"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _valid_baseline_doc() -> dict:
    return {
        "schema_version": "wcos.hardware_baseline.v1",
        "overall_status": "pass",
        "target": {"ram_min_mib": 4096, "storage_min_gib": 64, "cpu": "x86_64"},
        "budgets": {"idle_ram_max_mib": 1024.0, "disk_apparent_max_gib": 16.0, "boot_multi_user_kvm_max_s": 30.0},
        "environment": {"runner": "host", "accel": "kvm", "vm_mem_mib": 2048, "vm_smp": 2},
        "metrics": {
            "boot_time": {"multi_user_guest_s": 4.2, "boot_complete_guest_s": 4.5},
            "idle_ram": {"measured_mib": 256.0, "source": "guest_proc_meminfo"},
            "disk_footprint": {"path": "wcos-systemd.img", "footprint_gib": 2.0, "allocated_mib": 512.0},
            "guest": {"kernel_version": "7.3.9-wcos", "bless_state": "good"},
        },
        "checks": {
            "boot_time": {"status": "pass"},
            "idle_ram": {"status": "pass", "pct_of_min_target": 6.2},
            "disk_footprint": {"status": "pass", "pct_of_min_target": 3.12},
        },
    }


def _valid_serial_log() -> str:
    return (
        "[    1.100] WCOS-SELFTEST: kernel=7.3.9-wcos\n"
        "[    3.200] WCOS-SELFTEST: multi-user.target=active\n"
        "[    3.500] WCOS-BASELINE: mem_total_kb=2097152 mem_available_kb=1835008 mem_used_kb=262144\n"
        "[    3.600] WCOS-SELFTEST: boot-assessment bless=good\n"
        "[    3.700] WCOS-SYSTEMD-OK\n"
    )


def _make_valid_tuning_dir(base: pathlib.Path) -> None:
    base.mkdir(parents=True, exist_ok=True)
    (base / "wall_times.txt").write_text(
        "sb_before SandyBridge 2 1024 before 0 12000\n"
        "sb_after SandyBridge 2 1024 after 0 9000\n",
        encoding="utf-8",
    )
    log_tmpl = (
        "BENCH-META: mode={mode} uptime_s=4.5 mem_total_kb=1048576 mem_avail_kb=700000 mem_used_kb=348576\n"
        "BENCH-PREFIX: mode={mode} elapsed_ms={pms}\n"
        "BENCH-APP: app=7zip rc=0 elapsed_ms=400\n"
        "BENCH-POST: mem_avail_post_kb=680000\n"
        "BENCH-DONE: rc=0\n"
    )
    (base / "sb_before.log").write_text(log_tmpl.format(mode="before", pms=1500), encoding="utf-8")
    (base / "sb_after.log").write_text(log_tmpl.format(mode="after", pms=900), encoding="utf-8")


class BaremetalBaselineCompareMeasureAndTuningEdgeCasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cmp_mod = _load_module("compare_baselines_bm", COMPARE_SCRIPT)
        cls.mhb_mod = _load_module("measure_hw_baseline_bm", MEASURE_SCRIPT)
        cls.tun_mod = _load_module("phase6_constrained_tuning_bm", TUNING_SCRIPT)

    # ── 1. compare-baselines.py ─────────────────────────────────────────────

    def test_compare_baselines_malformed_json_and_pii_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            for name, payload in (
                ("truncated.json", "{not valid"),
                ("list_root.json", "[]"),
                ("bad_metrics.json", json.dumps({"schema_version": "wcos.hardware_baseline.v1", "metrics": []})),
                (
                    "bad_numeric.json",
                    json.dumps({
                        **_valid_baseline_doc(),
                        "metrics": {**_valid_baseline_doc()["metrics"], "boot_time": {"multi_user_guest_s": "nan-str"}},
                    }),
                ),
            ):
                p = root / name
                p.write_text(payload, encoding="utf-8")
                res = _run_cli(COMPARE_SCRIPT, [str(p)])
                self.assertEqual(res.returncode, 2, f"{name}: {res.stderr}")
                self.assertNotIn("Traceback", res.stderr)

            # User-path PII scrubbing on stderr
            res_pii = _run_cli(COMPARE_SCRIPT, ["/home/alice/../etc/passwd"])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("Traceback", res_pii.stderr)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("[REDACTED]", res_pii.stderr)

    def test_compare_baselines_readonly_0555_and_fat32_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            inp = root / "ok.json"
            inp.write_text(json.dumps(_valid_baseline_doc()), encoding="utf-8")

            ro_dir = root / "home" / "bob" / "ro_out"
            ro_dir.mkdir(parents=True)
            os.chmod(ro_dir, 0o555)
            try:
                res = _run_cli(COMPARE_SCRIPT, [str(inp), "--out", str(ro_dir / "report.md")])
                self.assertEqual(res.returncode, 2)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("bob", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # FAT32/exFAT EOPNOTSUPP on fchmod succeeds cleanly
            out_ok = root / "fat32_report.md"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
                self.cmp_mod._atomic_write_text(str(out_ok), "# ok\n", mode=0o600)
            self.assertEqual(out_ok.read_text(encoding="utf-8"), "# ok\n")

    # ── 2. measure-hardware-baseline.py ─────────────────────────────────────

    def test_measure_hw_baseline_missing_proc_and_bad_qemu_img_json(self) -> None:
        # Missing/unreadable /proc/<pid>/status and /proc dir degrade cleanly
        self.assertEqual(self.mhb_mod.read_proc_rss_mib(999999999), (None, None))
        with mock.patch.object(pathlib.Path, "iterdir", side_effect=PermissionError(errno.EACCES, "denied")):
            self.assertIsNone(self.mhb_mod.find_child_qemu_pid(1))
        with mock.patch.object(os, "access", side_effect=OSError(errno.EIO, "io")):
            self.assertEqual(self.mhb_mod.detect_accel("auto"), "tcg")

        # Non-dict JSON from qemu-img falls back cleanly without AttributeError
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "disk.img"
            img.write_bytes(b"\x00" * 4096)
            fake_proc = mock.Mock(returncode=0, stdout="[]")
            with mock.patch.object(self.mhb_mod.subprocess, "run", return_value=fake_proc):
                info = self.mhb_mod.inspect_disk_footprint(img)
            self.assertEqual(info["file_apparent_bytes"], 4096)

    def test_measure_hw_baseline_missing_disk_readonly_0555_and_fat32(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            log_file = root / "serial.log"
            log_file.write_text(_valid_serial_log(), encoding="utf-8")

            # Missing --disk-image with /home/carol PII fails closed cleanly
            missing_img = root / "home" / "carol" / "missing.img"
            res_missing = _run_cli(
                MEASURE_SCRIPT,
                ["--from-log", str(log_file), "--disk-image", str(missing_img), "--accel", "kvm"],
            )
            self.assertEqual(res_missing.returncode, 2)
            self.assertNotIn("Traceback", res_missing.stderr)
            self.assertNotIn("carol", res_missing.stderr)
            self.assertIn("[REDACTED]", res_missing.stderr)

            # 0o555 read-only output dir fails closed with zero .tmp residue
            ro_dir = root / "home" / "dave" / "ro_out"
            ro_dir.mkdir(parents=True)
            os.chmod(ro_dir, 0o555)
            try:
                res_ro = _run_cli(
                    MEASURE_SCRIPT,
                    ["--from-log", str(log_file), "--accel", "kvm", "--json-out", str(ro_dir / "out.json")],
                )
                self.assertEqual(res_ro.returncode, 2)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertNotIn("dave", res_ro.stderr)
                self.assertIn("[REDACTED]", res_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # FAT32/exFAT EOPNOTSUPP on fchmod succeeds cleanly
            out_ok = root / "fat32_summary.txt"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
                self.mhb_mod._atomic_write_text(out_ok, "summary\n", mode=0o600)
            self.assertEqual(out_ok.read_text(encoding="utf-8"), "summary\n")

    # ── 3. phase6_constrained_tuning.py ─────────────────────────────────────

    def test_phase6_tuning_corrupt_inputs_readonly_0555_and_fat32(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Corrupt non-UTF-8 wall_times.txt with /home/eve PII fails closed cleanly
            bad_dir = root / "home" / "eve" / "bad_bench"
            bad_dir.mkdir(parents=True)
            (bad_dir / "wall_times.txt").write_bytes(b"\xff\xfe\xfd")
            res_bad = _run_cli(TUNING_SCRIPT, ["--baseline-dir", str(bad_dir)])
            self.assertEqual(res_bad.returncode, 2)
            self.assertNotIn("Traceback", res_bad.stderr)
            self.assertNotIn("eve", res_bad.stderr)

            # Valid baseline dir -> 0o555 read-only --out dir fails closed with zero .tmp residue
            ok_dir = root / "ok_bench"
            _make_valid_tuning_dir(ok_dir)
            ro_dir = root / "home" / "frank" / "ro_out"
            ro_dir.mkdir(parents=True)
            os.chmod(ro_dir, 0o555)
            try:
                res_ro = _run_cli(
                    TUNING_SCRIPT,
                    ["--baseline-dir", str(ok_dir), "--out", str(ro_dir / "report.json")],
                )
                self.assertEqual(res_ro.returncode, 2)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertNotIn("frank", res_ro.stderr)
                self.assertIn("[REDACTED]", res_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # FAT32/exFAT EOPNOTSUPP on fchmod succeeds cleanly
            out_ok = root / "fat32_tuning.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
                self.tun_mod._atomic_write_text(out_ok, "{}\n", mode=0o600)
            self.assertEqual(out_ok.read_text(encoding="utf-8"), "{}\n")

    # ── 4. Static hygiene (SPDX + zero network imports) ─────────────────────

    def test_spdx_headers_and_zero_network_imports(self) -> None:
        files = (COMPARE_SCRIPT, MEASURE_SCRIPT, TUNING_SCRIPT, pathlib.Path(__file__).resolve())
        forbidden_mods = {"urllib", "requests", "http", "socket", "ftplib", "smtplib", "httpx", "aiohttp"}
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing MPL-2.0 SPDX in {path.name}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, forbidden_mods, f"forbidden import {alias.name!r} in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, forbidden_mods, f"forbidden import {node.module!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
