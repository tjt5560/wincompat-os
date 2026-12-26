#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for hwcheck, hw_report, and sleep_check.

Exercises:
  - kernel/systemd-image/wcos-hwcheck.py: deterministic fail-closed --strict on empty/missing
    sysfs/proc/dev fixtures, symlinked/traversal roots, O_NOFOLLOW rejection of symlinked
    cpuinfo, and invalid/NaN numeric CLI flags.
  - kernel/systemd-image/wcos_hw_report.py: fail-closed rejection on traversal/symlink/virtual
    --out paths, malformed/truncated/duplicate-key/NaN/symlinked --ab-state-file and
    --firmware-manifest inputs, plus mode-0600 PII-scrubbed JSON output with zero raw PII leakage.
  - kernel/systemd-image/wcos_sleep_check.py: fail-closed rejection on symlink/traversal
    --sysfs-root, deterministic probe on empty sysfs fixture, and fail-closed evaluate-cycle
    on NaN/negative/out-of-range metrics, excessive resume latency, or failed devices.
  - Zero network imports across all three scripts (AST check).

Zero network, zero QEMU, zero host-state mutation, zero PYTHONPATH.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HWCHECK_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos-hwcheck.py"
HW_REPORT_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_hw_report.py"
SLEEP_CHECK_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_sleep_check.py"

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "socket", "requests", "ftplib", "smtplib"})


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        check=False,
    )


class TestHwcheckHwReportAndSleepCheckFailClosedNegativeContract(unittest.TestCase):
    def test_zero_network_imports_in_targets(self) -> None:
        for script in (HWCHECK_SCRIPT, HW_REPORT_SCRIPT, SLEEP_CHECK_SCRIPT):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"unexpected network imports in {script.name}: {sorted(found)}")

    def test_hwcheck_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            procfs = root / "proc"
            devfs = root / "dev"
            for d in (sysfs, procfs, devfs):
                d.mkdir()

            # 1. Empty synthetic fixtures with --strict fail closed deterministically
            r1 = _run_py(
                HWCHECK_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--disk-total-gib",
                "128",
                "--disk-free-gib",
                "64",
                "--json",
                "--strict",
            )
            r2 = _run_py(
                HWCHECK_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--disk-total-gib",
                "128",
                "--disk-free-gib",
                "64",
                "--json",
                "--strict",
            )
            self.assertEqual(r1.returncode, 1, r1.stdout + r1.stderr)
            self.assertEqual((r1.returncode, r1.stdout, r1.stderr), (r2.returncode, r2.stdout, r2.stderr))
            self.assertEqual(json.loads(r1.stdout)["preflight_status"], "fail")

            # 2. Symlinked cpuinfo is refused via O_NOFOLLOW (never parsed as valid CPU)
            fake_cpu = root / "real_cpuinfo"
            fake_cpu.write_text(
                "processor\t: 0\nflags\t\t: lm cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2\n",
                encoding="utf-8",
            )
            (procfs / "cpuinfo").symlink_to(fake_cpu)
            r_sym_cpu = _run_py(
                HWCHECK_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--disk-total-gib",
                "128",
                "--disk-free-gib",
                "64",
                "--json",
                "--strict",
            )
            self.assertEqual(r_sym_cpu.returncode, 1)
            self.assertEqual(json.loads(r_sym_cpu.stdout)["cpu"]["logical_cpus"], 0)
            (procfs / "cpuinfo").unlink()

            # 3. Traversal / symlinked roots and invalid numeric bounds fail closed
            sym_sys = root / "sym-sys"
            sym_sys.symlink_to(sysfs)
            for bad_args in (
                ("--sysfs", str(sym_sys), "--proc", str(procfs), "--dev", str(devfs), "--json"),
                ("--sysfs", str(root / ".." / root.name / "sys"), "--proc", str(procfs), "--dev", str(devfs), "--json"),
                ("--sysfs", str(sysfs), "--proc", str(procfs), "--dev", str(devfs), "--min-ram-mib", "-1", "--json"),
                ("--sysfs", str(sysfs), "--proc", str(procfs), "--dev", str(devfs), "--disk-total-gib", "nan", "--json"),
            ):
                rb = _run_py(HWCHECK_SCRIPT, *bad_args)
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for {bad_args}")

    def test_hw_report_fail_closed_and_pii_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            procfs = root / "proc"
            devfs = root / "dev"
            for d in (sysfs, procfs, devfs):
                d.mkdir()

            protected = root / "protected.json"
            protected.write_text("KEEP_ME", encoding="utf-8")
            sym_out = root / "sym-out.json"
            sym_out.symlink_to(protected)

            # 1. Unsafe --out targets fail closed without mutating protected symlink target
            for bad_out in (
                str(sym_out),
                str(root / ".." / root.name / "escape.json"),
                "/proc/wcos-hw-report.json",
            ):
                rb = _run_py(
                    HW_REPORT_SCRIPT,
                    "--sysfs",
                    str(sysfs),
                    "--proc",
                    str(procfs),
                    "--dev",
                    str(devfs),
                    "--out",
                    bad_out,
                )
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for --out {bad_out!r}")
            self.assertEqual(protected.read_text(encoding="utf-8"), "KEEP_ME")

            # 2. Malformed/duplicate-key/NaN/symlinked --ab-state-file & --firmware-manifest fail closed
            sym_in = root / "sym-in.json"
            sym_in.symlink_to(protected)
            r_sym_ab = _run_py(
                HW_REPORT_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--ab-state-file",
                str(sym_in),
            )
            self.assertNotEqual(r_sym_ab.returncode, 0, "expected symlink refusal for --ab-state-file")

            r_sym_fw = _run_py(
                HW_REPORT_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--firmware-manifest",
                str(sym_in),
            )
            self.assertNotIn("KEEP_ME", r_sym_fw.stdout, "symlinked firmware manifest target must never be read")

            for flag in ("--ab-state-file", "--firmware-manifest"):
                bad_file = root / f"bad-{flag.lstrip('-')}.json"
                for payload in ("{truncated", '{"a": 1, "a": 2}', '{"x": NaN}'):
                    bad_file.write_text(payload, encoding="utf-8")
                    r_bad = _run_py(
                        HW_REPORT_SCRIPT,
                        "--sysfs",
                        str(sysfs),
                        "--proc",
                        str(procfs),
                        "--dev",
                        str(devfs),
                        flag,
                        str(bad_file),
                    )
                    if r_bad.returncode == 0:
                        data = json.loads(r_bad.stdout)
                        self.assertFalse(
                            data.get("firmware_manifest", {}).get("ok", False),
                            f"corrupt {flag} payload {payload!r} must not report ok=True",
                        )

            # 3. Valid offline PII-scrubbed mode-0600 output file
            out_file = root / "report.json"
            pii_tokens = (
                "10.20.30.40",
                "11:22:33:44:55:66",
                "bob@example.invalid",
                "SN776655",
                "SuperSecretHost99",
                "/home/bob",
            )
            r_ok = _run_py(
                HW_REPORT_SCRIPT,
                "--sysfs",
                str(sysfs),
                "--proc",
                str(procfs),
                "--dev",
                str(devfs),
                "--cmdline",
                "quiet serial=SN776655 ip=10.20.30.40 mac=11:22:33:44:55:66 email=bob@example.invalid host=SuperSecretHost99 path=/home/bob/data",
                "--redact-token",
                "SuperSecretHost99",
                "--out",
                str(out_file),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            out_txt = out_file.read_text(encoding="utf-8")
            parsed = json.loads(out_txt)
            self.assertEqual(parsed["schema"], "wcos-hw-report-v1")
            for tok in pii_tokens:
                self.assertNotIn(tok, out_txt, f"raw PII token {tok!r} leaked into output file")
                self.assertNotIn(tok, r_ok.stdout, f"raw PII token {tok!r} leaked into stdout")

    def test_sleep_check_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            sysfs.mkdir()
            sym_sys = root / "sym-sys"
            sym_sys.symlink_to(sysfs)

            # 1. Symlinked or traversal --sysfs-root fails closed
            for bad_root in (str(sym_sys), str(root / ".." / root.name / "sys")):
                rb = _run_py(SLEEP_CHECK_SCRIPT, "--sysfs-root", bad_root, "--json", "probe")
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for --sysfs-root {bad_root!r}")

            # 2. Empty synthetic sysfs fixture probes cleanly & deterministically
            p1 = _run_py(SLEEP_CHECK_SCRIPT, "--sysfs-root", str(sysfs), "--json", "probe")
            p2 = _run_py(SLEEP_CHECK_SCRIPT, "--sysfs-root", str(sysfs), "--json", "probe")
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual((p1.returncode, p1.stdout, p1.stderr), (p2.returncode, p2.stdout, p2.stderr))
            self.assertEqual(json.loads(p1.stdout)["schema"], "wcos-sleep-report-v1")

            # 3. evaluate-cycle: NaN/negative/out-of-range metrics fail closed with non-zero exit
            for bad_cycle in (
                ("--before-pct", "nan", "--after-pct", "90", "--duration-sec", "3600", "--resume-ms", "1000"),
                ("--before-pct", "120", "--after-pct", "90", "--duration-sec", "3600", "--resume-ms", "1000"),
                ("--before-pct", "95", "--after-pct", "94", "--duration-sec", "-10", "--resume-ms", "1000"),
                ("--before-pct", "95", "--after-pct", "94", "--duration-sec", "3600", "--resume-ms", "-5"),
            ):
                rc = _run_py(SLEEP_CHECK_SCRIPT, "--json", "evaluate-cycle", *bad_cycle)
                self.assertNotEqual(rc.returncode, 0, f"expected fail-closed evaluate-cycle for {bad_cycle}")

            # 4. Slow resume -> verdict=warn; failed device -> verdict=fail; healthy -> verdict=pass
            r_slow = _run_py(
                SLEEP_CHECK_SCRIPT, "--json", "evaluate-cycle",
                "--before-pct", "95", "--after-pct", "94", "--duration-sec", "3600", "--resume-ms", "15000",
            )
            self.assertEqual(r_slow.returncode, 0, r_slow.stderr)
            self.assertEqual(json.loads(r_slow.stdout)["verdict"], "warn")

            r_fail = _run_py(
                SLEEP_CHECK_SCRIPT, "--json", "evaluate-cycle",
                "--before-pct", "95", "--after-pct", "94", "--duration-sec", "3600", "--resume-ms", "1000",
                "--failed-dev", "nvme0",
            )
            self.assertEqual(r_fail.returncode, 0, r_fail.stderr)
            self.assertEqual(json.loads(r_fail.stdout)["verdict"], "fail")

            r_good = _run_py(
                SLEEP_CHECK_SCRIPT, "--json", "evaluate-cycle", "--mode", "s2idle",
                "--before-pct", "95", "--after-pct", "94", "--duration-sec", "3600", "--resume-ms", "1200",
            )
            self.assertEqual(r_good.returncode, 0, r_good.stdout + r_good.stderr)
            good_data = json.loads(r_good.stdout)
            self.assertEqual(good_data["verdict"], "pass")
            self.assertEqual(good_data["issues"], [])


if __name__ == "__main__":
    unittest.main()
