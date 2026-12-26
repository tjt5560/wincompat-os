#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for live persistence & system check.

Exercises:
  - kernel/systemd-image/wcos_live_persistence.py: fail-closed behavior on protected system
    roots (/etc, /proc), symlinked persist_root, '..' traversal, out-of-range size_mib,
    symlinked upper subdir, symlinked/truncated/duplicate-key/NaN PERSISTENCE.json; plus
    deterministic init -> status -> reset round-trip.
  - kernel/systemd-image/wcos_system_check.py: fail-closed rejection on traversal/symlink/
    virtual --out-dir, traversal/symlink --dmesg-file, and malformed --timestamp; plus
    offline PII-scrubbing verification on synthetic dmesg (IPv4, MAC, email, UUID, serial,
    SSID, POSIX user home) with mode-0600 bundle output and zero raw PII leakage.
  - Zero network imports in both scripts (AST check).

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
PERSIST_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_live_persistence.py"
SYSCHECK_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_system_check.py"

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


class TestLivePersistenceAndSystemCheckFailClosedNegativeContract(unittest.TestCase):
    def test_zero_network_imports_in_targets(self) -> None:
        for script in (PERSIST_SCRIPT, SYSCHECK_SCRIPT):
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

    def test_live_persistence_fail_closed_negative_cases_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_root = root / "persist"

            # 1. Valid init -> status -> reset round-trip
            r_init = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "init")
            self.assertEqual(r_init.returncode, 0, r_init.stdout + r_init.stderr)
            self.assertTrue(json.loads(r_init.stdout)["ok"])

            r_st = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "status")
            self.assertEqual(r_st.returncode, 0, r_st.stderr)
            st_data = json.loads(r_st.stdout)
            self.assertEqual(st_data["status"], "ready")
            self.assertFalse(st_data["telemetry_enabled"])

            r_rst_no = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "reset")
            self.assertEqual(r_rst_no.returncode, 1, "reset without --confirm must fail closed")
            r_rst = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "reset", "--confirm")
            self.assertEqual(r_rst.returncode, 0, r_rst.stdout + r_rst.stderr)

            # 2. Protected roots, symlink root, traversal, invalid size_mib -> fail closed
            sym_root = root / "sym-persist"
            sym_root.symlink_to(p_root)
            for bad_args in (
                ("--persist-root", "/etc", "init"),
                ("--persist-root", "/proc", "status"),
                ("--persist-root", str(sym_root), "status"),
                ("--persist-root", str(root / ".." / root.name / "persist"), "status"),
                ("--persist-root", str(root / "bad-sz"), "init", "--size-mib", "64"),
                ("--persist-root", str(root / "bad-sz2"), "init", "--size-mib", "999999"),
            ):
                rb = _run_py(PERSIST_SCRIPT, *bad_args)
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for {bad_args}")

            # 3. Symlinked upper subdir -> init refuses
            sym_sub_root = root / "sym-sub"
            sym_sub_root.mkdir()
            (sym_sub_root / "upper").symlink_to(root)
            r_sub = _run_py(PERSIST_SCRIPT, "--persist-root", str(sym_sub_root), "init")
            self.assertNotEqual(r_sub.returncode, 0)

            # 4. Symlinked / truncated / duplicate-key / NaN PERSISTENCE.json -> corrupted fail-closed
            meta_file = p_root / "PERSISTENCE.json"
            outside = root / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            meta_file.unlink()
            meta_file.symlink_to(outside)
            r_sym_meta = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "status")
            self.assertNotEqual(r_sym_meta.returncode, 0)
            self.assertEqual(json.loads(r_sym_meta.stdout)["status"], "corrupted")
            meta_file.unlink()

            for payload in (
                "{truncated",
                '{"schema": "a", "schema": "b"}',
                '{"schema": "wcos-live-persistence-v1", "size_mib": NaN}',
            ):
                meta_file.write_text(payload, encoding="utf-8")
                rc1 = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "status")
                rc2 = _run_py(PERSIST_SCRIPT, "--persist-root", str(p_root), "--json", "status")
                self.assertNotEqual(rc1.returncode, 0, f"expected failure for payload {payload!r}")
                self.assertEqual((rc1.returncode, rc1.stdout, rc1.stderr), (rc2.returncode, rc2.stdout, rc2.stderr))
                self.assertEqual(json.loads(rc1.stdout)["status"], "corrupted")

    def test_system_check_fail_closed_and_pii_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "out"
            sysfs = root / "sys"
            procfs = root / "proc"
            devfs = root / "dev"
            fwdir = root / "fw"
            for d in (out_dir, sysfs, procfs, devfs, fwdir):
                d.mkdir()

            dmesg = root / "dmesg.txt"
            pii_tokens = (
                "192.168.42.99",
                "aa:bb:cc:dd:ee:ff",
                "alice@example.invalid",
                "12345678-1234-1234-1234-123456789abc",
                "SN99887766",
                "MyPrivateWifi",
                "/home/alice",
            )
            dmesg.write_text(
                "iwlwifi error addr=192.168.42.99 mac=aa:bb:cc:dd:ee:ff email=alice@example.invalid\n"
                "drm: uuid=12345678-1234-1234-1234-123456789abc serial=SN99887766 ssid=MyPrivateWifi\n"
                "firmware: failed to load /home/alice/secret.bin\n",
                encoding="utf-8",
            )

            # 1. Unsafe paths & invalid timestamp fail closed
            sym_out = root / "sym-out"
            sym_out.symlink_to(out_dir)
            sym_dmesg = root / "sym-dmesg"
            sym_dmesg.symlink_to(dmesg)
            for bad_args in (
                ("--out-dir", str(root / ".." / root.name / "out"), "--no-live-dmesg"),
                ("--out-dir", str(sym_out), "--no-live-dmesg"),
                ("--out-dir", "/proc/wcos-out", "--no-live-dmesg"),
                ("--out-dir", str(out_dir), "--dmesg-file", str(sym_dmesg), "--no-live-dmesg"),
                ("--out-dir", str(out_dir), "--dmesg-file", str(root / ".." / root.name / "dmesg.txt"), "--no-live-dmesg"),
                ("--out-dir", str(out_dir), "--timestamp", "not-a-timestamp", "--no-live-dmesg"),
            ):
                rb = _run_py(SYSCHECK_SCRIPT, *bad_args)
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for {bad_args}")

            # 2. Offline deterministic PII-scrubbed bundle run
            ts = "20261226T085500Z"
            r_ok = _run_py(
                SYSCHECK_SCRIPT,
                "--out-dir",
                str(out_dir),
                "--timestamp",
                ts,
                "--sysfs-root",
                str(sysfs),
                "--proc-root",
                str(procfs),
                "--dev-root",
                str(devfs),
                "--firmware-root",
                str(fwdir),
                "--dmesg-file",
                str(dmesg),
                "--no-live-dmesg",
                "--json",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            bundle = out_dir / f"wcos-system-check-{ts}"
            report_path = bundle / "report.json"
            summary_path = bundle / "summary.txt"
            self.assertTrue(report_path.is_file())
            self.assertTrue(summary_path.is_file())
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(summary_path.stat().st_mode), 0o600)

            report_txt = report_path.read_text(encoding="utf-8")
            summary_txt = summary_path.read_text(encoding="utf-8")
            for blob_name, blob in (("stdout", r_ok.stdout), ("report.json", report_txt), ("summary.txt", summary_txt)):
                for tok in pii_tokens:
                    self.assertNotIn(tok, blob, f"raw PII token {tok!r} leaked into {blob_name}")


if __name__ == "__main__":
    unittest.main()
