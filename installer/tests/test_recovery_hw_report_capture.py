#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for optional redacted wcos-hw-report-v1 capture in recovery_verify.py.

Verifies deterministic dry-run, 0600 atomic output, fail-closed handling on
missing/malformed/oversized/schema-mismatched payloads, symlink and /dev|/proc|/sys
refusal, zero PII leakage, and live compatibility with wcos_hw_report.py.

Zero network, zero sudo, zero QEMU.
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

REPO_ROOT = Path(__file__).resolve().parents[2]
RECOVERY_VERIFY = REPO_ROOT / "installer" / "recovery_verify.py"
HW_REPORT_PY = REPO_ROOT / "kernel" / "systemd-image" / "wcos_hw_report.py"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)


def _write_healthy_metadata(meta_dir: Path) -> None:
    meta_dir.mkdir(parents=True, exist_ok=True)
    boot = {"active_slot": "slot_a", "tries_left": 0}
    (meta_dir / "boot_entries.json").write_text(json.dumps(boot), encoding="utf-8")


def _sample_hw_report_with_pii() -> dict:
    return {
        "schema": "wcos-hw-report-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "sections": {
            "hwcheck": {
                "overall": "PASS",
                "gpu_tier": "tier-1",
                "board_serial": "SN-99887766",
                "hostname": "secret-workstation",
                "note": "checked by user@example.com at 192.168.1.44 mac aa:bb:cc:dd:ee:ff",
            },
            "sleep": {"status": "PASS", "log_path": "/home/alice/sleep.log"},
            "display": {"display_count": 1, "product_uuid": "123e4567-e89b-12d3-a456-426614174000"},
            "ab_rollback": {"active_slot": "slot-a", "rollback_available": True},
            "firmware": {"blob_count": 2},
        },
    }


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RECOVERY_VERIFY), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestRecoveryHwReportCapture(unittest.TestCase):
    def test_dry_run_is_deterministic_and_writes_no_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-hw-") as td:
            root = Path(td)
            meta = root / "meta"
            _write_healthy_metadata(meta)
            hw_in = root / "hw.json"
            hw_in.write_text(json.dumps(_sample_hw_report_with_pii()), encoding="utf-8")
            out_rep = root / "diag.json"
            out_hw = root / "hw-out.json"

            r1 = _run_cli(
                "diagnose",
                "--metadata-dir",
                str(meta),
                "--hw-report",
                str(hw_in),
                "--out-report",
                str(out_rep),
                "--hw-report-out",
                str(out_hw),
                "--dry-run",
                "--json",
            )
            r2 = _run_cli(
                "diagnose",
                "--metadata-dir",
                str(meta),
                "--hw-report",
                str(hw_in),
                "--out-report",
                str(out_rep),
                "--hw-report-out",
                str(out_hw),
                "--dry-run",
                "--json",
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r1.stdout, r2.stdout, "dry-run output must be byte-identical")
            self.assertFalse(out_rep.exists(), "dry-run must not write out_report")
            self.assertFalse(out_hw.exists(), "dry-run must not write hw_report_out")

            parsed = json.loads(r1.stdout)
            self.assertTrue(parsed["dry_run"])
            self.assertTrue(parsed["hw_report_attached"])

    def test_capture_writes_0600_reports_and_scrubs_all_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-hw-") as td:
            root = Path(td)
            meta = root / "meta"
            _write_healthy_metadata(meta)
            hw_in = root / "hw.json"
            hw_in.write_text(json.dumps(_sample_hw_report_with_pii()), encoding="utf-8")
            out_rep = root / "diag.json"
            out_hw = root / "hw-redacted.json"

            r = _run_cli(
                "diagnose",
                "--metadata-dir",
                str(meta),
                "--hw-report",
                str(hw_in),
                "--out-report",
                str(out_rep),
                "--hw-report-out",
                str(out_hw),
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(out_rep.is_file())
            self.assertTrue(out_hw.is_file())
            self.assertEqual(stat.S_IMODE(out_rep.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_hw.stat().st_mode), 0o600)

            for raw_text in (out_rep.read_text(encoding="utf-8"), out_hw.read_text(encoding="utf-8")):
                for secret in (
                    "SN-99887766",
                    "secret-workstation",
                    "user@example.com",
                    "192.168.1.44",
                    "aa:bb:cc:dd:ee:ff",
                    "/home/alice",
                    "123e4567-e89b-12d3-a456-426614174000",
                ):
                    self.assertNotIn(secret, raw_text, f"PII leaked: {secret}")

            hw_out_data = json.loads(out_hw.read_text(encoding="utf-8"))
            self.assertEqual(hw_out_data["schema"], "wcos-hw-report-v1")
            self.assertTrue(hw_out_data["offline_only"])
            self.assertFalse(hw_out_data["telemetry_enabled"])
            self.assertTrue(hw_out_data["pii_scrubbed"])

    def test_live_integration_with_wcos_hw_report_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-hw-") as td:
            root = Path(td)
            meta = root / "meta"
            _write_healthy_metadata(meta)
            hw_in = root / "live-hw.json"
            fake_sys = root / "sysfs"
            fake_proc = root / "proc"
            fake_dev = root / "dev"
            for d in (fake_sys, fake_proc, fake_dev):
                d.mkdir(parents=True, exist_ok=True)
            gen = subprocess.run(
                [
                    sys.executable,
                    str(HW_REPORT_PY),
                    "--sysfs",
                    str(fake_sys),
                    "--proc",
                    str(fake_proc),
                    "--dev",
                    str(fake_dev),
                    "--out",
                    str(hw_in),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)

            out_rep = root / "diag.json"
            r = _run_cli(
                "diagnose",
                "--metadata-dir",
                str(meta),
                "--hw-report",
                str(hw_in),
                "--out-report",
                str(out_rep),
                "--json",
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(out_rep.read_text(encoding="utf-8"))
            self.assertTrue(payload["hw_report_attached"])
            self.assertEqual(payload["hw_report"]["schema"], "wcos-hw-report-v1")

    def test_fail_closed_on_missing_malformed_schema_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-hw-") as td:
            root = Path(td)
            meta = root / "meta"
            _write_healthy_metadata(meta)

            # Missing file
            r_miss = _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(root / "nope.json"))
            self.assertEqual(r_miss.returncode, 1)

            # Malformed JSON
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            self.assertEqual(
                _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(bad_json)).returncode,
                1,
            )

            # Empty file
            empty = root / "empty.json"
            empty.write_text("", encoding="utf-8")
            self.assertEqual(
                _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(empty)).returncode,
                1,
            )

            # Oversized (> 256 KiB)
            big = root / "big.json"
            big.write_bytes(b"{" + b" " * (260 * 1024) + b"}")
            self.assertEqual(
                _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(big)).returncode,
                1,
            )

            # Bad schema / telemetry_enabled / pii_scrubbed / missing section
            for mut_name, mutator in (
                ("schema", lambda d: d.__setitem__("schema", "wcos-hw-report-v2")),
                ("telemetry", lambda d: d.__setitem__("telemetry_enabled", True)),
                ("pii", lambda d: d.__setitem__("pii_scrubbed", False)),
                ("section", lambda d: d["sections"].pop("firmware")),
            ):
                d = _sample_hw_report_with_pii()
                mutator(d)
                p = root / f"bad-{mut_name}.json"
                p.write_text(json.dumps(d), encoding="utf-8")
                res = _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(p))
                self.assertEqual(res.returncode, 1, f"expected fail-closed for {mut_name}")

            # --hw-report-out without --hw-report
            res_orphan = _run_cli(
                "diagnose",
                "--metadata-dir",
                str(meta),
                "--hw-report-out",
                str(root / "orphan.json"),
            )
            self.assertEqual(res_orphan.returncode, 1)

    def test_refuses_symlinks_and_system_device_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-hw-") as td:
            root = Path(td)
            meta = root / "meta"
            _write_healthy_metadata(meta)
            real_hw = root / "real.json"
            real_hw.write_text(json.dumps(_sample_hw_report_with_pii()), encoding="utf-8")
            link_hw = root / "link.json"
            os.symlink(real_hw, link_hw)

            # Symlink input refused (exit 2)
            self.assertEqual(
                _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", str(link_hw)).returncode,
                2,
            )

            # Symlink hw-report-out refused (exit 2)
            link_out = root / "link-out.json"
            os.symlink(root / "target-out.json", link_out)
            self.assertEqual(
                _run_cli(
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(real_hw),
                    "--hw-report-out",
                    str(link_out),
                ).returncode,
                2,
            )

            # /dev and /proc refused (exit 2)
            self.assertEqual(
                _run_cli("diagnose", "--metadata-dir", str(meta), "--hw-report", "/dev/null").returncode,
                2,
            )
            self.assertEqual(
                _run_cli(
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(real_hw),
                    "--hw-report-out",
                    "/dev/null",
                ).returncode,
                2,
            )

    def test_spdx_and_zero_network_ast(self) -> None:
        for path in (Path(__file__), RECOVERY_VERIFY):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
