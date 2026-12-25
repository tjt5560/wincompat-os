# SPDX-License-Identifier: MPL-2.0
"""End-to-end host-only bare-metal Live USB fallback & PII-scrub contract test.

Verifies wcos_system_check.py + compat_system_check.py + security_system_check.py
across bare-metal fallback scenarios:
  1. Read-only ISO9660-like USB mount falling back to Desktop (0700/0600).
  2. Read-only USB + read-only Desktop falling back to tmp-dir (0700/0600).
  3. Writable USB mount path containing spaces.
  4. Schema completeness and zero PII/MAC/IP/serial/username leakage verified by
     both direct assertions and security_system_check.py --verify-bundle.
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
KERNEL_SCRIPT = REPO_ROOT / "kernel" / "systemd-image" / "wcos_system_check.py"
COMPAT_HOOK = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"
SECURITY_HOOK = REPO_ROOT / "security" / "scanner-proto" / "security_system_check.py"

SYNTHETIC_PII_TOKENS = (
    "198.51.100.77",
    "10.20.30.40",
    "2001:db8:dead:beef::42",
    "fe80::1234:5678:9abc:def0",
    "de:ad:be:ef:01:23",
    "00-11-22-33-44-55",
    "abcdef01-2345-6789-abcd-ef0123456789",
    "alice.smith@example.invalid",
    "SN-BARE-METAL-998877",
    "/home/jdoe/private",
)


def _write_synthetic_dmesg(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "[    0.400] amdgpu 0000:03:00.0: Direct firmware load failed for amdgpu/test.bin",
                "[    0.500] iwlwifi 0000:04:00.0: ipv4=198.51.100.77 gw=10.20.30.40 mac=de:ad:be:ef:01:23",
                "[    0.600] r8169: ipv6=2001:db8:dead:beef::42 link=fe80::1234:5678:9abc:def0 mac2=00-11-22-33-44-55",
                "[    0.700] dmi: serial=SN-BARE-METAL-998877 uuid=abcdef01-2345-6789-abcd-ef0123456789",
                "[    0.800] usb 1-2: owner=alice.smith@example.invalid path=/home/jdoe/private",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def _run_system_check(
    *,
    usb_dir: Path,
    desktop_dir: Path,
    tmp_dir: Path,
    dmesg_file: Path,
    ts: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(KERNEL_SCRIPT),
            "--usb-mount",
            str(usb_dir),
            "--desktop-dir",
            str(desktop_dir),
            "--tmp-dir",
            str(tmp_dir),
            "--timestamp",
            ts,
            "--dmesg-file",
            str(dmesg_file),
            "--no-live-dmesg",
            "--compat-hook",
            str(COMPAT_HOOK),
            "--security-hook",
            str(SECURITY_HOOK),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class WcosSystemCheckLiveUsbFallbackAndPiiScrubContractTest(unittest.TestCase):
    def _assert_bundle_schema_perms_and_pii_clean(
        self,
        res: subprocess.CompletedProcess[str],
        expected_parent: Path,
        ts: str,
    ) -> None:
        self.assertEqual(res.returncode, 0, f"stderr={res.stderr} stdout={res.stdout}")
        report = json.loads(res.stdout)
        self.assertEqual(report.get("schema"), "wcos-system-check-v1")
        self.assertTrue(report.get("pii_scrubbed"))
        self.assertFalse(report.get("telemetry_enabled"))
        self.assertTrue(report.get("offline_only"))
        self.assertIn("checks", report)
        self.assertIn("details", report)
        self.assertTrue(report["details"]["compat"].get("present"))
        self.assertTrue(report["details"]["security"].get("present"))

        bundle_dir = expected_parent / f"wcos-system-check-{ts}"
        self.assertTrue(bundle_dir.is_dir(), f"Expected bundle dir {bundle_dir}")
        self.assertEqual(stat.S_IMODE(os.lstat(bundle_dir).st_mode), 0o700)

        report_path = bundle_dir / "report.json"
        summary_path = bundle_dir / "summary.txt"
        self.assertTrue(report_path.is_file())
        self.assertTrue(summary_path.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(report_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(summary_path).st_mode), 0o600)

        # Validate persisted JSON matches schema and has zero leaked PII tokens.
        persisted = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted.get("schema"), "wcos-system-check-v1")
        self.assertTrue(persisted.get("pii_scrubbed"))
        self.assertFalse(persisted.get("telemetry_enabled"))

        combined = report_path.read_text(encoding="utf-8") + "\n" + summary_path.read_text(encoding="utf-8")
        for tok in SYNTHETIC_PII_TOKENS:
            self.assertNotIn(tok, combined, f"Leaked PII token {tok!r} in {bundle_dir}")

        verify = subprocess.run(
            [sys.executable, str(SECURITY_HOOK), "--verify-bundle", str(bundle_dir)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(
            verify.returncode,
            0,
            f"security --verify-bundle failed: stdout={verify.stdout} stderr={verify.stderr}",
        )

    def test_readonly_usb_falls_back_to_desktop_with_zero_pii_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb_dir = root / "ro-iso-usb"
            desktop_dir = root / "Desktop"
            tmp_dir = root / "tmp"
            usb_dir.mkdir(mode=0o700)
            desktop_dir.mkdir(mode=0o700)
            tmp_dir.mkdir(mode=0o700)
            dmesg_file = root / "dmesg.log"
            _write_synthetic_dmesg(dmesg_file)

            usb_dir.chmod(0o500)
            try:
                ts = "20261225T152401Z"
                res = _run_system_check(
                    usb_dir=usb_dir,
                    desktop_dir=desktop_dir,
                    tmp_dir=tmp_dir,
                    dmesg_file=dmesg_file,
                    ts=ts,
                )
                self._assert_bundle_schema_perms_and_pii_clean(res, desktop_dir, ts)
            finally:
                usb_dir.chmod(0o700)

    def test_readonly_usb_and_desktop_falls_back_to_tmp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb_dir = root / "ro-iso-usb"
            desktop_dir = root / "ro-Desktop"
            tmp_dir = root / "tmp"
            usb_dir.mkdir(mode=0o700)
            desktop_dir.mkdir(mode=0o700)
            tmp_dir.mkdir(mode=0o700)
            dmesg_file = root / "dmesg.log"
            _write_synthetic_dmesg(dmesg_file)

            usb_dir.chmod(0o500)
            desktop_dir.chmod(0o500)
            try:
                ts = "20261225T152402Z"
                res = _run_system_check(
                    usb_dir=usb_dir,
                    desktop_dir=desktop_dir,
                    tmp_dir=tmp_dir,
                    dmesg_file=dmesg_file,
                    ts=ts,
                )
                self._assert_bundle_schema_perms_and_pii_clean(res, tmp_dir, ts)
            finally:
                desktop_dir.chmod(0o700)
                usb_dir.chmod(0o700)

    def test_usb_mount_path_with_spaces_writes_clean_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb_dir = root / "WCOS LIVE USB 2026"
            desktop_dir = root / "Desktop"
            tmp_dir = root / "tmp"
            usb_dir.mkdir(mode=0o700)
            desktop_dir.mkdir(mode=0o700)
            tmp_dir.mkdir(mode=0o700)
            dmesg_file = root / "dmesg.log"
            _write_synthetic_dmesg(dmesg_file)

            ts = "20261225T152403Z"
            res = _run_system_check(
                usb_dir=usb_dir,
                desktop_dir=desktop_dir,
                tmp_dir=tmp_dir,
                dmesg_file=dmesg_file,
                ts=ts,
            )
            self._assert_bundle_schema_perms_and_pii_clean(res, usb_dir, ts)


if __name__ == "__main__":
    unittest.main()
