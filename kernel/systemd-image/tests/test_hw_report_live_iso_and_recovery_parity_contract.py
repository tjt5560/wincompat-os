#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for wcos-hw-report + Live ISO / recovery parity.

Verifies path, 0600 permission, symlink refusal, and PII-redaction lockstep
across:
  1) kernel/systemd-image/build-image.sh (--stage-hw-report-only and --dry-run),
  2) staged out-of-tree /usr/bin/wcos-hw-report -> installer/recovery_verify.py,
  3) installer/make_live_iso.sh --dry-run determinism.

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

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
HW_REPORT_PY = REPO_ROOT / "kernel" / "systemd-image" / "wcos_hw_report.py"
RECOVERY_VERIFY = REPO_ROOT / "installer" / "recovery_verify.py"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"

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


def _seed_fake_sysfs_with_pii(root: Path) -> tuple[Path, Path, Path]:
    sysfs = root / "sysfs"
    proc = root / "proc"
    dev = root / "dev"
    (sysfs / "class" / "dmi" / "id").mkdir(parents=True, exist_ok=True)
    (sysfs / "class" / "dmi" / "id" / "product_serial").write_text("SN-LIVE-998877\n", encoding="utf-8")
    (sysfs / "class" / "dmi" / "id" / "product_uuid").write_text(
        "123e4567-e89b-12d3-a456-426614174000\n", encoding="utf-8"
    )
    (sysfs / "class" / "net" / "eth0").mkdir(parents=True, exist_ok=True)
    (sysfs / "class" / "net" / "eth0" / "address").write_text("aa:bb:cc:dd:ee:ff\n", encoding="utf-8")
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "cpuinfo").write_text(
        "model name\t: Generic x86_64 Test CPU\n", encoding="utf-8"
    )
    dev.mkdir(parents=True, exist_ok=True)
    return sysfs, proc, dev


class TestHwReportLiveIsoAndRecoveryParity(unittest.TestCase):
    def test_staged_hw_report_to_recovery_verify_0600_and_pii_lockstep(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hw-rec-parity-") as td:
            root = Path(td)
            staged_rootfs = root / "rootfs"
            staged_rootfs.mkdir()

            # 1) Stage wcos-hw-report via build-image.sh (zero sudo)
            st = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--stage-hw-report-only", str(staged_rootfs)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(st.returncode, 0, st.stderr)

            staged_bin = staged_rootfs / "usr" / "bin" / "wcos-hw-report"
            staged_py = staged_rootfs / "usr" / "bin" / "wcos_hw_report.py"
            self.assertTrue(staged_bin.is_file())
            self.assertTrue(staged_py.is_file())
            self.assertEqual(stat.S_IMODE(staged_bin.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(staged_py.stat().st_mode), 0o755)

            # 2) Run the STAGED out-of-tree wcos-hw-report against PII-seeded synthetic sysfs
            sysfs, proc, dev = _seed_fake_sysfs_with_pii(root)
            hw_out = root / "staged-hw-report.json"
            gen = subprocess.run(
                [
                    str(staged_bin),
                    "--sysfs",
                    str(sysfs),
                    "--proc",
                    str(proc),
                    "--dev",
                    str(dev),
                    "--redact-token",
                    "SN-LIVE-998877",
                    "--out",
                    str(hw_out),
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            self.assertTrue(hw_out.is_file())
            self.assertEqual(stat.S_IMODE(hw_out.stat().st_mode), 0o600)

            hw_raw = hw_out.read_text(encoding="utf-8")
            for secret in (
                "SN-LIVE-998877",
                "123e4567-e89b-12d3-a456-426614174000",
                "aa:bb:cc:dd:ee:ff",
            ):
                self.assertNotIn(secret, hw_raw, f"staged wcos-hw-report leaked {secret}")

            # 3) Feed the exact staged report into installer/recovery_verify.py
            meta = root / "meta"
            meta.mkdir()
            (meta / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}), encoding="utf-8"
            )
            diag_out = root / "recovery-diag.json"
            rec_hw_out = root / "recovery-hw-copy.json"

            # Dry-run determinism first
            d1 = subprocess.run(
                [
                    sys.executable,
                    str(RECOVERY_VERIFY),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(hw_out),
                    "--out-report",
                    str(diag_out),
                    "--hw-report-out",
                    str(rec_hw_out),
                    "--dry-run",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            d2 = subprocess.run(
                [
                    sys.executable,
                    str(RECOVERY_VERIFY),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(hw_out),
                    "--out-report",
                    str(diag_out),
                    "--hw-report-out",
                    str(rec_hw_out),
                    "--dry-run",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(d1.returncode, 0, d1.stderr)
            self.assertEqual(d1.stdout, d2.stdout)
            self.assertFalse(diag_out.exists())
            self.assertFalse(rec_hw_out.exists())

            # Real write: both outputs must be 0600 and PII-free
            wr = subprocess.run(
                [
                    sys.executable,
                    str(RECOVERY_VERIFY),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(hw_out),
                    "--out-report",
                    str(diag_out),
                    "--hw-report-out",
                    str(rec_hw_out),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(wr.returncode, 0, wr.stderr)
            self.assertEqual(stat.S_IMODE(diag_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(rec_hw_out.stat().st_mode), 0o600)

            diag_data = json.loads(diag_out.read_text(encoding="utf-8"))
            self.assertTrue(diag_data["redacted"])
            self.assertTrue(diag_data["hw_report_attached"])
            self.assertEqual(diag_data["hw_report"]["schema"], "wcos-hw-report-v1")
            self.assertTrue(diag_data["hw_report"]["offline_only"])
            self.assertFalse(diag_data["hw_report"]["telemetry_enabled"])
            self.assertTrue(diag_data["hw_report"]["pii_scrubbed"])

    def test_symlink_and_dev_refusal_parity_across_hw_report_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hw-rec-sym-") as td:
            root = Path(td)
            sysfs, proc, dev = _seed_fake_sysfs_with_pii(root)
            link_target = root / "link.json"
            os.symlink(root / "real.json", link_target)

            # wcos_hw_report.py refuses symlink --out and /dev/null
            r_hw_sym = subprocess.run(
                [
                    sys.executable,
                    str(HW_REPORT_PY),
                    "--sysfs",
                    str(sysfs),
                    "--proc",
                    str(proc),
                    "--dev",
                    str(dev),
                    "--out",
                    str(link_target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_hw_sym.returncode, 0)

            r_hw_dev = subprocess.run(
                [
                    sys.executable,
                    str(HW_REPORT_PY),
                    "--sysfs",
                    str(sysfs),
                    "--proc",
                    str(proc),
                    "--dev",
                    str(dev),
                    "--out",
                    "/dev/null",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_hw_dev.returncode, 0)

            # recovery_verify.py refuses symlink --hw-report and /dev/null with exit 2
            meta = root / "meta"
            meta.mkdir()
            (meta / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}), encoding="utf-8"
            )
            r_rec_sym = subprocess.run(
                [
                    sys.executable,
                    str(RECOVERY_VERIFY),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    str(link_target),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_rec_sym.returncode, 2)

            r_rec_dev = subprocess.run(
                [
                    sys.executable,
                    str(RECOVERY_VERIFY),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--hw-report",
                    "/dev/null",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_rec_dev.returncode, 2)

    def test_build_image_and_make_live_iso_dry_run_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dry-run-kernel-") as td:
            kernel = Path(td).resolve() / "bzImage-wcos"
            kernel.write_bytes(b"synthetic kernel test input")
            env = dict(os.environ, KERNEL=str(kernel))
            bi1 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run"],
                capture_output=True, text=True, check=False, env=env,
            )
            bi2 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertIn(f"kernel={kernel}", bi1.stdout)
            kernel.unlink()
            missing = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(missing.returncode, 1, missing.stdout + missing.stderr)
            self.assertIn("no kernel at", missing.stdout + missing.stderr)
        self.assertEqual(bi1.returncode, 0, bi1.stderr)
        self.assertEqual(bi1.stdout, bi2.stdout)
        self.assertIn("/usr/bin/wcos-hw-report", bi1.stdout)

        with tempfile.TemporaryDirectory(prefix="wcos-live-iso-dry-") as td:
            root = Path(td)
            fake_k = root / "bzImage"
            fake_i = root / "initramfs.cpio.zst"
            fake_b = root / "systemd-bootx64.efi"
            fake_out = root / "wcos-live.iso"
            for f in (fake_k, fake_i, fake_b):
                f.write_bytes(b"placeholder")
            iso_cmd = [
                "bash",
                str(MAKE_LIVE_ISO),
                "--dry-run",
                "--kernel",
                str(fake_k),
                "--initramfs",
                str(fake_i),
                "--efi-boot",
                str(fake_b),
                "--out-dir",
                str(root),
                "--iso-name",
                fake_out.name,
                "--stage-dir",
                str(root / "stage"),
            ]
            iso1 = subprocess.run(iso_cmd, capture_output=True, text=True, check=False)
            iso2 = subprocess.run(iso_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(iso1.returncode, 0, iso1.stderr)
            self.assertEqual(iso1.stdout, iso2.stdout)
            self.assertFalse(fake_out.exists(), "--dry-run must not write output ISO")

    def test_spdx_and_zero_network_ast(self) -> None:
        for path in (Path(__file__), HW_REPORT_PY, RECOVERY_VERIFY):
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
