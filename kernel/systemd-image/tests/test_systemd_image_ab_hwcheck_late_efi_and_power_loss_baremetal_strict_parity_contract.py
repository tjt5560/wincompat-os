#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / read-only / fail-closed strict-parity contract tests for:
  - kernel/systemd-image/ab-rollback-test.sh
  - kernel/systemd-image/hwcheck-test.sh
  - kernel/systemd-image/late-efi-test.sh
  - kernel/systemd-image/power-loss-test.sh

Host-only, zero network, zero QEMU, zero sudo.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
AB_ROLLBACK = IMG_DIR / "ab-rollback-test.sh"
HWCHECK = IMG_DIR / "hwcheck-test.sh"
LATE_EFI = IMG_DIR / "late-efi-test.sh"
POWER_LOSS = IMG_DIR / "power-loss-test.sh"

ALL_SCRIPTS = (AB_ROLLBACK, HWCHECK, LATE_EFI, POWER_LOSS)


def _run(
    script: pathlib.Path,
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=merged,
    )


class TestSystemdImageAbHwcheckLateEfiPowerLossBaremetalStrictParity(unittest.TestCase):
    def test_syntax_spdx_and_hardening_tokens(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                text = script.read_text(encoding="utf-8")
                for tok in (
                    "SPDX-License-Identifier: MPL-2.0",
                    "set -euo pipefail",
                    "IFS=$'\\n\\t'",
                    "umask 077",
                    "_scrub_path()",
                    "_reject_readonly_dir()",
                    "_reject_unreadable_file()",
                    "ST_RDONLY",
                    "refusing special file",
                ):
                    self.assertIn(tok, text, f"{script.name} missing {tok}")

    def test_ab_rollback_timeout_unreadable_readonly_work_and_pii_scrub(self) -> None:
        r = _run(AB_ROLLBACK, env={"QEMU_TIMEOUT": "86401"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(AB_ROLLBACK, env={"QEMU_TIMEOUT": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            img = root / "ab.img"
            img.write_bytes(b"fake-img")

            # 1) Unreadable 0o000 ABTEST_IMG -> exit 2
            os.chmod(img, 0o000)
            try:
                r = _run(AB_ROLLBACK, env={"ABTEST_IMG": str(img)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 2) Read-only 0o555 WORK dir -> exit 2, zero partial files
            ro_work = root / "ro_work"
            ro_work.mkdir()
            os.chmod(ro_work, 0o555)
            try:
                r = _run(AB_ROLLBACK, env={"ABTEST_IMG": str(img), "WORK": str(ro_work)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_work.iterdir()), [])
            finally:
                os.chmod(ro_work, 0o755)

            # 3) FIFO ABTEST_IMG -> exit 2 without hanging
            fifo = root / "ab.fifo"
            os.mkfifo(fifo)
            r = _run(AB_ROLLBACK, env={"ABTEST_IMG": str(fifo)})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

    def test_late_efi_timeout_unreadable_readonly_work_and_pii_scrub(self) -> None:
        r = _run(LATE_EFI, env={"QEMU_TIMEOUT": "86401"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(LATE_EFI, env={"MODES": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            img = root / "disk.img"
            img.write_bytes(b"fake-img")

            # 1) Unreadable 0o000 image -> exit 2
            os.chmod(img, 0o000)
            try:
                r = _run(LATE_EFI, str(img))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 2) Read-only 0o555 WORK dir -> exit 2, zero partial dirs
            ro_work = root / "ro_work"
            ro_work.mkdir()
            os.chmod(ro_work, 0o555)
            try:
                r = _run(LATE_EFI, str(img), env={"WORK": str(ro_work)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_work.iterdir()), [])
            finally:
                os.chmod(ro_work, 0o755)

    def test_hwcheck_timeout_unreadable_readonly_log_dir_and_pii_scrub(self) -> None:
        r = _run(HWCHECK, "--timeout", "86401")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(HWCHECK, "--accel", "/home/alice/bad")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Unreadable 0o000 --check-logs -> exit 2
            log = root / "serial.log"
            log.write_text("WCOS-SYSTEMD-OK\n", encoding="utf-8")
            os.chmod(log, 0o000)
            try:
                r = _run(HWCHECK, "--check-logs", str(log))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(log, 0o600)

            # 2) Read-only 0o555 TMPDIR during --check-logs -> exit 2, zero .tmp residue
            ro_tmp = root / "ro_tmp"
            ro_tmp.mkdir()
            os.chmod(ro_tmp, 0o555)
            try:
                r = _run(HWCHECK, "--check-logs", str(log), env={"TMPDIR": str(ro_tmp)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                os.chmod(ro_tmp, 0o755)

            # 3) Read-only 0o555 --log-dir -> exit 2, zero partial files
            img = root / "disk.img"
            img.write_bytes(b"fake-img")
            ro_logdir = root / "ro_logdir"
            ro_logdir.mkdir()
            os.chmod(ro_logdir, 0o555)
            try:
                r = _run(HWCHECK, "--image", str(img), "--log-dir", str(ro_logdir))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_logdir.iterdir()), [])
            finally:
                os.chmod(ro_logdir, 0o755)

    def test_power_loss_timeout_unreadable_readonly_log_dir_and_pii_scrub(self) -> None:
        r = _run(POWER_LOSS, "--timeout", "86401")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(POWER_LOSS, "--accel", "/home/alice/bad")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Unreadable 0o000 --check-logs -> exit 2
            b1 = root / "boot1.log"
            b2 = root / "boot2.log"
            b1.write_text("boot1\n", encoding="utf-8")
            b2.write_text("boot2\n", encoding="utf-8")
            os.chmod(b1, 0o000)
            try:
                r = _run(POWER_LOSS, "--check-logs", str(b1), str(b2))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(b1, 0o600)

            # 2) Unreadable 0o000 --image -> exit 2
            img = root / "disk.img"
            img.write_bytes(b"fake-img")
            os.chmod(img, 0o000)
            try:
                r = _run(POWER_LOSS, "--image", str(img))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 3) Read-only 0o555 --log-dir -> exit 2, zero partial files
            ro_logdir = root / "ro_logdir"
            ro_logdir.mkdir()
            os.chmod(ro_logdir, 0o555)
            try:
                r = _run(POWER_LOSS, "--image", str(img), "--log-dir", str(ro_logdir))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_logdir.iterdir()), [])
            finally:
                os.chmod(ro_logdir, 0o755)


if __name__ == "__main__":
    unittest.main()
