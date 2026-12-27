#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / read-only / fail-closed strict-parity contract tests for:
  - kernel/systemd-image/build-image.sh
  - kernel/systemd-image/run-uefi-qemu.sh
  - kernel/systemd-image/pstore-test.sh
  - kernel/systemd-image/service-supervision-test.sh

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
BUILD_IMAGE = IMG_DIR / "build-image.sh"
RUN_UEFI_QEMU = IMG_DIR / "run-uefi-qemu.sh"
PSTORE_TEST = IMG_DIR / "pstore-test.sh"
SERVICE_SUPERVISION = IMG_DIR / "service-supervision-test.sh"

ALL_SCRIPTS = (BUILD_IMAGE, RUN_UEFI_QEMU, PSTORE_TEST, SERVICE_SUPERVISION)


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


class TestSystemdImageCoreScriptsBaremetalStrictParity(unittest.TestCase):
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

    def test_build_image_readonly_staging_unreadable_sysext_and_pii_scrub(self) -> None:
        r = _run(BUILD_IMAGE, "--unknown-/home/alice/arg")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        r = _run(BUILD_IMAGE, env={"ESP_MB": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Read-only 0o555 rootfs for --stage-hw-report-only -> exit 2, zero partial dirs
            ro_hw = root / "ro_hw"
            ro_hw.mkdir()
            os.chmod(ro_hw, 0o555)
            try:
                r = _run(BUILD_IMAGE, "--stage-hw-report-only", str(ro_hw))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_hw.iterdir()), [])
            finally:
                os.chmod(ro_hw, 0o755)

            # 2) Read-only 0o555 rootfs for --stage-system-check-only -> exit 2, zero partial dirs
            ro_sc = root / "ro_sc"
            ro_sc.mkdir()
            os.chmod(ro_sc, 0o555)
            try:
                r = _run(BUILD_IMAGE, "--stage-system-check-only", str(ro_sc))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_sc.iterdir()), [])
            finally:
                os.chmod(ro_sc, 0o755)

            # 3) Unreadable 0o000 GPU sysext -> exit 2
            raw = root / "gpu.raw"
            raw.write_bytes(b"fake-raw")
            os.chmod(raw, 0o000)
            kernel = root.resolve() / "bzImage-wcos"
            kernel.write_bytes(b"synthetic kernel test input")
            try:
                r = _run(BUILD_IMAGE, "--with-gpu-sysext", str(raw), env={"KERNEL": str(kernel)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
                r = _run(BUILD_IMAGE, "--dry-run", env={"KERNEL": str(root.resolve() / "missing-kernel")})
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("no kernel at", r.stdout + r.stderr)
            finally:
                os.chmod(raw, 0o600)

    def test_run_uefi_qemu_readonly_log_unreadable_img_timeout_and_pii(self) -> None:
        r = _run(RUN_UEFI_QEMU, env={"QEMU_TIMEOUT": "86401"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(RUN_UEFI_QEMU, env={"QEMU_ACCEL": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            img = root / "disk.img"
            img.write_bytes(b"fake-disk")

            # 1) Unreadable 0o000 image -> exit 2
            os.chmod(img, 0o000)
            try:
                r = _run(RUN_UEFI_QEMU, str(img))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 2) Read-only 0o555 QEMU_LOG parent dir -> exit 2, zero .lock or log residue
            ro_dir = root / "ro_logs"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r = _run(RUN_UEFI_QEMU, str(img), env={"QEMU_LOG": str(ro_dir / "serial.log")})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # 3) Symlinked QEMU_LOG.lock sidecar -> exit 2
            log_dir = root / "logs"
            log_dir.mkdir()
            (log_dir / "serial.log.lock").symlink_to(img)
            r = _run(RUN_UEFI_QEMU, str(img), env={"QEMU_LOG": str(log_dir / "serial.log")})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("symlink", r.stderr)

    def test_pstore_test_readonly_log_dir_symlink_and_pii_scrub(self) -> None:
        r = _run(PSTORE_TEST, env={"QEMU_LOG": "/home/alice/../pstore.log"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Read-only 0o555 QEMU_LOG parent dir -> exit 2, zero partial files
            ro_dir = root / "ro_pstore"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r = _run(PSTORE_TEST, env={"QEMU_LOG": str(ro_dir / "pstore.log")})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # 2) FIFO QEMU_LOG -> exit 2 without hanging
            fifo = root / "pstore.fifo"
            os.mkfifo(fifo)
            r = _run(PSTORE_TEST, env={"QEMU_LOG": str(fifo)})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

    def test_service_supervision_unreadable_logs_readonly_log_dir_and_pii_scrub(self) -> None:
        r = _run(SERVICE_SUPERVISION, "--timeout", "86401")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(SERVICE_SUPERVISION, "--accel", "/home/alice/bad")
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
                r = _run(SERVICE_SUPERVISION, "--check-logs", str(log))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(log, 0o600)

            # 2) Oversized (>16 MiB) --check-logs -> exit 2
            big = root / "big.log"
            with big.open("wb") as f:
                f.truncate(16 * 1024 * 1024 + 1)
            r = _run(SERVICE_SUPERVISION, "--check-logs", str(big))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("exceeds", r.stderr)

            # 3) Unreadable 0o000 --image -> exit 2
            img = root / "disk.img"
            img.write_bytes(b"fake-disk")
            os.chmod(img, 0o000)
            try:
                r = _run(SERVICE_SUPERVISION, "--image", str(img))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(img, 0o600)

            # 4) Read-only 0o555 --log-dir with readable image -> exit 2, zero partial files
            ro_logdir = root / "ro_logdir"
            ro_logdir.mkdir()
            os.chmod(ro_logdir, 0o555)
            try:
                r = _run(SERVICE_SUPERVISION, "--image", str(img), "--log-dir", str(ro_logdir))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(ro_logdir.iterdir()), [])
            finally:
                os.chmod(ro_logdir, 0o755)


if __name__ == "__main__":
    unittest.main()
