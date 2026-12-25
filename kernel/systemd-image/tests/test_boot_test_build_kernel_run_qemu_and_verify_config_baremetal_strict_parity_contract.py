#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / read-only / fail-closed strict-parity contract tests for:
  - kernel/boot/boot-test.sh
  - kernel/boot/build-kernel.sh
  - kernel/boot/run-qemu.sh
  - kernel/boot/verify-config.sh

Host-only, zero network, zero QEMU, zero sudo.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
BOOT_TEST = BOOT_DIR / "boot-test.sh"
BUILD_KERNEL = BOOT_DIR / "build-kernel.sh"
RUN_QEMU = BOOT_DIR / "run-qemu.sh"
VERIFY_CONFIG = BOOT_DIR / "verify-config.sh"
WCOS_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"

ALL_SCRIPTS = (BOOT_TEST, BUILD_KERNEL, RUN_QEMU, VERIFY_CONFIG)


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


class TestBootQemuKernelConfigBaremetalStrictParity(unittest.TestCase):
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
                    "_reject_unreadable_file()",
                    "refusing special file",
                ):
                    self.assertIn(tok, text, f"{script.name} missing {tok}")
        for writer in (BOOT_TEST, BUILD_KERNEL):
            text = writer.read_text(encoding="utf-8")
            self.assertIn("_reject_readonly_dir()", text, f"{writer.name} missing _reject_readonly_dir")
            self.assertIn("ST_RDONLY", text, f"{writer.name} missing ST_RDONLY")

    def test_boot_test_readonly_work_unreadable_kernel_and_pii_scrub(self) -> None:
        r = _run(BOOT_TEST, env={"QEMU_SMP": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            boot = root / "kernel" / "boot"
            work = boot / "work"
            work.mkdir(parents=True)
            script = boot / "boot-test.sh"
            shutil.copy2(BOOT_TEST, script)
            os.chmod(script, 0o755)

            # 1) Read-only 0o555 work dir -> exit 2, zero partial files
            os.chmod(work, 0o555)
            try:
                r = _run(script)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(work.iterdir()), [])
            finally:
                os.chmod(work, 0o755)

            # 2) Unreadable 0o000 kernel file -> exit 2
            k = root / "bzImage"
            k.write_bytes(b"fake-kernel")
            os.chmod(k, 0o000)
            try:
                r = _run(script, str(k))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(k, 0o600)

            # 3) FIFO kernel -> exit 2 without hanging
            fifo = root / "k.fifo"
            os.mkfifo(fifo)
            r = _run(script, str(fifo))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

    def test_build_kernel_fragments_pii_and_readonly_work_refusal(self) -> None:
        r = _run(BUILD_KERNEL, "--config-fragment", "/home/alice/missing.config")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Unreadable 0o000 config fragment -> exit 2
            frag = root / "unreadable.config"
            frag.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            os.chmod(frag, 0o000)
            try:
                r = _run(BUILD_KERNEL, "--dry-run", "--config-fragment", str(frag))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(frag, 0o600)

            # 2) Oversized (>8 MiB) config fragment -> exit 2
            big = root / "big.config"
            with big.open("wb") as f:
                f.truncate(8 * 1024 * 1024 + 1)
            r = _run(BUILD_KERNEL, "--dry-run", "--config-fragment", str(big))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("8 MiB", r.stderr)

            # 3) FIFO config fragment -> exit 2
            fifo = root / "frag.fifo"
            os.mkfifo(fifo)
            r = _run(BUILD_KERNEL, "--dry-run", "--config-fragment", str(fifo))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

            # 4) Staged copy with stubbed host tools on PATH and 0o555 work dir -> exit 2, zero partial files
            fake_repo = root / "repo"
            fake_boot = fake_repo / "kernel" / "boot"
            fake_work = fake_boot / "work"
            fake_cfg_dir = fake_repo / "kernel" / "config"
            fake_work.mkdir(parents=True)
            fake_cfg_dir.mkdir(parents=True)
            staged = fake_boot / "build-kernel.sh"
            shutil.copy2(BUILD_KERNEL, staged)
            os.chmod(staged, 0o755)
            shutil.copy2(WCOS_CONFIG, fake_cfg_dir / "wcos.config")
            shutil.copy2(REPO_ROOT / "kernel" / "config" / "check_verity_sig.py", fake_cfg_dir / "check_verity_sig.py")

            fake_bin = root / "bin"
            fake_bin.mkdir()
            for tool in ("make", "gcc", "ld", "flex", "bison", "bc", "perl", "tar", "xz", "curl"):
                p = fake_bin / tool
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(p, 0o755)

            os.chmod(fake_work, 0o555)
            try:
                r = _run(
                    staged,
                    "7.3.9",
                    env={"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"},
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(fake_work.iterdir()), [])
            finally:
                os.chmod(fake_work, 0o755)

    def test_run_qemu_timeout_bounds_pii_and_unreadable_inputs(self) -> None:
        r = _run(RUN_QEMU, env={"QEMU_TIMEOUT": "86401"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("86400", r.stderr)

        r = _run(RUN_QEMU, env={"QEMU_TIMEOUT": "/home/alice/bad"})
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            k = root / "bzImage"
            k.write_bytes(b"fake-kernel")
            initrd = root / "initramfs.cpio.gz"
            initrd.write_bytes(b"fake-initrd")

            # 1) Unreadable kernel -> exit 2
            os.chmod(k, 0o000)
            try:
                r = _run(RUN_QEMU, str(k), env={"INITRD": str(initrd)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(k, 0o600)

            # 2) Unreadable INITRD -> exit 2
            os.chmod(initrd, 0o000)
            try:
                r = _run(RUN_QEMU, str(k), env={"INITRD": str(initrd)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(initrd, 0o600)

            # 3) FIFO INITRD -> exit 2 without hanging
            fifo = root / "initrd.fifo"
            os.mkfifo(fifo)
            r = _run(RUN_QEMU, str(k), env={"INITRD": str(fifo)})
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

    def test_verify_config_pii_unreadable_size_cap_and_valid_config(self) -> None:
        r = _run(VERIFY_CONFIG, "/home/alice/../.config")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1) Unreadable 0o000 config -> exit 2
            cfg = root / "dotconfig"
            cfg.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            os.chmod(cfg, 0o000)
            try:
                r = _run(VERIFY_CONFIG, str(cfg))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(cfg, 0o600)

            # 2) Oversized (>8 MiB) config -> exit 2
            big = root / "big.config"
            with big.open("wb") as f:
                f.truncate(8 * 1024 * 1024 + 1)
            r = _run(VERIFY_CONFIG, str(big))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("8 MiB", r.stderr)

            # 3) FIFO config -> exit 2
            fifo = root / "cfg.fifo"
            os.mkfifo(fifo)
            r = _run(VERIFY_CONFIG, str(fifo))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)

            # 4) Valid config containing wcos.config lines + LSM built-ins -> exit 0
            valid = root / "valid.config"
            extra_lsm = "\n".join(
                f"CONFIG_{opt}=y"
                for opt in (
                    "SECURITY_LANDLOCK",
                    "SECURITY_LOCKDOWN_LSM",
                    "SECURITY_YAMA",
                    "SECURITY_SAFESETID",
                    "SECURITY_LOADPIN",
                    "INTEGRITY",
                    "BPF_LSM",
                )
            )
            valid.write_text(WCOS_CONFIG.read_text(encoding="utf-8") + "\n" + extra_lsm, encoding="utf-8")
            r = _run(VERIFY_CONFIG, str(valid))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("verify-config: 0 missing", r.stdout)
            self.assertIn("verify-config: 0 LSM problem(s)", r.stdout)


if __name__ == "__main__":
    unittest.main()
