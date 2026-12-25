#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Executable strict boundary parity contract tests for boot.sh, install-extras.sh, and rust-verifier."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BOOT_SH = ROOT / "security" / "firewall" / "guest" / "boot.sh"
INSTALL_EXTRAS_SH = ROOT / "security" / "scanner-proto" / "install-extras.sh"
RUST_DIR = ROOT / "security" / "rust-verifier"
RUST_SRCS = (
    RUST_DIR / "src" / "main.rs",
    RUST_DIR / "src" / "lib.rs",
    RUST_DIR / "src" / "manifest.rs",
)


class BootAndInstallExtrasStrictParityTest(unittest.TestCase):
    def test_scripts_pass_bash_n_and_strict_mode_headers(self) -> None:
        for script in (BOOT_SH, INSTALL_EXTRAS_SH):
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script}: {proc.stderr}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", src)
            self.assertIn("IFS=$'\\n\\t'", src)
            self.assertIn("umask 077", src)

    def test_boot_sh_rejects_bad_args_accel_and_unsafe_paths(self) -> None:
        proc = subprocess.run(["bash", str(BOOT_SH), "--extra"], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 2)

        env = dict(os.environ)
        env["QEMU_ACCEL"] = "invalid\x07accel"
        proc = subprocess.run(["bash", str(BOOT_SH)], env=env, capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("\x07", proc.stderr)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "bzImage.fifo"
            os.mkfifo(fifo)
            link = tdp / "bzImage.link"
            link.symlink_to(tdp)
            for bad in ("", "   ", f"{td}/bad\x07k", str(fifo), str(link), "/proc/self"):
                env = dict(os.environ)
                env["WCOS_FW_WORK"] = str(tdp / "work")
                env["WCOS_KERNEL"] = bad
                proc = subprocess.run(["bash", str(BOOT_SH)], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"boot.sh should exit 2 for WCOS_KERNEL={bad!r}: {proc.stderr}")

    def test_install_extras_rejects_unsafe_paths_and_stages_clean_rootfs(self) -> None:
        proc = subprocess.run(["bash", str(INSTALL_EXTRAS_SH)], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "rootfs.fifo"
            os.mkfifo(fifo)
            link = tdp / "rootfs.link"
            link.symlink_to(tdp)
            for bad in ("", "   ", f"{td}/bad\x07root", f"{td}/../escape", str(fifo), str(link), "/proc/self"):
                proc = subprocess.run(
                    ["bash", str(INSTALL_EXTRAS_SH), bad],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"install-extras.sh should exit 2 for {bad!r}: {proc.stderr}")

            stage = tdp / "rootfs"
            proc = subprocess.run(
                ["bash", str(INSTALL_EXTRAS_SH), str(stage), "--with-open-gate"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((stage / "usr/lib/wcos/security/wcos_update_install.py").is_file())
            self.assertTrue((stage / "usr/lib/wcos/security/wcos_open_gate.py").is_file())
            self.assertTrue((stage / "etc/wcos/security/open-gate.json").is_file())


class RustVerifierStrictParityTest(unittest.TestCase):
    def test_sources_forbid_unsafe_and_use_safe_open_flags(self) -> None:
        self.assertIn("#![forbid(unsafe_code)]", (RUST_DIR / "src" / "main.rs").read_text(encoding="utf-8"))
        lib_src = (RUST_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", lib_src)
        self.assertIn("O_NOFOLLOW", lib_src)
        self.assertIn("O_NONBLOCK", lib_src)
        self.assertIn("O_CLOEXEC", lib_src)
        self.assertIn("O_NOCTTY", lib_src)
        for src in RUST_SRCS:
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src.read_text(encoding="utf-8"))

    def test_cargo_test_offline_and_cli_exit_2_on_unsafe_paths(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            self.skipTest("cargo not available on host")
        proc = subprocess.run(
            [cargo, "test", "--offline", "--quiet"],
            cwd=str(RUST_DIR),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"cargo test --offline failed:\n{proc.stdout}\n{proc.stderr}")

        bin_path = RUST_DIR / "target" / "debug" / "wcos-verify"
        self.assertTrue(bin_path.is_file(), f"missing built binary {bin_path}")
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "src.fifo"
            os.mkfifo(fifo)
            link = tdp / "src.link"
            link.symlink_to(tdp)
            for bad in ("", "   ", f"{td}/bad\x07dir", f"{td}/../etc", str(fifo), str(link), "/proc/self"):
                res = subprocess.run(
                    [str(bin_path), "defs", "--source", bad, "--keys", str(tdp)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"wcos-verify should exit 2 for --source {bad!r}: {res.stderr}")
                self.assertNotIn("\x07", res.stderr)


if __name__ == "__main__":
    unittest.main()
