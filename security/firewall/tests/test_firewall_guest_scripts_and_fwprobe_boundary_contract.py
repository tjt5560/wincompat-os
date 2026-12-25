#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for security/firewall/guest/{common,gen,build,boot}.sh and fwprobe.c."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GUEST = ROOT / "security" / "firewall" / "guest"


class TestFirewallGuestScriptsBoundaries(unittest.TestCase):
    def test_bash_syntax_ok(self):
        for name in ("common.sh", "gen.sh", "build.sh", "boot.sh"):
            r = subprocess.run(["bash", "-n", str(GUEST / name)], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, msg=f"{name}: {r.stderr}")

    def test_unexpected_args_exit_2(self):
        for name in ("gen.sh", "build.sh", "boot.sh"):
            r = subprocess.run(["bash", str(GUEST / name), "extra"], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 2, msg=f"{name}: rc={r.returncode} stderr={r.stderr}")

    def test_unsafe_work_and_kernel_paths_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo = Path(td) / "work.fifo"
            os.mkfifo(fifo)

            bad_paths = [
                "/tmp/../etc/wcos-fw",
                "/dev/null",
                "/proc/self/wcos-fw",
                "/sys/kernel/wcos-fw",
                str(sym_dir),
                str(sym_dir / "sub"),
                str(fifo),
            ]
            for script in ("gen.sh", "build.sh", "boot.sh"):
                for bad in bad_paths:
                    env = dict(os.environ, WCOS_FW_WORK=bad)
                    r = subprocess.run(["bash", str(GUEST / script)], env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(r.returncode, 2, msg=f"{script} WCOS_FW_WORK={bad}: rc={r.returncode} err={r.stderr}")

            for bad in ("/tmp/../etc/bzImage", "/dev/null", "/proc/self/cmdline", str(sym_dir / "bzImage"), str(fifo)):
                env = dict(os.environ, WCOS_FW_WORK=str(real_dir / "w"), WCOS_KERNEL=bad)
                r = subprocess.run(["bash", str(GUEST / "boot.sh")], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 2, msg=f"boot.sh WCOS_KERNEL={bad}: rc={r.returncode} err={r.stderr}")

    def test_boot_rejects_invalid_qemu_accel(self):
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, WCOS_FW_WORK=str(Path(td) / "work"), QEMU_ACCEL="hvf")
            r = subprocess.run(["bash", str(GUEST / "boot.sh")], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 2, msg=r.stderr)

    def test_build_rejects_unsafe_stage_path(self):
        with tempfile.TemporaryDirectory() as td:
            real_stage = Path(td) / "stage"
            real_stage.mkdir()
            sym_stage = Path(td) / "symstage"
            sym_stage.symlink_to(real_stage)
            for bad in ("/tmp/../etc", "/proc/self", str(sym_stage)):
                env = dict(os.environ, WCOS_FW_WORK=str(Path(td) / "work"), WCOS_FW_STAGE=bad)
                r = subprocess.run(["bash", str(GUEST / "build.sh")], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 2, msg=f"WCOS_FW_STAGE={bad}: rc={r.returncode} err={r.stderr}")

    def test_gen_creates_0700_dirs_and_0600_rules(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "work"
            env = dict(os.environ, WCOS_FW_WORK=str(work))
            r = subprocess.run(["bash", str(GUEST / "gen.sh")], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            self.assertEqual(work.stat().st_mode & 0o777, 0o700)
            self.assertEqual((work / "rules").stat().st_mode & 0o777, 0o700)
            for name in ("allow", "deny", "denyunset", "bad", "wsallow", "wstest", "fallback"):
                nft = work / "rules" / f"{name}.nft"
                self.assertTrue(nft.is_file(), msg=f"missing {nft}")
                self.assertEqual(nft.stat().st_mode & 0o777, 0o600)


class TestFwprobeCBoundaries(unittest.TestCase):
    def test_compile_strict_c11_and_reject_bad_args(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "fwprobe"
            comp = subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(bin_path), str(GUEST / "fwprobe.c")],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(comp.returncode, 0, msg=f"gcc failed:\n{comp.stderr}")

            bad_cases = [
                [],
                ["bogus"],
                ["udpsend", "127.0.0.1"],
                ["udpsend", "127.0.0.1", "80", "extra"],
                ["udpsend", "127.0.0.1", "0"],
                ["udpsend", "127.0.0.1", "65536"],
                ["udpsend", "127.0.0.1", "80abc"],
                ["udpsend", "not-an-ip", "80"],
                ["udpsend", "127.0.0.1\n", "80"],
                ["udprecv", "0", "1"],
                ["udprecv", "65536", "1"],
                ["udprecv", "6000", "0"],
                ["udprecv", "6000", "3601"],
                ["udprecv", "6000", "1", "extra"],
                ["tcpconnect", "127.0.0.1", "0", "1"],
                ["tcpconnect", "127.0.0.1", "80", "0"],
                ["tcpconnect", "127.0.0.1", "80", "-1"],
                ["tcpconnect", "127.0.0.1", "80", "nan"],
                ["tcpconnect", "127.0.0.1", "80", "inf"],
                ["tcpconnect", "127.0.0.1", "80", "3601"],
                ["tcpconnect", "not-an-ip", "80", "1"],
                ["tcpconnect", "127.0.0.1", "80", "1", "extra"],
            ]
            for argv in bad_cases:
                r = subprocess.run([str(bin_path), *argv], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 2, msg=f"fwprobe {argv}: rc={r.returncode} out={r.stdout} err={r.stderr}")


if __name__ == "__main__":
    unittest.main()
