#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Executable strict boundary parity contract tests for the 4 security test shell harnesses."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GUEST_BUILD = ROOT / "security" / "firewall" / "guest" / "tests" / "test_guest_build.sh"
BOOT_FW = ROOT / "security" / "firewall" / "tests" / "boot-firewall-test.sh"
TEST_BOOT_FW = ROOT / "security" / "firewall" / "tests" / "test_boot_firewall.sh"
SMOKE_SH = ROOT / "security" / "scanner-proto" / "tests" / "smoke.sh"
ALL_SCRIPTS = (GUEST_BUILD, BOOT_FW, TEST_BOOT_FW, SMOKE_SH)


class SecurityTestShellHarnessesStrictParityTest(unittest.TestCase):
    def test_all_scripts_pass_bash_n_and_strict_mode_headers(self) -> None:
        for script in ALL_SCRIPTS:
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script}: {proc.stderr}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
            self.assertIn("set -euo pipefail", src)
            self.assertIn("IFS=$'\\n\\t'", src)
            self.assertIn("umask 077", src)

    def test_all_scripts_reject_unexpected_cli_arguments_with_exit_2(self) -> None:
        for script in ALL_SCRIPTS:
            proc = subprocess.run(["bash", str(script), "--extra"], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 2, f"{script.name} should exit 2 on unexpected args: {proc.stderr}")

    def test_tmpdir_and_env_path_validation_fails_closed_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "x.fifo"
            os.mkfifo(fifo)
            link = tdp / "x.link"
            link.symlink_to(tdp)
            bad_paths = ("", "   ", f"{td}/bad\x07dir", f"{td}/../escape", str(fifo), str(link), "/proc/self")

            for script in (GUEST_BUILD, TEST_BOOT_FW, SMOKE_SH):
                for bad in bad_paths:
                    env = dict(os.environ)
                    env["TMPDIR"] = bad
                    proc = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=15, check=False)
                    self.assertEqual(proc.returncode, 2, f"{script.name} should exit 2 for TMPDIR={bad!r}: {proc.stderr}")

            for bad in bad_paths:
                env = dict(os.environ)
                env["WCOS_FW_BOOT_OUT"] = bad
                proc = subprocess.run(["bash", str(BOOT_FW)], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"boot-firewall-test.sh should exit 2 for WCOS_FW_BOOT_OUT={bad!r}: {proc.stderr}")

            for bad_timeout in ("", "0", "-5", "99999", "abc", "60\x07"):
                env = dict(os.environ)
                env["WCOS_FW_BOOT_TIMEOUT"] = bad_timeout
                proc = subprocess.run(["bash", str(BOOT_FW)], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"boot-firewall-test.sh should exit 2 for WCOS_FW_BOOT_TIMEOUT={bad_timeout!r}")

    def test_smoke_sh_uses_safe_eicar_open_flags_and_preserves_markers(self) -> None:
        src = SMOKE_SH.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", src)
        self.assertIn("O_CLOEXEC", src)
        self.assertIn("O_NOCTTY", src)
        self.assertIn('echo "security.scanner-proto smoke OK"', src)


if __name__ == "__main__":
    unittest.main()
