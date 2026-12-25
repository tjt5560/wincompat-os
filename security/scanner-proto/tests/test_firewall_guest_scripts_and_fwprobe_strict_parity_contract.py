#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Executable strict boundary parity contract tests for security/firewall/guest scripts and fwprobe.c."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GUEST = ROOT / "security" / "firewall" / "guest"
SCRIPTS = (
    GUEST / "build.sh",
    GUEST / "common.sh",
    GUEST / "gen.sh",
    GUEST / "parse-result.sh",
    GUEST / "preflight.sh",
)
FWPROBE_C = GUEST / "fwprobe.c"


class FirewallGuestScriptsStrictParityTest(unittest.TestCase):
    def test_all_scripts_pass_bash_n_and_strict_mode_headers(self) -> None:
        for script in SCRIPTS:
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script}: {proc.stderr}")
            if script.name != "common.sh":
                src = script.read_text(encoding="utf-8")
                self.assertIn("set -euo pipefail", src)
                self.assertIn("IFS=$'\\n\\t'", src)
                self.assertIn("umask 077", src)

    def test_build_gen_and_preflight_reject_bad_args_and_unsafe_paths(self) -> None:
        for script in (GUEST / "build.sh", GUEST / "gen.sh", GUEST / "preflight.sh"):
            proc = subprocess.run(["bash", str(script), "--extra"], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 2, f"{script.name} should exit 2 on unexpected args")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "work.fifo"
            os.mkfifo(fifo)
            link = tdp / "work.link"
            link.symlink_to(tdp)
            for bad in ("   ", f"{td}/bad\x07dir", str(fifo), str(link), "/proc/self"):
                env = dict(os.environ)
                env["WCOS_FW_WORK"] = bad
                proc = subprocess.run(["bash", str(GUEST / "gen.sh")], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"gen.sh should exit 2 for WCOS_FW_WORK={bad!r}: {proc.stderr}")

            env = dict(os.environ)
            env["WCOS_FW_WORK"] = str(tdp / "work")
            for bad_k in ("   ", f"{td}/bad\x1bk", str(fifo), str(link), "/dev/null"):
                env["WCOS_KERNEL"] = bad_k
                proc = subprocess.run(["bash", str(GUEST / "preflight.sh")], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"preflight.sh should exit 2 for WCOS_KERNEL={bad_k!r}: {proc.stderr}")

    def test_parse_result_rejects_control_chars_fifos_and_accepts_valid_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "log.fifo"
            os.mkfifo(fifo)
            for bad in ("", "   ", f"{td}/bad\x07.log", str(fifo), "/proc/self/environ"):
                proc = subprocess.run(
                    ["bash", str(GUEST / "parse-result.sh"), bad],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, f"parse-result.sh should exit 1 for {bad!r}")

            good = tdp / "ok.log"
            good.write_text("FWCHECK summary: 53 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", str(GUEST / "parse-result.sh"), str(good)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("RESULT: PASS", proc.stdout)

    def test_gen_sh_generates_rulesets_into_isolated_temp_work_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "fw-work"
            env = dict(os.environ)
            env["WCOS_FW_WORK"] = str(work)
            proc = subprocess.run(["bash", str(GUEST / "gen.sh")], env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for name in ("allow.nft", "deny.nft", "denyunset.nft", "bad.nft", "wsallow.nft", "fallback.nft", "wstest.nft"):
                self.assertTrue((work / "rules" / name).is_file(), f"missing {name}")


class FwprobeCStrictParityTest(unittest.TestCase):
    def test_fwprobe_compiles_with_werror_and_rejects_invalid_cli_args(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not available on host")
        with tempfile.TemporaryDirectory() as td:
            out_bin = Path(td) / "fwprobe"
            build = subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(out_bin), str(FWPROBE_C)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(build.returncode, 0, f"gcc failed: {build.stderr}")

            bad_cases = [
                [],
                ["unknown"],
                ["udpsend", "127.0.0.1", "0"],
                ["udpsend", "127.0.0.1", "65536"],
                ["udpsend", "127.0.0.1", " 80"],
                ["udpsend", "127.0.0.1", "+80"],
                ["udpsend", "127.0.0.1\x07", "80"],
                ["udprecv", "80", "0"],
                ["udprecv", "80", " 1"],
                ["tcpconnect", "127.0.0.1", "80", "NaN"],
                ["tcpconnect", "127.0.0.1", "80", " 1.0"],
                ["tcpconnect", "127.0.0.1", "80", "-1"],
            ]
            for args in bad_cases:
                proc = subprocess.run([str(out_bin), *args], capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"fwprobe should exit 2 for {args!r}: {proc.stdout} {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
