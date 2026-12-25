#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Executable strict boundary parity contract tests for Security guest units and stub_vendored_crate.py."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FW_SCRIPT = ROOT / "security" / "firewall" / "guest" / "phase1-units" / "usr" / "local" / "sbin" / "wcos-phase1-fw"
SEC3_SCRIPT = ROOT / "security" / "scanner-proto" / "guest" / "sec3-units" / "usr" / "local" / "sbin" / "wcos-sec3"
SELFCHECK_SCRIPT = ROOT / "security" / "scanner-proto" / "guest" / "selfcheck-units" / "usr" / "local" / "sbin" / "wcos-selfcheck-time"
STUB_TOOL = ROOT / "security" / "rust-verifier" / "tools" / "stub_vendored_crate.py"


class GuestShellScriptsStrictParityTest(unittest.TestCase):
    def test_shell_scripts_parse_cleanly_and_enforce_strict_headers(self) -> None:
        for script in (FW_SCRIPT, SEC3_SCRIPT):
            for sh in ("sh", "bash"):
                proc = subprocess.run([sh, "-n", str(script)], capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 0, f"{sh} -n failed for {script}: {proc.stderr}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("set -u", src)
            self.assertIn("IFS=", src)
            self.assertIn("O_NOCTTY", src)

    def test_wcos_phase1_fw_and_sec3_reject_unexpected_cli_args_and_unsafe_dbuspy(self) -> None:
        for script in (FW_SCRIPT, SEC3_SCRIPT):
            proc = subprocess.run(["sh", str(script), "--unexpected"], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(proc.returncode, 2, f"{script} should exit 2 on unexpected args")

        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "dbus.py"
            link.symlink_to("/etc/hosts")
            for bad in ("", "/proc/self/environ", "../escape", f"{td}/bad\x07.py", str(link)):
                env = dict(os.environ)
                env["DBUSPY"] = bad
                proc = subprocess.run(["sh", str(SEC3_SCRIPT)], env=env, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(proc.returncode, 2, f"wcos-sec3 should exit 2 for DBUSPY={bad!r}: {proc.stderr}")


class SelfcheckTimeStrictParityTest(unittest.TestCase):
    def test_selfcheck_time_refuses_bad_paths_and_bounds_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cfg = tdp / "broker.json"
            cfg.write_text("{}", encoding="utf-8")
            fifo = tdp / "cfg.fifo"
            os.mkfifo(fifo)
            link = tdp / "link.json"
            link.symlink_to(cfg)

            cases = [
                ["--lib", "", "--config", str(cfg)],
                ["--lib", "/proc/self", "--config", str(cfg)],
                ["--lib", f"{td}/bad\x07lib", "--config", str(cfg)],
                ["--lib", td, "--config", ""],
                ["--lib", td, "--config", str(fifo)],
                ["--lib", td, "--config", str(link)],
                ["--lib", td, "--config", "/dev/null"],
                ["--lib", td, "--config", str(cfg), "--starts", "0"],
                ["--lib", td, "--config", str(cfg), "--warm", "-1"],
            ]
            for extra in cases:
                proc = subprocess.run(
                    [sys.executable, str(SELFCHECK_SCRIPT), *extra],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {extra}: {proc.stdout} {proc.stderr}")

        src = SELFCHECK_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", src)
        self.assertIn("S_ISREG", src)
        self.assertIn("timeout=15", src)


class StubVendoredCrateStrictParityTest(unittest.TestCase):
    def test_stub_tool_rejects_missing_args_bad_paths_and_duplicate_json(self) -> None:
        proc = subprocess.run([sys.executable, str(STUB_TOOL)], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bad_crate = tdp / "dup-crate"
            bad_crate.mkdir()
            (bad_crate / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8")
            (bad_crate / ".cargo-checksum.json").write_text('{"package":"a","package":"b","files":{}}', encoding="utf-8")

            link_crate = tdp / "link-crate"
            link_crate.symlink_to(bad_crate)

            for arg in ("", "/proc/self", f"{td}/bad\x07crate", str(link_crate), str(bad_crate)):
                proc = subprocess.run(
                    [sys.executable, str(STUB_TOOL), arg],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {arg!r}: {proc.stderr}")

    def test_stub_tool_stubs_valid_crate_atomically_with_strict_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            crate = Path(td) / "dummy-crate"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "dummy"\nversion = "0.1.0"\n', encoding="utf-8")
            (crate / "LICENSE-MIT").write_text("MIT\n", encoding="utf-8")
            (crate / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
            (crate / "extra.txt").write_text("drop me\n", encoding="utf-8")
            (crate / ".cargo-checksum.json").write_text('{"files":{},"package":"abc123"}', encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(STUB_TOOL), str(crate)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse((crate / "extra.txt").exists())
            self.assertTrue((crate / "Cargo.toml").is_file())
            self.assertTrue((crate / "LICENSE-MIT").is_file())
            self.assertIn("compile_error!", (crate / "src" / "lib.rs").read_text(encoding="utf-8"))
            ck = json.loads((crate / ".cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertEqual(ck["package"], "abc123")
            self.assertEqual(sorted(ck["files"].keys()), ["Cargo.toml", "LICENSE-MIT", "src/lib.rs"])
            mode = stat.S_IMODE(os.stat(crate / ".cargo-checksum.json").st_mode)
            self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
