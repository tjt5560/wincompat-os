#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / offline fail-closed strict-parity contract for Compat shell harnesses:
  - compat/launcher/tests/child-start-guest-test.sh
  - compat/launcher/tests/launch-scan-test.sh
  - compat/launcher/tests/two-scope-test.sh
  - compat/peloader/tests/fuzz_run.sh
Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CHILD_START_SH = REPO_ROOT / "compat/launcher/tests/child-start-guest-test.sh"
LAUNCH_SCAN_SH = REPO_ROOT / "compat/launcher/tests/launch-scan-test.sh"
TWO_SCOPE_SH = REPO_ROOT / "compat/launcher/tests/two-scope-test.sh"
FUZZ_RUN_SH = REPO_ROOT / "compat/peloader/tests/fuzz_run.sh"
ALL_SCRIPTS = (CHILD_START_SH, LAUNCH_SCAN_SH, TWO_SCOPE_SH, FUZZ_RUN_SH)


def _run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=merged,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class CompatLauncherAndPeloaderShellScriptsBaremetalTests(unittest.TestCase):
    def test_syntax_and_static_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            self.assertTrue(script.is_file(), f"missing {script}")
            self.assertTrue(bool(script.stat().st_mode & stat.S_IXUSR), f"not executable: {script}")
            r = _run(["bash", "-n", str(script)])
            self.assertEqual(r.returncode, 0, f"bash -n failed for {script}: {r.stderr}")
            src = script.read_text(encoding="utf-8")
            for token in (
                "set -euo pipefail",
                "umask 077",
                "_reject_unsafe_path()",
                "_scrub_path()",
                "_reject_readonly_dir()",
                "_reject_unreadable_file()",
                "ST_RDONLY",
                "head -c 16777216",
            ):
                self.assertIn(token, src, f"{script.name} missing {token!r}")

    def test_child_start_guest_test_fail_closed_and_readonly_outdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            img = t / "disk.img"
            img.write_bytes(b"img")
            boot = t / "boot.sh"
            boot.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            boot.chmod(0o755)

            # Unreadable 0o000 image -> exit 2
            img.chmod(0o000)
            try:
                r = _run([str(CHILD_START_SH), str(img), str(boot), str(t / "out1")])
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                img.chmod(0o600)

            # Non-executable boot script -> exit 2
            boot.chmod(0o644)
            r = _run([str(CHILD_START_SH), str(img), str(boot), str(t / "out2")])
            self.assertEqual(r.returncode, 2, r.stderr)
            boot.chmod(0o755)

            # Read-only 0o555 OUTDIR parent -> exit 2, zero partial dirs/files
            ro_parent = t / "ro_parent"
            ro_parent.mkdir()
            ro_parent.chmod(0o555)
            try:
                target_out = ro_parent / "child_out"
                r = _run([str(CHILD_START_SH), str(img), str(boot), str(target_out)])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(list(ro_parent.iterdir()), [], "read-only parent must have zero residue")
            finally:
                ro_parent.chmod(0o755)

            # Out-of-bounds QEMU_TIMEOUT -> exit 2
            for bad_timeout in ("0", "86401"):
                r = _run(
                    [str(CHILD_START_SH), str(img), str(boot), str(t / "out3")],
                    env={"QEMU_TIMEOUT": bad_timeout},
                )
                self.assertEqual(r.returncode, 2, f"QEMU_TIMEOUT={bad_timeout}: {r.stderr}")

    def test_launch_scan_test_fail_closed_readonly_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 0o000 unreadable verdict log -> exit 2
            unreadable = t / "serial.log"
            unreadable.write_text("dummy\n", encoding="utf-8")
            unreadable.chmod(0o000)
            try:
                r = _run([str(LAUNCH_SCAN_SH), "--verdict-only", str(unreadable)])
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                unreadable.chmod(0o600)

            # Directory as --verdict-only -> exit 2
            r = _run([str(LAUNCH_SCAN_SH), "--verdict-only", str(t)])
            self.assertEqual(r.returncode, 2, r.stderr)

            # Missing log under /home/<user> -> exit 1 with scrubbed user dir
            r = _run([str(LAUNCH_SCAN_SH), "--verdict-only", "/home/exampleuser/missing-serial.log"])
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("exampleuser", r.stdout + r.stderr)
            self.assertIn("/<user-dir>/missing-serial.log", r.stdout)

            # Read-only 0o555 WCOS_LAUNCHSCAN_OUT parent on --stage-only -> exit 2, zero residue
            ro_parent = t / "ro_out"
            ro_parent.mkdir()
            ro_parent.chmod(0o555)
            try:
                r = _run(
                    [str(LAUNCH_SCAN_SH), "--stage-only"],
                    env={"WCOS_LAUNCHSCAN_OUT": str(ro_parent / "sub")},
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(list(ro_parent.iterdir()), [], "read-only parent must have zero residue")
            finally:
                ro_parent.chmod(0o755)

            # Symlink host.out inside WCOS_LAUNCHSCAN_OUT -> exit 2
            sym_out = t / "sym_out"
            sym_out.mkdir()
            (sym_out / "host.out").symlink_to(t / "elsewhere.log")
            r = _run(
                [str(LAUNCH_SCAN_SH), "--stage-only"],
                env={"WCOS_LAUNCHSCAN_OUT": str(sym_out)},
            )
            self.assertEqual(r.returncode, 2, r.stderr)

            # Out-of-bounds env timeouts -> exit 2
            for var, val in (
                ("WCOS_LAUNCHSCAN_BOOT_TIMEOUT", "0"),
                ("WCOS_LAUNCHSCAN_BOOT_TIMEOUT", "86401"),
                ("WCOS_LAUNCHSCAN_FIRST_BUDGET", "0"),
                ("WCOS_LAUNCHSCAN_FIRST_BUDGET", "86401"),
            ):
                r = _run([str(LAUNCH_SCAN_SH), "--stage-only"], env={var: val})
                self.assertEqual(r.returncode, 2, f"{var}={val}: {r.stderr}")

    def test_two_scope_test_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            unreadable = t / "serial.log"
            unreadable.write_text("dummy\n", encoding="utf-8")
            unreadable.chmod(0o000)
            try:
                r = _run([str(TWO_SCOPE_SH), "--verdict-only", str(unreadable)])
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                unreadable.chmod(0o600)

            # Directory as --verdict-only -> exit 2
            r = _run([str(TWO_SCOPE_SH), "--verdict-only", str(t)])
            self.assertEqual(r.returncode, 2, r.stderr)

            # Missing log under /home/<user> -> exit 1 with scrubbed user dir
            r = _run([str(TWO_SCOPE_SH), "--verdict-only", "/home/exampleuser/missing-scopes.log"])
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertNotIn("exampleuser", r.stdout + r.stderr)
            self.assertIn("/<user-dir>/missing-scopes.log", r.stdout)

            # Out-of-bounds timeout -> exit 2
            for val in ("0", "86401"):
                r = _run(
                    [str(TWO_SCOPE_SH), "--verdict-only", "/home/exampleuser/missing.log"],
                    env={"WCOS_SCOPES_BOOT_TIMEOUT": val},
                )
                self.assertEqual(r.returncode, 2, f"WCOS_SCOPES_BOOT_TIMEOUT={val}: {r.stderr}")

    def test_fuzz_run_fail_closed_readonly_tmpdir_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            seeds = t / "seeds"
            seeds.mkdir()
            stub = t / "fuzz_stub.sh"
            stub.write_text("#!/bin/sh\necho 'fuzz_pe: ok'\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)

            # Unreadable 0o000 binary -> exit 2
            stub.chmod(0o000)
            try:
                r = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "5", "1"])
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                stub.chmod(0o755)

            # Non-executable binary -> exit 2
            stub.chmod(0o644)
            r = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "5", "1"])
            self.assertEqual(r.returncode, 2, r.stderr)
            stub.chmod(0o755)

            # Unreadable 0o000 seed dir -> exit 2
            seeds.chmod(0o000)
            try:
                r = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "5", "1"])
                self.assertEqual(r.returncode, 2, r.stderr)
            finally:
                seeds.chmod(0o755)

            # Read-only 0o555 TMPDIR -> exit 2, zero residue
            ro_tmp = t / "ro_tmp"
            ro_tmp.mkdir()
            ro_tmp.chmod(0o555)
            try:
                r = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "5", "1"], env={"TMPDIR": str(ro_tmp)})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(list(ro_tmp.iterdir()), [], "read-only TMPDIR must have zero residue")
            finally:
                ro_tmp.chmod(0o755)

            # Out-of-bounds iterations / seed -> exit 2
            r_iter = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "100000001", "1"])
            self.assertEqual(r_iter.returncode, 2, r_iter.stderr)
            r_seed = _run([str(FUZZ_RUN_SH), str(stub), str(seeds), "5", "4294967296"])
            self.assertEqual(r_seed.returncode, 2, r_seed.stderr)


if __name__ == "__main__":
    unittest.main()
