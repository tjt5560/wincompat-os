#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for child-start C probes and gate_installer scripts.

Verifies static boundary invariants on the Windows-only child-start C sources
(child.c, childstart.c, parent.c) and runtime fail-closed path, symlink,
symlinked-ancestor, virtual-FS, FIFO, bounded-read, strict-JSON/no-NaN, and
CLI exit-2 contracts on guest_installer_gate.py and installer_gate_test.py.
Zero network, zero QEMU.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
CHILD_DIR = REPO / "compat" / "launcher" / "guest" / "child-start"
GATE_DIR = REPO / "compat" / "apps" / "gate_installer"
sys.path.insert(0, str(GATE_DIR))
import guest_installer_gate as guest  # noqa: E402
import installer_gate_test as host  # noqa: E402


class ChildStartCStaticBoundaryTests(unittest.TestCase):
    def test_child_c_and_childstart_c_invariants(self) -> None:
        child_src = (CHILD_DIR / "child.c").read_text(encoding="utf-8")
        dll_src = (CHILD_DIR / "childstart.c").read_text(encoding="utf-8")
        self.assertIn("if (argc != 1 || !argv || !argv[0]) return 2;", child_src)
        self.assertIn("#define CHILDSTART_SLEEP_MS 3000U", child_src)
        self.assertIn("#define CHILDSTART_EXIT_CODE 7", child_src)
        self.assertIn("#define CHILDSTART_EXPORT_VALUE 42", dll_src)

    def test_parent_c_overflow_safe_sibling_and_handle_cleanup(self) -> None:
        src = (CHILD_DIR / "parent.c").read_text(encoding="utf-8")
        self.assertIn("if (argc != 1 || !argv || !argv[0]) return 2;", src)
        self.assertIn("valid_sibling_name(", src)
        self.assertIn("if (nlen >= out_cap || (size_t)n > out_cap - 1 - nlen) return 0;", src)
        self.assertIn("wmemcpy(out + n, name, nlen);", src)
        self.assertNotIn("wcscpy(", src)
        self.assertIn("FreeLibrary(mod);", src)
        self.assertGreaterEqual(src.count("CloseHandle(pi.hProcess);"), 2)


class GateInstallerPythonBoundaryTests(unittest.TestCase):
    def test_guest_cli_rejects_unsafe_paths_and_non_finite_args_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-gate-test-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            link_dir = tdp / "link"
            link_dir.symlink_to(real_dir)

            bad_invocations = [
                ["--fixture-dir", "/proc/self", "--install-root", str(real_dir)],
                ["--fixture-dir", f"{real_dir}/../real", "--install-root", str(real_dir)],
                ["--fixture-dir", str(link_dir), "--install-root", str(real_dir)],
                ["--fixture-dir", str(real_dir), "--install-root", "/dev/shm/x"],
                ["--fixture-dir", str(real_dir), "--install-root", str(real_dir), "--deadline", "nan"],
                ["--fixture-dir", str(real_dir), "--install-root", str(real_dir), "--delay", "-1"],
                ["--fixture-dir", str(real_dir), "--install-root", str(real_dir), "--timeout", "inf"],
            ]
            for argv in bad_invocations:
                res = subprocess.run(
                    [sys.executable, str(GATE_DIR / "guest_installer_gate.py"), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {argv!r}, got {res.returncode}")

    def test_guest_strict_json_and_dropin_and_fifo_refusal(self) -> None:
        # Strict JSON rejects duplicate keys and NaN/Infinity
        bad_denials = (
            'WCOS-GATE {"action":"deny","reason":"malicious","reason":"malicious"}\n'
            'WCOS-GATE {"action":"deny","reason":"malicious","ms":NaN}\n'
        )
        self.assertEqual(guest.parse_gate_denials(bad_denials), [])

        with self.assertRaises(ValueError):
            guest.render_gate_dropin("delay", delay_s=float("nan"))
        with self.assertRaises(ValueError):
            guest.render_gate_dropin("on", deadline_s=float("inf"))
        with self.assertRaises(ValueError):
            guest.GateController(unit="../evil.service")

        with tempfile.TemporaryDirectory(prefix="wcos-guest-fifo-") as td:
            fifo = Path(td) / "pipe.exe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                guest.sha256_file(fifo)

    def test_host_cli_rejects_unsafe_paths_and_fifo_serial_log_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-host-gate-test-") as td:
            tdp = Path(td)
            real_dir = tdp / "real"
            real_dir.mkdir()
            link_dir = tdp / "link"
            link_dir.symlink_to(real_dir)
            os.mkfifo(real_dir / "serial.log")

            bad_invocations = [
                ["--stage-only", "/dev/null"],
                ["--stage-only", f"{real_dir}/../real"],
                ["--stage-only", str(link_dir)],
                ["--verdict-only", "/proc/self"],
                ["--verdict-only", str(real_dir)],  # serial.log is a FIFO -> rc=2 or rc=1 fail-closed
                ["--timeout", "999999"],
            ]
            for argv in bad_invocations:
                res = subprocess.run(
                    [sys.executable, str(GATE_DIR / "installer_gate_test.py"), *argv],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertIn(res.returncode, (1, 2), f"expected fail-closed rc for {argv!r}, got {res.returncode}")
                if argv != ["--verdict-only", str(real_dir)]:
                    self.assertEqual(res.returncode, 2, f"expected rc=2 for {argv!r}, got {res.returncode}")

    def test_judge_log_rejects_nan_and_duplicate_keys(self) -> None:
        bad_log = (
            'INST-GATE: RESULT {"phase":"baseline","phase":"baseline","install_rc":0}\n'
            'INST-GATE: SUMMARY {"all_ok":true,"elapsed":NaN}\n'
        )
        problems, report = host.judge_log(bad_log)
        self.assertFalse(report["passed"])
        self.assertTrue(any("malformed RESULT JSON" in p for p in problems))
        self.assertTrue(any("malformed SUMMARY JSON" in p for p in problems))
        # Ensure report serializes cleanly with allow_nan=False
        json.dumps(report, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
