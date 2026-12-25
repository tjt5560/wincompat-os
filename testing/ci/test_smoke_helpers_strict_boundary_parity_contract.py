#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
  - testing/smoke/desktop/guest_shell_live.py
  - testing/smoke/network/guest_network.py
  - testing/smoke/phase4_signoff_check.py
  - testing/smoke/shell_quiet.py
  - testing/smoke/trend_report.py
Zero network, zero QEMU."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
GUEST_SHELL = REPO / "testing/smoke/desktop/guest_shell_live.py"
GUEST_NET = REPO / "testing/smoke/network/guest_network.py"
PHASE4_SIGNOFF = REPO / "testing/smoke/phase4_signoff_check.py"
SHELL_QUIET = REPO / "testing/smoke/shell_quiet.py"
TREND_REPORT = REPO / "testing/smoke/trend_report.py"

sys.path.insert(0, str(REPO / "testing/smoke/desktop"))
sys.path.insert(0, str(REPO / "testing/smoke/network"))
import guest_shell_live  # noqa: E402
import guest_network  # noqa: E402


class GuestShellLiveBoundaryTest(unittest.TestCase):
    def test_strict_json_and_theme_validation(self):
        with self.assertRaises(ValueError):
            guest_shell_live._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            guest_shell_live._strict_json_loads('{"x": NaN}')
        for bad_theme in ("", "aurora\n", "bad\x00theme", "a" * 65, 123):
            with self.subTest(bad_theme=bad_theme):
                with self.assertRaises(ValueError):
                    guest_shell_live.configure(bad_theme)

    def test_read_regular_bytes_refuses_fifo_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            real = p / "real.err"
            real.write_text("ok\n", encoding="utf-8")
            sym = p / "sym.err"
            sym.symlink_to(real)
            fifo = p / "pipe.err"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(OSError):
                guest_shell_live._read_regular_bytes(sym)
            with self.assertRaises((OSError, ValueError)):
                guest_shell_live._read_regular_bytes(fifo)


class GuestNetworkBoundaryTest(unittest.TestCase):
    def test_strict_json_and_read_regular_text(self):
        with self.assertRaises(ValueError):
            guest_network._strict_json_loads('{"state": "off", "state": "on"}')
        with self.assertRaises(ValueError):
            guest_network._strict_json_loads('{"v": Infinity}')
        with self.assertRaises(ValueError):
            guest_network._read_regular_text(pathlib.Path("/tmp/bad\nstatus.json"))
        with self.assertRaises(ValueError):
            guest_network._read_regular_text(pathlib.Path("/tmp/../etc/passwd"))

    def test_cli_rejects_unknown_args_exit_2(self):
        r = subprocess.run([sys.executable, str(GUEST_NET), "--bogus"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 2)


class Phase4SignoffCheckBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_virtual_fs_run_dir_exit_2(self):
        for bad in ("", "/tmp/bad\ndir", "/tmp/bad\x7fdir", "/dev/null", "/proc/self"):
            with self.subTest(bad=bad):
                r = subprocess.run([sys.executable, str(PHASE4_SIGNOFF), "--run-dir", bad],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class ShellQuietBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_virtual_fs_cli_paths_exit_2(self):
        for argv in (
            ["--scan-only", "--bin", ""],
            ["--scan-only", "--bin", "/tmp/bad\nbin"],
            ["--scan-only", "--out", ""],
            ["--scan-only", "--out", "/tmp/bad\x7fout"],
            ["--scan-only", "--inside", ""],
            ["--scan-only", "--out", "/dev/null"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(SHELL_QUIET), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class TrendReportBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_fifo_targets_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "out.fifo"
            os.mkfifo(fifo, 0o600)
            for argv in (
                ["--results-dir", ""],
                ["--results-dir", f"{td}/bad\ndir"],
                ["--results-dir", td, "--json-out", ""],
                ["--results-dir", td, "--md-out", ""],
                ["--results-dir", td, "--json-out", str(fifo)],
                ["--results-dir", td, "--runner", ""],
                ["--results-dir", td, "--runner", "box\n1"],
            ):
                with self.subTest(argv=argv):
                    r = subprocess.run([sys.executable, str(TREND_REPORT), *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)


class StaticHardeningInvariantsTest(unittest.TestCase):
    def test_flags_control_chars_allow_nan_and_zero_network(self):
        for path in (GUEST_SHELL, GUEST_NET, PHASE4_SIGNOFF, SHELL_QUIET, TREND_REPORT):
            src = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("_has_control_chars", src)
                self.assertIn("_strict_json_loads", src)
                for net in ("import urllib", "import requests", "import http.client"):
                    self.assertNotIn(net, src)
        for path in (GUEST_SHELL, GUEST_NET, PHASE4_SIGNOFF, TREND_REPORT):
            self.assertIn("allow_nan=False", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
