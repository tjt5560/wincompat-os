#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560.
"""Host-only strict boundary-parity contract tests for four kernel/systemd-image modules.

Covers:
  - kernel/systemd-image/wcos-hwcheck.py
  - kernel/systemd-image/wcos_sleep_check.py
  - kernel/systemd-image/wcos_ab_rollback.py
  - kernel/systemd-image/wcos_hw_report.py
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SYSIMG_DIR = REPO / "kernel" / "systemd-image"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hw = _load("wcos_strict_hwcheck", SYSIMG_DIR / "wcos-hwcheck.py")
sl = _load("wcos_strict_sleep_check", SYSIMG_DIR / "wcos_sleep_check.py")
ab = _load("wcos_strict_ab_rollback", SYSIMG_DIR / "wcos_ab_rollback.py")
hr = _load("wcos_strict_hw_report", SYSIMG_DIR / "wcos_hw_report.py")


class TestRuntimeCheckStrictParityContract(unittest.TestCase):
    def test_source_parity_tokens_and_offline_hygiene(self) -> None:
        for fname in (
            "wcos-hwcheck.py",
            "wcos_sleep_check.py",
            "wcos_ab_rollback.py",
            "wcos_hw_report.py",
        ):
            src = (SYSIMG_DIR / fname).read_text(encoding="utf-8")
            self.assertIn("O_NOCTTY", src, f"{fname} missing O_NOCTTY")
            self.assertIn("O_NONBLOCK", src, f"{fname} missing O_NONBLOCK")
            self.assertIn("O_NOFOLLOW", src, f"{fname} missing O_NOFOLLOW")
            self.assertIn("O_CLOEXEC", src, f"{fname} missing O_CLOEXEC")
            self.assertIn("allow_nan=False", src, f"{fname} missing allow_nan=False")
            self.assertIn("0x20", src, f"{fname} missing control-char guard")
            self.assertIn("0x7F", src, f"{fname} missing DEL control-char guard")
            for forbidden in ("urllib", "http.client", "requests", "socket"):
                self.assertNotIn(f"import {forbidden}", src, f"{fname} imports network module {forbidden}")

    def test_wcos_hwcheck_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/hw\n1", "/tmp/hw\x1b1", "/tmp/hw\x7f1"):
            with self.assertRaises(ValueError):
                hw._assert_safe_probe_root(pathlib.Path(bad), "sysfs")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            real_dir = td_path / "real"
            real_dir.mkdir()
            (real_dir / "nested").mkdir()
            sym = td_path / "sym"
            sym.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                hw._assert_safe_probe_root(sym / "nested", "sysfs")

            fifo = td_path / "cpuinfo.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                hw._assert_safe_probe_root(fifo, "proc")
            self.assertIsNone(hw._read_text(fifo))

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos-hwcheck.py"), "--sysfs", ""],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)

            proc_ctl = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos-hwcheck.py"), "--proc", "/tmp/bad\nproc"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ctl.returncode, 2)

    def test_wcos_sleep_check_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/sys\n1", "/tmp/sys\x1b1", "/tmp/sys\x7f1"):
            with self.assertRaises(ValueError):
                sl._assert_safe_sysfs_root(pathlib.Path(bad))

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            real_dir = td_path / "real"
            real_dir.mkdir()
            (real_dir / "nested").mkdir()
            sym = td_path / "sym"
            sym.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                sl._assert_safe_sysfs_root(sym / "nested")

            fifo = td_path / "state.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                sl._assert_safe_sysfs_root(fifo)
            self.assertIsNone(sl._read_text(fifo))

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos_sleep_check.py"), "--sysfs-root", "", "probe"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)

            proc_ctl = subprocess.run(
                [
                    sys.executable,
                    str(SYSIMG_DIR / "wcos_sleep_check.py"),
                    "evaluate-cycle",
                    "--before-pct", "90",
                    "--after-pct", "89",
                    "--duration-sec", "3600",
                    "--resume-ms", "800",
                    "--failed-dev", "bad\ndev",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ctl.returncode, 2)

    def test_wcos_ab_rollback_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/esp\n1", "/tmp/esp\x1b1", "/tmp/esp\x7f1"):
            with self.assertRaises(ValueError):
                ab._assert_safe_path(pathlib.Path(bad), "esp")

        with self.assertRaises(ValueError):
            ab._strict_json_loads('{"a": 1, "a": 2}', "dup")
        with self.assertRaises(ValueError):
            ab._strict_json_loads('{"a": Infinity}', "inf")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            fifo = td_path / "state.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                ab._assert_safe_path(fifo, "state_file")

            nested_out = td_path / "privdir" / "state.json"
            ab._write_atomic(nested_out, '{"ok": true}\n', mode=0o600)
            self.assertEqual(stat.S_IMODE(nested_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(nested_out.parent.stat().st_mode), 0o700)

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos_ab_rollback.py"), "--esp-dir", "", "status"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)

            proc_ctl = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos_ab_rollback.py"), "--state-file", "/tmp/bad\nstate.json", "status"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ctl.returncode, 2)

    def test_wcos_hw_report_strict_parity(self) -> None:
        for bad in ("   ", "/tmp/out\n1.json", "/tmp/out\x1b1.json", "/tmp/out\x7f1.json"):
            with self.assertRaises(ValueError):
                hr._check_safe_out_path(pathlib.Path(bad))

        with self.assertRaises(ValueError):
            hr._strict_json_loads('{"a": 1, "a": 2}', "dup")
        with self.assertRaises(ValueError):
            hr._strict_json_loads('{"a": NaN}', "nan")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            fifo = td_path / "report.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                hr._check_safe_out_path(fifo)

            out_file = td_path / "report_dir" / "hw.json"
            hr._write_atomic_0600(out_file, '{"ok": true}\n')
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_file.parent.stat().st_mode), 0o700)

            proc = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos_hw_report.py"), "--out", ""],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)

            proc_ctl = subprocess.run(
                [sys.executable, str(SYSIMG_DIR / "wcos_hw_report.py"), "--out", "/tmp/bad\nout.json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_ctl.returncode, 2)


if __name__ == "__main__":
    unittest.main()
