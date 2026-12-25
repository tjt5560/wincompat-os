#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for the final 5 Kernel Python tools:

- kernel/baseline/compare-baselines.py
- kernel/baseline/measure-hardware-baseline.py
- kernel/baseline/phase6_constrained_tuning.py
- kernel/systemd-image/host-watch.py
- kernel/systemd-image/stall-watch.py

Zero network, zero QEMU.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BASELINE_DIR = REPO_ROOT / "kernel" / "baseline"
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBaselineAndWatchStrictParity(unittest.TestCase):
    def test_source_flags_and_json_parity(self) -> None:
        targets = (
            BASELINE_DIR / "compare-baselines.py",
            BASELINE_DIR / "measure-hardware-baseline.py",
            BASELINE_DIR / "phase6_constrained_tuning.py",
            IMG_DIR / "host-watch.py",
            IMG_DIR / "stall-watch.py",
        )
        for path in targets:
            src = path.read_text(encoding="utf-8")
            with self.subTest(file=path.name):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("mode=0o700", src)
                self.assertIn("0x20", src)
        for path in (
            BASELINE_DIR / "compare-baselines.py",
            BASELINE_DIR / "measure-hardware-baseline.py",
        ):
            src = path.read_text(encoding="utf-8")
            with self.subTest(json_strict=path.name):
                self.assertIn("object_pairs_hook", src)
                self.assertIn("parse_constant", src)
        for path in (
            BASELINE_DIR / "measure-hardware-baseline.py",
            BASELINE_DIR / "phase6_constrained_tuning.py",
        ):
            src = path.read_text(encoding="utf-8")
            with self.subTest(allow_nan=path.name):
                self.assertIn("allow_nan=False", src)

    def test_compare_baselines_strict_parity(self) -> None:
        mod = _load("compare_baselines_strict_test", BASELINE_DIR / "compare-baselines.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "in.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_path(fifo, "input")
            with self.assertRaises(ValueError):
                mod._assert_safe_path(root / "bad\nfile.json", "input")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": NaN}')

        proc = subprocess.run(
            [sys.executable, str(BASELINE_DIR / "compare-baselines.py"), "--out", "", "dummy.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_measure_hardware_baseline_strict_parity(self) -> None:
        mod = _load("measure_hw_strict_test", BASELINE_DIR / "measure-hardware-baseline.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "serial.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_path(fifo, "from-log")
            with self.assertRaises(ValueError):
                mod._assert_safe_path(root / "bad\x1blog.txt", "from-log")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"x": 1, "x": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"x": Infinity}')

        proc = subprocess.run(
            [sys.executable, str(BASELINE_DIR / "measure-hardware-baseline.py"), "--from-log", ""],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_phase6_constrained_tuning_strict_parity(self) -> None:
        mod = _load("phase6_tuning_strict_test", BASELINE_DIR / "phase6_constrained_tuning.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "base.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_path(fifo, "baseline-dir")
            with self.assertRaises(ValueError):
                mod._assert_safe_path(root / "bad\rdir", "baseline-dir")

        proc = subprocess.run(
            [sys.executable, str(BASELINE_DIR / "phase6_constrained_tuning.py"), "--baseline-dir="],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_host_watch_and_stall_watch_strict_parity(self) -> None:
        hw = _load("host_watch_strict_test", IMG_DIR / "host-watch.py")
        sw = _load("stall_watch_strict_test", IMG_DIR / "stall-watch.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "watch.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                hw._assert_safe_path(fifo, "out")
            with self.assertRaises(ValueError):
                hw._assert_safe_path(root / "bad\tlog", "log")
            with self.assertRaises(ValueError):
                sw._assert_safe_path(fifo, "out")
            with self.assertRaises(ValueError):
                sw._assert_safe_path(root / "bad\nlog", "log")

        self.assertEqual(hw.main("bad\nmarker", "/tmp/a.log", "/tmp/b.log"), 2)
        self.assertEqual(sw.main(["", "/tmp/a.log", "10", "1", "/tmp/b.log"]), 2)


if __name__ == "__main__":
    unittest.main()
