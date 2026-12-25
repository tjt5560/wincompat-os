#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for four kernel/systemd-image CLIs:

- kernel/systemd-image/wcos_display_caps.py
- kernel/systemd-image/wcos_file_history.py
- kernel/systemd-image/wcos_live_persistence.py
- kernel/systemd-image/wcos_system_check.py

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
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"


def _load(name: str, filename: str):
    path = IMG_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestDisplayHistoryPersistenceAndSystemCheckStrictParity(unittest.TestCase):
    def test_source_flags_and_json_parity(self) -> None:
        for fname in (
            "wcos_display_caps.py",
            "wcos_file_history.py",
            "wcos_live_persistence.py",
            "wcos_system_check.py",
        ):
            src = (IMG_DIR / fname).read_text(encoding="utf-8")
            with self.subTest(file=fname):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("allow_nan=False", src)
                self.assertIn("object_pairs_hook", src)
                self.assertIn("parse_constant", src)
                self.assertIn("mode=0o700", src)
                self.assertIn("0x20", src)

    def test_wcos_display_caps_strict_parity(self) -> None:
        mod = _load("wcos_display_caps_strict_test", "wcos_display_caps.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "prof.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_profile_path(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_profile_path(root / "bad\nname.json")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"a": NaN}')

        proc = subprocess.run(
            [sys.executable, str(IMG_DIR / "wcos_display_caps.py"), "get-profile", "--profile-file", ""],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_wcos_file_history_strict_parity(self) -> None:
        mod = _load("wcos_file_history_strict_test", "wcos_file_history.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "hist.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._assert_safe_root(fifo, "backup_root")
            with self.assertRaises(ValueError):
                mod._assert_safe_root(root / "bad\x1bdir", "backup_root")
            with self.assertRaises(ValueError):
                mod._safe_relpath("docs/bad\nfile.txt")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"k": 1, "k": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"k": Infinity}')

        proc = subprocess.run(
            [sys.executable, str(IMG_DIR / "wcos_file_history.py"), "--backup-root", "", "timeline"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_wcos_live_persistence_strict_parity(self) -> None:
        mod = _load("wcos_live_persistence_strict_test", "wcos_live_persistence.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "persist.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._validate_persist_root(fifo)
            with self.assertRaises(ValueError):
                mod._validate_persist_root(root / "bad\rdir")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"v": 1, "v": 2}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"v": -Infinity}')

        proc = subprocess.run(
            [sys.executable, str(IMG_DIR / "wcos_live_persistence.py"), "--persist-root=", "status"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)

    def test_wcos_system_check_strict_parity(self) -> None:
        mod = _load("wcos_system_check_strict_test", "wcos_system_check.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "out.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(mod.SystemCheckError):
                mod._assert_no_traversal_or_symlink(fifo, "out_dir")
            with self.assertRaises(mod.SystemCheckError):
                mod._assert_no_traversal_or_symlink(root / "bad\tpath", "out_dir")
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"ok": true, "ok": false}')
            with self.assertRaises(ValueError):
                mod._strict_json_loads('{"ok": NaN}')

        proc = subprocess.run(
            [sys.executable, str(IMG_DIR / "wcos_system_check.py"), "--out-dir", ""],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
