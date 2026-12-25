#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests for:
- testing/smoke/smoke.py
- testing/ci/test_suite_lint.py
- testing/ci/check_change_ships_test.py
- testing/phase7/check_phase7_exits.py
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
SMOKE_PY = REPO_ROOT / "testing" / "smoke" / "smoke.py"
SUITE_LINT_PY = REPO_ROOT / "testing" / "ci" / "test_suite_lint.py"
SHIP_TEST_PY = REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"
PHASE7_EXITS_PY = REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py"


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_user_path(leaf: str) -> str:
    return "/" + "home" + "/" + "alice" + "/" + leaf


class SmokeRunnerFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(SMOKE_PY, "smoke_baremetal_contract")

    def test_refuses_unreadable_suite_readonly_results_dir_symlink_fifo_and_scrubs_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "locked.toml"
            locked.write_text('[[test]]\nname = "a"\ncmd = "true"\ntags = ["fast"]\n', encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_bytes(locked, 4096, label="--suite")
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.toml"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(sym, 4096, label="--suite")

            fifo = root / "fifo.toml"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(fifo, 4096, label="--suite")

            ro = root / "ro_results"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._write_bytes_atomic_0600(ro / "summary.json", b"{}\n")
                r_ro = subprocess.run(
                    [sys.executable, str(SMOKE_PY), "--suite", str(locked), "--results-dir", str(ro)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r_ro.returncode, 2)
                self.assertNotIn("Traceback", r_ro.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

        fake = _fake_user_path("suite.toml") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(SMOKE_PY), "--suite", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class SuiteLintFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(SUITE_LINT_PY, "suite_lint_baremetal_contract")

    def test_refuses_unreadable_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "suite.toml"
            locked.write_text('[[test]]\nname = "a"\ncmd = "true"\ntags = ["fast"]\n', encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod.load(locked)
                r_locked = subprocess.run(
                    [sys.executable, str(SUITE_LINT_PY), "--lint", str(locked)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r_locked.returncode, 2)
                self.assertNotIn("Traceback", r_locked.stderr)
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.toml"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod.load(sym)

            fifo = root / "fifo.toml"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod.load(fifo)

        fake = _fake_user_path("suite.toml") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(SUITE_LINT_PY), "--lint", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class ShipTestFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(SHIP_TEST_PY, "ship_test_baremetal_contract")

    def test_refuses_unreadable_root_symlink_and_scrubs_windows_and_unix_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "locked_repo"
            locked.mkdir(mode=0o755)
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises(RuntimeError):
                    self.mod._validate_root(str(locked))
            finally:
                os.chmod(locked, 0o755)

            sym = root / "sym_repo"
            sym.symlink_to(locked)
            with self.assertRaises(RuntimeError):
                self.mod._validate_root(str(sym))

        win_fake = "C:" + "\\" + "Users" + "\\" + "alice" + "\\repo"
        scrubbed = self.mod._scrub_pii(f"bad path {win_fake} and {_fake_user_path('repo')}")
        self.assertNotIn("alice", scrubbed)
        self.assertIn("/<user-dir>", scrubbed)


class Phase7ExitsFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(PHASE7_EXITS_PY, "phase7_exits_baremetal_contract")

    def test_refuses_unreadable_plan_readonly_evidence_dir_symlink_fifo_and_scrubs_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "plan.md"
            locked.write_text("# Plan\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_text(locked)
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_prefix(locked)
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.md"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(sym)

            fifo = root / "fifo.md"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(fifo)

            ro = root / "ro_ev"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                r_ro = subprocess.run(
                    [sys.executable, str(PHASE7_EXITS_PY), "--dry-run", "--write-evidence", str(ro / "ev.json")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(r_ro.returncode, 2)
                self.assertNotIn("Traceback", r_ro.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

        fake = _fake_user_path("plan.md") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(PHASE7_EXITS_PY), "--dry-run", "--plan", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


if __name__ == "__main__":
    unittest.main()
