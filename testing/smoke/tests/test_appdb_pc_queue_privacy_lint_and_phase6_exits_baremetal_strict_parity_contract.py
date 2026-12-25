#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests for:
- testing/appdb/gen_list.py
- testing/ci/pc_queue.py
- testing/privacy/privacy_lint.py
- testing/phase6/check_phase6_exits.py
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
GEN_LIST_PY = REPO_ROOT / "testing" / "appdb" / "gen_list.py"
PC_QUEUE_PY = REPO_ROOT / "testing" / "ci" / "pc_queue.py"
PRIVACY_LINT_PY = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
PHASE6_EXITS_PY = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_user_path(leaf: str) -> str:
    return "/" + "home" + "/" + "alice" + "/" + leaf


class GenListFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(GEN_LIST_PY, "gen_list_baremetal_contract")

    def test_refuses_unreadable_input_readonly_out_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "locked.toml"
            locked.write_text("apps = []\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_text(locked, 4096, label="--corpus")
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.toml"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(sym, 4096, label="--corpus")

            fifo = root / "fifo.toml"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(fifo, 4096, label="--corpus")

            ro = root / "ro_out"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._write_text_atomic(ro / "out.md", "hello\n")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

        fake = _fake_user_path("corpus.toml") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(GEN_LIST_PY), "--corpus", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class PcQueueFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(PC_QUEUE_PY, "pc_queue_baremetal_contract")

    def test_refuses_unreadable_queue_readonly_parent_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "QUEUE.md"
            locked.write_text("# Queue\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_text(locked, "queue")
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.md"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(sym, "queue")

            fifo = root / "fifo.md"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(fifo, "queue")

            ro = root / "ro_dir"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._write_atomic_text(ro / "QUEUE.md", "hi\n", "queue")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

        fake = _fake_user_path("QUEUE.md") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(PC_QUEUE_PY), "status", "--queue", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class PrivacyLintFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(PRIVACY_LINT_PY, "privacy_lint_baremetal_contract")

    def test_refuses_unreadable_patterns_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "patterns.txt"
            locked.write_text("# empty\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_text(locked, 4096, label="--patterns")
                r_locked = subprocess.run(
                    [sys.executable, str(PRIVACY_LINT_PY), "--no-gitleaks", "--patterns", str(locked)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r_locked.returncode, 2)
                self.assertNotIn("Traceback", r_locked.stderr)
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.txt"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(sym, 4096, label="--patterns")

            fifo = root / "fifo.txt"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_text(fifo, 4096, label="--patterns")

        fake = _fake_user_path("patterns.txt") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(PRIVACY_LINT_PY), "--no-gitleaks", "--patterns", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class Phase6ExitsFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(PHASE6_EXITS_PY, "phase6_exits_baremetal_contract")

    def test_refuses_unreadable_evidence_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "ev.json"
            locked.write_text("{}\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_bytes(locked)
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_prefix(locked)
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.json"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(sym)

            fifo = root / "fifo.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(fifo)

        fake = _fake_user_path("ev.json") + "/../escape"
        r = subprocess.run(
            [sys.executable, str(PHASE6_EXITS_PY), "--demo-evidence", fake],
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
