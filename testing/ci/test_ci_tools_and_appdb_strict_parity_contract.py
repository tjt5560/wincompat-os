#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/appdb/gen_list.py
- testing/ci/check_change_ships_test.py
- testing/ci/hypothesis_check.py
- testing/ci/pc_queue.py
- testing/ci/rust_check.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GEN_LIST = REPO_ROOT / "testing" / "appdb" / "gen_list.py"
CHANGE_GATE = REPO_ROOT / "testing" / "ci" / "check_change_ships_test.py"
HYP_CHECK = REPO_ROOT / "testing" / "ci" / "hypothesis_check.py"
PC_QUEUE = REPO_ROOT / "testing" / "ci" / "pc_queue.py"
RUST_CHECK = REPO_ROOT / "testing" / "ci" / "rust_check.py"


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CiToolsAndAppdbStrictParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gen_list = _load_mod("wcos_gen_list_strict", GEN_LIST)
        cls.change_gate = _load_mod("wcos_change_gate_strict", CHANGE_GATE)
        cls.hyp = _load_mod("wcos_hyp_check_strict", HYP_CHECK)
        cls.pc_queue = _load_mod("wcos_pc_queue_strict", PC_QUEUE)
        cls.rust_check = _load_mod("wcos_rust_check_strict", RUST_CHECK)

    def test_gen_list_refuses_fifo_and_uses_noctty_atomic_write(self) -> None:
        src = GEN_LIST.read_text(encoding="utf-8")
        self.assertNotIn("tempfile.mkstemp", src)
        self.assertGreaterEqual(src.count("O_NOCTTY"), 2)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "out.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.gen_list._assert_safe_path(fifo, label="test")
            with self.assertRaises(ValueError):
                self.gen_list._write_text_atomic(fifo, "data")
            out = base / "ok.md"
            self.gen_list._write_text_atomic(out, "ok\n")
            self.assertEqual(out.read_text(encoding="utf-8"), "ok\n")

    def test_check_change_ships_test_refuses_fifo_root_and_oversized_pr_body(self) -> None:
        src = CHANGE_GATE.read_text(encoding="utf-8")
        self.assertIn("timeout=60", src)
        self.assertIn("MAX_PR_BODY_BYTES", src)
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "repo.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(RuntimeError):
                self.change_gate._validate_root(str(fifo))
        env = dict(os.environ)
        env["PR_BODY"] = "x" * (self.change_gate.MAX_PR_BODY_BYTES + 16)
        r = subprocess.run(
            [sys.executable, str(CHANGE_GATE), "--base", "HEAD~1", "--head", "HEAD"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_hypothesis_check_rejects_control_char_and_empty_max_examples_exit_2(self) -> None:
        for bad in ("", "10\n", " 10", "10\x7f", "0", "10001", "-1", "abc"):
            r = subprocess.run(
                [sys.executable, str(HYP_CHECK), "--max-examples", bad],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"bad={bad!r} rc={r.returncode} stderr={r.stderr}")

    def test_pc_queue_refuses_fifo_and_uses_noctty_atomic_write(self) -> None:
        src = PC_QUEUE.read_text(encoding="utf-8")
        self.assertNotIn("tempfile.mkstemp", src)
        self.assertGreaterEqual(src.count("O_NOCTTY"), 4)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "queue.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.pc_queue._assert_safe_path(fifo, "queue")
            with self.assertRaises(ValueError):
                self.pc_queue._write_atomic_text(fifo, "x", "queue")
            out = base / "ok.txt"
            self.pc_queue._write_atomic_text(out, "ok\n", "queue", mode=0o600)
            self.assertEqual(out.read_text(encoding="utf-8"), "ok\n")
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)

    def test_rust_check_refuses_fifo_and_uses_noctty_in_sha256_file(self) -> None:
        src = RUST_CHECK.read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count("O_NOCTTY"), 2)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "crate.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.rust_check._assert_safe_path(fifo, label="root")
            with self.assertRaises(ValueError):
                self.rust_check.sha256_file(fifo)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                self.assertEqual(self.rust_check.main(["--root", str(fifo), "--list"]), 2)
                self.assertEqual(self.rust_check.main(["--root", "", "--list"]), 2)
                self.assertEqual(self.rust_check.main(["--root", "/proc/self", "--list"]), 2)


if __name__ == "__main__":
    unittest.main()
