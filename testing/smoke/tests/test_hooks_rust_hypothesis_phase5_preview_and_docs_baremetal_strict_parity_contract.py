#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests for:
- testing/hooks/commit_guard.py
- testing/ci/rust_check.py
- testing/ci/hypothesis_check.py
- testing/phase5/check_phase5_exits.py
- testing/preview/check_image_contents.py
- testing/docs/check_docs_consistency.py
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
COMMIT_GUARD = REPO_ROOT / "testing" / "hooks" / "commit_guard.py"
RUST_CHECK = REPO_ROOT / "testing" / "ci" / "rust_check.py"
HYPOTHESIS_CHECK = REPO_ROOT / "testing" / "ci" / "hypothesis_check.py"
PHASE5_EXITS = REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"
IMAGE_CONTENTS = REPO_ROOT / "testing" / "preview" / "check_image_contents.py"
DOCS_CONSISTENCY = REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"


def _load(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_user_path(leaf: str) -> str:
    return "/" + "home" + "/" + "alice" + "/" + leaf


class CommitGuardBaremetalContractTest(unittest.TestCase):
    def test_refuses_unreadable_symlink_fifo_and_scrubs_pii(self):
        mod = _load(COMMIT_GUARD, "commit_guard_baremetal")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f = root / "COMMIT_EDITMSG"
            f.write_text("msg\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    mod._read_regular_text(f)
            finally:
                os.chmod(f, 0o600)

            sym = root / "sym"
            sym.symlink_to(f)
            with self.assertRaises(ValueError):
                mod._read_regular_text(sym)

            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                mod._read_regular_text(fifo)

        r = subprocess.run(
            [sys.executable, str(COMMIT_GUARD), _fake_user_path("msg") + "/../escape"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class RustCheckBaremetalContractTest(unittest.TestCase):
    def test_refuses_unreadable_symlink_fifo_and_scrubs_pii(self):
        mod = _load(RUST_CHECK, "rust_check_baremetal")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f = root / "Cargo.toml"
            f.write_text("[package]\nname='x'\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    mod._read_regular_bytes(f, 4096)
            finally:
                os.chmod(f, 0o600)

            sym = root / "sym.toml"
            sym.symlink_to(f)
            with self.assertRaises(ValueError):
                mod._read_regular_bytes(sym, 4096)

            fifo = root / "fifo.toml"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                mod._read_regular_bytes(fifo, 4096)

        r = subprocess.run(
            [sys.executable, str(RUST_CHECK), "--root", _fake_user_path("crate") + "/../escape"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class HypothesisCheckBaremetalContractTest(unittest.TestCase):
    def test_invalid_arg_exits_2_with_scrubbed_pii_and_no_traceback(self):
        r = subprocess.run(
            [sys.executable, str(HYPOTHESIS_CHECK), "--max-examples", _fake_user_path("bad")],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class Phase5ExitsBaremetalContractTest(unittest.TestCase):
    def test_refuses_unreadable_symlink_fifo_and_scrubs_pii(self):
        mod = _load(PHASE5_EXITS, "phase5_exits_baremetal")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f = root / "signoff.json"
            f.write_text("{}\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError, ValueError)):
                    mod._read_regular_text(f)
            finally:
                os.chmod(f, 0o600)

            sym = root / "sym.json"
            sym.symlink_to(f)
            with self.assertRaises(ValueError):
                mod._read_regular_text(sym)

            fifo = root / "fifo.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                mod._read_regular_text(fifo)

        r = subprocess.run(
            [sys.executable, str(PHASE5_EXITS), "--iso", _fake_user_path("live.iso") + "/../escape"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class ImageContentsBaremetalContractTest(unittest.TestCase):
    def test_refuses_unreadable_symlink_fifo_and_scrubs_pii(self):
        mod = _load(IMAGE_CONTENTS, "image_contents_baremetal")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f = root / "manifest.json"
            f.write_text("{}\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError, ValueError, mod.CheckError)):
                    mod._read_regular_text(f, 4096)
            finally:
                os.chmod(f, 0o600)

            sym = root / "sym.json"
            sym.symlink_to(f)
            with self.assertRaises((ValueError, mod.CheckError)):
                mod._read_regular_text(sym, 4096)

            fifo = root / "fifo.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises((ValueError, mod.CheckError)):
                mod._read_regular_text(fifo, 4096)

        r = subprocess.run(
            [sys.executable, str(IMAGE_CONTENTS), "--repo", _fake_user_path("repo") + "/../escape", "x.img"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class DocsConsistencyBaremetalContractTest(unittest.TestCase):
    def test_refuses_unreadable_symlink_fifo_and_scrubs_pii(self):
        mod = _load(DOCS_CONSISTENCY, "docs_consistency_baremetal")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f = root / "doc.md"
            f.write_text("# Doc\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    mod._read_regular_text(f)
            finally:
                os.chmod(f, 0o600)

            sym = root / "sym.md"
            sym.symlink_to(f)
            with self.assertRaises(ValueError):
                mod._read_regular_text(sym)

            fifo = root / "fifo.md"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                mod._read_regular_text(fifo)

        r = subprocess.run(
            [sys.executable, str(DOCS_CONSISTENCY), "--repo", _fake_user_path("repo") + "/../escape"],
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
