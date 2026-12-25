#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal / offline fail-closed strict-parity contract tests for:
- testing/smoke/data_partition_layout.py
- testing/smoke/shell_session.py
- testing/smoke/shell_scroll.py
- testing/smoke/shell_themes.py
- Repo-wide AST hygiene across kernel/, compat/, security/, shell/, testing/
  for zero recursive-glob / followlinks symlink-loop traps.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAYOUT_PY = REPO_ROOT / "testing" / "smoke" / "data_partition_layout.py"
SESSION_PY = REPO_ROOT / "testing" / "smoke" / "shell_session.py"
SCROLL_PY = REPO_ROOT / "testing" / "smoke" / "shell_scroll.py"
THEMES_PY = REPO_ROOT / "testing" / "smoke" / "shell_themes.py"


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_user_path() -> str:
    return "/" + "home" + "/" + "alice" + "/secret.img"


class DataPartitionLayoutFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(LAYOUT_PY, "data_partition_layout_contract")

    def test_refuses_unreadable_symlink_fifo_and_scrubs_cli_pii(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "locked.img"
            locked.write_bytes(b"\x00" * 4096)
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._open_regular_ro(locked, label="image")
            finally:
                os.chmod(locked, 0o600)

            sym = root / "sym.img"
            sym.symlink_to(locked)
            with self.assertRaises(ValueError):
                self.mod._open_regular_ro(sym, label="image")

            fifo = root / "fifo.img"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.mod._open_regular_ro(fifo, label="image")

        fake = _fake_user_path() + "/../escape"
        r = subprocess.run(
            [sys.executable, str(LAYOUT_PY), "--image", fake],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class ShellSessionFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module(SESSION_PY, "shell_session_contract")

    def test_read_regular_bytes_refuses_unreadable_and_session_refuses_readonly_out(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            locked = root / "locked.log"
            locked.write_text("hi\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.mod._read_regular_bytes_strict(locked, 1024, label="log")
            finally:
                os.chmod(locked, 0o600)

            ro = root / "ro_out"
            ro.mkdir(mode=0o755)
            fake_bin = root / "fake-shell"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o700)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod.Session(fake_bin, ro)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)


class ShellScrollAndThemesFailClosedContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scroll = _load_module(SCROLL_PY, "shell_scroll_contract")
        cls.themes = _load_module(THEMES_PY, "shell_themes_contract")

    def test_scroll_and_themes_refuse_unreadable_json_and_readonly_out_with_zero_residue(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 0o000 results.json / facts.json
            d_scroll = root / "scroll_dir"
            d_scroll.mkdir()
            res_json = d_scroll / "results.json"
            res_json.write_text("{}\n", encoding="utf-8")
            os.chmod(res_json, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.scroll.verdict(d_scroll)
            finally:
                os.chmod(res_json, 0o600)

            d_themes = root / "themes_dir"
            d_themes.mkdir()
            facts_json = d_themes / "facts.json"
            facts_json.write_text("{}\n", encoding="utf-8")
            os.chmod(facts_json, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    self.themes.verdict(d_themes)
            finally:
                os.chmod(facts_json, 0o600)

            # 0o555 read-only out dir
            ro = root / "ro"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.scroll._assert_writable_dir(ro / "sub", label="out")
                with self.assertRaises(PermissionError):
                    self.themes._assert_writable_dir(ro / "sub", label="out")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

    def test_scroll_and_themes_cli_scrub_pii_on_error(self):
        fake = _fake_user_path() + "/../escape"
        for script in (SCROLL_PY, THEMES_PY):
            r = subprocess.run(
                [sys.executable, str(script), "--verdict-only", fake],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("alice", r.stderr)
            self.assertIn("/<user-dir>", r.stderr)


class RepoWideRecursiveGlobHygieneContractTest(unittest.TestCase):
    def test_no_recursive_glob_or_followlinks_os_walk_repo_wide(self):
        r = subprocess.run(
            [
                "git",
                "-C",
                str(REPO_ROOT),
                "ls-files",
                "--",
                "kernel/*.py",
                "kernel/**/*.py",
                "compat/*.py",
                "compat/**/*.py",
                "security/*.py",
                "security/**/*.py",
                "shell/*.py",
                "shell/**/*.py",
                "testing/*.py",
                "testing/**/*.py",
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        files = [REPO_ROOT / line.strip() for line in r.stdout.splitlines() if (REPO_ROOT / line.strip()).is_file()]
        self.assertGreater(len(files), 200)
        violations = []
        for path in sorted(files):
            rel = path.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                attr_name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
                if attr_name in ("glob", "iglob"):
                    for kw in node.keywords:
                        if kw.arg == "recursive" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            violations.append(f"{rel}:{node.lineno}: {attr_name}(..., recursive=True)")
                if attr_name == "walk":
                    for kw in node.keywords:
                        if kw.arg == "followlinks" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            violations.append(f"{rel}:{node.lineno}: walk(..., followlinks=True)")
        self.assertEqual(violations, [], f"Repo-wide symlink-loop traversal traps found: {violations}")


if __name__ == "__main__":
    unittest.main()
