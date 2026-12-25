#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal / offline fail-closed strict-parity contract tests for:
- testing/smoke/phase1/pending.sh
- testing/ recursive-glob and symlink-loop traversal hygiene
"""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PENDING_SH = REPO_ROOT / "testing" / "smoke" / "phase1" / "pending.sh"


def _fake_user_path() -> str:
    return "/" + "home" + "/" + "alice" + "/private.log"


def _tracked_testing_py_files() -> list[pathlib.Path]:
    r = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "--", "testing/*.py", "testing/**/*.py"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    out = []
    for line in r.stdout.splitlines():
        p = REPO_ROOT / line.strip()
        if p.is_file():
            out.append(p)
    return sorted(out)


class Phase1PendingShFailClosedContractTest(unittest.TestCase):
    def test_sh_syntax_and_bounded_read_invariants(self):
        syn = subprocess.run(["sh", "-n", str(PENDING_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)
        src = PENDING_SH.read_text(encoding="utf-8")
        self.assertIn("head -c 16777216", src)
        self.assertIn("_scrub_pii", src)
        self.assertIn("_p1_reject_unreadable_file", src)

    def test_unknown_arg_and_missing_arg_exit_2_and_scrub_pii(self):
        r0 = subprocess.run(["sh", str(PENDING_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(r0.returncode, 2)

        fake = _fake_user_path()
        r_bad = subprocess.run(["sh", str(PENDING_SH), fake], capture_output=True, text=True, check=False)
        self.assertEqual(r_bad.returncode, 2)
        self.assertNotIn("alice", r_bad.stderr)
        self.assertIn("/<user-dir>", r_bad.stderr)

    def test_nonroot_empty_dir_skips_with_77_and_valid_log_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            env = os.environ.copy()
            env["PHASE1_RESULTS_DIR"] = str(root)
            r_empty = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r_empty.returncode, 77, r_empty.stderr)

            run_dir = root / "20261225-150000-box"
            run_dir.mkdir(mode=0o700)
            log = run_dir / "boot.qemu.wine-7zip.log"
            log.write_text("WCOS-WINE: PHASE1-NONROOT: uid 1000 PASS\r\n", encoding="utf-8")
            r_ok = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("PHASE1-NONROOT: uid 1000 PASS", r_ok.stdout)

    def test_nonroot_refuses_symlink_fifo_unreadable_log_and_unsafe_results_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Symlink results dir
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_results"
            sym_dir.symlink_to(real_dir)
            env_sym = os.environ.copy()
            env_sym["PHASE1_RESULTS_DIR"] = str(sym_dir)
            r_sym_dir = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env_sym, capture_output=True, text=True, check=False)
            self.assertEqual(r_sym_dir.returncode, 2)

            # Symlink log inside run dir
            res1 = root / "res1"
            d1 = res1 / "20261225-150001-box"
            d1.mkdir(parents=True)
            real_log = root / "outside.log"
            real_log.write_text("PHASE1-NONROOT: uid 1000 PASS\n", encoding="utf-8")
            (d1 / "boot.qemu.wine-7zip.log").symlink_to(real_log)
            env1 = os.environ.copy()
            env1["PHASE1_RESULTS_DIR"] = str(res1)
            r1 = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env1, capture_output=True, text=True, check=False)
            self.assertEqual(r1.returncode, 2)

            # FIFO log inside run dir
            res2 = root / "res2"
            d2 = res2 / "20261225-150002-box"
            d2.mkdir(parents=True)
            os.mkfifo(d2 / "boot.qemu.wine-7zip.log", 0o600)
            env2 = os.environ.copy()
            env2["PHASE1_RESULTS_DIR"] = str(res2)
            r2 = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env2, capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 2)

            # 0o000 unreadable log inside run dir
            res3 = root / "res3"
            d3 = res3 / "20261225-150003-box"
            d3.mkdir(parents=True)
            locked = d3 / "boot.qemu.wine-7zip.log"
            locked.write_text("PHASE1-NONROOT: uid 1000 PASS\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                env3 = os.environ.copy()
                env3["PHASE1_RESULTS_DIR"] = str(res3)
                r3 = subprocess.run(["sh", str(PENDING_SH), "nonroot"], env=env3, capture_output=True, text=True, check=False)
                self.assertEqual(r3.returncode, 2)
            finally:
                os.chmod(locked, 0o600)


class TestingRecursiveGlobHygieneContractTest(unittest.TestCase):
    def test_no_recursive_glob_or_followlinks_os_walk_under_testing(self):
        py_files = _tracked_testing_py_files()
        self.assertGreater(len(py_files), 20, "expected tracked Python files under testing/")
        violations = []
        for path in py_files:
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
        self.assertEqual(violations, [], f"Symlink-loop traversal traps found: {violations}")


if __name__ == "__main__":
    unittest.main()
