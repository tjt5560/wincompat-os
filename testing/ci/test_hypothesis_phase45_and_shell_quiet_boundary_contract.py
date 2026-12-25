# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Host-only boundary contract tests for hypothesis_check, check_phase5_exits, phase4_signoff_check, and shell_quiet."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HYPOTHESIS_CHECK = REPO_ROOT / "testing" / "ci" / "hypothesis_check.py"
PHASE5_EXITS = REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"
PHASE4_SIGNOFF = REPO_ROOT / "testing" / "smoke" / "phase4_signoff_check.py"
SHELL_QUIET = REPO_ROOT / "testing" / "smoke" / "shell_quiet.py"
SELF_TEST = Path(__file__).resolve()

FORBIDDEN_HTTP_MODULES = {
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _check_offline_and_no_shell_true(path: Path, *, allow_unix_socket: bool = False) -> None:
    forbidden = set(FORBIDDEN_HTTP_MODULES)
    if not allow_unix_socket:
        forbidden.add("socket")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in forbidden:
                    raise AssertionError(f"{path}: forbidden network import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in forbidden:
                raise AssertionError(f"{path}: forbidden network import {node.module}")
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise AssertionError(f"{path}: forbidden shell=True call")


class HypothesisPhase45AndShellQuietBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hc = _load_module("wcos_hypothesis_check_mod", HYPOTHESIS_CHECK)
        cls.p5 = _load_module("wcos_check_phase5_exits_mod", PHASE5_EXITS)
        cls.p4 = _load_module("wcos_phase4_signoff_check_mod", PHASE4_SIGNOFF)
        cls.sq = _load_module("wcos_shell_quiet_mod", SHELL_QUIET)

    def test_spdx_offline_and_no_shell_true(self) -> None:
        for path, allow_sock in (
            (HYPOTHESIS_CHECK, False),
            (PHASE5_EXITS, False),
            (PHASE4_SIGNOFF, False),
            (SHELL_QUIET, True),
            (SELF_TEST, False),
        ):
            head = path.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(
                any("SPDX-License-Identifier:" in line for line in head),
                f"missing SPDX header in {path}",
            )
            _check_offline_and_no_shell_true(path, allow_unix_socket=allow_sock)
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(SELF_TEST.read_text(encoding="utf-8").splitlines()[:3]),
        )

    def test_hypothesis_check_bounds_and_import_safety(self) -> None:
        for bad in (0, -5, 10_001, True, False):
            with self.assertRaises(ValueError):
                self.hc._validate_max_examples(bad)
        self.assertEqual(self.hc._validate_max_examples(10), 10)
        for bad_arg in ("0", "-1", "99999"):
            cp = subprocess.run(
                [sys.executable, str(HYPOTHESIS_CHECK), "--max-examples", bad_arg],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(cp.returncode, 2, cp.stderr)

    def test_phase5_exits_rejects_unsafe_paths_fifo_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "ev.json"
            real.write_text('{"ok": true}\n', encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(real)
            fifo = root / "ev.fifo"
            os.mkfifo(fifo)
            dup = root / "dup.json"
            dup.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            nan_f = root / "nan.json"
            nan_f.write_text('{"a": NaN}\n', encoding="utf-8")

            for bad in ("", "a\x00b", root / ".." / "x", Path("/dev/null"), Path("/proc/version"), Path("/sys/class"), link):
                with self.assertRaises(ValueError):
                    self.p5._assert_safe_path(bad)
            with self.assertRaises(ValueError):
                self.p5._read_regular_text(fifo)
            with self.assertRaises(ValueError):
                self.p5._load_json_file(dup)
            with self.assertRaises(ValueError):
                self.p5._load_json_file(nan_f)

            self.assertFalse(self.p5._is_real_number(float("nan")))
            self.assertFalse(self.p5._is_real_number(float("inf")))

            ok_iso, _, _ = self.p5.verify_live_iso_artifact(link)
            self.assertFalse(ok_iso)
            ok_fifo, _, _ = self.p5.verify_live_iso_artifact(fifo)
            self.assertFalse(ok_fifo)

            for cli_args in (
                ["--evidence-dir", str(root / "..")],
                ["--live-evidence", str(link)],
                ["--dry-run", "--iso", "/dev/zero"],
            ):
                cp = subprocess.run(
                    [sys.executable, str(PHASE5_EXITS), *cli_args],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for {cli_args}, got {cp.returncode}")

    def test_phase4_signoff_rejects_unsafe_paths_fifo_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rdir = root / "run"
            rdir.mkdir()
            fifo = rdir / "exits124.log"
            os.mkfifo(fifo)
            real = root / "real.json"
            real.write_text('{"counts": {"pass": 1, "fail": 0, "skip": 0, "timeout": 0}}\n', encoding="utf-8")
            (rdir / "smoke_summary.json").symlink_to(real)

            # Symlinked smoke_summary.json and FIFO exits124.log fail closed without hanging.
            res = self.p4.evaluate_run_dir(rdir)
            self.assertFalse(res["passed"])
            self.assertFalse(res["exits"]["exit1"]["passed"])
            self.assertFalse(res["exits"]["exit7"]["passed"])

            # Strict JSON rejects duplicate keys and NaN.
            self.assertFalse(self.p4.eval_exit7('{"counts": {"pass": 1, "pass": 2}}')["passed"])
            self.assertFalse(self.p4.eval_exit7('{"counts": {"pass": NaN}}')["passed"])
            self.assertFalse(
                self.p4.eval_exit6('UPDATE-PRIVACY: SUMMARY {"passed": 7, "passed": 8, "failed": 0, "phase4_exit6": true}')["passed"]
            )

            link_dir = root / "link_run"
            link_dir.symlink_to(rdir)
            for bad_dir in (str(root / ".."), str(link_dir), "/proc"):
                cp = subprocess.run(
                    [sys.executable, str(PHASE4_SIGNOFF), "--run-dir", bad_dir],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for --run-dir {bad_dir}, got {cp.returncode}")

    def test_shell_quiet_rejects_unsafe_paths_fifo_and_bad_idle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "a.rs"
            real.write_text('const X: &str = "Start";\n', encoding="utf-8")
            link = root / "link.rs"
            link.symlink_to(real)
            fifo = root / "pipe.rs"
            os.mkfifo(fifo)

            for bad in ("", "a\x00b", root / ".." / "x", Path("/dev/null"), Path("/proc/self"), Path("/sys/kernel"), link):
                with self.assertRaises(ValueError):
                    self.sq._assert_safe_path(bad)
            with self.assertRaises(ValueError):
                self.sq._read_regular_text(fifo)
            with self.assertRaises(ValueError):
                self.sq._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                self.sq._strict_json_loads('{"a": NaN}')

            for cli_args in (
                ["--scan-only", "--idle", "-1"],
                ["--scan-only", "--idle", "99999"],
                ["--scan-only", "--bin", "/dev/null"],
                ["--scan-only", "--out", str(root / ".." / "escape")],
            ):
                cp = subprocess.run(
                    [sys.executable, str(SHELL_QUIET), *cli_args],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for {cli_args}, got {cp.returncode}")


if __name__ == "__main__":
    unittest.main()
