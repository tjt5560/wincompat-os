# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Host-only boundary contract tests for commit_guard, rust_check, and trend_report."""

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
COMMIT_GUARD = REPO_ROOT / "testing" / "hooks" / "commit_guard.py"
RUST_CHECK = REPO_ROOT / "testing" / "ci" / "rust_check.py"
TREND_REPORT = REPO_ROOT / "testing" / "smoke" / "trend_report.py"
SELF_TEST = Path(__file__).resolve()

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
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


def _check_offline_and_no_shell_true(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_NET_MODULES:
                    raise AssertionError(f"{path}: forbidden network import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in FORBIDDEN_NET_MODULES:
                raise AssertionError(f"{path}: forbidden network import {node.module}")
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise AssertionError(f"{path}: forbidden shell=True call")


class CommitGuardRustCheckTrendReportBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cg = _load_module("wcos_commit_guard_mod", COMMIT_GUARD)
        cls.rc = _load_module("wcos_rust_check_mod", RUST_CHECK)
        cls.tr = _load_module("wcos_trend_report_mod", TREND_REPORT)

    def test_spdx_offline_and_no_shell_true(self) -> None:
        for path in (COMMIT_GUARD, RUST_CHECK, TREND_REPORT, SELF_TEST):
            head = path.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(
                any("SPDX-License-Identifier:" in line for line in head),
                f"missing SPDX header in {path}",
            )
            _check_offline_and_no_shell_true(path)
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(SELF_TEST.read_text(encoding="utf-8").splitlines()[:3]),
        )

    def test_commit_guard_rejects_unsafe_paths_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "COMMIT_EDITMSG"
            real.write_text("feat: test\n", encoding="utf-8")
            link = root / "link_msg"
            link.symlink_to(real)
            anc_dir = root / "real_dir"
            anc_dir.mkdir()
            (anc_dir / "msg").write_text("ok\n", encoding="utf-8")
            anc_link = root / "link_dir"
            anc_link.symlink_to(anc_dir)
            fifo = root / "msg.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                Path("a\x00b"),
                root / ".." / "etc" / "passwd",
                Path("/dev/null"),
                Path("/proc/self/cmdline"),
                Path("/sys/kernel"),
                link,
                anc_link / "msg",
            ):
                with self.assertRaises(ValueError):
                    self.cg._assert_safe_path(bad)

            with self.assertRaises(ValueError):
                self.cg._read_regular_text(fifo)

            # Advisory hook must skip cleanly without hanging on FIFO or following symlink.
            for target in (fifo, link):
                cp = subprocess.run(
                    [sys.executable, str(COMMIT_GUARD), str(target)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_rust_check_rejects_unsafe_paths_fifo_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "Cargo.toml"
            real.write_text("[package]\nname='x'\nversion='0.1.0'\n", encoding="utf-8")
            link = root / "link.toml"
            link.symlink_to(real)
            fifo = root / "data.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                Path("x\x00y"),
                root / ".." / "x",
                Path("/dev/zero"),
                Path("/proc/version"),
                Path("/sys/class"),
                link,
            ):
                with self.assertRaises(ValueError):
                    self.rc._assert_safe_path(bad)

            with self.assertRaises(ValueError):
                self.rc._read_regular_text(fifo, 1024)
            with self.assertRaises(ValueError):
                self.rc.sha256_file(fifo)
            with self.assertRaises(ValueError):
                self.rc.sha256_file(link)

            with self.assertRaises(ValueError):
                self.rc._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                self.rc._strict_json_loads('{"a": NaN}')
            with self.assertRaises(ValueError):
                self.rc._strict_json_loads('{"a": Infinity}')

            link_dir = root / "root_link"
            sub = root / "real_root"
            sub.mkdir()
            link_dir.symlink_to(sub)
            for bad_root in (str(root / ".."), str(link_dir), "/proc"):
                cp = subprocess.run(
                    [sys.executable, str(RUST_CHECK), "--root", bad_root, "--list"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for --root {bad_root}, got {cp.returncode}")

    def test_trend_report_rejects_unsafe_paths_fifo_bad_json_and_writes_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rdir = root / "results"
            rdir.mkdir()
            good = rdir / "run1.json"
            good.write_text(json.dumps({"tests": []}), encoding="utf-8")
            dup = rdir / "dup.json"
            dup.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            nan_f = rdir / "nan.json"
            nan_f.write_text('{"a": NaN}', encoding="utf-8")
            link = rdir / "link.json"
            link.symlink_to(good)
            fifo = rdir / "pipe.json"
            os.mkfifo(fifo)

            for bad in (dup, nan_f, link, fifo):
                warnings: list[str] = []
                res = self.tr.load_json(bad, warnings)
                self.assertIsNone(res, f"expected None for {bad}")
                self.assertTrue(warnings, f"expected warning for {bad}")

            # Atomic output refuses symlink, directory target, and /dev/null.
            out_dir = root / "out_dir"
            out_dir.mkdir()
            out_link = root / "out_link.json"
            out_link.symlink_to(good)
            for bad_out in (out_dir, out_link, Path("/dev/null"), root / ".." / "escape.json"):
                with self.assertRaises(ValueError):
                    self.tr._write_text_atomic(bad_out, "{}\n")

            # CLI refuses unsafe flags with exit 2.
            for cli_args in (
                ["--results-dir", str(root / "..")],
                ["--results-dir", str(rdir), "--json-out", str(out_link)],
                ["--results-dir", str(rdir), "--md-out", str(out_dir)],
                ["--results-dir", str(rdir), "--phase2-check", "--corpus", "/dev/null"],
            ):
                cp = subprocess.run(
                    [sys.executable, str(TREND_REPORT), *cli_args],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for {cli_args}, got {cp.returncode}: {cp.stderr}")

            # Happy-path atomic write leaves no temp files behind.
            clean_rdir = root / "clean_results"
            clean_rdir.mkdir()
            json_out = root / "trend.json"
            md_out = root / "trend.md"
            cp = subprocess.run(
                [
                    sys.executable,
                    str(TREND_REPORT),
                    "--results-dir",
                    str(clean_rdir),
                    "--json-out",
                    str(json_out),
                    "--md-out",
                    str(md_out),
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())
            self.assertFalse(list(root.glob(".trend-*")))


if __name__ == "__main__":
    unittest.main()
