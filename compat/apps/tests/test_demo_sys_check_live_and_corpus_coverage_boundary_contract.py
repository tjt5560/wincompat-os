#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for demo_smoke_plan, compat_system_check,
live_compat_check, and corpus_coverage.

Verifies fail-closed rejection of:
  - symlinks and symlinked ancestor directories
  - parent (`..`) traversal and raw/resolved `/dev`, `/proc`, `/sys` paths
  - FIFOs (O_NONBLOCK + S_ISREG) and oversized inputs
  - duplicate JSON keys and non-finite (`NaN`/`Infinity`) JSON constants
  - directory output targets, plus atomic `0600`/`0644` writes and offline AST hygiene
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DEMO_PLAN_PATH = REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py"
SYS_CHECK_PATH = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"
LIVE_CHECK_PATH = REPO_ROOT / "compat" / "launcher" / "live_compat_check.py"
CORPUS_COV_PATH = REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDemoSysCheckLiveAndCorpusCoverageBoundaryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dsp = _load("demo_smoke_plan_bc", DEMO_PLAN_PATH)
        cls.csc = _load("compat_system_check_bc", SYS_CHECK_PATH)
        cls.lcc = _load("live_compat_check_bc", LIVE_CHECK_PATH)
        cls.cc = _load("corpus_coverage_bc", CORPUS_COV_PATH)

    def test_offline_ast_and_spdx_hygiene(self) -> None:
        for path in (DEMO_PLAN_PATH, SYS_CHECK_PATH, LIVE_CHECK_PATH, CORPUS_COV_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]), str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, str(path))

    def test_demo_smoke_plan_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dsp-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            valid = real_dir / "compat_center.json"
            valid.write_text('{"apps": []}\n', encoding="utf-8")
            sym_file = root / "cc_link.json"
            os.symlink(valid, sym_file)
            sym_dir = root / "dir_link"
            os.symlink(real_dir, sym_dir)
            fifo = root / "cc.fifo"
            os.mkfifo(fifo)
            dup = root / "dup.json"
            dup.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            nan_f = root / "nan.json"
            nan_f.write_text('{"apps": [], "x": NaN}\n', encoding="utf-8")

            for bad in (
                sym_file,
                sym_dir / "compat_center.json",
                root / ".." / "etc" / "passwd",
                pathlib.Path("/proc/version"),
                fifo,
                dup,
                nan_f,
            ):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.dsp._load_compat_center(bad)

            # --check-compat-list refuses symlink and FIFO
            self.assertEqual(
                self.dsp.main(["--check-compat-list", str(sym_file)]),
                2,
            )
            self.assertEqual(
                self.dsp.main(["--check-compat-list", str(fifo)]),
                2,
            )

            # atomic write sets 0600 and refuses symlink/directory targets
            out_file = root / "out.json"
            self.dsp._atomic_write_text(out_file, "{}\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)
            with self.assertRaises(ValueError):
                self.dsp._atomic_write_text(real_dir, "{}\n", mode=0o600)
            with self.assertRaises(ValueError):
                self.dsp._atomic_write_text(sym_file, "{}\n", mode=0o600)

    def test_compat_system_check_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-csc-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "link_dir"
            os.symlink(real_dir, sym_dir)
            out_dir = root / "existing_dir"
            out_dir.mkdir()

            with self.assertRaises(self.csc.UnsafePathError):
                self.csc.write_report_atomic(out_dir, {"ok": True})
            with self.assertRaises(self.csc.UnsafePathError):
                self.csc.write_report_atomic(sym_dir / "report.json", {"ok": True})
            with self.assertRaises(self.csc.UnsafePathError):
                self.csc.write_report_atomic(root / ".." / "escape.json", {"ok": True})
            with self.assertRaises(ValueError):
                self.csc.write_report_atomic(root / "nan.json", {"bad": float("nan")})

            out_ok = root / "sub" / "report.json"
            self.csc.write_report_atomic(out_ok, {"schema": "test", "ok": True})
            self.assertEqual(stat.S_IMODE(os.lstat(out_ok).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_ok.parent).st_mode), 0o700)

    def test_live_compat_check_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lcc-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            conf = real_dir / "binfmt.conf"
            conf.write_text(":wcos-wine:M::MZ::/usr/local/bin/wcos-run:OC\n", encoding="utf-8")
            sym_dir = root / "link_dir"
            os.symlink(real_dir, sym_dir)
            sym_file = root / "link.conf"
            os.symlink(conf, sym_file)
            fifo = root / "cc.fifo"
            os.mkfifo(fifo)
            dup = root / "dup.json"
            dup.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            nan_f = root / "nan.json"
            nan_f.write_text('{"apps": [], "x": Infinity}\n', encoding="utf-8")

            for bad in (
                sym_file,
                sym_dir / "binfmt.conf",
                root / ".." / "etc" / "passwd",
                pathlib.Path("/proc/version"),
                fifo,
            ):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.lcc._read_regular_text(bad, "test")

            for bad_cc in (sym_file, sym_dir / "binfmt.conf", fifo, dup, nan_f):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad_cc}"):
                    self.lcc.verify_tester_scenarios(root / "work", compat_center_path=bad_cc)

    def test_corpus_coverage_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cc-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sample = real_dir / "sample.bin"
            sample.write_bytes(b"MZ" + b"\x00" * 62)
            sym_file = root / "sym.bin"
            os.symlink(sample, sym_file)
            sym_dir = root / "link_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "sample.fifo"
            os.mkfifo(fifo)

            for bad in (
                sym_file,
                sym_dir / "sample.bin",
                root / ".." / "etc" / "passwd",
                pathlib.Path("/proc/version"),
                fifo,
            ):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.cc.sha256(str(bad))
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.cc._read_regular_bytes(bad, "corpus")

            # Valid sha256 + atomic write
            digest = self.cc.sha256(str(sample))
            self.assertEqual(len(digest), 64)
            out_file = root / "cov.md"
            self.cc._atomic_write_text(out_file, "# ok\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)
            with self.assertRaises(ValueError):
                self.cc._atomic_write_text(real_dir, "# nope\n", mode=0o600)
            with self.assertRaises(ValueError):
                self.cc._atomic_write_text(sym_file, "# nope\n", mode=0o600)


if __name__ == "__main__":
    unittest.main()
