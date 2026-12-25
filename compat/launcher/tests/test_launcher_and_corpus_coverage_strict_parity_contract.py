#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat launcher/peloader modules.

Covers:
  - compat/launcher/profile_bridge.py
  - compat/launcher/wcos_d3d.py
  - compat/launcher/wcos_firstboot.py
  - compat/launcher/wcos_scan.py
  - compat/peloader/tools/corpus_coverage.py
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGETS = (
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_scan.py",
    REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py",
)
CLI_TARGETS = (
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py",
    REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py",
)
ATOMIC_WRITE_TARGETS = (
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py",
    REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py",
)


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestLauncherAndCorpusCoverageStrictParityContract(unittest.TestCase):
    def test_static_strict_parity_guards(self) -> None:
        raw_path_re = re.compile(r"type\s*=\s*(?:pathlib\.)?Path\b")
        for path in TARGETS:
            with self.subTest(target=str(path.relative_to(REPO_ROOT))):
                self.assertTrue(path.is_file(), f"missing {path}")
                text = path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
                self.assertIsNone(
                    raw_path_re.search(text),
                    f"{path.name}: raw argparse type=Path coerces '' to '.'",
                )
                self.assertIn("raw.strip()", text)
                self.assertIn("S_ISDIR", text)
                self.assertIn("S_ISREG", text)
                self.assertIn("os.lstat", text)
                self.assertIn("O_NOCTTY", text)

        for path in CLI_TARGETS:
            with self.subTest(cli=str(path.relative_to(REPO_ROOT))):
                self.assertIn("os.umask(0o077)", path.read_text(encoding="utf-8"))

        for path in ATOMIC_WRITE_TARGETS:
            with self.subTest(atomic_writer=str(path.relative_to(REPO_ROOT))):
                text = path.read_text(encoding="utf-8")
                self.assertIn("secrets.token_hex", text)
                self.assertIn("O_EXCL", text)

    def test_profile_bridge_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "launcher" / "profile_bridge.py"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "p.fifo"
            os.mkfifo(fifo, 0o600)
            reg = base / "notadir"
            reg.write_text("x", encoding="utf-8")
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            os.symlink(real_dir, sym_dir)

            bad_cases = (
                ("--profiles-dir", "", "plan", "7zip"),
                ("--profiles-dir", "   ", "plan", "7zip"),
                ("--profiles-dir", str(fifo), "plan", "7zip"),
                ("--profiles-dir", str(reg / "profiles"), "plan", "7zip"),
                ("--profiles-dir", str(sym_dir / "profiles"), "plan", "7zip"),
                ("apply-dpi", "", "--dpi", "120"),
                ("apply-dpi", "   ", "--dpi", "120"),
                ("apply-dpi", str(fifo), "--dpi", "120"),
                ("apply-dpi", str(reg / "pfx"), "--dpi", "120"),
                ("apply-dpi", str(sym_dir), "--dpi", "120"),
            )
            for args in bad_cases:
                with self.subTest(args=args):
                    proc = _run_py(script, *args)
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            proc = _run_py(script, "apply-dpi", str(real_dir), "--dpi", "120")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_file = real_dir / ".wcos-dpi.reg"
            self.assertTrue(out_file.is_file())
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)

    def test_wcos_d3d_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "p.fifo"
            os.mkfifo(fifo, 0o600)
            reg = base / "notadir"
            reg.write_text("x", encoding="utf-8")
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            os.symlink(real_dir, sym_dir)

            bad_cases = (
                ("--hwcheck", ""),
                ("--hwcheck", "   "),
                ("--hwcheck", "a/../b"),
                ("--compat-center", ""),
                ("--compat-center", "   "),
                ("--compat-center", str(fifo)),
                ("--compat-center", str(reg / "cc.json")),
                ("--compat-center", str(sym_dir / "cc.json")),
                ("--exe", ""),
                ("--exe", "   "),
                ("--exe", str(fifo)),
            )
            for flag, val in bad_cases:
                with self.subTest(flag=flag, val=val):
                    proc = _run_py(script, flag, val, "--json")
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            # For --hwcheck, FIFO / non-dir ancestor / symlinked ancestor fail closed to software fallback.
            for hw_bad in (str(fifo), str(reg / "hw.json"), str(sym_dir / "hw.json")):
                with self.subTest(hwcheck_fallback=hw_bad):
                    proc = _run_py(script, "--hwcheck", hw_bad, "--json")
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    fb = json.loads(proc.stdout)
                    self.assertFalse(fb["hwcheck_valid"])
                    self.assertEqual(fb["effective_backend"], "software")

            proc = _run_py(script, "--hwcheck", str(real_dir / "missing.json"), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data.get("effective_backend"), "software")

    def test_wcos_firstboot_and_wcos_scan_strict_boundaries(self) -> None:
        firstboot = _load_mod(REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py", "_test_wcos_firstboot_sp")
        wcos_scan = _load_mod(REPO_ROOT / "compat" / "launcher" / "wcos_scan.py", "_test_wcos_scan_sp")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "p.fifo"
            os.mkfifo(fifo, 0o600)
            reg = base / "notadir"
            reg.write_text("x", encoding="utf-8")
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            os.symlink(real_dir, sym_dir)

            for bad in ("", "   ", "a\x00b", str(fifo), str(reg / "child"), str(sym_dir / "child")):
                with self.subTest(firstboot_bad=bad):
                    with self.assertRaises(firstboot.PrefixError):
                        firstboot._check_not_system_path(bad, "test")
                with self.subTest(scan_bad=bad):
                    with self.assertRaises(wcos_scan.Blocked):
                        wcos_scan._check_safe_exe_path(bad)

            target = real_dir / "offline.txt"
            firstboot._atomic_write_text(target, "ok\n", mode=0o600)
            self.assertEqual(target.read_text(encoding="utf-8"), "ok\n")
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)

            exe = real_dir / "sample.exe"
            exe.write_bytes(b"MZtest")
            fd, ident = wcos_scan.open_exe(str(exe))
            try:
                self.assertGreaterEqual(fd, 0)
                self.assertEqual(ident[2], 6)
            finally:
                os.close(fd)

    def test_corpus_coverage_cli_fail_closed(self) -> None:
        script = REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "p.fifo"
            os.mkfifo(fifo, 0o600)
            reg = base / "notadir"
            reg.write_text("x", encoding="utf-8")
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            os.symlink(real_dir, sym_dir)

            bad_cases = (
                ("--peload", ""),
                ("--peload", "   "),
                ("--peload", str(fifo)),
                ("--peload", str(reg / "peload")),
                ("--peload", str(sym_dir / "peload")),
                ("--work", ""),
                ("--work", "   "),
                ("--work", str(fifo)),
                ("--corpus", ""),
                ("--corpus", "   "),
                ("--corpus", str(fifo)),
                ("--out", ""),
                ("--out", "   "),
                ("--out", str(fifo)),
                ("--out", str(reg / "out.md")),
            )
            for flag, val in bad_cases:
                with self.subTest(flag=flag, val=val):
                    proc = _run_py(script, flag, val)
                    self.assertEqual(proc.returncode, 2, proc.stderr)


if __name__ == "__main__":
    unittest.main()
