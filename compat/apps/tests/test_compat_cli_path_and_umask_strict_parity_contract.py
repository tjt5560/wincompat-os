#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat CLI Python modules.

Covers:
  - compat/apps/demo_smoke_plan.py
  - compat/apps/shader_cache.py
  - compat/apps/wayland_readiness.py
  - compat/launcher/firstboot_migrate.py
  - compat/launcher/live_compat_check.py
"""
from __future__ import annotations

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
    REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py",
    REPO_ROOT / "compat" / "apps" / "shader_cache.py",
    REPO_ROOT / "compat" / "apps" / "wayland_readiness.py",
    REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py",
    REPO_ROOT / "compat" / "launcher" / "live_compat_check.py",
)
ATOMIC_WRITE_TARGETS = (
    REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py",
    REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py",
)


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestCompatCliPathAndUmaskStrictParityContract(unittest.TestCase):
    def test_static_strict_parity_guards(self) -> None:
        raw_path_re = re.compile(r"type\s*=\s*(?:pathlib\.)?Path\b")
        for path in TARGETS:
            with self.subTest(target=str(path.relative_to(REPO_ROOT))):
                self.assertTrue(path.is_file(), f"missing {path}")
                text = path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
                self.assertIn("os.umask(0o077)", text)
                self.assertIsNone(
                    raw_path_re.search(text),
                    f"{path.name}: raw argparse type=Path coerces '' to '.'",
                )
                self.assertIn("raw.strip()", text)
                self.assertIn("S_ISDIR", text)
                self.assertIn("S_ISREG", text)
                self.assertIn("os.lstat", text)

        for path in ATOMIC_WRITE_TARGETS:
            with self.subTest(atomic_writer=str(path.relative_to(REPO_ROOT))):
                text = path.read_text(encoding="utf-8")
                self.assertIn("O_NOCTTY", text)
                self.assertIn("secrets.token_hex", text)

    def test_demo_smoke_plan_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py"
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
                ("--compat-center", ""),
                ("--compat-center", "   "),
                ("--out-json", ""),
                ("--out-json", "   "),
                ("--out-json", str(fifo)),
                ("--out-json", str(reg / "child.json")),
                ("--out-json", str(sym_dir / "child.json")),
                ("--out-md", str(fifo)),
            )
            for flag, val in bad_cases:
                with self.subTest(flag=flag, val=val):
                    proc = _run_py(script, flag, val)
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            out_json = base / "plan.json"
            proc = _run_py(script, "--out-json", str(out_json))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(os.stat(out_json).st_mode & 0o777, 0o600)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertIn("steps", data)

    def test_shader_cache_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "apps" / "shader_cache.py"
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

            for bad in ("", "   ", str(fifo), str(reg / "cache"), str(sym_dir / "cache")):
                with self.subTest(cache_root=bad):
                    proc = _run_py(script, "--cache-root", bad, "list")
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            proc = _run_py(script, "--cache-root", str(base / "ok-cache"), "list")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertIsInstance(data, (dict, list))

    def test_wayland_readiness_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "apps" / "wayland_readiness.py"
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

            for bad in ("", "   ", str(fifo), str(reg / "rootfs"), str(sym_dir / "rootfs")):
                with self.subTest(rootfs=bad):
                    proc = _run_py(script, "--rootfs", bad, "--json")
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            proc = _run_py(script, "--rootfs", str(real_dir), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertIn("gaps", data)

    def test_firstboot_migrate_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py"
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
                ("--windows-profile", ""),
                ("--windows-profile", "   "),
                ("--windows-profile", str(fifo)),
                ("--windows-profile", str(reg / "prof")),
                ("--compat-center", ""),
                ("--compat-center", "   "),
                ("--out", ""),
                ("--out", "   "),
                ("--out", str(fifo)),
                ("--out", str(sym_dir / "handoff.json")),
            )
            for flag, val in bad_cases:
                with self.subTest(flag=flag, val=val):
                    proc = _run_py(script, flag, val)
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            out_json = base / "handoff.json"
            proc = _run_py(script, "--out", str(out_json), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(os.stat(out_json).st_mode & 0o777, 0o600)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])

    def test_live_compat_check_cli_fail_closed_and_positive(self) -> None:
        script = REPO_ROOT / "compat" / "launcher" / "live_compat_check.py"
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
                ("--binfmt", ""),
                ("--binfmt", "   "),
                ("--binfmt", str(fifo)),
                ("--binfmt", str(reg / "binfmt.conf")),
                ("--binfmt", str(sym_dir / "binfmt.conf")),
                ("--compat-center", ""),
                ("--compat-center", "   "),
                ("--compat-center", str(fifo)),
            )
            for flag, val in bad_cases:
                with self.subTest(flag=flag, val=val):
                    proc = _run_py(script, flag, val, "--json")
                    self.assertEqual(proc.returncode, 2, proc.stderr)

            proc = _run_py(script, "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])


if __name__ == "__main__":
    unittest.main()
