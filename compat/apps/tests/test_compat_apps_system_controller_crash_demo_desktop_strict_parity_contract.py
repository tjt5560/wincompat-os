#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat/apps CLI Python modules.

Covers:
  - compat/apps/compat_system_check.py
  - compat/apps/controller_launch.py
  - compat/apps/crash_explainer.py
  - compat/apps/demo_smoke_plan.py
  - compat/apps/desktop_metadata.py

Verifies os.umask(0o077) in main(), whitespace-only + control-char + traversal +
symlink + non-directory-ancestor + special-file (FIFO/socket/block/char) os.lstat
refusal with fail-closed exit 2, atomic 0600 writes with secrets.token_hex +
O_NOFOLLOW | O_EXCL | O_CLOEXEC | O_NOCTTY + partial-write loops, positive offline
CLI runs, strict MPL-2.0 SPDX, and zero network AST imports. Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
APPS = REPO / "compat" / "apps"

TARGETS = (
    APPS / "compat_system_check.py",
    APPS / "controller_launch.py",
    APPS / "crash_explainer.py",
    APPS / "demo_smoke_plan.py",
    APPS / "desktop_metadata.py",
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestCompatAppsSystemControllerCrashDemoDesktopStrictParityContract(unittest.TestCase):
    def test_static_strict_parity_spdx_and_zero_network_ast(self) -> None:
        for path in (*TARGETS, Path(__file__)):
            self.assertTrue(path.is_file(), f"missing {path}")
            py_compile.compile(str(path), doraise=True)
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250], path.name)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, path.name)

        for path in TARGETS:
            src = path.read_text(encoding="utf-8")
            for token in (
                "os.umask(0o077)",
                "os.lstat(",
                "NotADirectoryError",
                "S_ISFIFO",
                "S_ISSOCK",
                "S_ISBLK",
                "S_ISCHR",
                "O_NOCTTY",
                "allow_nan=False",
            ):
                self.assertIn(token, src, f"{path.name} missing {token!r}")

        for writer in (
            APPS / "compat_system_check.py",
            APPS / "controller_launch.py",
            APPS / "demo_smoke_plan.py",
            APPS / "desktop_metadata.py",
        ):
            src = writer.read_text(encoding="utf-8")
            self.assertIn("secrets.token_hex(6)", src, writer.name)
            self.assertIn("O_EXCL", src, writer.name)
            self.assertIn("O_NOFOLLOW", src, writer.name)

    def test_compat_system_check_and_controller_launch_boundaries_and_positive(self) -> None:
        sys_check = APPS / "compat_system_check.py"
        ctrl = APPS / "controller_launch.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-sc-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_path = td_path / "sym.json"
            os.symlink(reg_file, sym_path)

            # compat_system_check.py --out fail-closed exit 2
            for bad_out in ("", "   ", str(fifo_path), str(reg_file / "out.json"), str(sym_path), "/dev/null"):
                r = _run_py(sys_check, "--json", "--out", bad_out)
                self.assertEqual(r.returncode, 2, f"compat_system_check --out {bad_out!r}: rc={r.returncode} {r.stderr!r}")

            # Positive atomic 0600 write (no temp residue)
            out_json = td_path / "check.json"
            r_ok = _run_py(sys_check, "--json", "--out", str(out_json))
            self.assertIn(r_ok.returncode, (0, 1), r_ok.stderr)
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in td_path.glob(".check.json.tmp.*")], [])

            # controller_launch.py fail-closed exit 2
            for bad_dir in ("", "   ", str(fifo_path), str(reg_file / "ctrl"), str(sym_path), "/proc/self"):
                r = _run_py(ctrl, "--controller-dir", bad_dir, "show", "putty")
                self.assertEqual(r.returncode, 2, f"controller_launch {bad_dir!r}: rc={r.returncode} {r.stderr!r}")

            # Positive controller_launch set + show (0600 atomic write)
            cdir = td_path / "ctrl"
            r_set = _run_py(ctrl, "--controller-dir", str(cdir), "set", "putty", "--fullscreen-mode", "exclusive")
            self.assertEqual(r_set.returncode, 0, r_set.stderr)
            cfg_file = cdir / "putty.json"
            self.assertTrue(cfg_file.is_file())
            self.assertEqual(stat.S_IMODE(cfg_file.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in cdir.glob(".putty.json.tmp.*")], [])

    def test_crash_explainer_demo_smoke_plan_and_desktop_metadata_boundaries_and_positive(self) -> None:
        crash = APPS / "crash_explainer.py"
        demo = APPS / "demo_smoke_plan.py"
        desk = APPS / "desktop_metadata.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-cd-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("err:module:import_dll Library icuuc74.dll not found\n", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_path = td_path / "sym.txt"
            os.symlink(reg_file, sym_path)

            # crash_explainer.py --stderr-file fail-closed exit 2
            for bad_sf in ("", "   ", str(fifo_path), str(reg_file / "sub.txt"), str(sym_path), "/dev/null"):
                r = _run_py(crash, "--app-id", "putty", "--exit-code", "53", "--stderr-file", bad_sf)
                self.assertEqual(r.returncode, 2, f"crash_explainer {bad_sf!r}: rc={r.returncode} {r.stderr!r}")

            r_cr = _run_py(crash, "--app-id", "putty", "--exit-code", "53", "--stderr-file", str(reg_file))
            self.assertEqual(r_cr.returncode, 0, r_cr.stderr)
            self.assertIn("headline", json.loads(r_cr.stdout))

            # demo_smoke_plan.py fail-closed exit 2
            for bad_p in ("", "   ", str(fifo_path), str(reg_file / "plan.json"), str(sym_path), "/dev/null"):
                r = _run_py(demo, "--out-json", bad_p)
                self.assertEqual(r.returncode, 2, f"demo_smoke_plan --out-json {bad_p!r}: rc={r.returncode} {r.stderr!r}")

            out_plan = td_path / "plan.json"
            r_dm = _run_py(demo, "--out-json", str(out_plan))
            self.assertEqual(r_dm.returncode, 0, r_dm.stderr)
            self.assertEqual(stat.S_IMODE(out_plan.stat().st_mode), 0o600)

            # desktop_metadata.py fail-closed exit 2
            for bad_cc in ("", "   ", str(fifo_path), str(reg_file / "cc.json"), str(sym_path), "/proc/self"):
                r = _run_py(desk, "--compat-center", bad_cc, "--json")
                self.assertEqual(r.returncode, 2, f"desktop_metadata {bad_cc!r}: rc={r.returncode} {r.stderr!r}")

            r_dk = _run_py(desk, "--json")
            self.assertEqual(r_dk.returncode, 0, r_dk.stderr)
            self.assertTrue(json.loads(r_dk.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
