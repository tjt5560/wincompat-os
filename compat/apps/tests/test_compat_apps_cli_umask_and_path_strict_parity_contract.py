#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat/apps CLI Python modules.

Covers:
  - compat/apps/app_installer.py
  - compat/apps/compat_cli.py
  - compat/apps/compat_gate.py
  - compat/apps/compat_profile.py
  - compat/apps/compat_report.py

Verifies os.umask(0o077) in main(), whitespace-only + control-char + traversal +
symlink + non-directory-ancestor + special-file (FIFO/socket/block/char) os.lstat
refusal with fail-closed exit 2, atomic 0600 writes with secrets.token_hex + partial
write loop in compat_report.py, positive CLI runs, strict MPL-2.0 SPDX, and zero
network AST imports. Zero network, zero QEMU, host-only.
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
    APPS / "app_installer.py",
    APPS / "compat_cli.py",
    APPS / "compat_gate.py",
    APPS / "compat_profile.py",
    APPS / "compat_report.py",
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


class TestCompatAppsCliUmaskAndPathStrictParityContract(unittest.TestCase):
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
                "not raw.strip()",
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

        rep_src = (APPS / "compat_report.py").read_text(encoding="utf-8")
        self.assertIn("secrets.token_hex(6)", rep_src)
        self.assertIn("memoryview(rendered)", rep_src)

    def test_app_installer_and_compat_profile_cli_fail_closed_and_positive(self) -> None:
        installer = APPS / "app_installer.py"
        profile = APPS / "compat_profile.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-ap-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_dir = td_path / "symdir"
            os.symlink(td_path, sym_dir)

            # app_installer.py fail-closed exit 2
            for args in (
                ("--state-root", "", "list"),
                ("--state-root", "   ", "list"),
                ("--state-root", str(fifo_path), "list"),
                ("--state-root", str(reg_file / "child"), "list"),
                ("--state-root", str(sym_dir), "list"),
                ("--state-root", "/dev/null", "list"),
            ):
                r = _run_py(installer, *args)
                self.assertEqual(r.returncode, 2, f"app_installer {args!r}: rc={r.returncode} {r.stderr!r}")

            # Positive app_installer list
            r_ok = _run_py(installer, "--state-root", str(td_path / "state"), "list")
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(json.loads(r_ok.stdout), [])

            # compat_profile.py fail-closed exit 2
            for args in (
                ("--profiles-dir", "", "list"),
                ("--profiles-dir", "   ", "list"),
                ("--profiles-dir", str(fifo_path), "list"),
                ("--profiles-dir", str(reg_file / "child"), "list"),
                ("--profiles-dir", str(sym_dir), "list"),
                ("--profiles-dir", "/proc/self", "list"),
            ):
                r = _run_py(profile, *args)
                self.assertEqual(r.returncode, 2, f"compat_profile {args!r}: rc={r.returncode} {r.stderr!r}")

            # Positive compat_profile list
            r_pok = _run_py(profile, "--profiles-dir", str(td_path / "profiles"), "list")
            self.assertEqual(r_pok.returncode, 0, r_pok.stderr)
            self.assertEqual(json.loads(r_pok.stdout), [])

    def test_compat_cli_and_compat_gate_fail_closed_and_positive(self) -> None:
        cli = APPS / "compat_cli.py"
        gate = APPS / "compat_gate.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-cg-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_file = td_path / "sym.json"
            os.symlink(reg_file, sym_file)

            # compat_cli.py fail-closed exit 2
            for args in (
                ("--compat-center", "", "search", "7zip"),
                ("--compat-center", "   ", "search", "7zip"),
                ("--compat-center", str(fifo_path), "search", "7zip"),
                ("--compat-center", str(reg_file / "child.json"), "search", "7zip"),
                ("--compat-center", str(sym_file), "search", "7zip"),
            ):
                r = _run_py(cli, *args)
                self.assertNotEqual(r.returncode, 0, f"compat_cli should fail on {args!r}")
                self.assertEqual(r.returncode, 2, f"compat_cli {args!r}: rc={r.returncode} {r.stderr!r}")

            # Positive compat_cli search
            r_cli = _run_py(cli, "search", "7zip", "--json")
            self.assertEqual(r_cli.returncode, 0, r_cli.stderr)
            self.assertGreaterEqual(len(json.loads(r_cli.stdout)), 1)

            # compat_gate.py fail-closed exit 2
            for args in (
                ("--corpus", ""),
                ("--corpus", "   "),
                ("--corpus", str(fifo_path)),
                ("--corpus", str(reg_file / "child.toml")),
                ("--corpus", str(sym_file)),
                ("--compat-center", "/dev/null"),
                ("--status-doc", "../outside.md"),
            ):
                r = _run_py(gate, *args)
                self.assertEqual(r.returncode, 2, f"compat_gate {args!r}: rc={r.returncode} {r.stderr!r}")

            # Positive compat_gate run
            r_gate = _run_py(gate, "--json")
            self.assertEqual(r_gate.returncode, 0, r_gate.stderr)
            data = json.loads(r_gate.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["entry_count"], 24)

    def test_compat_report_cli_fail_closed_and_positive_atomic_export(self) -> None:
        report = APPS / "compat_report.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-cr-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.json"
            os.mkfifo(fifo_path)
            sym_file = td_path / "sym.json"
            os.symlink(reg_file, sym_file)

            for bad_out in ("", "   ", str(fifo_path), str(reg_file / "out.json"), str(sym_file), "/dev/null"):
                r = _run_py(
                    report,
                    "preview",
                    "--app-id",
                    "putty-0.85",
                    "--status",
                    "works",
                    "--write",
                    bad_out,
                    "--opt-in",
                )
                self.assertEqual(r.returncode, 2, f"compat_report --write {bad_out!r}: rc={r.returncode} {r.stderr!r}")

            # Positive opt-in atomic export (mode 0600, zero temp residue)
            out_json = td_path / "report.json"
            r_ok = _run_py(
                report,
                "preview",
                "--app-id",
                "putty-0.85",
                "--status",
                "works",
                "--comment",
                "Clean launch offline",
                "--write",
                str(out_json),
                "--opt-in",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in td_path.glob(".report.json.tmp.*")], [])

            r_ver = _run_py(report, "verify", str(out_json))
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr)


if __name__ == "__main__":
    unittest.main()
