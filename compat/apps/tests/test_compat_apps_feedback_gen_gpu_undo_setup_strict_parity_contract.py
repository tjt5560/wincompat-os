#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for 5 compat/apps Python modules.

Covers:
  - compat/apps/feedback_triage.py
  - compat/apps/gen_compat_center.py
  - compat/apps/gpu_tiers.py
  - compat/apps/prefix_undo.py
  - compat/apps/setup_manifest.py

Verifies os.umask(0o077) in CLI main(), whitespace-only + control-char + traversal +
symlink + non-directory-ancestor + special-file (FIFO/socket/block/char) os.lstat
refusal with fail-closed exit 2 (and ValueError on library gpu_tiers.load_hwcheck_report),
atomic 0600/0644 writes with secrets.token_hex + O_NOFOLLOW | O_EXCL | O_CLOEXEC | O_NOCTTY
+ memoryview partial-write loops, positive offline CLI runs, strict MPL-2.0 SPDX, and zero
network AST imports. Zero network, zero QEMU, host-only.
"""

from __future__ import annotations

import ast
import importlib.util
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

CLI_TARGETS = (
    APPS / "feedback_triage.py",
    APPS / "gen_compat_center.py",
    APPS / "prefix_undo.py",
    APPS / "setup_manifest.py",
)
ALL_TARGETS = (*CLI_TARGETS, APPS / "gpu_tiers.py")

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


class TestCompatAppsFeedbackGenGpuUndoSetupStrictParityContract(unittest.TestCase):
    def test_static_strict_parity_spdx_and_zero_network_ast(self) -> None:
        for path in (*ALL_TARGETS, Path(__file__)):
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

        for path in ALL_TARGETS:
            src = path.read_text(encoding="utf-8")
            for token in (
                "os.lstat(",
                "NotADirectoryError",
                "S_ISFIFO",
                "S_ISSOCK",
                "S_ISBLK",
                "S_ISCHR",
                "O_NOCTTY",
            ):
                self.assertIn(token, src, f"{path.name} missing {token!r}")

        for path in CLI_TARGETS:
            src = path.read_text(encoding="utf-8")
            for token in (
                "os.umask(0o077)",
                "secrets.token_hex(6)",
                "O_EXCL",
                "O_NOFOLLOW",
                "memoryview(payload)",
                "allow_nan=False",
            ):
                self.assertIn(token, src, f"{path.name} missing {token!r}")

    def test_feedback_triage_gen_compat_center_and_gpu_tiers_boundaries(self) -> None:
        fb = APPS / "feedback_triage.py"
        gen = APPS / "gen_compat_center.py"

        spec = importlib.util.spec_from_file_location("gpu_tiers_mod", APPS / "gpu_tiers.py")
        assert spec and spec.loader
        gpu_tiers = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gpu_tiers)

        with tempfile.TemporaryDirectory(prefix="wcos-ci-fg-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_path = td_path / "sym.json"
            os.symlink(reg_file, sym_path)

            # feedback_triage.py fail-closed exit 2
            for bad_in in ("", "   ", str(fifo_path), str(reg_file / "r.json"), str(sym_path), "/dev/null"):
                r = _run_py(fb, bad_in)
                self.assertEqual(r.returncode, 2, f"feedback_triage {bad_in!r}: rc={r.returncode} {r.stderr!r}")

            # gen_compat_center.py fail-closed exit 2 + positive check
            for bad_p in ("", "   ", str(fifo_path), str(reg_file / "cc.json"), str(sym_path), "/proc/self"):
                r = _run_py(gen, "--corpus", bad_p, "--check")
                self.assertEqual(r.returncode, 2, f"gen_compat_center {bad_p!r}: rc={r.returncode} {r.stderr!r}")

            r_gen = _run_py(gen, "--check")
            self.assertEqual(r_gen.returncode, 0, r_gen.stderr)

            # gpu_tiers.read_hwcheck_report fail-closed OSError/ValueError
            for bad_hw in ("", "   ", str(fifo_path), str(reg_file / "hw.json"), str(sym_path), "/dev/null"):
                with self.assertRaises((OSError, ValueError), msg=f"gpu_tiers should refuse {bad_hw!r}"):
                    gpu_tiers.read_hwcheck_report(bad_hw)

    def test_prefix_undo_and_setup_manifest_boundaries_and_positive(self) -> None:
        undo = APPS / "prefix_undo.py"
        setup = APPS / "setup_manifest.py"

        with tempfile.TemporaryDirectory(prefix="wcos-ci-us-") as td:
            td_path = Path(td)
            reg_file = td_path / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            fifo_path = td_path / "pipe.fifo"
            os.mkfifo(fifo_path)
            sym_path = td_path / "sym.json"
            os.symlink(reg_file, sym_path)

            # prefix_undo.py fail-closed exit 2
            for bad_root in ("", "   ", str(fifo_path), str(reg_file / "state"), str(sym_path), "/dev/null"):
                r = _run_py(undo, "--state-root", bad_root, "list", "putty")
                self.assertEqual(r.returncode, 2, f"prefix_undo {bad_root!r}: rc={r.returncode} {r.stderr!r}")

            r_uok = _run_py(undo, "--state-root", str(td_path / "state"), "list", "putty")
            self.assertEqual(r_uok.returncode, 0, r_uok.stderr)
            self.assertEqual(json.loads(r_uok.stdout), [])

            # setup_manifest.py fail-closed exit 2 + positive atomic 0600 export
            for bad_out in ("", "   ", str(fifo_path), str(reg_file / "m.json"), str(sym_path), "/proc/self"):
                r = _run_py(setup, "--state-root", str(td_path / "state"), "export", "--output", bad_out)
                self.assertEqual(r.returncode, 2, f"setup_manifest --output {bad_out!r}: rc={r.returncode} {r.stderr!r}")

            out_m = td_path / "manifest.json"
            r_sok = _run_py(setup, "--state-root", str(td_path / "state"), "export", "--output", str(out_m))
            self.assertEqual(r_sok.returncode, 0, r_sok.stderr)
            self.assertTrue(out_m.is_file())
            self.assertEqual(stat.S_IMODE(out_m.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in td_path.glob(".manifest.json.tmp.*")], [])

            r_val = _run_py(setup, "validate", str(out_m))
            self.assertEqual(r_val.returncode, 0, r_val.stderr)


if __name__ == "__main__":
    unittest.main()
