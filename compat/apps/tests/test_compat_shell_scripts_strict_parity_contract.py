#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 Compat shell and guest scripts."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FETCH_APPS = REPO_ROOT / "compat" / "apps" / "fetch-apps.sh"
OVERLAY_BOOT = REPO_ROOT / "compat" / "apps" / "overlay-boot.sh"
CHILD_START = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "guest-root" / "usr" / "local" / "sbin" / "wcos-child-start"
LAUNCH_SCAN = REPO_ROOT / "compat" / "launcher" / "guest" / "launch-scan-units" / "usr" / "local" / "sbin" / "wcos-launch-scan"
PHASE1_SCOPES = REPO_ROOT / "compat" / "launcher" / "guest" / "phase1-scopes-units" / "usr" / "local" / "sbin" / "wcos-phase1-scopes"


def _load_py_script(path: Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class CompatShellScriptsStrictParityTests(unittest.TestCase):
    def test_syntax_spdx_and_static_parity_invariants(self) -> None:
        for sh_script in (FETCH_APPS, OVERLAY_BOOT):
            r = subprocess.run(["bash", "-n", str(sh_script)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"{sh_script.name}: {r.stderr}")
            src = sh_script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
            self.assertIn("IFS=$'\\n\\t'", src)
            self.assertIn("umask 077", src)
            self.assertIn("[[:cntrl:]]", src)

        for py_script in (CHILD_START, LAUNCH_SCAN, PHASE1_SCOPES):
            r = subprocess.run(
                [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(py_script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"{py_script.name}: {r.stderr}")
            src = py_script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src)
            self.assertIn("O_NOCTTY", src)

        self.assertIn("allow_nan=False", LAUNCH_SCAN.read_text(encoding="utf-8"))

    def test_fetch_apps_fail_closed_cli_and_env_boundaries(self) -> None:
        r = subprocess.run(["bash", str(FETCH_APPS), "--unexpected"], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-fetch-strict-") as tmp:
            t = Path(tmp)
            sym = t / "symdir"
            sym.symlink_to(t)
            reg = t / "regfile"
            reg.write_text("x", encoding="utf-8")
            for bad_dir in (
                str(t / "bad\ndir"),
                str(t / "bad\x7fdir"),
                str(t / ".." / "escape"),
                "/proc/self",
                str(sym),
                str(reg),
            ):
                env = dict(os.environ, WCOS_APPS_DIR=bad_dir, WCOS_APPS_CACHE=str(t / "cache"))
                r = subprocess.run(["bash", str(FETCH_APPS)], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_dir!r}, got {r.returncode}: {r.stderr}")

    def test_overlay_boot_fail_closed_cli_and_path_boundaries(self) -> None:
        for argv in (
            ["--unknown", "1"],
            ["--judge"],
            ["--judge", ""],
            ["--judge", "/tmp/bad\n.log"],
            ["--judge", "/tmp/../etc/passwd"],
            ["--judge", "/dev/null"],
        ):
            r = subprocess.run(["bash", str(OVERLAY_BOOT), *argv], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 2, f"expected exit 2 for {argv!r}, got {r.returncode}: {r.stdout}{r.stderr}")

        with tempfile.TemporaryDirectory(prefix="wcos-ovboot-strict-") as tmp:
            t = Path(tmp)
            real = t / "ok.log"
            real.write_text("x\n", encoding="utf-8")
            sym = t / "sym.log"
            sym.symlink_to(real)
            fifo = t / "pipe.log"
            os.mkfifo(fifo)
            for bad_log in (sym, fifo):
                r = subprocess.run(["bash", str(OVERLAY_BOOT), "--judge", str(bad_log)], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_log}: {r.stdout}{r.stderr}")

    def test_guest_python_scripts_fail_closed_cli_env_and_strict_json(self) -> None:
        for py_script in (CHILD_START, LAUNCH_SCAN, PHASE1_SCOPES):
            r = subprocess.run([sys.executable, str(py_script), "--unexpected"], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 2, f"{py_script.name}: got {r.returncode}: {r.stderr}")

        with tempfile.TemporaryDirectory(prefix="wcos-guest-strict-") as tmp:
            t = Path(tmp)
            sym = t / "symroot"
            sym.symlink_to(t)
            for bad_root in ("", str(t / "bad\nroot"), str(t / ".." / "x"), str(sym)):
                env = dict(os.environ, WCOS_SCOPES_PROC_ROOT=bad_root, WCOS_SCOPES_CGROUP_ROOT=str(t))
                r = subprocess.run([sys.executable, str(PHASE1_SCOPES)], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for PROC_ROOT={bad_root!r}")

            fifo = t / "pipe"
            os.mkfifo(fifo)

            ls_mod = _load_py_script(LAUNCH_SCAN, "wcos_launch_scan_strict_test")
            with self.assertRaises(ValueError):
                ls_mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                ls_mod._strict_json_loads('{"a": NaN}')
            with self.assertRaises(OSError):
                ls_mod._read_regular_bytes(str(fifo))
            with self.assertRaises(OSError):
                ls_mod._read_regular_bytes(str(sym))

            p1_mod = _load_py_script(PHASE1_SCOPES, "wcos_phase1_scopes_strict_test")
            with self.assertRaises(ValueError):
                p1_mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                p1_mod._strict_json_loads('{"a": Infinity}')
            self.assertIsNone(p1_mod.read_text(str(fifo)))
            self.assertIsNone(p1_mod.read_text(str(sym)))
            self.assertIsNone(p1_mod.read_text(str(t / "bad\npath")))


if __name__ == "__main__":
    unittest.main()
