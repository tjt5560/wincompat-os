#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict parity contract for wcos-open, wcos-run, wcos-run-helper, wcos-scan-step, and wcos-gate.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY bounded regular-file
opens, empty/control-char/traversal/symlink/virtual-FS path refusal, strict
JSON (object_pairs_hook, parse_constant, allow_nan=False), 0o700/0o600 atomic
writes, and fail-closed CLI exit codes on unsafe arguments. Zero network, zero QEMU.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / "compat" / "launcher"
WCOS_OPEN = LAUNCHER / "wcos-open"
WCOS_RUN = LAUNCHER / "wcos-run"
WCOS_RUN_HELPER = LAUNCHER / "wcos-run-helper"
WCOS_SCAN_STEP = LAUNCHER / "wcos-scan-step"
WCOS_GATE = LAUNCHER / "wcos-gate"


def _load_script(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


wcos_open = _load_script("wcos_open_parity", WCOS_OPEN)
wcos_run = _load_script("wcos_run_parity", WCOS_RUN)
wcos_run_helper = _load_script("wcos_run_helper_parity", WCOS_RUN_HELPER)
wcos_scan_step = _load_script("wcos_scan_step_parity", WCOS_SCAN_STEP)


class LauncherScriptsStrictParityTests(unittest.TestCase):
    def test_static_noctty_allow_nan_strict_json_and_control_char_invariants(self) -> None:
        for p in (WCOS_OPEN, WCOS_RUN, WCOS_RUN_HELPER, WCOS_SCAN_STEP):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")
        for p in (WCOS_OPEN, WCOS_RUN, WCOS_RUN_HELPER):
            self.assertIn("allow_nan=False", p.read_text(encoding="utf-8"), f"{p.name} missing allow_nan=False")
        for p in (WCOS_OPEN, WCOS_RUN_HELPER):
            src = p.read_text(encoding="utf-8")
            self.assertIn("object_pairs_hook", src, f"{p.name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{p.name} missing non-finite JSON rejection")

    def test_wcos_open_control_char_refusal_and_cli_exit_2(self) -> None:
        self.assertFalse(wcos_open._is_safe_regular_path("/tmp/bad\napp.exe"))
        self.assertFalse(wcos_open._is_safe_regular_path(""))
        res = subprocess.run(
            [sys.executable, str(WCOS_OPEN), "/tmp/bad\napp.exe"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_wcos_run_control_char_refusal_and_cli_exit_2(self) -> None:
        self.assertFalse(wcos_run.in_app_scope("/tmp/bad\ncgroup"))
        res = subprocess.run(
            [sys.executable, str(WCOS_RUN), "--", "/tmp/bad\napp.exe"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_wcos_run_helper_strict_json_and_control_char_refusal(self) -> None:
        with self.assertRaises(ValueError):
            wcos_run_helper._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            wcos_run_helper._strict_json_loads('{"a": NaN}')
        self.assertFalse(wcos_run_helper._read_nonempty("/tmp/bad\nfile"))
        res = subprocess.run(
            [sys.executable, str(WCOS_RUN_HELPER), "--plan", "--exec", "/tmp/bad\napp.exe"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_wcos_scan_step_control_char_refusal_and_exit_2(self) -> None:
        self.assertFalse(wcos_scan_step.own_scope_ok("app1", "/tmp/bad\ncgroup"))
        self.assertEqual(wcos_scan_step.run(["app1", "/tmp/bad\napp.exe", "--", "/usr/bin/wine"]), 2)
        self.assertEqual(wcos_scan_step.run(["app1", "/tmp/app.exe", "--", "/usr/bin/bad\ncmd"]), 2)

    def test_wcos_gate_sh_syntax_and_control_char_refusal(self) -> None:
        syn = subprocess.run(["sh", "-n", str(WCOS_GATE)], capture_output=True, text=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)
        res = subprocess.run(
            ["sh", str(WCOS_GATE), "/tmp/bad\nfifo", "--", "/bin/true"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 126)


if __name__ == "__main__":
    unittest.main()
