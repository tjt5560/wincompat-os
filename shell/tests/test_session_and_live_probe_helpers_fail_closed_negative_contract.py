#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - shell/session/wcos-desktop-session
  - shell/native/tests/atspi_nodes.py
  - shell/native/tests/live_shell_test.py
  - shell/native/tests/probe_window.py

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, temp dirs
only, zero Wayland/display/QEMU/cargo/network calls, and verifies json.rs parity.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SESSION_SH = ROOT / "shell/session/wcos-desktop-session"
ATSPI_PY = ROOT / "shell/native/tests/atspi_nodes.py"
LIVE_PY = ROOT / "shell/native/tests/live_shell_test.py"
PROBE_PY = ROOT / "shell/native/tests/probe_window.py"

PY_SCRIPTS = (ATSPI_PY, LIVE_PY, PROBE_PY)
FORBIDDEN_NETWORK_IMPORTS = {
    "urllib", "urllib3", "requests", "httpx", "aiohttp", "http",
    "socket", "ssl", "ftplib", "smtplib", "xmlrpc", "paramiko",
}


def _clean_env(extra: dict[str, str] | None = None, unset: tuple[str, ...] = ()) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", *unset)
    }
    env["HOME"] = "/nonexistent"
    if extra:
        env.update(extra)
    return env


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SessionAndLiveProbeHelpersFailClosedTests(unittest.TestCase):
    def test_spdx_syntax_zero_network_imports_and_json_rs_parity(self) -> None:
        # wcos-desktop-session: POSIX sh -n + MPL-2.0 SPDX + strict shell safety
        sess_text = SESSION_SH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(sess_text.splitlines()[:3]))
        self.assertIn("set -eu", sess_text)
        self.assertIn("umask 077", sess_text)
        sh_check = subprocess.run(["sh", "-n", str(SESSION_SH)], capture_output=True, text=True, timeout=15)
        self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

        for script in PY_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:3]))
            tree = ast.parse(text, filename=str(script))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            bad = imports & FORBIDDEN_NETWORK_IMPORTS
            self.assertEqual(bad, set(), f"{script} must not import network modules: {bad}")

        self.assertEqual(
            (ROOT / "shell/native/src/json.rs").read_bytes(),
            (ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )

    def test_wcos_desktop_session_fail_closed_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sentinel = td_p / "sentinel.txt"
            sentinel.write_text("UNTOUCHED", encoding="utf-8")
            good_bin = td_p / "ok-bin"
            good_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            good_bin.chmod(0o700)
            sym_dir = td_p / "sym_dir"
            sym_dir.symlink_to(td_p)
            sym_bin = td_p / "sym_bin"
            sym_bin.symlink_to(good_bin)
            unreadable_bin = td_p / "no_read_bin"
            unreadable_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            unreadable_bin.chmod(0o000)

            try:
                # Unexpected CLI args -> rc=2
                r_arg = subprocess.run(
                    [str(SESSION_SH), "--bogus"],
                    env=_clean_env({"WAYLAND_DISPLAY": "wayland-0"}),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(r_arg.returncode, 2, r_arg.stderr)

                # Missing WAYLAND_DISPLAY -> rc=1
                r_nowd = subprocess.run(
                    [str(SESSION_SH)],
                    env=_clean_env(),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(r_nowd.returncode, 1, r_nowd.stderr)

                base_good = {
                    "WAYLAND_DISPLAY": "wayland-0",
                    "XDG_RUNTIME_DIR": str(td_p),
                    "WCOS_APP_DISPLAY_CMD": str(good_bin),
                    "WCOS_SHELL_CMD": str(good_bin),
                }

                # Clean minimal run exits 0 when stub shell exits 0
                r_ok = subprocess.run(
                    [str(SESSION_SH)],
                    env=_clean_env(base_good),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

                # Negative env/path matrix -> all fail closed with rc=2
                bad_cases = [
                    {"WAYLAND_DISPLAY": "../wayland-0"},
                    {"WAYLAND_DISPLAY": "sub/wayland-0"},
                    {"WAYLAND_DISPLAY": "/proc/self/wayland-0"},
                    {"WAYLAND_DISPLAY": "wayland-0\x07"},
                    {"XDG_RUNTIME_DIR": ""},
                    {"XDG_RUNTIME_DIR": "relative/run"},
                    {"XDG_RUNTIME_DIR": str(td_p / ".." / "escape")},
                    {"XDG_RUNTIME_DIR": "/proc/self"},
                    {"XDG_RUNTIME_DIR": "/dev/shm"},
                    {"XDG_RUNTIME_DIR": "/sys/kernel"},
                    {"XDG_RUNTIME_DIR": str(sym_dir)},
                    {"XDG_RUNTIME_DIR": str(sentinel)},
                    {"XDG_RUNTIME_DIR": str(sentinel / "child")},
                    {"WCOS_SHELL_CMD": ""},
                    {"WCOS_SHELL_CMD": str(sym_bin)},
                    {"WCOS_SHELL_CMD": str(td_p)},
                    {"WCOS_SHELL_CMD": str(unreadable_bin)},
                    {"WCOS_SHELL_CMD": "/proc/self/exe"},
                    {"WCOS_APP_DISPLAY_CMD": ""},
                    {"WCOS_APP_DISPLAY_CMD": str(sym_bin)},
                ]
                for override in bad_cases:
                    env = _clean_env({**base_good, **override})
                    r = subprocess.run([str(SESSION_SH)], env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(r.returncode, 2, f"override {override!r} should exit 2, got {r.returncode}: {r.stderr}")

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED")
            finally:
                unreadable_bin.chmod(0o600)

    def test_atspi_nodes_and_probe_window_fail_closed_args_and_scrubbing(self) -> None:
        # atspi_nodes.py negative CLI args -> rc=2, no traceback
        for bad_argv in (
            [],
            [""],
            ["   "],
            ["--unknown-flag"],
            ["wcos-shell", "--bad-flag", "Start"],
            ["wcos-shell", "--press"],
            ["wcos-shell", "--press", ""],
            ["wcos-shell\x07"],
            ["A" * 300],
            ["wcos-shell", "--press", "Start\nEvil"],
        ):
            r = subprocess.run(
                [sys.executable, str(ATSPI_PY), *bad_argv],
                env=_clean_env(),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 2, f"atspi_nodes {bad_argv!r} should exit 2: {r.stderr}")
            self.assertNotIn("Traceback", r.stderr)

        atspi_mod = _load_module("wcos_test_atspi_nodes", ATSPI_PY)
        scrubbed = atspi_mod._scrub_pii(r"failed at /home/alice/x and C:\Users\bob\y")
        self.assertNotIn("alice", scrubbed)
        self.assertNotIn("bob", scrubbed)

        # probe_window.py negative CLI args -> rc=2, no traceback
        for bad_argv in (
            ["--unknown-flag"],
            ["--color", "red"],
            ["--color", "#12345"],
            ["--color", "#zzzzzz"],
            ["--title", "bad\x07title"],
            ["--title", "T" * 300],
            ["--app-id", ""],
            ["--app-id", "   "],
            ["--app-id", "bad\nid"],
            ["--retitle", "New", "nan"],
            ["--retitle", "New", "inf"],
            ["--retitle", "New", "-1"],
            ["--retitle", "New", "99999"],
            ["--retitle", "New", "not-a-num"],
            ["--retitle", "bad\x07", "1"],
        ):
            r = subprocess.run(
                [sys.executable, str(PROBE_PY), *bad_argv],
                env=_clean_env(),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 2, f"probe_window {bad_argv!r} should exit 2: {r.stderr}")
            self.assertNotIn("Traceback", r.stderr)

        probe_mod = _load_module("wcos_test_probe_window", PROBE_PY)
        p_scrub = probe_mod._scrub_pii(r"err /users/alice/a and C:\Users\bob\b")
        self.assertNotIn("alice", p_scrub)
        self.assertNotIn("bob", p_scrub)

    def test_live_shell_test_fail_closed_paths_and_scrubbing(self) -> None:
        live_mod = _load_module("wcos_test_live_shell_test", LIVE_PY)
        l_scrub = live_mod._scrub_pii(r"err /home/alice/x /users/bob/y C:\Users\carol\z")
        self.assertNotIn("alice", l_scrub)
        self.assertNotIn("bob", l_scrub)
        self.assertNotIn("carol", l_scrub)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sentinel = td_p / "sentinel.txt"
            sentinel.write_text("KEEP", encoding="utf-8")
            fake_bin = td_p / "wcos-shell"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o700)
            sym_out = td_p / "sym_out"
            sym_out.symlink_to(td_p)
            sym_bin = td_p / "sym_bin"
            sym_bin.symlink_to(fake_bin)
            ro_dir = td_p / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)

            try:
                bad_invocations = [
                    ("--unknown-flag",),
                    ("--out", ""),
                    ("--out", "   "),
                    ("--out", str(td_p / ".." / "escape")),
                    ("--out", "/proc/self"),
                    ("--out", "/dev/null"),
                    ("--out", "/sys/kernel"),
                    ("--out", str(sentinel)),
                    ("--out", str(sym_out)),
                    ("--out", str(sym_out / "child")),
                    ("--out", str(sentinel / "child")),
                    ("--out", str(ro_dir / "out")),
                    ("--out", str(td_p / "bad\x07out")),
                    ("--bin", ""),
                    ("--bin", str(td_p / ".." / "escape")),
                    ("--bin", "/proc/self/exe"),
                    ("--bin", "/dev/null"),
                    ("--bin", str(td_p)),
                    ("--bin", str(sym_bin)),
                    ("--bin", str(td_p / "bad\x07bin")),
                ]
                for argv in bad_invocations:
                    r = subprocess.run(
                        [sys.executable, str(LIVE_PY), *argv],
                        env=_clean_env(),
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(
                        r.returncode,
                        2,
                        f"live_shell_test {argv!r} should exit 2, got {r.returncode}: {r.stderr}",
                    )
                    self.assertNotIn("Traceback", r.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")
            finally:
                ro_dir.chmod(0o755)


if __name__ == "__main__":
    unittest.main()
