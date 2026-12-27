#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for shell/session/wcos-desktop-session,
shell/spike/harness/scoring.py, and shell/spike/{gtk/spike_gtk.c,toplevels/shared_conn.c,toplevels/toplevels.c}.

Zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SESSION_SCRIPT = REPO / "shell" / "session" / "wcos-desktop-session"
SCORING_PY = REPO / "shell" / "spike" / "harness" / "scoring.py"
SPIKE_GTK_C = REPO / "shell" / "spike" / "gtk" / "spike_gtk.c"
SHARED_CONN_C = REPO / "shell" / "spike" / "toplevels" / "shared_conn.c"
TOPLEVELS_C = REPO / "shell" / "spike" / "toplevels" / "toplevels.c"
TOPLEVELS_DIR = REPO / "shell" / "spike" / "toplevels"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "websocket",
    "websockets",
    "paramiko",
})


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pkg_flags(mode: str, *pkgs: str) -> list[str] | None:
    if not shutil.which("pkg-config"):
        return None
    r = subprocess.run(["pkg-config", mode, *pkgs], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return None
    return r.stdout.split()


class TestSessionScriptScoringAndSpikeCStrictParity(unittest.TestCase):
    def test_session_script_strict_boundary_parity(self) -> None:
        self.assertTrue(os.access(SESSION_SCRIPT, os.X_OK), "wcos-desktop-session must be executable")
        src = SESSION_SCRIPT.read_text(encoding="utf-8")
        for token in ("#!/bin/sh", "set -eu", "set -o pipefail", "umask 077", "validate_safe_path"):
            self.assertIn(token, src)

        for sh_bin in ("sh", "bash"):
            syntax = subprocess.run([sh_bin, "-n", str(SESSION_SCRIPT)], capture_output=True, text=True, timeout=15)
            self.assertEqual(syntax.returncode, 0, f"{sh_bin} -n failed: {syntax.stderr}")

        with tempfile.TemporaryDirectory(prefix="wcos-sess-strict-") as td:
            td_path = Path(td)
            dummy = td_path / "dummy.sh"
            dummy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(dummy, 0o755)
            sym_cmd = td_path / "sym.sh"
            os.symlink(dummy, sym_cmd)
            real_dir = td_path / "rdir"
            real_dir.mkdir()
            sym_dir = td_path / "sdir"
            os.symlink(real_dir, sym_dir)

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "WAYLAND_DISPLAY": "wayland-0",
                "XDG_RUNTIME_DIR": str(real_dir),
                "WCOS_SHELL_CMD": str(dummy),
                "WCOS_APP_DISPLAY_CMD": str(dummy),
            }

            # Unexpected CLI args -> exit 2
            res = subprocess.run([str(SESSION_SCRIPT), "--bogus"], env=base_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 2, res.stderr)

            # Missing WAYLAND_DISPLAY -> exit 1
            no_wl = dict(base_env)
            no_wl.pop("WAYLAND_DISPLAY")
            res = subprocess.run([str(SESSION_SCRIPT)], env=no_wl, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 1, res.stderr)

            # Bad env values -> exit 2
            bad_env_cases = [
                {"WAYLAND_DISPLAY": "../escape"},
                {"WAYLAND_DISPLAY": "wayland\x07"},
                {"XDG_RUNTIME_DIR": str(sym_dir)},
                {"XDG_RUNTIME_DIR": "/proc/self"},
                {"WCOS_SHELL_CMD": str(sym_cmd)},
                {"WCOS_SHELL_CMD": "/dev/null"},
                {"WCOS_SHELL_CMD": str(td_path / ".." / "bin" / "sh")},
                {"WCOS_SHELL_CMD": str(real_dir)},
                {"WCOS_SHELL_CMD": str(dummy) + "\x1b"},
                {"WCOS_APP_DISPLAY_CMD": str(sym_cmd)},
                {"WCOS_APP_DISPLAY_CMD": "/sys/kernel/notes"},
            ]
            for override in bad_env_cases:
                env = dict(base_env)
                env.update(override)
                res = subprocess.run([str(SESSION_SCRIPT)], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {override!r}, got {res.returncode}: {res.stderr}",
                )

    def test_scoring_py_strict_finite_and_cli_boundary_parity(self) -> None:
        scoring = _load_module("wcos_spike_scoring_strict", SCORING_PY)
        src = SCORING_PY.read_text(encoding="utf-8")
        for token in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "O_NOCTTY",
            "S_ISREG",
            "object_pairs_hook",
            "parse_constant",
            "allow_nan=False",
        ):
            self.assertIn(token, src)

        for bad_num in (True, False, float("nan"), float("inf"), float("-inf"), "12"):
            with self.assertRaises(ValueError):
                scoring.band_points("C1", bad_num)
            with self.assertRaises(ValueError):
                scoring.share_points(bad_num)
            with self.assertRaises(ValueError):
                scoring.median([1.0, bad_num])
            with self.assertRaises(ValueError):
                scoring.p95([1.0, bad_num])

        with self.assertRaises(ValueError):
            scoring.score_candidate("bad\x07name", {}, {})
        with self.assertRaises(ValueError):
            scoring.score_candidate("", {}, {})
        with self.assertRaises(ValueError):
            scoring.gate_status({"G1": "yes"})

        with tempfile.TemporaryDirectory(prefix="wcos-scoring-cli-") as td:
            td_path = Path(td)
            valid = td_path / "valid.json"
            valid.write_text(
                json.dumps({"candidate": "gtk", "metrics": {"startup_ms_median": 150.0}, "gates": {"G1": True}}),
                encoding="utf-8",
            )
            ok = subprocess.run(
                [sys.executable, str(SCORING_PY), "--score-json", str(valid)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            parsed = json.loads(ok.stdout)
            self.assertEqual(parsed["candidate"], "gtk")
            self.assertTrue(math.isfinite(parsed["weighted_total"]))

            dup = td_path / "dup.json"
            dup.write_text('{"candidate":"gtk","candidate":"qt","metrics":{},"gates":{}}', encoding="utf-8")
            nan_f = td_path / "nan.json"
            nan_f.write_text('{"candidate":"gtk","metrics":{"startup_ms_median":NaN},"gates":{}}', encoding="utf-8")
            sym = td_path / "sym.json"
            os.symlink(valid, sym)

            for bad_arg in ("", "bad\x07.json", str(td_path / ".." / "etc" / "passwd"), "/proc/self/cmdline", str(sym), str(dup), str(nan_f)):
                res = subprocess.run(
                    [sys.executable, str(SCORING_PY), "--score-json", bad_arg],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad_arg!r}, got {res.returncode}")

    def test_spike_c_sources_compile_strict_and_runtime_guards(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc must be available on host")
        gtk_cflags = _pkg_flags("--cflags", "gtk4", "gtk4-layer-shell-0")
        gtk_libs = _pkg_flags("--libs", "gtk4", "gtk4-layer-shell-0")
        wl_cflags = _pkg_flags("--cflags", "wayland-client")
        wl_libs = _pkg_flags("--libs", "wayland-client")
        self.assertIsNotNone(gtk_cflags, "gtk4 + gtk4-layer-shell-0 pkg-config required")
        self.assertIsNotNone(wl_cflags, "wayland-client pkg-config required")

        scanner = shutil.which("wayland-scanner")
        self.assertIsNotNone(scanner, "wayland-scanner must be available to generate protocol files")
        with tempfile.TemporaryDirectory(prefix="wcos-spike-c-bin-") as td:
            td_path = Path(td)
            gen_dir = td_path / "generated"
            gen_dir.mkdir()
            protocols = TOPLEVELS_DIR / "protocols"
            for output, mode, protocol in (
                ("gen-wlr.h", "client-header", "wlr-foreign-toplevel-management-unstable-v1.xml"),
                ("gen-wlr.c", "private-code", "wlr-foreign-toplevel-management-unstable-v1.xml"),
                ("gen-ext.h", "client-header", "ext-foreign-toplevel-list-v1.xml"),
                ("gen-ext.c", "private-code", "ext-foreign-toplevel-list-v1.xml"),
            ):
                generated = subprocess.run(
                    [scanner, mode, str(protocols / protocol), str(gen_dir / output)],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(generated.returncode, 0, generated.stderr)
                self.assertTrue((gen_dir / output).is_file(), output)
            # Quoted includes are resolved beside the source file first, so compile
            # copies next to the freshly generated headers.
            shared_src = gen_dir / SHARED_CONN_C.name
            top_src = gen_dir / TOPLEVELS_C.name
            shutil.copyfile(SHARED_CONN_C, shared_src)
            shutil.copyfile(TOPLEVELS_C, top_src)
            spike_bin = td_path / "spike-gtk"
            r1 = subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-D_POSIX_C_SOURCE=200809L",
                 *gtk_cflags, str(SPIKE_GTK_C), "-o", str(spike_bin), *gtk_libs],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)

            shared_obj = td_path / "shared_conn.o"
            r2 = subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-D_POSIX_C_SOURCE=200809L",
                 "-I", str(gen_dir), *gtk_cflags, "-c", str(shared_src), "-o", str(shared_obj)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            top_bin = td_path / "toplevels"
            r3 = subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-D_POSIX_C_SOURCE=200809L",
                 "-I", str(gen_dir), *wl_cflags,
                 str(top_src), str(gen_dir / "gen-wlr.c"), str(gen_dir / "gen-ext.c"),
                 "-o", str(top_bin), *wl_libs],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)

            # Runtime fail-closed checks (zero compositor needed)
            for bad_edge in ("diagonal", "top\x07"):
                env = dict(os.environ)
                env["WCOS_SPIKE_EDGE"] = bad_edge
                res = subprocess.run([str(spike_bin)], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 2, f"spike-gtk accepted {bad_edge!r}: {res.stderr}")

            res_top = subprocess.run([str(top_bin), "--bogus"], capture_output=True, text=True, timeout=15)
            self.assertEqual(res_top.returncode, 2, res_top.stderr)

    def test_spike_c_sources_boundary_tokens(self) -> None:
        gtk_src = SPIKE_GTK_C.read_text(encoding="utf-8")
        self.assertIn("valid_env_token", gtk_src)
        self.assertIn("0x7F", gtk_src)

        shared_src = SHARED_CONN_C.read_text(encoding="utf-8")
        self.assertIn("sanitize_token", shared_src)
        self.assertIn("wl_registry_destroy", shared_src)

        top_src = TOPLEVELS_C.read_text(encoding="utf-8")
        for token in ("MAX_EXT_TOPLEVELS", "strtol", "EINTR", "control-char", "wl_registry_destroy"):
            self.assertIn(token, top_src)

    def test_spdx_and_zero_network_hygiene(self) -> None:
        all_targets = (SESSION_SCRIPT, SCORING_PY, SPIKE_GTK_C, SHARED_CONN_C, TOPLEVELS_C, Path(__file__))
        for path in all_targets:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing SPDX in {path}")
            if path != Path(__file__):
                self.assertIsNone(re.search(r"https?://", text), f"unexpected URL in {path}")

        for py_path in (SCORING_PY, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
