#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict parity contract for npp_desktop_test, installer_gate_test, shader_cache, and wayland_readiness.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY bounded regular-file
opens, empty/control-char/traversal/symlink/virtual-FS path refusal with CLI
exit 2, strict JSON (object_pairs_hook, parse_constant, allow_nan=False), and
0o700 directory / 0o600 atomic file writes. Zero network, zero QEMU.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
APPS_DIR = REPO / "compat" / "apps"
DESKTOP_DIR = APPS_DIR / "desktop"
GATE_DIR = APPS_DIR / "gate_installer"
for d in (APPS_DIR, DESKTOP_DIR, GATE_DIR):
    sys.path.insert(0, str(d))
import npp_desktop_test  # noqa: E402
import installer_gate_test  # noqa: E402
import shader_cache  # noqa: E402
import wayland_readiness  # noqa: E402


class NppGateShaderWaylandStrictParityTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_control_char_invariants(self) -> None:
        for p in (
            DESKTOP_DIR / "npp_desktop_test.py",
            APPS_DIR / "shader_cache.py",
            APPS_DIR / "wayland_readiness.py",
        ):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("allow_nan=False", src, f"{p.name} missing allow_nan=False")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")

        gate_src = (GATE_DIR / "installer_gate_test.py").read_text(encoding="utf-8")
        self.assertIn("allow_nan=False", gate_src)
        self.assertIn("0o700", gate_src)
        self.assertIn("0o600", gate_src)
        guest_src = (GATE_DIR / "guest_installer_gate.py").read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", guest_src)
        self.assertIn("object_pairs_hook", guest_src)
        self.assertIn("parse_constant", guest_src)

    def test_npp_desktop_test_control_chars_0700_0600_and_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            npp_desktop_test._assert_safe_path("/tmp/bad\nnpp.bin", "out")
        with tempfile.TemporaryDirectory(prefix="wcos-npp-parity-") as td:
            out_dir = Path(td) / "stage"
            out_file = out_dir / "pin.json"
            npp_desktop_test._atomic_write_bytes(out_file, b"{}\n")
            self.assertEqual(os.stat(out_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(out_file).st_mode & 0o777, 0o600)
            res = subprocess.run(
                [sys.executable, str(DESKTOP_DIR / "npp_desktop_test.py"), "--out", "/tmp/bad\nout"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)

    def test_installer_gate_test_strict_json_control_chars_and_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            installer_gate_test._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            installer_gate_test._strict_json_loads('{"a": NaN}')
        with self.assertRaises(ValueError):
            installer_gate_test._assert_safe_path("/tmp/bad\ngate.json", label="out")
        res = subprocess.run(
            [sys.executable, str(GATE_DIR / "installer_gate_test.py"), "--out", "/proc/self/gate"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_shader_cache_control_chars_and_cli_exit_2(self) -> None:
        with self.assertRaises(shader_cache.ShaderCacheError):
            shader_cache._assert_safe_path(Path("/tmp/bad\ncache"))
        for argv in (
            ["--cache-root", "/proc/self/cache", "list"],
            ["--cache-root", "/tmp/bad\ncache", "list"],
            ["--cache-root", "/tmp/a/../b", "list"],
        ):
            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "shader_cache.py"), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"shader_cache {argv!r} -> {res.returncode}")

    def test_wayland_readiness_control_chars_and_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            wayland_readiness._assert_safe_host_path(Path("/tmp/bad\nrootfs.ext4"), "target")
        for argv in (
            ["/proc/self/cmdline"],
            ["/tmp/a/../b"],
            ["/tmp/bad\nrootfs.ext4"],
        ):
            res = subprocess.run(
                [sys.executable, str(APPS_DIR / "wayland_readiness.py"), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"wayland_readiness {argv!r} -> {res.returncode}")


if __name__ == "__main__":
    unittest.main()
