#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict parity contract for firstboot_migrate, installer_preflight, profile_bridge, and wcos_d3d.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY bounded regular-file
opens, empty/control-char/traversal/symlink/virtual-FS path refusal, strict
JSON (object_pairs_hook, parse_constant, allow_nan=False), and clean CLI exit
2 on unsafe arguments. Zero network, zero QEMU.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO / "compat" / "launcher"
sys.path.insert(0, str(LAUNCHER_DIR))
import firstboot_migrate  # noqa: E402
import installer_preflight  # noqa: E402
import profile_bridge  # noqa: E402
import wcos_d3d  # noqa: E402


class FirstbootPreflightProfileD3dStrictParityTests(unittest.TestCase):
    def test_static_noctty_allow_nan_and_control_char_invariants(self) -> None:
        for p in (
            LAUNCHER_DIR / "firstboot_migrate.py",
            LAUNCHER_DIR / "installer_preflight.py",
            LAUNCHER_DIR / "profile_bridge.py",
            LAUNCHER_DIR / "wcos_d3d.py",
        ):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("allow_nan=False", src, f"{p.name} missing allow_nan=False")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")
        for p in (
            LAUNCHER_DIR / "firstboot_migrate.py",
            LAUNCHER_DIR / "profile_bridge.py",
            LAUNCHER_DIR / "wcos_d3d.py",
        ):
            src = p.read_text(encoding="utf-8")
            self.assertIn("object_pairs_hook", src, f"{p.name} missing duplicate-key JSON rejection")
            self.assertIn("parse_constant", src, f"{p.name} missing non-finite JSON rejection")

    def test_firstboot_migrate_control_chars_and_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            firstboot_migrate._check_not_system_path(Path("/tmp/bad\nhandoff.json"), "out")
        res = subprocess.run(
            [sys.executable, str(LAUNCHER_DIR / "firstboot_migrate.py"), "--out", "/tmp/bad\nhandoff.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_installer_preflight_control_chars_and_unsafe_boundary(self) -> None:
        self.assertIsNotNone(installer_preflight._has_unsafe_path_boundary(""))
        self.assertIsNotNone(installer_preflight._has_unsafe_path_boundary("/tmp/bad\nsetup.exe"))
        self.assertIsNotNone(installer_preflight._has_unsafe_path_boundary("/proc/self/cmdline"))
        self.assertIsNotNone(installer_preflight._has_unsafe_path_boundary("/tmp/a/../setup.exe"))

    def test_profile_bridge_control_chars_and_cli_exit_2(self) -> None:
        with self.assertRaises(profile_bridge.BridgeError):
            profile_bridge._assert_safe_path(Path("/tmp/bad\nhwcheck.json"))
        res = subprocess.run(
            [
                sys.executable,
                str(LAUNCHER_DIR / "profile_bridge.py"),
                "plan",
                "7zip",
                "--hwcheck",
                "/tmp/bad\nhwcheck.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)

    def test_wcos_d3d_control_chars_and_strict_json(self) -> None:
        with self.assertRaises(wcos_d3d._HwcheckReadError):
            wcos_d3d._check_safe_path("/tmp/bad\nhwcheck.json")
        with self.assertRaises(ValueError):
            wcos_d3d._strict_json_loads('{"tier": "Full", "tier": "Full"}')
        with self.assertRaises(ValueError):
            wcos_d3d._strict_json_loads('{"tier": "Full", "x": NaN}')


if __name__ == "__main__":
    unittest.main()
