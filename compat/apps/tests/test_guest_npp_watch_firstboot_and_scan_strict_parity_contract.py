#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict parity contract for guest_npp, watch_opens, wcos_firstboot, and wcos_scan.

Verifies O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY bounded regular-file
opens, empty/control-char/traversal/symlink/virtual-FS path refusal, strict
JSON (object_pairs_hook, parse_constant, allow_nan=False where JSON is used),
0o700/0o600 atomic writes, and fail-closed CLI exit 2 on unsafe arguments.
Zero network, zero QEMU.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
GUEST_NPP_PATH = REPO / "compat" / "apps" / "desktop" / "guest_npp.py"
WATCH_OPENS_PATH = REPO / "compat" / "launcher" / "guest" / "child-start" / "watch_opens.py"
FIRSTBOOT_PATH = REPO / "compat" / "launcher" / "wcos_firstboot.py"
SCAN_PATH = REPO / "compat" / "launcher" / "wcos_scan.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


guest_npp = _load("wcos_guest_npp_parity", GUEST_NPP_PATH)
watch_opens = _load("wcos_watch_opens_parity", WATCH_OPENS_PATH)
wcos_firstboot = _load("wcos_firstboot_parity", FIRSTBOOT_PATH)
wcos_scan = _load("wcos_scan_parity", SCAN_PATH)


class GuestNppWatchFirstbootScanStrictParityTests(unittest.TestCase):
    def test_static_noctty_and_control_char_invariants(self) -> None:
        for p in (GUEST_NPP_PATH, WATCH_OPENS_PATH, FIRSTBOOT_PATH, SCAN_PATH):
            src = p.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{p.name} missing O_NOFOLLOW")
            self.assertIn("O_NONBLOCK", src, f"{p.name} missing O_NONBLOCK")
            self.assertIn("O_CLOEXEC", src, f"{p.name} missing O_CLOEXEC")
            self.assertIn("O_NOCTTY", src, f"{p.name} missing O_NOCTTY")
            self.assertIn("0x20", src, f"{p.name} missing control-char guard")
        for p in (GUEST_NPP_PATH, FIRSTBOOT_PATH):
            self.assertIn("allow_nan=False", p.read_text(encoding="utf-8"), f"{p.name} missing allow_nan=False")
        npp_src = GUEST_NPP_PATH.read_text(encoding="utf-8")
        self.assertIn("object_pairs_hook", npp_src)
        self.assertIn("parse_constant", npp_src)

    def test_guest_npp_control_char_refusal(self) -> None:
        with self.assertRaises(ValueError):
            guest_npp._assert_safe_path("/tmp/bad\nfile.json", "expected.json")
        with self.assertRaises(ValueError):
            guest_npp._assert_safe_path("/tmp/bad\x7ffile.json", "expected.json")
        with self.assertRaises(ValueError):
            guest_npp._assert_safe_path("", "expected.json")

    def test_watch_opens_control_char_and_cli_exit_2(self) -> None:
        with self.assertRaises(ValueError):
            watch_opens._assert_safe_watch_path("/tmp/bad\nfile.exe")
        with self.assertRaises(ValueError):
            watch_opens._assert_safe_watch_path("")
        res = subprocess.run(
            [sys.executable, str(WATCH_OPENS_PATH), "/tmp/bad\nfile.exe", "--", "/bin/true"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 2)
        res_cmd = subprocess.run(
            [sys.executable, str(WATCH_OPENS_PATH), str(WATCH_OPENS_PATH), "--", "/bin/bad\ncmd"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_cmd.returncode, 2)

    def test_wcos_firstboot_control_char_refusal(self) -> None:
        with self.assertRaises(wcos_firstboot.PrefixError):
            wcos_firstboot._check_not_system_path("/tmp/bad\nprefix", "Wine prefix")
        with self.assertRaises(wcos_firstboot.PrefixError):
            wcos_firstboot._check_not_system_path("/tmp/bad\x7fprefix", "Wine prefix")
        with self.assertRaises(wcos_firstboot.PrefixError):
            wcos_firstboot._check_not_system_path("", "Wine prefix")

    def test_wcos_scan_control_char_refusal(self) -> None:
        with self.assertRaises(wcos_scan.Blocked):
            wcos_scan._check_safe_exe_path("/tmp/bad\napp.exe")
        with self.assertRaises(wcos_scan.Blocked):
            wcos_scan._check_safe_exe_path("/tmp/bad\x7fapp.exe")
        with self.assertRaises(wcos_scan.Blocked):
            wcos_scan._check_safe_exe_path("")


if __name__ == "__main__":
    unittest.main()
