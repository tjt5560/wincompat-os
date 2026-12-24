#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit/contract tests for guest desktop Notepad++ harness,
DN-0005 real-installer scan-on-open gate runner, and child-start systemd unit.

Covers:
  1. compat/apps/desktop/npp_desktop_test.py (CLI arg/exit codes 77/1/0,
     judge_log fail-closed checks, judge_pictures PPM diff/colour gates,
     and --verdict-only end-to-end).
  2. compat/apps/gate_installer/guest_installer_gate.py (DN-0005 constants,
     runtime-only EICAR assembly with no verbatim EICAR in source, sha256_file
     O_NOFOLLOW/regular-file enforcement, parse_gate_denials, and argparse
     fail-closed exit).
  3. compat/launcher/guest/child-start/guest-root/etc/systemd/system/
     wcos-child-start.service (unit ordering, oneshot ExecStart target,
     journal+console logging, TimeoutStartSec, and target script syntax/mode).
  4. Static AST zero-network import check across this test and all three
     covered Python scripts.

Fast (<1 s), host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import configparser
import contextlib
import hashlib
import importlib.util
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]

NPP_DESKTOP_PY = REPO_ROOT / "compat/apps/desktop/npp_desktop_test.py"
GUEST_INST_GATE_PY = REPO_ROOT / "compat/apps/gate_installer/guest_installer_gate.py"
CHILD_START_SERVICE = (
    REPO_ROOT
    / "compat/launcher/guest/child-start/guest-root/etc/systemd/system/wcos-child-start.service"
)
CHILD_START_EXEC = (
    REPO_ROOT / "compat/launcher/guest/child-start/guest-root/usr/local/sbin/wcos-child-start"
)

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "socket",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "websocket",
    "websockets",
}


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _make_ppm(width: int, height: int, pixels: bytes) -> bytes:
    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    assert len(pixels) == width * height * 3
    return header + pixels


class GuestDesktopInstallerGateAndChildStartUnitTests(unittest.TestCase):
    def test_npp_desktop_cli_args_and_fail_closed_verdicts(self) -> None:
        """npp_desktop_test.py returns 77 without image, 1 on missing image, and enforces judge_log/judge_pictures."""
        mod = _load_module("wcos_npp_desktop_unit", NPP_DESKTOP_PY)

        # No image and no WCOS_DESKTOP_IMAGE env -> SKIP (77).
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WCOS_DESKTOP_IMAGE", None)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mod.main([])
            self.assertEqual(rc, 77)
            self.assertIn("SKIP:", buf.getvalue())

        # Non-existent --image -> FAIL (1).
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mod.main(["--image", "/nonexistent/wcos-desktop.img"])
        self.assertEqual(rc, 1)
        self.assertIn("NPP-DESKTOP: FAIL", buf.getvalue())

        # judge_log fail-closed on empty log, unknown check, and WCOS-SYSTEMD-FAIL.
        empty_problems = mod.judge_log("")
        self.assertGreaterEqual(len(empty_problems), len(mod.guest.CHECKS) + 1)

        passing_lines = [f"NPP-GUEST: CHECK {name} PASS - ok" for name in mod.guest.CHECKS]
        passing_lines.append("WCOS-SYSTEMD-OK")
        good_log = "\n".join(passing_lines) + "\n"
        self.assertEqual(mod.judge_log(good_log), [])
        self.assertTrue(mod.judge_log(good_log + "NPP-GUEST: CHECK bogus PASS - extra\n"))
        self.assertTrue(mod.judge_log(good_log + "WCOS-SYSTEMD-FAIL\n"))

        # judge_pictures fail-closed on missing, size mismatch, identical, low-colour, and passes valid diff.
        w, h = 20, 20  # 400 pixels
        black = _make_ppm(w, h, b"\x00\x00\x00" * (w * h))
        self.assertEqual(len(mod.judge_pictures(None, None)), 2)
        self.assertTrue(mod.judge_pictures(black, _make_ppm(10, 10, b"\x00\x00\x00" * 100)))
        self.assertTrue(mod.judge_pictures(black, black))
        flat_white = _make_ppm(w, h, b"\xff\xff\xff" * (w * h))
        self.assertTrue(mod.judge_pictures(black, flat_white))  # only 1 colour < MIN_COLOURS

        # Build after.ppm with >= 5% pixels changed and >= 16 distinct colours.
        after_pixels = bytearray(b"\x00\x00\x00" * (w * h))
        for i in range(40):  # 10% of 400 pixels, 40 distinct colours
            after_pixels[3 * i : 3 * i + 3] = bytes([(i * 6 + 10) % 256, (i * 11 + 20) % 256, (i * 17 + 30) % 256])
        good_after = _make_ppm(w, h, bytes(after_pixels))
        self.assertEqual(mod.judge_pictures(black, good_after), [])

        # --verdict-only end-to-end on empty dir (1) vs complete dir (0).
        with tempfile.TemporaryDirectory(prefix="wcos-npp-unit-") as td:
            d = Path(td)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(mod.main(["--verdict-only", str(d)]), 1)
            (d / "serial.log").write_text(good_log, encoding="utf-8")
            (d / "before.ppm").write_bytes(black)
            (d / "after.ppm").write_bytes(good_after)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(mod.main(["--verdict-only", str(d)]), 0)
            self.assertIn("NPP-DESKTOP: PASS", buf.getvalue())

    def test_guest_installer_gate_constants_eicar_and_sha256_hardening(self) -> None:
        """guest_installer_gate.py enforces DN-0005 constants, runtime-only EICAR, and O_NOFOLLOW sha256_file."""
        mod = _load_module("wcos_guest_inst_gate_unit", GUEST_INST_GATE_PY)
        src_text = GUEST_INST_GATE_PY.read_text(encoding="utf-8")

        self.assertEqual(mod.DENY_REASONS, frozenset({"malicious", "deadline_passed", "scanner_down"}))
        self.assertEqual(mod.REQUIRED_PHASES, ("baseline", "gate-on", "gate-delay", "gate-deny"))
        self.assertEqual(len(mod.REQUIRED_CHECKS), 6)
        self.assertEqual(mod.DEFAULT_INSTALL_ROOT, Path("/var/lib/wcos-app/.wcos/prefix/drive_c"))

        # Runtime-only EICAR assembly: payload starts with MZ and contains assembled test string,
        # while the source file on disk must never contain the verbatim string.
        payload = mod.make_eicar_mz_payload()
        self.assertTrue(payload.startswith(b"MZ"))
        assembled_str = b"".join(mod._EICAR_PARTS).decode("ascii")
        self.assertIn(assembled_str.encode("ascii"), payload)
        self.assertNotIn(assembled_str, src_text)

        # sha256_file hashes regular files and rejects symlinks & directories.
        with tempfile.TemporaryDirectory(prefix="wcos-gate-unit-") as td:
            d = Path(td)
            f = d / "sample.bin"
            data = b"wcos-installer-gate-test"
            f.write_bytes(data)
            self.assertEqual(mod.sha256_file(f), hashlib.sha256(data).hexdigest())

            link = d / "sym.bin"
            link.symlink_to(f)
            with self.assertRaises(OSError):
                mod.sha256_file(link)
            with self.assertRaises((OSError, ValueError)):
                mod.sha256_file(d)

    def test_guest_installer_gate_parse_denials_and_cli_fail_closed(self) -> None:
        """parse_gate_denials extracts only action=='deny' JSON records and main() requires --fixture-dir."""
        mod = _load_module("wcos_guest_inst_gate_unit2", GUEST_INST_GATE_PY)

        sample_log = "\n".join(
            [
                "noise line",
                'WCOS-GATE {"action": "allow", "reason": "clean"}',
                'WCOS-GATE {"action": "deny", "reason": "malicious", "path": "/tmp/a.exe"}',
                '{"action": "deny", "reason": "deadline_passed"}',
                "WCOS-GATE {not valid json",
                "",
            ]
        )
        denials = mod.parse_gate_denials(sample_log)
        self.assertEqual(len(denials), 2)
        self.assertEqual([r["reason"] for r in denials], ["malicious", "deadline_passed"])

        # Missing required --fixture-dir exits 2 via argparse.
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                mod.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_child_start_systemd_service_unit_and_exec_target(self) -> None:
        """wcos-child-start.service specifies test-only oneshot ordering, logging, timeout, and valid executable target."""
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.read(CHILD_START_SERVICE, encoding="utf-8")

        self.assertIn("Unit", cfg)
        self.assertIn("Service", cfg)
        self.assertIn("test-only", cfg["Unit"]["Description"])
        after_units = set(cfg["Unit"]["After"].split())
        for req in ("dbus.service", "wcos-firewall.service", "wcos-boot-check.service", "systemd-bless-boot.service"):
            self.assertIn(req, after_units)
        self.assertEqual(cfg["Unit"]["Before"], "wcos-selftest.service")

        self.assertEqual(cfg["Service"]["Type"], "oneshot")
        self.assertEqual(cfg["Service"]["ExecStart"], "/usr/bin/python3 /usr/local/sbin/wcos-child-start")
        self.assertEqual(cfg["Service"]["StandardOutput"], "journal+console")
        self.assertEqual(cfg["Service"]["StandardError"], "journal+console")
        self.assertEqual(int(cfg["Service"]["TimeoutStartSec"]), 2400)

        # Target executable exists in guest-root, is executable, and parses cleanly as Python.
        self.assertTrue(CHILD_START_EXEC.is_file())
        mode = stat.S_IMODE(CHILD_START_EXEC.stat().st_mode)
        self.assertTrue(bool(mode & 0o111), f"{CHILD_START_EXEC} is not executable (mode {oct(mode)})")
        ast.parse(CHILD_START_EXEC.read_text(encoding="utf-8"), filename=str(CHILD_START_EXEC))

    def test_zero_network_imports(self) -> None:
        """Static AST check confirms zero network imports across this test and all three covered Python scripts."""
        for py_path in (Path(__file__).resolve(), NPP_DESKTOP_PY, GUEST_INST_GATE_PY, CHILD_START_EXEC):
            bad = sorted(_imported_roots(py_path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")


if __name__ == "__main__":
    unittest.main()
