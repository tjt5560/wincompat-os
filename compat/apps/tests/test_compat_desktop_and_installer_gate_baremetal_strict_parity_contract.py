#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / offline fail-closed contract for desktop & installer-gate harnesses.

Covers:
- compat/apps/desktop/npp_desktop_test.py
- compat/apps/desktop/guest_npp.py
- compat/apps/gate_installer/guest_installer_gate.py
- compat/apps/gate_installer/installer_gate_test.py
"""
from __future__ import annotations

import errno
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
NPP_DESKTOP = ROOT / "compat/apps/desktop/npp_desktop_test.py"
GUEST_NPP = ROOT / "compat/apps/desktop/guest_npp.py"
GUEST_GATE = ROOT / "compat/apps/gate_installer/guest_installer_gate.py"
INSTALLER_GATE = ROOT / "compat/apps/gate_installer/installer_gate_test.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


class NppDesktopBareMetalContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("wcos_npp_desktop_bm", NPP_DESKTOP)

    def test_atomic_write_refuses_readonly_dir_and_leaves_no_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro"
            ro.mkdir(mode=0o755)
            ro.chmod(0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._atomic_write_bytes(ro / "out.png", b"data")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                ro.chmod(0o755)

    def test_atomic_write_tolerates_fat32_fchmod_eopnotsupp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "out.bin"
            with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
                self.mod._atomic_write_bytes(target, b"ok")
            self.assertEqual(target.read_bytes(), b"ok")

    def test_read_regular_bytes_refuses_unreadable_fifo_symlink_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            unreadable = d / "secret.log"
            unreadable.write_bytes(b"hello")
            unreadable.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._read_regular_bytes(unreadable, "log")
            finally:
                unreadable.chmod(0o644)

            fifo = d / "pipe.log"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(fifo, "log")

            link = d / "link.log"
            link.symlink_to(unreadable)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(link, "log")

            big = d / "big.log"
            big.write_bytes(b"x" * 64)
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(big, "log", max_bytes=16)

    def test_cli_bounds_timeout_and_scrubs_user_path_pii(self) -> None:
        res = _run_py(NPP_DESKTOP, "--timeout", "999999")
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("Traceback", res.stderr)

        with tempfile.TemporaryDirectory() as td:
            fake_home = pathlib.Path(td) / "home" / "alice_pii_test"
            fake_home.mkdir(parents=True)
            real = fake_home / "real"
            real.mkdir()
            sym = fake_home / "sym"
            sym.symlink_to(real)
            res2 = _run_py(NPP_DESKTOP, "--verdict-only", str(sym))
            self.assertEqual(res2.returncode, 2)
            self.assertNotIn("Traceback", res2.stderr)
            self.assertNotIn("alice_pii_test", res2.stderr)
            self.assertIn("/<user-dir>", res2.stderr)


class GuestNppBareMetalContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("wcos_guest_npp_bm", GUEST_NPP)

    def test_read_and_sha256_refuse_unreadable_fifo_symlink_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            f = d / "bin.exe"
            f.write_bytes(b"abc123")
            f.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._read_regular_bytes(f, "log")
                with self.assertRaises(PermissionError):
                    self.mod._sha256_regular_file(f, "pinned")
            finally:
                f.chmod(0o644)

            with self.assertRaises(ValueError):
                self.mod._sha256_regular_file(f, "pinned", max_bytes=2)

            fifo = d / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                self.mod._sha256_regular_file(fifo, "pinned")

    def test_missing_wcos_app_user_returns_empty_process_list(self) -> None:
        with mock.patch("pwd.getpwnam", side_effect=KeyError("missing")):
            self.assertEqual(self.mod.app_processes(), [])

    def test_check_fails_closed_when_serial_port_missing(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(
            self.mod,
            "Host",
            side_effect=FileNotFoundError(2, "No such file", "/home/alice_pii_test/ttyS1"),
        ), mock.patch("sys.stderr", buf):
            self.assertFalse(self.mod.check())
        self.assertNotIn("alice_pii_test", buf.getvalue())
        self.assertIn("/<user-dir>", buf.getvalue())

    def test_cli_check_without_serial_exits_cleanly_without_traceback(self) -> None:
        res = _run_py(GUEST_NPP, "check")
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("Traceback", res.stderr)


class GuestInstallerGateBareMetalContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("wcos_guest_gate_bm", GUEST_GATE)

    def test_atomic_write_refuses_readonly_dir_and_tolerates_fat32_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro"
            ro.mkdir(mode=0o755)
            ro.chmod(0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._atomic_write_text(ro / "verdict.json", "{}\n")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                ro.chmod(0o755)

            target = pathlib.Path(td) / "ok.json"
            with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
                self.mod._atomic_write_text(target, "{}\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "{}\n")

    def test_read_and_sha256_refuse_unreadable_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "inst.exe"
            f.write_bytes(b"payload")
            f.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._read_bounded_text(f, max_bytes=64, label="log")
                with self.assertRaises(PermissionError):
                    self.mod.sha256_file(f)
            finally:
                f.chmod(0o644)

    def test_cli_scrubs_user_path_pii_on_symlink_fixture_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = pathlib.Path(td) / "home" / "bob_pii_test"
            fake_home.mkdir(parents=True)
            real = fake_home / "real"
            real.mkdir()
            sym = fake_home / "sym"
            sym.symlink_to(real)
            res = _run_py(GUEST_GATE, "--fixture-dir", str(sym), "--install-root", str(real))
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn("bob_pii_test", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)


class InstallerGateHostBareMetalContractTest(unittest.TestCase):
    def test_stage_only_refuses_readonly_dir_without_traceback_or_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "home" / "carol_pii_test" / "ro"
            ro.mkdir(parents=True, mode=0o755)
            ro.chmod(0o555)
            try:
                res = _run_py(INSTALLER_GATE, "--stage-only", str(ro))
                self.assertEqual(res.returncode, 2)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("carol_pii_test", res.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                ro.chmod(0o755)

    def test_verdict_only_refuses_readonly_dir_and_symlink_serial_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td) / "home" / "dave_pii_test"
            ro = base / "ro_verdict"
            ro.mkdir(parents=True, mode=0o755)
            (ro / "serial.log").write_text("INSTALLER-GATE-END ok=false\n", encoding="utf-8")
            ro.chmod(0o555)
            try:
                res = _run_py(INSTALLER_GATE, "--verdict-only", str(ro))
                self.assertEqual(res.returncode, 2)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("dave_pii_test", res.stderr)
                self.assertEqual([p.name for p in ro.iterdir()], ["serial.log"])
            finally:
                ro.chmod(0o755)

            sym_dir = base / "sym_verdict"
            sym_dir.mkdir(parents=True)
            target = base / "other.log"
            target.write_text("hello\n", encoding="utf-8")
            (sym_dir / "serial.log").symlink_to(target)
            res2 = _run_py(INSTALLER_GATE, "--verdict-only", str(sym_dir))
            self.assertEqual(res2.returncode, 2)
            self.assertNotIn("Traceback", res2.stderr)
            self.assertNotIn("dave_pii_test", res2.stderr)

            empty_dir = base / "empty_verdict"
            empty_dir.mkdir(parents=True)
            res3 = _run_py(INSTALLER_GATE, "--verdict-only", str(empty_dir))
            self.assertEqual(res3.returncode, 1)
            self.assertNotIn("Traceback", res3.stderr)
            self.assertNotIn("dave_pii_test", res3.stderr)
            self.assertIn("/<user-dir>", res3.stderr)


if __name__ == "__main__":
    unittest.main()
