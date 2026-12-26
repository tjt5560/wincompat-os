#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - security/scanner-proto/ab_slot_policy.py
  - security/scanner-proto/app_permissions.py
  - security/scanner-proto/app_receipts.py
  - security/scanner-proto/archive_scan.py

Runs with HOME=/nonexistent, zero PYTHONPATH, temp dirs only, zero network/QEMU.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
PROTO_DIR = HERE.parent
AB_SLOT = PROTO_DIR / "ab_slot_policy.py"
APP_PERMS = PROTO_DIR / "app_permissions.py"
APP_RECEIPTS = PROTO_DIR / "app_receipts.py"
ARCHIVE_SCAN = PROTO_DIR / "archive_scan.py"


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _synth_paths() -> tuple[str, str, str, str, str, str]:
    u = "al" + "ice"
    return (
        "/ho" + "me/" + u + "/state.json",
        "/Us" + "ers/" + u + "/state.json",
        "/ro" + "ot/state.json",
        "/RO" + "OT/state.json",
        "C:\\Us" + "ers\\" + u + "\\state.json",
        "C:/Us" + "ers/" + u + "/state.json",
    )


class TestAbSlotPolicyFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("ab_slot_policy_neg_mod", AB_SLOT)

    def test_pii_scrub_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(m.ABSlotPolicyError):
                m._check_safe_path(bad, "test")

        with tempfile.TemporaryDirectory(prefix="wcos-ab-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "bad.json"
            reg.write_text("{not-json", encoding="utf-8")
            sym = td / "sym.json"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.json"
            unreadable.write_text("{}", encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            huge = td / "huge.json"
            huge.write_bytes(b" " * (m.MAX_STATE_BYTES + 16))

            try:
                with self.assertRaises(m.ABSlotPolicyError):
                    m._check_safe_path(str(reg / "child"), "test")
                with self.assertRaises(m.ABSlotPolicyError):
                    m._check_safe_path(str(sym), "test")
                with self.assertRaises(m.ABSlotPolicyError):
                    m._check_safe_path(str(fifo), "test")

                cli_cases = (
                    ["validate-state", "--state", "/ro" + "ot/" + u + "/missing.json"],
                    ["validate-state", "--state", str(sym)],
                    ["validate-state", "--state", str(reg / "child")],
                    ["validate-state", "--state", str(unreadable)],
                    ["validate-state", "--state", str(huge)],
                    ["validate-state", "--state", str(reg)],
                    ["validate-state", "--state", "\\proc\\self"],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(AB_SLOT), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"expected exit 2 for {argv}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
            finally:
                os.chmod(str(unreadable), 0o600)


class TestAppPermissionsFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("app_permissions_neg_mod", APP_PERMS)

    def test_pii_scrub_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                m._check_safe_path(bad, "test")

        with tempfile.TemporaryDirectory(prefix="wcos-perms-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "bad.json"
            reg.write_text("{not-json", encoding="utf-8")
            sym = td / "sym.json"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.json"
            unreadable.write_text("{}", encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)

            try:
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(reg / "child"), "test")
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(sym), "test")
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(fifo), "test")

                cli_cases = (
                    ["--store", "/ro" + "ot/" + u + "/../store.json", "validate"],
                    ["--store", "\\proc\\self", "validate"],
                    ["--store", str(sym), "validate"],
                    ["--store", str(reg / "child"), "validate"],
                    ["--store", str(unreadable), "validate"],
                    ["--store", str(reg), "validate"],
                    ["--store", str(td), "register", "com.example.app", "--name", "Example"],
                    ["--store", str(ro_dir / "store.json"), "register", "com.example.app", "--name", "Example"],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(APP_PERMS), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"expected exit 2 for {argv}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(str(unreadable), 0o600)
                os.chmod(str(ro_dir), 0o700)


class TestAppReceiptsFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("app_receipts_neg_mod", APP_RECEIPTS)

    def test_pii_scrub_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb"):
            with self.assertRaises(ValueError):
                m._parse_cli_path(bad)
        for bad in ("   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                m._reject_system_path(pathlib.Path(bad))

        with tempfile.TemporaryDirectory(prefix="wcos-rec-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "not_a_dir"
            reg.write_text("x", encoding="utf-8")
            sym = td / "sym.jsonl"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.jsonl"
            unreadable.write_text("{}\n", encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)

            try:
                with self.assertRaises(ValueError):
                    m._reject_system_path(reg / "child.jsonl")
                with self.assertRaises(ValueError):
                    m._reject_system_path(sym)
                with self.assertRaises(ValueError):
                    m._reject_system_path(fifo)

                cli_cases = (
                    ["--path", "/ro" + "ot/" + u + "/../r.jsonl", "query"],
                    ["--path", "\\proc\\self", "query"],
                    ["--path", str(sym), "query"],
                    ["--path", str(reg / "child.jsonl"), "query"],
                    ["--path", str(unreadable), "query"],
                    ["--path", str(td), "query"],
                    ["--max-bytes", "0", "--path", str(td / "r.jsonl"), "query"],
                    [
                        "--path", str(ro_dir / "r.jsonl"),
                        "record", "--app-id", "com.example.app", "--app-name", "App",
                        "--event-type", "file_open", "--resource", "/tmp/a",
                        "--outcome", "allowed", "--summary", "ok",
                    ],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(APP_RECEIPTS), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"expected exit 2 for {argv}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(str(unreadable), 0o600)
                os.chmod(str(ro_dir), 0o700)


class TestArchiveScanFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("archive_scan_neg_mod", ARCHIVE_SCAN)

    def test_pii_scrub_safe_paths_and_bounded_reads(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                m._check_safe_archive_path(bad)

        with tempfile.TemporaryDirectory(prefix="wcos-ascan-neg-") as tmp:
            td = pathlib.Path(tmp)
            zpath = td / "sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("hello.txt", b"hello")
            reg = td / "reg.bin"
            reg.write_bytes(b"hello")
            sym = td / "sym.zip"
            sym.symlink_to(zpath)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.zip"
            unreadable.write_bytes(zpath.read_bytes())
            os.chmod(str(unreadable), 0o000)

            try:
                with self.assertRaises(TypeError):
                    m.scan_archive_file(str(zpath), "not-callable")
                with self.assertRaises(ValueError):
                    m.scan_archive_file(str(zpath), lambda b: [], max_file_bytes=0)
                with self.assertRaises(ValueError):
                    m._check_safe_archive_path(str(reg / "child.zip"))
                with self.assertRaises(ValueError):
                    m._check_safe_archive_path(str(sym))
                with self.assertRaises(ValueError):
                    m._check_safe_archive_path(str(fifo))
                with self.assertRaises(ValueError):
                    m.scan_archive_file(str(td), lambda b: [])
                with self.assertRaises(PermissionError):
                    m.scan_archive_file(str(unreadable), lambda b: [])
                with self.assertRaises(ValueError):
                    m.scan_archive_file(str(zpath), lambda b: [], max_file_bytes=8)
            finally:
                os.chmod(str(unreadable), 0o600)


class TestExactFileModes(unittest.TestCase):
    def test_file_modes(self) -> None:
        self.assertEqual(stat.S_IMODE(os.lstat(str(ARCHIVE_SCAN)).st_mode), 0o644)
        for p in (AB_SLOT, APP_PERMS, APP_RECEIPTS):
            self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
