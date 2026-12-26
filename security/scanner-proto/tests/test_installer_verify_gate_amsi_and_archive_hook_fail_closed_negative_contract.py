#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - security/scanner-proto/installer_image_verify.py
  - security/scanner-proto/installer_security_gate.py
  - security/scanner-proto/amsi_stub.py
  - security/scanner-proto/archive_scan_hook.py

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
IMG_VERIFY = PROTO_DIR / "installer_image_verify.py"
SEC_GATE = PROTO_DIR / "installer_security_gate.py"
AMSI_STUB = PROTO_DIR / "amsi_stub.py"
ARC_HOOK = PROTO_DIR / "archive_scan_hook.py"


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
        "/ho" + "me/" + u + "/secret.json",
        "/Us" + "ers/" + u + "/secret.json",
        "/ro" + "ot/secret.json",
        "/RO" + "OT/secret.json",
        "C:\\Us" + "ers\\" + u + "\\secret.json",
        "C:/Us" + "ers/" + u + "/secret.json",
    )


class TestInstallerImageVerifyFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("installer_image_verify_neg_mod", IMG_VERIFY)

    def test_pii_scrub_safe_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(m.InstallerTrustError):
                m._check_safe_path(bad, "test")

        with tempfile.TemporaryDirectory(prefix="wcos-imgv-neg-") as tmp:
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
            huge.write_bytes(b" " * (m.MAX_MANIFEST_BYTES + 16))

            try:
                with self.assertRaises(m.InstallerTrustError):
                    m._check_safe_path(str(reg / "child"), "test")
                with self.assertRaises(m.InstallerTrustError):
                    m._check_safe_path(str(sym), "test")
                with self.assertRaises(m.InstallerTrustError):
                    m._check_safe_path(str(fifo), "test")

                cli_cases = (
                    ["check-privacy", "--file", "/ro" + "ot/" + u + "/missing.json"],
                    ["check-privacy", "--file", str(sym)],
                    ["check-privacy", "--file", str(reg / "child")],
                    ["check-privacy", "--file", str(unreadable)],
                    ["check-privacy", "--file", str(huge)],
                    ["check-privacy", "--file", str(reg)],
                    ["verify", "--bundle", str(td), "--keys", "/ro" + "ot/" + u + "/keys"],
                    ["verify", "--bundle", str(td), "--keys", "\\proc\\self"],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(IMG_VERIFY), *argv],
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


class TestInstallerSecurityGateFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("installer_security_gate_neg_mod", SEC_GATE)

    def test_pii_scrub_safe_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(m.InstallerSecurityGateError):
                m._assert_safe_path(bad, label="test")

        with tempfile.TemporaryDirectory(prefix="wcos-gate-neg-") as tmp:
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
            huge.write_bytes(b" " * (m.MAX_POLICY_BYTES + 16))
            ro_dir = td / "ro_out"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)

            try:
                with self.assertRaises(m.InstallerSecurityGateError):
                    m._assert_safe_path(str(reg / "child"), label="test")
                with self.assertRaises(m.InstallerSecurityGateError):
                    m._assert_safe_path(str(sym), label="test")
                with self.assertRaises(m.InstallerSecurityGateError):
                    m._assert_safe_path(str(fifo), label="test")

                cli_cases = (
                    ["validate-policy", "--policy", "/ro" + "ot/" + u + "/missing.json"],
                    ["validate-policy", "--policy", str(sym)],
                    ["validate-policy", "--policy", str(reg / "child")],
                    ["validate-policy", "--policy", str(unreadable)],
                    ["validate-policy", "--policy", str(huge)],
                    ["validate-policy", "--policy", str(reg)],
                    ["audit-log", "--log", "/ro" + "ot/" + u + "/missing.log"],
                    ["audit-log", "--log", str(sym)],
                    ["export-recovery-key", "--out-dir", str(ro_dir)],
                    ["export-recovery-key", "--out-dir", str(reg)],
                    ["export-recovery-key", "--out-dir", "/ro" + "ot/" + u + "/../out"],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(SEC_GATE), *argv],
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


class TestAmsiStubFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("amsi_stub_neg_mod", AMSI_STUB)

    def test_validation_pii_scrub_and_fail_closed_scans(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        with self.assertRaises(TypeError):
            m.AmsiBrokerStub(scan_fn="not-callable")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            m.AmsiBrokerStub.from_broker(object())
        for bad_max in (0, -1, True, m.MAX_CONFIGURABLE_BUFFER_BYTES + 1):
            with self.assertRaises(ValueError):
                m.AmsiBrokerStub(max_buffer_bytes=bad_max)  # type: ignore[arg-type]

        stub_none = m.AmsiBrokerStub(scan_fn=None, max_buffer_bytes=16)
        v_type = stub_none.scan_buffer("not-bytes", "/ro" + "ot/" + u + "/app")  # type: ignore[arg-type]
        self.assertFalse(v_type.allowed)
        self.assertGreaterEqual(v_type.amsi_result, m.AMSI_RESULT_BLOCKED_BY_ADMIN_START)
        self.assertNotIn(u, v_type.app_name)
        self.assertNotIn("/ro" + "ot", v_type.app_name.lower())

        v_big = stub_none.scan_buffer(b"x" * 32, "app")
        self.assertFalse(v_big.allowed)
        self.assertEqual(v_big.reason_code, "buffer_too_large")

        v_unavail = stub_none.scan_buffer(b"ok", "app")
        self.assertFalse(v_unavail.allowed)
        self.assertEqual(v_unavail.reason_code, "engine_unavailable")

        # Sanitization of detection strings containing /root or control chars
        stub_det = m.AmsiBrokerStub(
            scan_fn=lambda fd, lbl: {"verdict": "malicious", "detections": ["/ro" + "ot/" + u + "/rule\x07"]},
            max_buffer_bytes=64,
        )
        v_det = stub_det.scan_buffer(b"payload", "app")
        self.assertFalse(v_det.allowed)
        self.assertEqual(len(v_det.detections), 1)
        self.assertNotIn(u, v_det.detections[0])
        self.assertNotIn("/ro" + "ot", v_det.detections[0].lower())
        self.assertNotIn("\x07", v_det.detections[0])

        # Invalid fds fail closed
        for bad_fd in (-1, True, 999999):
            v_fd = stub_det.scan_memfd(bad_fd, "app")  # type: ignore[arg-type]
            self.assertFalse(v_fd.allowed)
            self.assertEqual(v_fd.reason_code, "invalid_fd")

        with tempfile.TemporaryDirectory(prefix="wcos-amsi-neg-") as tmp:
            dfd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                v_dir = stub_det.scan_memfd(dfd, "app")
                self.assertFalse(v_dir.allowed)
                self.assertEqual(v_dir.reason_code, "not_regular_file")
            finally:
                os.close(dfd)


class TestArchiveScanHookFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("archive_scan_hook_neg_mod", ARC_HOOK)

    def test_pii_scrub_safe_paths_extract_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad_member in ("", "a\x00b", "C:\\Us" + "ers\\" + u + "\\evil.exe", "/ro" + "ot/" + u + "/evil", "../evil"):
            with self.assertRaises(ValueError) as ctx:
                m.validate_member_name(bad_member)
            self.assertNotIn(u, str(ctx.exception))
            self.assertNotIn("/ro" + "ot", str(ctx.exception).lower())

        for bad_sys in ("\\proc\\self", "/dev/null", "/sys/kernel", "../escape"):
            with self.assertRaises(ValueError):
                m._reject_system_path(pathlib.Path(bad_sys))

        with tempfile.TemporaryDirectory(prefix="wcos-arc-neg-") as tmp:
            td = pathlib.Path(tmp)
            zpath = td / "sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("hello.txt", b"hello")
            reg = td / "not_a_dir"
            reg.write_bytes(b"x")
            sym = td / "sym.zip"
            sym.symlink_to(zpath)
            ro_stage = td / "ro_stage"
            ro_stage.mkdir()
            os.chmod(str(ro_stage), 0o500)
            unreadable = td / "mode000.zip"
            unreadable.write_bytes(zpath.read_bytes())
            os.chmod(str(unreadable), 0o000)

            try:
                with self.assertRaises(TypeError):
                    m.extract_and_scan_member(zpath, "hello.txt", staging_root=td / "st", scanner_fn="bad")  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    m.extract_and_scan_member(zpath, "hello.txt", staging_root=reg, scanner_fn=lambda p: "clean")
                with self.assertRaises(OSError):
                    m.extract_and_scan_member(zpath, "hello.txt", staging_root=ro_stage, scanner_fn=lambda p: "clean")

                stage_ok = td / "stage_ok"
                stage_ok.mkdir()
                with self.assertRaises(PermissionError):
                    m.extract_and_scan_member(zpath, "hello.txt", staging_root=stage_ok, scanner_fn=lambda p: "malicious")
                self.assertEqual(list(stage_ok.iterdir()), [])

                cli_cases = (
                    ["inspect", "/ro" + "ot/" + u + "/missing.zip"],
                    ["inspect", str(sym)],
                    ["inspect", str(unreadable)],
                    ["inspect", str(td)],
                    ["inspect", str(reg)],
                    ["inspect", "\\proc\\self"],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(ARC_HOOK), *argv],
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
                os.chmod(str(ro_stage), 0o700)
                os.chmod(str(unreadable), 0o600)


class TestExactFileModes(unittest.TestCase):
    def test_file_modes(self) -> None:
        self.assertEqual(stat.S_IMODE(os.lstat(str(AMSI_STUB)).st_mode), 0o644)
        for p in (IMG_VERIFY, SEC_GATE, ARC_HOOK):
            self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
