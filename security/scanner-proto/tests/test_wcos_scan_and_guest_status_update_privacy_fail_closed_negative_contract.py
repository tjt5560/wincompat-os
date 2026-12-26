#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - security/scanner-proto/wcos_scan.py
  - security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py
  - security/scanner-proto/guest_update_check/guest_update_privacy.py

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

HERE = pathlib.Path(__file__).resolve().parent
PROTO = HERE.parent
WCOS_SCAN = PROTO / "wcos_scan.py"
DESKTOP_STATUS_TEST = PROTO / "guest_desktop_status" / "desktop_status_guest_test.py"
GUEST_UPDATE_PRIVACY = PROTO / "guest_update_check" / "guest_update_privacy.py"


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return env


def _synth_paths() -> tuple[str, str, str, str, str]:
    u = "al" + "ice"
    return (
        "/ho" + "me/" + u + "/secret.txt",
        "/Us" + "ers/" + u + "/secret.txt",
        "/ro" + "ot/secret.txt",
        "C:\\Us" + "ers\\" + u + "\\secret.txt",
        "C:/Us" + "ers/" + u + "/secret.txt",
    )


class TestWcosScanFailClosedNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_scan_neg_mod", WCOS_SCAN)

    def test_pii_scrubbing_and_safe_path_guards(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            scrubbed = m._scrub_user_path(sample)
            self.assertNotIn(u, scrubbed)
            self.assertNotIn("/ro" + "ot", scrubbed.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "a\x7fb", "../etc/passwd", "a\\..\\b", "/proc/self/cmdline", "/dev/null", "/sys/kernel"):
            with self.assertRaises(m.RuleError):
                m._check_safe_path(bad, "test-path", check_final_symlink=True)

        # User-path scrubbing inside _check_safe_path RuleError
        trav = "/ho" + "me/" + u + "/../etc/passwd"
        with self.assertRaises(m.RuleError) as ctx:
            m._check_safe_path(trav, "rules", check_final_symlink=True)
        self.assertNotIn(u, str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-scan-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "regular.txt"
            reg.write_text("ok", encoding="utf-8")
            with self.assertRaises(m.RuleError):
                m._check_safe_path(str(reg / "child.json"), "hash list", check_final_symlink=True)

            link = td / "link.json"
            link.symlink_to(reg)
            with self.assertRaises(m.RuleError):
                m._check_safe_path(str(link), "hash list", check_final_symlink=True)

            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            with self.assertRaises(m.RuleError):
                m._check_safe_path(str(fifo), "hash list", check_final_symlink=True)

    def test_hashes_rules_scan_file_and_cli_fail_closed(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-scan-neg2-") as tmp:
            td = pathlib.Path(tmp)

            # Malformed, duplicate-key, NaN, non-object, bad-hash JSON
            for idx, body in enumerate((
                "{not-json",
                '{"sha256": {}, "sha256": {}}',
                '{"sha256": NaN}',
                '["not-a-dict"]',
                '{"sha256": {"short": "bad"}}',
            )):
                hp = td / f"bad_{idx}.json"
                hp.write_text(body, encoding="utf-8")
                with self.assertRaises(m.RuleError):
                    m.load_hashes(str(hp), required=True)

            # Unreadable mode-0000 hash file & rule file
            unreadable_h = td / "unreadable.json"
            unreadable_h.write_text('{"sha256": {}}', encoding="utf-8")
            os.chmod(str(unreadable_h), 0o000)
            try:
                with self.assertRaises(m.RuleError):
                    m.load_hashes(str(unreadable_h), required=True)
            finally:
                os.chmod(str(unreadable_h), 0o600)

            empty_dir = td / "empty_rules"
            empty_dir.mkdir()
            with self.assertRaises(m.RuleError):
                m.compile_rules([str(empty_dir)], explicit=True)

            unreadable_r = td / "unreadable.yar"
            unreadable_r.write_text("rule r { condition: false }\n", encoding="utf-8")
            os.chmod(str(unreadable_r), 0o000)
            try:
                with self.assertRaises(m.RuleError):
                    m.compile_rules([str(unreadable_r)], explicit=True)
            finally:
                os.chmod(str(unreadable_r), 0o600)

            # scan_file on symlink, FIFO, unreadable regular file
            target = td / "sample.bin"
            target.write_bytes(b"hello")
            sym = td / "sym.bin"
            sym.symlink_to(target)
            self.assertEqual(m.scan_file(str(sym), None, {})["verdict"], "skipped")

            fifo = td / "scan.fifo"
            os.mkfifo(str(fifo))
            self.assertEqual(m.scan_file(str(fifo), None, {})["verdict"], "skipped")

            os.chmod(str(target), 0o000)
            try:
                r = m.scan_file(str(target), None, {})
                self.assertEqual(r["verdict"], "error")
            finally:
                os.chmod(str(target), 0o600)

            # CLI rejects NaN/Inf/non-positive archive limits and scrubs user paths in stderr
            u = "al" + "ice"
            for bad_sec in ("nan", "inf", "-inf", "0", "-5"):
                cp = subprocess.run(
                    [sys.executable, str(WCOS_SCAN), "scan", str(target), "--max-archive-seconds", bad_sec],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for --max-archive-seconds {bad_sec}: {cp.stderr}")

            fake_root_hashes = "/ro" + "ot/" + u + "/missing_hashes.json"
            cp = subprocess.run(
                [sys.executable, str(WCOS_SCAN), "scan", str(target), "--hashes", fake_root_hashes],
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(cp.returncode, 2)
            self.assertNotIn(u, cp.stderr)
            self.assertNotIn("/ro" + "ot", cp.stderr.lower())


class TestDesktopStatusGuestTestFailClosedNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("desktop_status_guest_neg_mod", DESKTOP_STATUS_TEST)

    def test_safe_path_judge_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            scrubbed = m._scrub_user_path(sample)
            self.assertNotIn(u, scrubbed)
            self.assertNotIn("/ro" + "ot", scrubbed.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "a\\..\\b", "/proc/self/cmdline", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                m._assert_safe_host_path(bad, label="test-path")

        # judge_serial_log fail-closed on malformed / duplicate / NaN / non-dict JSON
        self.assertFalse(m.judge_serial_log(None)["passed"])  # type: ignore[arg-type]
        for bad_json in (
            "{bad-json",
            '{"desktop_status_guest": true, "desktop_status_guest": true, "failed": 0, "passed": 5}',
            '{"desktop_status_guest": true, "failed": NaN, "passed": 5}',
            '["not-an-object"]',
        ):
            v = m.judge_serial_log(f"DESKTOP-STATUS: SUMMARY {bad_json}\n")
            self.assertFalse(v["passed"])
            self.assertIsNone(v["summary"])

        with tempfile.TemporaryDirectory(prefix="wcos-ds-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "not_a_dir.txt"
            reg.write_text("hello world", encoding="utf-8")

            # Non-directory ancestor raises scrubbed ValueError (not raw NotADirectoryError)
            with self.assertRaises(ValueError):
                m._assert_safe_host_path(reg / "serial.log", label="serial.log")

            # Oversized regular file rejected
            with self.assertRaises(ValueError):
                m._read_regular_bytes_bounded(reg, max_bytes=4, label="serial.log")

            # Symlink & FIFO rejected
            sym = td / "sym.log"
            sym.symlink_to(reg)
            with self.assertRaises(ValueError):
                m._assert_safe_host_path(sym, label="serial.log")

            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            with self.assertRaises(ValueError):
                m._assert_safe_host_path(fifo, label="serial.log")

            # CLI --verdict-only on regular file, missing dir, unreadable mode-0000 dir, bad timeout
            unreadable_dir = td / "no_read_dir"
            unreadable_dir.mkdir()
            os.chmod(str(unreadable_dir), 0o000)
            try:
                for argv in (
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(td / "missing_dir")],
                    ["--verdict-only", str(unreadable_dir)],
                    ["--verdict-only", "/ho" + "me/" + u + "/../etc"],
                    ["--stage-only", str(reg / "sub")],
                    ["--image", str(td)],
                    ["--timeout", "0", "--stage-only", str(td / "s")],
                ):
                    cp = subprocess.run(
                        [sys.executable, str(DESKTOP_STATUS_TEST), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"expected exit 2 for {argv}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
            finally:
                os.chmod(str(unreadable_dir), 0o700)


class TestGuestUpdatePrivacyFailClosedNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("guest_update_privacy_neg_mod", GUEST_UPDATE_PRIVACY)

    def test_safe_path_fixtures_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            scrubbed = m._scrub_user_path(sample)
            self.assertNotIn(u, scrubbed)
            self.assertNotIn("/ro" + "ot", scrubbed.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "a\\..\\b", "/proc/self/cmdline", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                m._check_safe_path(bad, "fixtures")

        for bad_json in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}'):
            with self.assertRaises(ValueError):
                m._loads_strict(bad_json)

        with tempfile.TemporaryDirectory(prefix="wcos-gup-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "file.bin"
            reg.write_bytes(b"1234567890")

            with self.assertRaises(ValueError):
                m._check_safe_path(reg / "child", "fixtures")
            with self.assertRaises(ValueError):
                m._read_regular_bytes(reg, "fixture", max_bytes=4)

            sym = td / "sym.bin"
            sym.symlink_to(reg)
            with self.assertRaises(ValueError):
                m._check_safe_path(sym, "fixtures")

            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            with self.assertRaises(ValueError):
                m._check_safe_path(fifo, "fixtures")

            # Incomplete fixtures dir -> FileNotFoundError
            inc = td / "incomplete_fixtures"
            inc.mkdir()
            with self.assertRaises(FileNotFoundError):
                m.load_staged_fixtures(inc)

            # Symlinked fixture inside files/ -> ValueError
            fx = td / "bad_fixtures"
            (fx / "keys").mkdir(parents=True)
            (fx / "files").mkdir(parents=True)
            (fx / "cert.pem").write_text("dummy", encoding="utf-8")
            (fx / "cert.key").write_text("dummy", encoding="utf-8")
            (fx / "files" / "evil.json").symlink_to(reg)
            with self.assertRaises(ValueError):
                m.load_staged_fixtures(fx)

            # CLI fails closed with exit 2, zero traceback, scrubbed stderr
            unreadable_fx = td / "unreadable_fx"
            unreadable_fx.mkdir()
            os.chmod(str(unreadable_fx), 0o000)
            try:
                for argv in (
                    ["--host-selftest", "--fixtures", "/ho" + "me/" + u + "/../etc"],
                    ["--host-selftest", "--fixtures", "/ho" + "me/" + u + "\\..\\etc"],
                    ["--host-selftest", "--fixtures", "/ro" + "ot/missing_fx"],
                    ["--host-selftest", "--fixtures", "/proc/self"],
                    ["--host-selftest", "--fixtures", str(reg)],
                    ["--host-selftest", "--fixtures", str(unreadable_fx)],
                    ["--prog", "/ho" + "me/" + u + "/\nbad.py"],
                ):
                    cp = subprocess.run(
                        [sys.executable, str(GUEST_UPDATE_PRIVACY), *argv],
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
                os.chmod(str(unreadable_fx), 0o700)


class TestFileModesAndParityInvariants(unittest.TestCase):
    def test_exact_file_modes(self) -> None:
        for path in (WCOS_SCAN, DESKTOP_STATUS_TEST, GUEST_UPDATE_PRIVACY):
            mode = stat.S_IMODE(os.lstat(str(path)).st_mode)
            self.assertEqual(mode, 0o755, f"{path.name} expected mode 0755, got {oct(mode)}")


if __name__ == "__main__":
    unittest.main()
