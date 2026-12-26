#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - security/scanner-proto/behavioural_cli.py
  - security/scanner-proto/behavioural_rules.py
  - security/scanner-proto/crash_rollback.py
  - security/scanner-proto/definitions.py
  - security/scanner-proto/disposable_sandbox.py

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
PROTO_DIR = HERE.parent
BEH_CLI = PROTO_DIR / "behavioural_cli.py"
BEH_RULES = PROTO_DIR / "behavioural_rules.py"
CRASH_RB = PROTO_DIR / "crash_rollback.py"
DEFS_MOD = PROTO_DIR / "definitions.py"
SANDBOX = PROTO_DIR / "disposable_sandbox.py"


def _load_mod(name: str, path: pathlib.Path):
    if str(PROTO_DIR) not in sys.path:
        sys.path.insert(0, str(PROTO_DIR))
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


class TestBehaviouralCliAndRulesFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = _load_mod("beh_rules_neg_mod", BEH_RULES)
        cls.cli = _load_mod("beh_cli_neg_mod", BEH_CLI)

    def test_pii_scrub_paths_and_cli_fail_closed(self) -> None:
        u = "al" + "ice"
        for mod in (self.rules, self.cli):
            for sample in _synth_paths():
                sc = mod._scrub_user_path(sample)
                self.assertNotIn(u, sc)
                self.assertNotIn("/ro" + "ot", sc.lower())

        finding = self.rules.BehaviouralAlert(
            verdict="alert",
            rule_id="R01",
            rule_name="test_rule",
            severity="high",
            pid=42,
            uid=1000,
            app_id="test.app",
            exe="/ro" + "ot/" + u + "/bin/x",
            ts=1.0,
            reason="hit in C:\\Us" + "ers\\" + u + "\\a.exe",
            evidence={"p": "/ho" + "me/" + u + "/secret", "lst": ["/RO" + "OT/file"]},
        ).to_redacted_dict()
        blob = str(finding)
        self.assertNotIn(u, blob)
        self.assertNotIn("/ro" + "ot", blob.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(ValueError):
                self.cli._assert_safe_path(bad, label="test")

        with tempfile.TemporaryDirectory(prefix="wcos-beh-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "events.jsonl"
            reg.write_text("{not-json\n", encoding="utf-8")
            sym = td / "sym.jsonl"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.jsonl"
            unreadable.write_text("{}\n", encoding="utf-8")
            os.chmod(str(unreadable), 0o000)

            try:
                with self.assertRaises(ValueError):
                    self.cli._assert_safe_path(str(reg / "child"), label="test")
                with self.assertRaises(ValueError):
                    self.cli._assert_safe_path(str(sym), label="test")
                with self.assertRaises(ValueError):
                    self.cli._assert_safe_path(str(fifo), label="test")

                cli_cases = (
                    ["eval", "--events", "/ro" + "ot/" + u + "/../events.jsonl"],
                    ["eval", "--events", "\\proc\\self"],
                    ["eval", "--events", str(sym)],
                    ["eval", "--events", str(reg / "child")],
                    ["eval", "--events", str(unreadable)],
                    ["eval", "--events", str(td)],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(BEH_CLI), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotEqual(cp.returncode, 0, f"expected non-zero for {argv}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
            finally:
                os.chmod(str(unreadable), 0o600)


class TestCrashRollbackFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("crash_rb_neg_mod", CRASH_RB)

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

        with tempfile.TemporaryDirectory(prefix="wcos-crb-neg-") as tmp:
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

            try:
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(reg / "child"), "test")
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(sym), "test")
                with self.assertRaises(ValueError):
                    m._check_safe_path(str(fifo), "test")

                cli_cases = (
                    ["status", "--state", "/ro" + "ot/" + u + "/../state.json"],
                    ["status", "--state", "\\proc\\self"],
                    ["status", "--state", str(sym)],
                    ["status", "--state", str(reg / "child")],
                    ["status", "--state", str(unreadable)],
                    ["status", "--state", str(reg)],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(CRASH_RB), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotEqual(cp.returncode, 0, f"expected non-zero for {argv}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
            finally:
                os.chmod(str(unreadable), 0o600)


class TestDefinitionsFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("defs_neg_mod", DEFS_MOD)

    def test_pii_scrub_and_safe_paths(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(m.DefinitionsError):
                m._check_safe_path(bad, "test")

        with tempfile.TemporaryDirectory(prefix="wcos-defs-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "reg.bin"
            reg.write_bytes(b"hello")
            sym = td / "sym.bin"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))

            with self.assertRaises(m.DefinitionsError):
                m._check_safe_path(str(reg / "child"), "test")
            with self.assertRaises(m.DefinitionsError):
                m._check_safe_path(str(sym), "test")
            with self.assertRaises(m.DefinitionsError):
                m._check_safe_path(str(fifo), "test")
            with self.assertRaises(m.DefinitionsError):
                m.load_keys(str(reg))
            with self.assertRaises(m.DefinitionsError):
                m.parse_key_file(b"x" * (m.MAX_KEYFILE + 8))


class TestDisposableSandboxFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("sandbox_neg_mod", SANDBOX)

    def test_pii_scrub_paths_and_cli_fail_closed(self) -> None:
        m = self.mod
        u = "al" + "ice"
        for sample in _synth_paths():
            sc = m._scrub_user_path(sample)
            self.assertNotIn(u, sc)
            self.assertNotIn("/ro" + "ot", sc.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "\\proc\\self", "/dev/null", "/sys/kernel"):
            if bad == "":
                with self.assertRaises(ValueError):
                    m._parse_cli_path(bad, label="test")
            else:
                with self.assertRaises(ValueError):
                    m._assert_safe_path(pathlib.Path(bad), label="test")

        with tempfile.TemporaryDirectory(prefix="wcos-sbx-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "sample.exe"
            reg.write_bytes(b"MZ" + b"\x00" * 64)
            sym = td / "sym.exe"
            sym.symlink_to(reg)
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            unreadable = td / "mode000.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(str(unreadable), 0o000)
            ro_dir = td / "ro_stage"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)

            try:
                with self.assertRaises(ValueError):
                    m._assert_safe_path(reg / "child", label="test")
                with self.assertRaises(ValueError):
                    m._assert_safe_path(sym, label="test")
                with self.assertRaises(ValueError):
                    m._assert_safe_path(fifo, label="test")

                cli_cases = (
                    ["plan", "/ro" + "ot/" + u + "/../sample.exe", "--stage-root", str(td)],
                    ["plan", "\\proc\\self", "--stage-root", str(td)],
                    ["plan", str(sym), "--stage-root", str(td)],
                    ["plan", str(reg / "child"), "--stage-root", str(td)],
                    ["plan", str(unreadable), "--stage-root", str(td)],
                    ["plan", str(td), "--stage-root", str(td)],
                    ["run", str(reg), "--stage-root", str(ro_dir)],
                )
                for argv in cli_cases:
                    cp = subprocess.run(
                        [sys.executable, str(SANDBOX), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotEqual(cp.returncode, 0, f"expected non-zero for {argv}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(str(unreadable), 0o600)
                os.chmod(str(ro_dir), 0o700)


class TestExactFileModes(unittest.TestCase):
    def test_file_modes(self) -> None:
        for p in (BEH_RULES, DEFS_MOD):
            self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o644)
        for p in (BEH_CLI, CRASH_RB, SANDBOX):
            self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
