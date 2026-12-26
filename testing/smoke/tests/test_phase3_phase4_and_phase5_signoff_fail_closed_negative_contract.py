#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract for Phase 3, 4, and 5 sign-off checkers."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
P3_SCRIPT = REPO / "testing/smoke/phase3_signoff_check.py"
P4_SCRIPT = REPO / "testing/smoke/phase4_signoff_check.py"
P5_SCRIPT = REPO / "testing/phase5/check_phase5_exits.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "aiohttp",
    "httpx",
}


def _offline_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
    }
    return env


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(REPO),
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestPhase345SignoffFailClosedContract(unittest.TestCase):
    def test_01_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (P3_SCRIPT, P4_SCRIPT, P5_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:300], script.name)
            tree = ast.parse(text, filename=str(script))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            self.assertFalse(
                imports & FORBIDDEN_NET_IMPORTS,
                f"{script.name} imported forbidden network modules: {imports & FORBIDDEN_NET_IMPORTS}",
            )
        sec_json = (REPO / "security/rust-verifier/src/json.rs").read_bytes()
        sh_json = (REPO / "shell/native/src/json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json)

    def test_02_phase3_signoff_check_fail_closed_negative_and_pii_scrub(self) -> None:
        p3 = _load_module("wcos_p3_signoff", P3_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-p3-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            sym = root / "sym_dir"
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym.symlink_to(real_dir)
            fifo = root / "pipe.log"
            os.mkfifo(fifo)

            bad_paths = [
                "",
                "   ",
                "a\x01b",
                str(root / "../escape"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel",
                str(sym),
                str(sym / "sub"),
                str(reg / "nested/child"),
                str(fifo),
            ]
            for bp in bad_paths:
                r = _run(P3_SCRIPT, "--ref-dir", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Unreadable mode-0000 log inside valid ref-dir fails closed (rc=2) without traceback
            noread_dir = root / "noread"
            noread_dir.mkdir()
            pic = noread_dir / "picture.log"
            pic.write_text("DESKTOP-SCREENSHOT: PASS\n", encoding="utf-8")
            pic.chmod(0o000)
            try:
                r = _run(P3_SCRIPT, "--ref-dir", str(noread_dir))
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                pic.chmod(0o600)

            # Invalid CLI flags fail closed (rc=2)
            self.assertEqual(_run(P3_SCRIPT, "--unknown-flag").returncode, 2)
            self.assertEqual(_run(P3_SCRIPT).returncode, 2)

            # PII scrubbing on POSIX and lowercase Windows user paths
            win_sample = "c:" + "\\" + "users" + "\\alice\\secret.log"
            self.assertNotIn("alice", p3._scrub_pii("/home/alice/ref/picture.log"))
            self.assertNotIn("alice", p3._scrub_pii(win_sample))

            # Empty ref-dir fails closed with rc=1 and 0/5 exits (not PASS)
            r_empty = _run(P3_SCRIPT, "--ref-dir", str(real_dir), "--json")
            self.assertEqual(r_empty.returncode, 1)
            data = json.loads(r_empty.stdout)
            self.assertFalse(data["all_passed"])
            self.assertEqual(data["passed"], 0)
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_03_phase4_signoff_check_fail_closed_negative_and_malformed_json(self) -> None:
        p4 = _load_module("wcos_p4_signoff", P4_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-p4-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "run"
            real_dir.mkdir()
            sym = root / "sym_run"
            sym.symlink_to(real_dir)
            fifo = root / "fifo"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "bad\x07path",
                str(root / "../escape"),
                "/proc/version",
                "/dev/zero",
                "/sys/class",
                str(sym),
                str(sym / "child"),
                str(reg / "nested/dir"),
                str(fifo),
            ):
                r = _run(P4_SCRIPT, "--run-dir", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Malformed / non-finite / duplicate-key / bool-count / non-dict JSON in exit6 & exit7 fail closed without crashing
            self.assertFalse(p4.eval_exit6('UPDATE-PRIVACY: SUMMARY {"passed": "bad", "failed": 0, "phase4_exit6": true}')["passed"])
            self.assertFalse(p4.eval_exit6('UPDATE-PRIVACY: SUMMARY {"passed": true, "failed": false, "phase4_exit6": true}')["passed"])
            self.assertFalse(p4.eval_exit6('UPDATE-PRIVACY: SUMMARY {"passed": 7, "passed": 7, "failed": 0, "phase4_exit6": true}')["passed"])
            self.assertFalse(p4.eval_exit6('UPDATE-PRIVACY: SUMMARY {"passed": NaN, "failed": 0, "phase4_exit6": true}')["passed"])
            self.assertFalse(p4.eval_exit7("[1, 2, 3]")["passed"])
            self.assertFalse(p4.eval_exit7('{"pass": true, "fail": 0, "skip": 0, "timeout": 0}')["passed"])
            self.assertFalse(p4.eval_exit7('{"pass": "nope", "fail": 0}')["passed"])
            self.assertFalse(p4.eval_exit7('{"pass": 1, "pass": 1, "fail": 0}')["passed"])
            self.assertFalse(p4.eval_exit7('{"pass": NaN, "fail": 0}')["passed"])

            # End-to-end CLI on directory with corrupt/symlink logs fails closed (rc=1, zero traceback)
            (real_dir / "exits124.log").write_text('{"checks": NaN}\n', encoding="utf-8")
            (real_dir / "exit3.log").write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            (real_dir / "exit6.log").write_text('UPDATE-PRIVACY: SUMMARY {"passed": "bad", "failed": null, "phase4_exit6": true}\n', encoding="utf-8")
            (real_dir / "smoke_summary.json").write_text("[1, 2, 3]", encoding="utf-8")
            r_bad = _run(P4_SCRIPT, "--run-dir", str(real_dir), "--json")
            self.assertEqual(r_bad.returncode, 1)
            self.assertNotIn("Traceback", r_bad.stderr)
            payload = json.loads(r_bad.stdout)
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["passed_exits"], 0)
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_04_phase5_check_exits_fail_closed_negative_and_sidecar(self) -> None:
        p5 = _load_module("wcos_p5_exits", P5_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-p5-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "ev"
            real_dir.mkdir()
            sym = root / "sym_ev"
            sym.symlink_to(real_dir)
            fifo = root / "fifo"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "x\x1fy",
                str(root / "../escape"),
                "/proc/self/status",
                "/dev/null",
                "/sys/devices",
                str(sym),
                str(sym / "sub"),
                str(reg / "nested/ev"),
                str(fifo),
            ):
                r = _run(P5_SCRIPT, "--evidence-dir", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bp!r}, got {r.returncode}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Case-insensitive PII scrubbing
            win_sample = "c:" + "\\" + "users" + "\\bob\\iso.img"
            self.assertNotIn("bob", p5._scrub_pii("/users/bob/iso.img"))
            self.assertNotIn("bob", p5._scrub_pii(win_sample))

            # Malformed / duplicate-key / NaN JSON in evidence-dir fails closed (rc=1, zero traceback)
            (real_dir / "timed_install.json").write_text('{"mode": "alongside", "mode": "alongside"}', encoding="utf-8")
            (real_dir / "dual_boot_runs.json").write_text('{"runs": NaN}', encoding="utf-8")
            r_ev = _run(P5_SCRIPT, "--evidence-dir", str(real_dir), "--json")
            self.assertEqual(r_ev.returncode, 1)
            self.assertNotIn("Traceback", r_ev.stderr)
            report = json.loads(r_ev.stdout)
            self.assertFalse(report["passed"])

            # Mode-0000 .sha256 sidecar fails closed cleanly without uncaught PermissionError
            iso = root / "test.iso"
            iso.write_bytes(b"WCOS-TEST-ISO-BYTES")
            sidecar = root / "test.iso.sha256"
            sidecar.write_text("0" * 64 + "  test.iso\n", encoding="utf-8")
            sidecar.chmod(0o000)
            try:
                ok, detail, _ = p5.verify_live_iso_artifact(iso)
                self.assertFalse(ok)
                self.assertIn("sidecar invalid", detail)
            finally:
                sidecar.chmod(0o600)

            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")


if __name__ == "__main__":
    unittest.main()
