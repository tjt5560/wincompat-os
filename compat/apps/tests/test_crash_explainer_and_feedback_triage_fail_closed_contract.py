#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract tests for
compat/apps/crash_explainer.py and compat/apps/feedback_triage.py.

Verifies:
  1. Zero network imports and MPL-2.0 SPDX headers in both modules.
  2. crash_explainer.py:
     - Clean exit (exit_code=0) never classified as crash; scanner-blocked
       never suggests bypassing scan; telemetry_enabled=False.
     - Clean HOME=/nonexistent --stderr-file baseline scrubs PII/host-paths/
       tokens and tolerates invalid UTF-8 bytes without leaking raw PII.
     - Fail-closed --stderr-file (rc=2) on missing, symlinked file/parent,
       directory, mode-0000 unreadable, traversal, /proc|/dev|/sys, and
       NUL/control-char/whitespace paths, with user-path scrubbing on stderr.
  3. feedback_triage.py:
     - Clean HOME=/nonexistent baseline (--json --dedupe --out-json --out-md)
       writes mode-0600 JSON & Markdown with zero .tmp.* residue and zero raw
       host-path leaks.
     - Fail-closed ingestion (rc=2) on missing, truncated, invalid-UTF-8,
       duplicate-key, NaN, unredacted-PII, oversized (>16 KiB), mode-0000,
       symlinked file/dir, traversal, /proc|/dev, and NUL/control-char inputs,
       plus malformed/duplicate-key/NaN/symlinked --compat-center files.
     - Fail-closed --out-json and --out-md (rc=2, sentinel untouched) on
       traversal, symlinked file/parent, directory target, /proc|/dev, and
       NUL/control-char/whitespace paths, with user-path scrubbing on stderr.
"""

from __future__ import annotations

import argparse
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
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CRASH_EXPLAINER = REPO_ROOT / "compat" / "apps" / "crash_explainer.py"
FEEDBACK_TRIAGE = REPO_ROOT / "compat" / "apps" / "feedback_triage.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
    "xmlrpc",
    "paramiko",
})

HOST_HOME_PREFIX = "/home/" + "box"


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )


def _valid_report(app_id: str = "7zip-7zr-26.06", status: str = "works", comment: str = "OK") -> dict[str, Any]:
    return {
        "schema": "wcos-compat-report-v1",
        "app_id": app_id,
        "app_version": "24.09",
        "wcos_version": "0.1.0",
        "wine_version": "10.0",
        "gpu_tier": "virtual-kms",
        "observed_status": status,
        "failed_checks": [],
        "alternative_installed": False,
        "comment": comment,
    }


class TestCrashExplainerAndFeedbackTriageFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (CRASH_EXPLAINER, FEEDBACK_TRIAGE):
            self.assertTrue(script.is_file(), f"missing script: {script}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            tree = ast.parse(src, filename=str(script))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            forbidden = sorted(imported & FORBIDDEN_NET_IMPORTS)
            self.assertEqual(forbidden, [], f"{script.name} imports network modules: {forbidden}")

    def test_02_crash_explainer_negative_edge_cases_and_pii_scrubbing(self) -> None:
        mod = _load_module("_wcos_crash_explainer_neg_test", CRASH_EXPLAINER)
        synth_email = "tester" + "@" + "example.invalid"
        synth_token = "ghp_" + "X1y2Z3a4B5c6D7e8F9g0H1i2"
        synth_unix = "/home/" + "alice/crash/stderr.log"
        synth_media = "/run/media/alice/usb/app.exe"
        synth_win = "C:\\" + "Users\\alice\\AppData\\log.txt"
        synth_ip = "192.0.2.55"

        # Clean exit is never a crash
        clean = mod.explain_crash(app_id="7zip-7zr-26.06", exit_code=0, stderr_text="err: something noisy")
        self.assertFalse(clean["is_crash"])
        self.assertEqual(clean["category"], "clean-exit")
        self.assertFalse(clean["telemetry_enabled"])
        self.assertEqual(clean["suggested_fixes"], [])

        # Scanner-blocked never suggests bypassing scan
        blocked = mod.explain_crash(app_id="test-app", exit_code=126, stderr_text="file blocked by scanner (quarantined)")
        self.assertEqual(blocked["category"], "scanner-blocked")
        self.assertEqual([f["target"] for f in blocked["suggested_fixes"]], ["/security-status"])

        with tempfile.TemporaryDirectory(prefix="wcos-crash-explainer-neg-") as td:
            root = pathlib.Path(td)

            # 1. Valid --stderr-file with binary/invalid UTF-8 + PII/secrets scrubs everything
            log_file = root / "crash.log"
            raw_log = (
                b"\xff\xfeimport_dll Library msvcp140.dll failed at "
                + f"{synth_unix} {synth_media} {synth_win} {synth_email} {synth_ip} {synth_token}\n".encode("utf-8")
            )
            log_file.write_bytes(raw_log)
            r_ok = _run_py(
                CRASH_EXPLAINER,
                "--app-id",
                "demo-app",
                "--exit-code",
                "1",
                "--stderr-file",
                str(log_file),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            parsed = json.loads(r_ok.stdout)
            self.assertEqual(parsed["schema"], "wcos-crash-explanation-v1")
            self.assertFalse(parsed["telemetry_enabled"])
            self.assertEqual(parsed["category"], "missing-dll")
            self.assertIn("msvcp140.dll", parsed["detected_dlls"])
            self.assertLessEqual(len(parsed["redacted_excerpt"]), mod.MAX_EXCERPT_CHARS)
            for raw_secret in (synth_email, synth_token, synth_unix, synth_media, synth_win, synth_ip):
                self.assertNotIn(raw_secret, r_ok.stdout)
            self.assertNotIn(HOST_HOME_PREFIX, r_ok.stdout)

            # 2. Negative/edge-case --stderr-file paths fail closed (rc=2)
            sym_file = root / "sym_crash.log"
            sym_file.symlink_to(log_file)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            (real_dir / "nested.log").write_text("err: test", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            unreadable = root / "unreadable.log"
            unreadable.write_text("secret", encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                for bad_sf in (
                    root / "missing.log",
                    sym_file,
                    sym_dir / "nested.log",
                    real_dir,
                    unreadable,
                    root / ".." / "escape.log",
                    pathlib.Path("/proc/version"),
                    pathlib.Path("/dev/null"),
                    pathlib.Path("/sys/kernel/ostype"),
                    pathlib.Path(str(root / "ctrl\x07.log")),
                    pathlib.Path("   "),
                ):
                    r_bad = _run_py(
                        CRASH_EXPLAINER,
                        "--app-id",
                        "demo-app",
                        "--exit-code",
                        "1",
                        "--stderr-file",
                        str(bad_sf),
                    )
                    self.assertEqual(r_bad.returncode, 2, f"expected rc=2 for --stderr-file {bad_sf!r}")
            finally:
                os.chmod(unreadable, 0o600)

            # NUL byte path via Python API
            with self.assertRaises(argparse.ArgumentTypeError):
                mod._raw_cli_path(str(root) + "/bad\x00.log")

            # Synthetic /home/<user> path scrubbed on stderr
            r_home = _run_py(
                CRASH_EXPLAINER,
                "--app-id",
                "demo-app",
                "--exit-code",
                "1",
                "--stderr-file",
                "/home/" + "alice/../escape.log",
            )
            self.assertEqual(r_home.returncode, 2)
            self.assertNotIn("/home/" + "alice", r_home.stderr)
            self.assertIn("/<user-dir>", r_home.stderr)

    def test_03_feedback_triage_negative_edge_cases_and_scrubbing(self) -> None:
        mod = _load_module("_wcos_feedback_triage_neg_test", FEEDBACK_TRIAGE)
        synth_email = "tester" + "@" + "example.invalid"

        with tempfile.TemporaryDirectory(prefix="wcos-feedback-triage-neg-") as td:
            root = pathlib.Path(td)
            in_dir = root / "reports"
            in_dir.mkdir()

            rep1 = in_dir / "r1.json"
            rep1.write_text(json.dumps(_valid_report("7zip-7zr-26.06", "works", "Fast archive.")), encoding="utf-8")
            rep2 = in_dir / "r2.json"
            rep2.write_text(json.dumps(_valid_report("sqlitebrowser-3.13.1-x86", "unstable", "Crashes.")), encoding="utf-8")
            rep1_dup = in_dir / "r1_dup.json"
            rep1_dup.write_text(rep1.read_text(encoding="utf-8"), encoding="utf-8")

            out_json = root / "triage.json"
            out_md = root / "triage.md"

            # 1. Clean offline baseline under HOME=/nonexistent with --dedupe + 0600 atomic writes
            r_ok = _run_py(
                FEEDBACK_TRIAGE,
                str(in_dir),
                "--json",
                "--dedupe",
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            summary = json.loads(r_ok.stdout)
            self.assertEqual(summary["schema"], "wcos-compat-feedback-triage-v1")
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["total_reports"], 2)
            self.assertEqual(summary["duplicates_skipped"], 1)
            self.assertEqual(summary["counts"]["confirmed_works"], 1)
            self.assertEqual(summary["counts"]["known_unstable"], 1)
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_md.stat().st_mode), 0o600)
            self.assertEqual(list(root.glob(".*.tmp.*")), [])
            self.assertNotIn(HOST_HOME_PREFIX, r_ok.stdout)
            self.assertNotIn(HOST_HOME_PREFIX, out_json.read_text(encoding="utf-8"))
            self.assertNotIn(HOST_HOME_PREFIX, out_md.read_text(encoding="utf-8"))

            # 2. Malformed / corrupt / duplicate-key / NaN / PII / oversized / symlinked report inputs fail closed
            trunc_r = root / "trunc.json"
            trunc_r.write_text('{"schema": "wcos-compat-report-v1"', encoding="utf-8")

            bad_utf8_r = root / "bad_utf8.json"
            bad_utf8_r.write_bytes(b"\xff\xfe\xfd")

            base_body = json.dumps(_valid_report())
            dup_key_r = root / "dup_key.json"
            dup_key_r.write_text('{"schema": "wcos-compat-report-v1", ' + base_body[1:], encoding="utf-8")

            nan_r = root / "nan.json"
            nan_r.write_text(
                base_body.replace('"alternative_installed": false', '"alternative_installed": NaN'),
                encoding="utf-8",
            )

            pii_r = root / "pii.json"
            pii_r.write_text(json.dumps(_valid_report(comment=f"leaked {synth_email}")), encoding="utf-8")

            oversized_r = root / "oversized.json"
            oversized_r.write_bytes(b"{" + b" " * (mod.MAX_REPORT_BYTES + 128) + b"}")

            sym_r = root / "sym_report.json"
            sym_r.symlink_to(rep1)

            sym_in_dir = root / "sym_in_dir"
            sym_in_dir.symlink_to(in_dir)

            dir_with_sym = root / "dir_with_sym"
            dir_with_sym.mkdir()
            (dir_with_sym / "linked.json").symlink_to(rep1)

            unreadable_r = root / "unreadable.json"
            unreadable_r.write_text(base_body, encoding="utf-8")
            os.chmod(unreadable_r, 0o000)

            try:
                for bad_in in (
                    root / "missing.json",
                    trunc_r,
                    bad_utf8_r,
                    dup_key_r,
                    nan_r,
                    pii_r,
                    oversized_r,
                    sym_r,
                    sym_in_dir,
                    dir_with_sym,
                    unreadable_r,
                    root / ".." / "escape.json",
                    pathlib.Path("/proc/version"),
                    pathlib.Path("/dev/null"),
                    pathlib.Path(str(root / "ctrl\x07.json")),
                    pathlib.Path("   "),
                ):
                    r_bad = _run_py(FEEDBACK_TRIAGE, str(bad_in))
                    self.assertEqual(r_bad.returncode, 2, f"expected rc=2 for input {bad_in!r}")
            finally:
                os.chmod(unreadable_r, 0o600)

            # NUL byte input via Python API
            with self.assertRaises(ValueError):
                mod.triage_feedback([pathlib.Path(str(root) + "/bad\x00.json")])

            # 3. Malformed / duplicate-key / NaN / symlinked --compat-center fail closed
            cc_trunc = root / "cc_trunc.json"
            cc_trunc.write_text('{"apps": [', encoding="utf-8")
            cc_dup = root / "cc_dup.json"
            cc_dup.write_text('{"apps": [], "apps": []}', encoding="utf-8")
            cc_nan = root / "cc_nan.json"
            cc_nan.write_text('{"apps": [], "count": NaN}', encoding="utf-8")
            cc_sym = root / "cc_sym.json"
            cc_sym.symlink_to(mod.DEFAULT_COMPAT_CENTER)

            for bad_cc in (
                root / "cc_missing.json",
                cc_trunc,
                cc_dup,
                cc_nan,
                cc_sym,
                root / ".." / "cc.json",
                pathlib.Path("/proc/version"),
            ):
                r_cc = _run_py(FEEDBACK_TRIAGE, str(rep1), "--compat-center", str(bad_cc))
                self.assertEqual(r_cc.returncode, 2, f"expected rc=2 for --compat-center {bad_cc!r}")

            # 4. Unsafe --out-json and --out-md paths fail closed (rc=2) with sentinel untouched
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_SENTINEL", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            real_sub = root / "real_sub"
            real_sub.mkdir()
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(real_sub)
            escaped_j = root.parent / f"wcos-escaped-triage-{os.getpid()}.json"
            escaped_m = root.parent / f"wcos-escaped-triage-{os.getpid()}.md"

            for flag, unsafe_target in (
                ("--out-json", root / ".." / escaped_j.name),
                ("--out-md", root / ".." / escaped_m.name),
                ("--out-json", sym_out),
                ("--out-md", sym_out),
                ("--out-json", sym_sub / "triage.json"),
                ("--out-md", sym_sub / "triage.md"),
                ("--out-json", real_sub),
                ("--out-md", real_sub),
                ("--out-json", pathlib.Path("/proc/self/wcos_triage_test.json")),
                ("--out-md", pathlib.Path("/dev/null")),
                ("--out-json", pathlib.Path(str(root / "ctrl\x07.json"))),
                ("--out-md", pathlib.Path("   ")),
            ):
                r_out = _run_py(FEEDBACK_TRIAGE, str(rep1), flag, str(unsafe_target))
                self.assertEqual(r_out.returncode, 2, f"expected rc=2 for {flag} {unsafe_target!r}")

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_SENTINEL")
            self.assertFalse(escaped_j.exists())
            self.assertFalse(escaped_m.exists())

            # NUL byte output path via Python API
            with self.assertRaises(ValueError):
                mod._atomic_write_text(pathlib.Path(str(root) + "/out\x00.json"), "{}\n")

            # Synthetic /home/<user> path scrubbed on stderr
            r_home_out = _run_py(
                FEEDBACK_TRIAGE,
                str(rep1),
                "--out-json",
                "/home/" + "alice/../escape.json",
            )
            self.assertEqual(r_home_out.returncode, 2)
            self.assertNotIn("/home/" + "alice", r_home_out.stderr)
            self.assertIn("<user-path>", r_home_out.stderr)


if __name__ == "__main__":
    unittest.main()
