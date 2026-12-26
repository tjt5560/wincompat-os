#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/compat_cli.py
- compat/apps/compat_report.py
- compat/apps/compat_system_check.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU,
zero network, and zero host-state mutation.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

CLI_SCRIPT = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
REP_SCRIPT = REPO_ROOT / "compat" / "apps" / "compat_report.py"
SYS_SCRIPT = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "aiohttp",
    "httpx",
    "xmlrpc",
    "ssl",
}


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _sample_user_paths() -> list[str]:
    win_prefix = "C:" + "\\" + "Users" + "\\" + "sampleuser" + "\\" + "AppData"
    return [
        "/" + "home" + "/sampleuser/secret.json",
        "/" + "Home" + "/sampleuser/secret.json",
        "/" + "Users" + "/sampleuser/secret.json",
        "/" + "root" + "/secret.json",
        "/" + "media" + "/sampleuser/usb",
        "/" + "mnt" + "/sampleuser/usb",
        win_prefix,
    ]


class TestCompatCliReportAndSystemCheckFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (CLI_SCRIPT, REP_SCRIPT, SYS_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], f"missing MPL-2.0 header: {script}")
            tree = ast.parse(text, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")

        shell_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertEqual(shell_json.read_bytes(), sec_json.read_bytes(), "json.rs parity mismatch")

    def test_02_compat_cli_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_cli

        for sample in _sample_user_paths():
            scrubbed = compat_cli._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], [], ["check"]):
            proc = _run_py(CLI_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-cli-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "cli.fifo"
            os.mkfifo(str(fifo))
            sym_cc = root / "sym_cc.json"
            sym_cc.symlink_to(compat_cli.DEFAULT_COMPAT_CENTER)

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01.json"),
                str(root / ".." / "escape.json"),
                "..\\escape.json",
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_cc),
                str(sym_dir / "cc.json"),
                str(fifo),
                str(reg_file / "nested.json"),
            ):
                proc = _run_py(CLI_SCRIPT, ["--compat-center", bad_p, "search", "7-Zip"])
                self.assertEqual(proc.returncode, 2, f"--compat-center {bad_p!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt JSON (NaN, duplicate key, non-dict) -> rc=2
            for label, payload in (
                ("nan", '{"apps": [], "x": NaN}'),
                ("dup", '{"apps": [], "apps": []}'),
                ("list", '[1, 2, 3]'),
            ):
                bad_cc = root / f"cc_{label}.json"
                bad_cc.write_text(payload, encoding="utf-8")
                proc_cc = _run_py(CLI_SCRIPT, ["--compat-center", str(bad_cc), "search", "7-Zip"])
                self.assertEqual(proc_cc.returncode, 2)
                self.assertNotIn("Traceback", proc_cc.stderr)

            # Unreadable mode-0000 compat_center.json -> rc=2
            m0_cc = root / "cc_m0.json"
            m0_cc.write_text('{"apps": []}\n', encoding="utf-8")
            os.chmod(str(m0_cc), 0o000)
            try:
                proc_m0 = _run_py(CLI_SCRIPT, ["--compat-center", str(m0_cc), "search", "7-Zip"])
                self.assertEqual(proc_m0.returncode, 2)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(m0_cc), 0o600)

            # Clean offline baseline: search live compat_center.json
            proc_ok = _run_py(CLI_SCRIPT, ["search", "7-Zip", "--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            hits = json.loads(proc_ok.stdout)
            self.assertIsInstance(hits, list)
            self.assertGreaterEqual(len(hits), 1)

    def test_03_compat_report_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_report

        for sample in _sample_user_paths():
            scrubbed = compat_report._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)
            redacted = compat_report.redact_text(f"seen at {sample}")
            self.assertNotIn("sampleuser", redacted)
            self.assertNotIn("/root/", redacted)

        for bad_args in (["--unknown-flag"], [], ["preview"]):
            proc = _run_py(REP_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-rep-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "rep.fifo"
            os.mkfifo(str(fifo))
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)

            # --write without --opt-in MUST fail closed (rc=2) and not create file
            no_opt = root / "no_opt_in.json"
            proc_no = _run_py(
                REP_SCRIPT,
                ["preview", "--app-id", "demo-app", "--status", "works", "--write", str(no_opt)],
            )
            self.assertEqual(proc_no.returncode, 2)
            self.assertFalse(no_opt.exists())
            self.assertNotIn("Traceback", proc_no.stderr)

            # Unsafe --write targets with --opt-in -> rc=2 and sentinel untouched
            for bad_out in (
                "",
                "   ",
                str(root / "bad\x01.json"),
                str(root / ".." / "escape.json"),
                "..\\escape.json",
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_out),
                str(sym_dir / "out.json"),
                str(fifo),
                str(real_dir),
                str(reg_file / "nested.json"),
            ):
                proc = _run_py(
                    REP_SCRIPT,
                    ["preview", "--app-id", "demo-app", "--status", "works", "--write", bad_out, "--opt-in"],
                )
                self.assertEqual(proc.returncode, 2, f"--write {bad_out!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Read-only parent directory -> rc=2
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc_ro = _run_py(
                    REP_SCRIPT,
                    ["preview", "--app-id", "demo-app", "--status", "works", "--write", str(ro_dir / "r.json"), "--opt-in"],
                )
                self.assertEqual(proc_ro.returncode, 2)
                self.assertNotIn("Traceback", proc_ro.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Verify rejects corrupt JSON (NaN, dup key), mode-0000, and unredacted PII
            for label, payload in (
                ("nan", '{"schema": "wcos-compat-report-v1", "x": NaN}'),
                ("dup", '{"schema": "wcos-compat-report-v1", "schema": "wcos-compat-report-v1"}'),
            ):
                bf = root / f"bad_{label}.json"
                bf.write_text(payload, encoding="utf-8")
                pv = _run_py(REP_SCRIPT, ["verify", str(bf)])
                self.assertEqual(pv.returncode, 1)
                self.assertNotIn("Traceback", pv.stderr)

            m0_f = root / "m0.json"
            m0_f.write_text("{}\n", encoding="utf-8")
            os.chmod(str(m0_f), 0o000)
            try:
                pv_m0 = _run_py(REP_SCRIPT, ["verify", str(m0_f)])
                self.assertEqual(pv_m0.returncode, 1)
                self.assertNotIn("Traceback", pv_m0.stderr)
            finally:
                os.chmod(str(m0_f), 0o600)

            # Clean opt-in export -> mode 0600 -> verify PASS
            good_out = root / "good_report.json"
            proc_ok = _run_py(
                REP_SCRIPT,
                [
                    "preview",
                    "--app-id",
                    "demo-app",
                    "--status",
                    "works",
                    "--comment",
                    "clean note from /" + "root" + "/priv and /" + "mnt" + "/sampleuser/x",
                    "--write",
                    str(good_out),
                    "--opt-in",
                ],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(stat.S_IMODE(good_out.stat().st_mode), 0o600)
            self.assertNotIn("sampleuser", good_out.read_text(encoding="utf-8"))
            self.assertNotIn("/root/", good_out.read_text(encoding="utf-8"))
            proc_v = _run_py(REP_SCRIPT, ["verify", str(good_out)])
            self.assertEqual(proc_v.returncode, 0, proc_v.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_04_compat_system_check_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_system_check

        for sample in _sample_user_paths():
            scrubbed = compat_system_check._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)
            redacted = compat_system_check._redact_path(sample)
            self.assertIsNotNone(redacted)
            self.assertNotIn("sampleuser", str(redacted))
            self.assertNotIn("/root/", str(redacted))

        proc_bad = _run_py(SYS_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-sys-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "sys.fifo"
            os.mkfifo(str(fifo))
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)

            for bad_out in (
                "",
                "   ",
                str(root / "bad\x01.json"),
                str(root / ".." / "escape.json"),
                "..\\escape.json",
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_out),
                str(sym_dir / "out.json"),
                str(fifo),
                str(real_dir),
                str(reg_file / "nested.json"),
            ):
                proc = _run_py(SYS_SCRIPT, ["--json", "--out", bad_out])
                self.assertEqual(proc.returncode, 2, f"--out {bad_out!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Read-only parent directory for --out -> rc=2
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc_ro = _run_py(SYS_SCRIPT, ["--json", "--out", str(ro_dir / "chk.json")])
                self.assertEqual(proc_ro.returncode, 2)
                self.assertNotIn("Traceback", proc_ro.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Clean offline run writing atomic 0600 JSON report
            good_out = root / "syschk.json"
            proc_ok = _run_py(SYS_SCRIPT, ["--json", "--out", str(good_out)])
            self.assertIn(proc_ok.returncode, (0, 1), proc_ok.stderr)
            self.assertEqual(stat.S_IMODE(good_out.stat().st_mode), 0o600)
            data = json.loads(good_out.read_text(encoding="utf-8"))
            self.assertEqual(data["component"], "compat")
            self.assertEqual(len(data["checks"]), 4)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")


if __name__ == "__main__":
    unittest.main()
