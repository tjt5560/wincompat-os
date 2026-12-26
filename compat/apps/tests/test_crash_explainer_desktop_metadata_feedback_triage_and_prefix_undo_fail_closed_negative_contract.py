#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/crash_explainer.py
- compat/apps/desktop_metadata.py
- compat/apps/feedback_triage.py
- compat/apps/prefix_undo.py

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

CE_SCRIPT = REPO_ROOT / "compat" / "apps" / "crash_explainer.py"
DM_SCRIPT = REPO_ROOT / "compat" / "apps" / "desktop_metadata.py"
FT_SCRIPT = REPO_ROOT / "compat" / "apps" / "feedback_triage.py"
PU_SCRIPT = REPO_ROOT / "compat" / "apps" / "prefix_undo.py"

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


class TestCrashDesktopFeedbackAndPrefixUndoFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (CE_SCRIPT, DM_SCRIPT, FT_SCRIPT, PU_SCRIPT):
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

    def test_02_crash_explainer_fail_closed_and_baseline(self) -> None:
        from compat.apps import crash_explainer

        for sample in _sample_user_paths():
            scrubbed = crash_explainer._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)
            red = json.dumps(crash_explainer.explain_crash(app_id="demo", exit_code=1, stderr_text=f"crash at {sample}"))
            self.assertNotIn("sampleuser", red)
            self.assertNotIn("/root/", red)

        proc_bad = _run_py(CE_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ce-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("err: missing dll foo.dll\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = root / "sym.log"
            sym_file.symlink_to(reg_file)
            fifo = root / "ce.fifo"
            os.mkfifo(str(fifo))

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01.log"),
                str(root / ".." / "escape.log"),
                "..\\escape.log",
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_file),
                str(sym_dir / "err.log"),
                str(fifo),
                str(real_dir),
                str(reg_file / "nested.log"),
            ):
                proc = _run_py(CE_SCRIPT, ["--stderr-file", bad_p])
                self.assertEqual(proc.returncode, 2, f"--stderr-file {bad_p!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            m0_f = root / "m0.log"
            m0_f.write_text("err\n", encoding="utf-8")
            os.chmod(str(m0_f), 0o000)
            try:
                proc_m0 = _run_py(CE_SCRIPT, ["--stderr-file", str(m0_f)])
                self.assertEqual(proc_m0.returncode, 2)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(m0_f), 0o600)

            proc_ok = _run_py(CE_SCRIPT, ["--app-id", "demo", "--exit-code", "126", "--stderr-file", str(reg_file)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            out = json.loads(proc_ok.stdout)
            self.assertIn("category", out)

    def test_03_desktop_metadata_fail_closed_and_baseline(self) -> None:
        from compat.apps import desktop_metadata

        for sample in _sample_user_paths():
            scrubbed = desktop_metadata._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        proc_bad = _run_py(DM_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-dm-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "dm.fifo"
            os.mkfifo(str(fifo))
            sym_cc = root / "sym_cc.json"
            sym_cc.symlink_to(REPO_ROOT / "compat" / "apps" / "compat_center.json")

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
                proc = _run_py(DM_SCRIPT, ["--compat-center", bad_p])
                self.assertEqual(proc.returncode, 2, f"--compat-center {bad_p!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt JSON (NaN, dup key, non-dict) -> rc=2
            for label, payload in (
                ("nan", '{"apps": [], "x": NaN}'),
                ("dup", '{"apps": [], "apps": []}'),
                ("list", '[1, 2, 3]'),
            ):
                bad_cc = root / f"cc_{label}.json"
                bad_cc.write_text(payload, encoding="utf-8")
                proc_cc = _run_py(DM_SCRIPT, ["--compat-center", str(bad_cc)])
                self.assertEqual(proc_cc.returncode, 2)
                self.assertNotIn("Traceback", proc_cc.stderr)

            # Clean baseline
            proc_ok = _run_py(DM_SCRIPT, ["--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    def test_04_feedback_triage_fail_closed_and_baseline(self) -> None:
        from compat.apps import feedback_triage

        for sample in _sample_user_paths():
            scrubbed = feedback_triage._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], []):
            proc = _run_py(FT_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ft-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "ft.fifo"
            os.mkfifo(str(fifo))
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)

            # Non-dict compat_center.json -> rc=2 (no AttributeError)
            bad_cc = root / "cc_list.json"
            bad_cc.write_text("[1, 2, 3]\n", encoding="utf-8")
            valid_rep = root / "rep.json"
            valid_rep.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-report-v1",
                        "app_id": "7zip-7zr-26.06",
                        "app_version": "26.06",
                        "wcos_version": "0.1.0",
                        "wine_version": "10.0",
                        "gpu_tier": "Full",
                        "observed_status": "works",
                        "failed_checks": [],
                        "alternative_installed": False,
                        "comment": "clean",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            proc_cc = _run_py(FT_SCRIPT, ["--compat-center", str(bad_cc), str(valid_rep)])
            self.assertEqual(proc_cc.returncode, 2)
            self.assertNotIn("Traceback", proc_cc.stderr)

            # Unsafe --out-json targets -> rc=2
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
                proc = _run_py(FT_SCRIPT, ["--out-json", bad_out, str(valid_rep)])
                self.assertEqual(proc.returncode, 2, f"--out-json {bad_out!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Clean offline baseline
            good_out = root / "triage.json"
            proc_ok = _run_py(FT_SCRIPT, ["--json", "--out-json", str(good_out), str(valid_rep)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(stat.S_IMODE(good_out.stat().st_mode), 0o600)
            self.assertEqual(json.loads(proc_ok.stdout)["total_reports"], 1)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_05_prefix_undo_fail_closed_and_baseline(self) -> None:
        from compat.apps import prefix_undo

        for sample in _sample_user_paths():
            scrubbed = prefix_undo._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], [], ["list"]):
            proc = _run_py(PU_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-pu-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pu.fifo"
            os.mkfifo(str(fifo))

            for bad_root in (
                "",
                "   ",
                str(root / "bad\x01root"),
                str(root / ".." / "escape"),
                "..\\escape",
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file / "nested"),
            ):
                proc = _run_py(PU_SCRIPT, ["--state-root", bad_root, "list", "demo-app"])
                self.assertEqual(proc.returncode, 2, f"--state-root {bad_root!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Unreadable mode-0000 snapshots dir -> list fails closed (rc=2)
            m0_state = root / "m0_state"
            snaps_dir = m0_state / "snapshots" / "demo-app"
            snaps_dir.mkdir(parents=True)
            os.chmod(str(snaps_dir), 0o000)
            try:
                proc_m0 = _run_py(PU_SCRIPT, ["--state-root", str(m0_state), "list", "demo-app"])
                self.assertEqual(proc_m0.returncode, 2)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(snaps_dir), 0o700)

            # Clean baseline: create -> list -> verify -> restore -> delete
            state_root = root / "state"
            prefix = state_root / "prefixes" / "demo-app"
            prefix.mkdir(parents=True)
            (prefix / "config.ini").write_text("k=v1\n", encoding="utf-8")

            proc_cr = _run_py(PU_SCRIPT, ["--state-root", str(state_root), "create", "demo-app", "--snapshot-id", "snap-1"])
            self.assertEqual(proc_cr.returncode, 0, proc_cr.stderr)
            proc_ver = _run_py(PU_SCRIPT, ["--state-root", str(state_root), "verify", "demo-app", "snap-1"])
            self.assertEqual(proc_ver.returncode, 0, proc_ver.stderr)
            self.assertTrue(json.loads(proc_ver.stdout)["ok"])
            (prefix / "config.ini").write_text("k=v2\n", encoding="utf-8")
            proc_res = _run_py(PU_SCRIPT, ["--state-root", str(state_root), "restore", "demo-app", "snap-1"])
            self.assertEqual(proc_res.returncode, 0, proc_res.stderr)
            self.assertEqual((prefix / "config.ini").read_text(encoding="utf-8"), "k=v1\n")
            proc_del = _run_py(PU_SCRIPT, ["--state-root", str(state_root), "delete", "demo-app", "snap-1"])
            self.assertEqual(proc_del.returncode, 0, proc_del.stderr)
            self.assertTrue(json.loads(proc_del.stdout)["removed"])


if __name__ == "__main__":
    unittest.main()
