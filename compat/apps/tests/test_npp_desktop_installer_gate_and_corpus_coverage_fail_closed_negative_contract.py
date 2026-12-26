#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/desktop/npp_desktop_test.py
- compat/apps/gate_installer/installer_gate_test.py
- compat/peloader/tools/corpus_coverage.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU,
zero network, and zero host-state mutation.
"""

from __future__ import annotations

import ast
import hashlib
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

NPP_SCRIPT = REPO_ROOT / "compat" / "apps" / "desktop" / "npp_desktop_test.py"
INST_GATE_SCRIPT = REPO_ROOT / "compat" / "apps" / "gate_installer" / "installer_gate_test.py"
CORPUS_COV_SCRIPT = REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py"
PELOAD_BIN = REPO_ROOT / "compat" / "peloader" / "build" / "wcos-peload"
HELLO_MIN_EXE = REPO_ROOT / "compat" / "peloader" / "fixtures" / "bin" / "hello_min.exe"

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
        "/" + "home" + "/sampleuser/secret.log",
        "/" + "Users" + "/sampleuser/secret.log",
        "/" + "root" + "/secret.log",
        "/" + "media" + "/sampleuser/usb",
        win_prefix,
    ]


def _make_ppm(w: int, h: int, rgb_fn) -> bytes:
    header = f"P6\n{w} {h}\n255\n".encode("ascii")
    body = bytearray(w * h * 3)
    idx = 0
    for y in range(h):
        for x in range(w):
            r, g, b = rgb_fn(x, y)
            body[idx] = r
            body[idx + 1] = g
            body[idx + 2] = b
            idx += 3
    return header + bytes(body)


class TestNppDesktopInstallerGateAndCorpusCoverageFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (NPP_SCRIPT, INST_GATE_SCRIPT, CORPUS_COV_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:400], f"missing SPDX header: {script}")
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

    def test_02_npp_desktop_test_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps.desktop import guest_npp, npp_desktop_test

        for sample in _sample_user_paths():
            scrubbed = npp_desktop_test._scrub_user_paths(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        # No image -> clean SKIP 77
        proc_skip = _run_py(NPP_SCRIPT, [])
        self.assertEqual(proc_skip.returncode, 77)
        self.assertNotIn("Traceback", proc_skip.stderr)

        # Invalid CLI flags & timeout bounds -> rc=2
        for bad_args in (["--unknown-flag"], ["--timeout", "0"], ["--timeout", "-5"], ["--timeout", "99999"]):
            proc = _run_py(NPP_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {bad_args}, got {proc.returncode}")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-npp-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "npp.fifo"
            os.mkfifo(str(fifo))

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01dir"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file),
                str(reg_file / "nested"),
                str(root / "does-not-exist"),
            ):
                proc = _run_py(NPP_SCRIPT, ["--verdict-only", bad_p])
                self.assertEqual(proc.returncode, 2, f"--verdict-only {bad_p!r} should exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Unreadable mode-0000 verdict dir -> rc=2
            unreadable_dir = root / "unreadable"
            unreadable_dir.mkdir()
            os.chmod(str(unreadable_dir), 0o000)
            try:
                proc_u = _run_py(NPP_SCRIPT, ["--verdict-only", str(unreadable_dir)])
                self.assertEqual(proc_u.returncode, 2)
                self.assertNotIn("Traceback", proc_u.stderr)
            finally:
                os.chmod(str(unreadable_dir), 0o700)

            # Clean offline verdict baseline: PASS (rc=0)
            ok_dir = root / "verdict_ok"
            ok_dir.mkdir()
            log_lines = [f"NPP-GUEST: CHECK {name} PASS - ok" for name in guest_npp.CHECKS]
            log_lines.append("WCOS-SYSTEMD-OK")
            (ok_dir / "serial.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
            (ok_dir / "before.ppm").write_bytes(_make_ppm(16, 16, lambda x, y: (10, 10, 10)))
            (ok_dir / "after.ppm").write_bytes(
                _make_ppm(16, 16, lambda x, y: ((x * 15) % 256, (y * 15) % 256, ((x + y) * 7) % 256))
            )
            proc_ok = _run_py(NPP_SCRIPT, ["--verdict-only", str(ok_dir)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertIn("NPP-DESKTOP: PASS", proc_ok.stdout)

            # Symlinked serial.log inside verdict dir -> rc=2
            sym_vdir = root / "verdict_sym"
            sym_vdir.mkdir()
            (sym_vdir / "serial.log").symlink_to(ok_dir / "serial.log")
            proc_sl = _run_py(NPP_SCRIPT, ["--verdict-only", str(sym_vdir)])
            self.assertEqual(proc_sl.returncode, 2)
            self.assertNotIn("Traceback", proc_sl.stderr)

    def test_03_installer_gate_test_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps.gate_installer import guest_installer_gate, installer_gate_test

        # No image / no mode -> SKIP 77
        proc_skip = _run_py(INST_GATE_SCRIPT, [])
        self.assertEqual(proc_skip.returncode, 77)
        self.assertNotIn("Traceback", proc_skip.stderr)

        # Invalid CLI flags & numeric bounds -> rc=2
        for bad_args in (
            ["--unknown-flag"],
            ["--deadline", "0"],
            ["--deadline", "-1"],
            ["--deadline", "nan"],
            ["--delay", "-0.5"],
            ["--delay", "inf"],
            ["--timeout", "0"],
            ["--timeout", "99999"],
        ):
            proc = _run_py(INST_GATE_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {bad_args}, got {proc.returncode}")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ig-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "ig.fifo"
            os.mkfifo(str(fifo))

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01dir"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file),
                str(reg_file / "nested"),
            ):
                for flag in ("--verdict-only", "--stage-only"):
                    proc = _run_py(INST_GATE_SCRIPT, [flag, bad_p])
                    self.assertEqual(proc.returncode, 2, f"{flag} {bad_p!r} should exit 2: {proc.stderr}")
                    self.assertNotIn("Traceback", proc.stderr)

            # Unreadable mode-0000 --verdict-only dir -> rc=2
            unreadable_dir = root / "unreadable"
            unreadable_dir.mkdir()
            os.chmod(str(unreadable_dir), 0o000)
            try:
                proc_u = _run_py(INST_GATE_SCRIPT, ["--verdict-only", str(unreadable_dir)])
                self.assertEqual(proc_u.returncode, 2)
                self.assertNotIn("Traceback", proc_u.stderr)
            finally:
                os.chmod(str(unreadable_dir), 0o700)

            # check_dn0006_image rejects unsafe path cleanly
            ok_img, detail_img = installer_gate_test.check_dn0006_image(Path("/proc/self/environ"))
            self.assertFalse(ok_img)
            self.assertIn("refused", detail_img)

            # Clean offline --verdict-only baseline -> PASS (rc=0) + verdict.json mode 0600
            vdir = root / "verdict_ok"
            vdir.mkdir()
            log_lines = [f"INST-GATE: CHECK {req} PASS - ok" for req in guest_installer_gate.REQUIRED_CHECKS]
            for ph in ("baseline", "gate-on"):
                log_lines.append(
                    "INST-GATE: RESULT "
                    + json.dumps({"phase": ph, "install_rc": 0, "verify": {"roundtrip_ok": True}})
                )
            log_lines.append(
                "INST-GATE: RESULT " + json.dumps({"phase": "gate-delay", "install_rc": 0})
            )
            log_lines.append(
                "INST-GATE: RESULT " + json.dumps({"phase": "gate-deny", "deny_reasons": ["deadline_passed"]})
            )
            log_lines.append("INST-GATE: SUMMARY " + json.dumps({"all_ok": True}))
            (vdir / "serial.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

            proc_ok = _run_py(INST_GATE_SCRIPT, ["--verdict-only", str(vdir)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            verdict_json = vdir / "verdict.json"
            self.assertTrue(verdict_json.is_file())
            self.assertEqual(stat.S_IMODE(verdict_json.stat().st_mode), 0o600)
            self.assertTrue(json.loads(verdict_json.read_text(encoding="utf-8"))["passed"])

            # Malformed NaN SUMMARY JSON inside serial.log -> rc=1 (fail-closed)
            vdir_bad = root / "verdict_nan"
            vdir_bad.mkdir()
            (vdir_bad / "serial.log").write_text("INST-GATE: SUMMARY {\"all_ok\": NaN}\n", encoding="utf-8")
            proc_nan = _run_py(INST_GATE_SCRIPT, ["--verdict-only", str(vdir_bad)])
            self.assertEqual(proc_nan.returncode, 1)
            self.assertNotIn("Traceback", proc_nan.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_04_corpus_coverage_fail_closed_and_baseline_contracts(self) -> None:
        from compat.peloader.tools import corpus_coverage

        for sample in _sample_user_paths():
            scrubbed = corpus_coverage._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        proc_bad = _run_py(CORPUS_COV_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-cc-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "cc.fifo"
            os.mkfifo(str(fifo))
            fake_peload = root / "fake-peload"
            fake_peload.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(str(fake_peload), 0o755)
            sym_peload = root / "sym-peload"
            sym_peload.symlink_to(fake_peload)

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01path"),
                str(root / ".." / "escape"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_peload),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file / "nested"),
            ):
                proc = _run_py(CORPUS_COV_SCRIPT, ["--peload", bad_p])
                self.assertEqual(proc.returncode, 2, f"--peload {bad_p!r} should exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # --work pointing to a regular file or unreadable mode-0000 dir -> rc=2
            proc_wf = _run_py(CORPUS_COV_SCRIPT, ["--peload", str(fake_peload), "--work", str(reg_file)])
            self.assertEqual(proc_wf.returncode, 2)
            self.assertNotIn("Traceback", proc_wf.stderr)

            unreadable_work = root / "unreadable_work"
            unreadable_work.mkdir()
            os.chmod(str(unreadable_work), 0o000)
            try:
                proc_wu = _run_py(CORPUS_COV_SCRIPT, ["--peload", str(fake_peload), "--work", str(unreadable_work)])
                self.assertEqual(proc_wu.returncode, 2)
                self.assertNotIn("Traceback", proc_wu.stderr)
            finally:
                os.chmod(str(unreadable_work), 0o700)

            # Corrupt TOML corpus -> rc=2
            bad_toml = root / "bad.toml"
            bad_toml.write_text("[[app]\nbroken = [\n", encoding="utf-8")
            proc_bt = _run_py(
                CORPUS_COV_SCRIPT,
                ["--peload", str(fake_peload), "--work", str(real_dir), "--corpus", str(bad_toml)],
            )
            self.assertEqual(proc_bt.returncode, 2)
            self.assertNotIn("Traceback", proc_bt.stderr)

            # Symlinked binary inside work/apps/ refused before running peload -> rc=2
            mini_corpus = root / "mini.toml"
            mini_corpus.write_text(
                '[[app]]\nid = "hello-min"\nname = "Hello Min"\nfile = "hello_min.exe"\n',
                encoding="utf-8",
            )
            sym_work = root / "sym_work"
            (sym_work / "apps").mkdir(parents=True)
            (sym_work / "apps" / "hello_min.exe").symlink_to(HELLO_MIN_EXE)
            proc_sb = _run_py(
                CORPUS_COV_SCRIPT,
                ["--peload", str(fake_peload), "--work", str(sym_work), "--corpus", str(mini_corpus)],
            )
            self.assertEqual(proc_sb.returncode, 2)
            self.assertNotIn("Traceback", proc_sb.stderr)

            # Read-only --out dir -> rc=2
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc_ro = _run_py(
                    CORPUS_COV_SCRIPT,
                    [
                        "--peload",
                        str(fake_peload),
                        "--work",
                        str(real_dir),
                        "--corpus",
                        str(mini_corpus),
                        "--json",
                        "--out",
                        str(ro_dir / "cov.json"),
                    ],
                )
                self.assertEqual(proc_ro.returncode, 2)
                self.assertNotIn("Traceback", proc_ro.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Clean offline baseline using prebuilt wcos-peload + hello_min.exe fixture
            if PELOAD_BIN.is_file() and os.access(str(PELOAD_BIN), os.X_OK) and HELLO_MIN_EXE.is_file():
                ok_work = root / "ok_work"
                (ok_work / "apps").mkdir(parents=True)
                dst_exe = ok_work / "apps" / "hello_min.exe"
                dst_exe.write_bytes(HELLO_MIN_EXE.read_bytes())
                out_json = root / "cov.json"
                proc_ok = _run_py(
                    CORPUS_COV_SCRIPT,
                    [
                        "--peload",
                        str(PELOAD_BIN),
                        "--work",
                        str(ok_work),
                        "--corpus",
                        str(mini_corpus),
                        "--json",
                        "--out",
                        str(out_json),
                    ],
                )
                self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
                self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
                data = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(data["schema"], "wcos-peload/corpus-coverage-v1")
                self.assertEqual(data["summary"]["parsed"], 1)
                self.assertEqual(data["apps"][0]["sha256"], hashlib.sha256(dst_exe.read_bytes()).hexdigest())

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")


if __name__ == "__main__":
    unittest.main()
