#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
- compat/launcher/phase5_compat_preflight.py
- compat/launcher/wcos_scan.py
- compat/peloader/tools/corpus_coverage.py

Runs under HOME=/nonexistent with zero PYTHONPATH and zero network access,
verifying SPDX headers, zero network imports, clean baselines, fail-closed
exits/exceptions, user-path scrubbing, and zero target mutation.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
PREFLIGHT_PY = REPO_ROOT / "compat" / "launcher" / "phase5_compat_preflight.py"
WCOS_SCAN_PY = REPO_ROOT / "compat" / "launcher" / "wcos_scan.py"
CORPUS_COV_PY = REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py"
PELOAD_BIN = REPO_ROOT / "compat" / "peloader" / "build" / "wcos-peload"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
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
    }
)


def _offline_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["LC_ALL"] = "C.UTF-8"
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".", 1)[0])
    return found


class TestPhase5PreflightWcosScanAndCorpusCoverageFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (PREFLIGHT_PY, WCOS_SCAN_PY, CORPUS_COV_PY):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing MPL-2.0 SPDX in {script.name}")
            imports = _top_level_imports(script)
            net_hits = sorted(imports & FORBIDDEN_NET_MODULES)
            self.assertEqual(net_hits, [], f"forbidden network imports in {script.name}: {net_hits}")

    def test_02_phase5_compat_preflight_negative_edge_cases(self) -> None:
        pf = _load_module(PREFLIGHT_PY, "wcos_test_phase5_preflight")

        with tempfile.TemporaryDirectory(prefix="wcos-p5-neg-") as tmp:
            td = Path(tmp)
            out_ok = td / "evidence.json"
            bundle_ok = td / "bundle"
            r_ok = _run_py(PREFLIGHT_PY, "--out", str(out_ok), "--bundle-dir", str(bundle_ok), "--json")
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
            self.assertEqual(list(td.glob(".*.tmp.*")), [])
            ev = json.loads(r_ok.stdout)
            self.assertEqual(ev["schema"], "wcos-phase5-compat-preflight-v1")
            self.assertTrue(ev["ok"])

            sentinel = td / "sentinel.json"
            sentinel.write_text("PREFLIGHT_SENTINEL\n", encoding="utf-8")
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.json"
            sym_file.symlink_to(sentinel)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            try:
                for flag in ("--windows-profile", "--bundle-dir", "--out"):
                    for label, bad_p in (
                        ("symlink_file", str(sym_file)),
                        ("symlink_parent", str(sym_dir / "item")),
                        ("fifo", str(fifo_path)),
                        ("nested_non_dir_anc", str(reg_file / "a" / "b")),
                        ("traversal", f"{td}/../escape"),
                        ("proc", "/proc/version"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel"),
                        ("whitespace", "   "),
                        ("ctrl_char", f"{td}/bad\x07"),
                    ):
                        r = _run_py(PREFLIGHT_PY, flag, bad_p)
                        self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                for label, bad_out in (("directory", str(real_dir)), ("readonly_parent", str(ro_dir / "out.json"))):
                    r = _run_py(PREFLIGHT_PY, "--out", bad_out)
                    self.assertEqual(r.returncode, 2, f"--out {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # User-path scrubbing on CLI stderr.
                fake_home = "/" + "home" + "/frank/private/../escape.json"
                r_scrub = _run_py(PREFLIGHT_PY, "--out", fake_home)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("frank", r_scrub.stderr)

                # Python API fails closed on unsafe/corrupt compat_center_path.
                trunc_cc = td / "trunc_cc.json"
                trunc_cc.write_text('{"format": 1, "apps": [', encoding="utf-8")
                for bad_cc in (sym_file, Path(f"{td}/../cc.json"), Path("/dev/null")):
                    with self.assertRaises(ValueError):
                        pf.run_phase5_compat_preflight(compat_center_path=bad_cc)
                dup_cc = td / "dup_cc.json"
                dup_cc.write_text("{\"format\": 1, \"format\": 2, \"apps\": []}\n", encoding="utf-8")
                nan_cc = td / "nan_cc.json"
                nan_cc.write_text("{\"format\": NaN, \"apps\": []}\n", encoding="utf-8")
                for bad_json_cc in (trunc_cc, dup_cc, nan_cc):
                    with self.assertRaises(ValueError):
                        pf.run_phase5_compat_preflight(compat_center_path=bad_json_cc)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "PREFLIGHT_SENTINEL\n")
            finally:
                try:
                    os.chmod(ro_dir, 0o700)
                except OSError:
                    pass

    def test_03_wcos_scan_negative_edge_cases(self) -> None:
        ws = _load_module(WCOS_SCAN_PY, "wcos_test_wcos_scan")

        # bus_settings outside test switch refuses any test env var (even empty).
        self.assertEqual(ws.bus_settings(False, {}), (ws.SYSTEM_BUS, ws.SCAN_TIMEOUT))
        for var in (ws.ADDRESS_VAR, ws.TIMEOUT_VAR):
            with self.assertRaises(ws.NotAllowed):
                ws.bus_settings(False, {var: ""})
            with self.assertRaises(ws.NotAllowed):
                ws.bus_settings(False, {var: "1"})

        # bus_settings under test switch validates address & finite timeout in (0, 30].
        self.assertEqual(
            ws.bus_settings(True, {ws.ADDRESS_VAR: "unix:path=/tmp/test.sock", ws.TIMEOUT_VAR: "5.5"}),
            ("unix:path=/tmp/test.sock", 5.5),
        )
        for bad_addr in ("unix:path=/tmp/a\x00b", "unix:path=/tmp/a\nb", "unix:path=/tmp/a\x07b"):
            with self.assertRaises(ws.NotAllowed):
                ws.bus_settings(True, {ws.ADDRESS_VAR: bad_addr})
        for bad_to in ("0", "-1", "30.1", "nan", "inf", "-inf", "abc", ""):
            with self.assertRaises(ws.NotAllowed):
                ws.bus_settings(True, {ws.TIMEOUT_VAR: bad_to})

        # printable escapes control characters.
        esc = ws.printable("evil\n\r\x07\x7fname")
        self.assertNotIn("\n", esc)
        self.assertNotIn("\r", esc)
        self.assertIn("\\x0a", esc)
        self.assertIn("\\x07", esc)

        # ScanHook refuses recheck/confirm without prior clean scan.
        hook = ws.ScanHook("/tmp/unused.exe", {"exe_path": "/tmp/unused.exe", "purpose": ws.PURPOSE})
        with self.assertRaises(ws.Blocked):
            hook.recheck()
        with self.assertRaises(ws.Blocked):
            hook.confirm()

        # validate() fail-closed on malformed or contradictory D-Bus replies.
        class _FakeVariant:
            def __init__(self, signature: str, value: Any) -> None:
                self.signature = signature
                self.value = value

        def _mk_rep(body_dict: dict[str, Any], sig: str = "a{sv}") -> Any:
            return SimpleNamespace(signature=sig, body=[body_dict])

        good_body = {
            "verdict": _FakeVariant("s", "clean"),
            "sha256": _FakeVariant("s", "0" * 64),
            "detections": _FakeVariant("as", []),
            "defs_version": _FakeVariant("s", "1.0"),
            "reason_code": _FakeVariant("s", "ok"),
        }
        self.assertEqual(ws.validate(_mk_rep(good_body), _FakeVariant)["verdict"], "clean")

        # Wrong signature, missing key, wrong variant sig, unknown verdict, clean-with-detections, non-str detection.
        self.assertIsNone(ws.validate(_mk_rep(good_body, sig="s"), _FakeVariant))
        self.assertIsNone(ws.validate(SimpleNamespace(signature="a{sv}", body=[]), _FakeVariant))
        missing_key = dict(good_body)
        missing_key.pop("sha256")
        self.assertIsNone(ws.validate(_mk_rep(missing_key), _FakeVariant))
        bad_verdict = dict(good_body, verdict=_FakeVariant("s", "allow_always"))
        self.assertIsNone(ws.validate(_mk_rep(bad_verdict), _FakeVariant))
        clean_with_det = dict(good_body, detections=_FakeVariant("as", ["EICAR"]))
        self.assertIsNone(ws.validate(_mk_rep(clean_with_det), _FakeVariant))
        non_str_det = dict(good_body, verdict=_FakeVariant("s", "malicious"), detections=_FakeVariant("as", [123]))
        self.assertIsNone(ws.validate(_mk_rep(non_str_det), _FakeVariant))
        wrong_sig = dict(good_body, defs_version=_FakeVariant("i", 1))
        self.assertIsNone(ws.validate(_mk_rep(wrong_sig), _FakeVariant))

        with tempfile.TemporaryDirectory(prefix="wcos-scan-neg-") as tmp:
            td = Path(tmp)
            good_exe = td / "app.exe"
            good_exe.write_bytes(b"MZ" + b"\x00" * 32)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "in.exe").write_bytes(b"MZ")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_exe = td / "sym.exe"
            sym_exe.symlink_to(good_exe)
            fifo_path = td / "exe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.exe"
            unreadable.write_bytes(b"MZ")
            os.chmod(unreadable, 0o000)

            try:
                # open_exe blocks every unsafe path class.
                for bad_exe in (
                    "",
                    "   ",
                    f"{td}/bad\x07.exe",
                    f"{td}/../escape.exe",
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_exe),
                    str(sym_dir / "in.exe"),
                    str(real_dir),
                    str(fifo_path),
                    str(unreadable),
                    str(td / "missing.exe"),
                    str(good_exe / "a" / "b.exe"),
                ):
                    with self.assertRaises(ws.Blocked, msg=f"expected Blocked for {bad_exe!r}"):
                        ws.open_exe(bad_exe)

                # User-path scrubbing in Blocked.detail.
                fake_home_exe = "/" + "home" + "/erica/private/../evil.exe"
                with self.assertRaises(ws.Blocked) as ctx:
                    ws.open_exe(fake_home_exe)
                self.assertNotIn("erica", ctx.exception.detail)

                # Clean open_exe + recheck baseline and TOCTOU mutation detection.
                fd, ident = ws.open_exe(str(good_exe))
                try:
                    ws.recheck(str(good_exe), fd, ident)
                    # Replace file in-place -> inode changes -> recheck must block.
                    replacement = td / "replacement.exe"
                    replacement.write_bytes(b"MZ" + b"\x01" * 32)
                    os.replace(replacement, good_exe)
                    with self.assertRaises(ws.Blocked) as rctx:
                        ws.recheck(str(good_exe), fd, ident)
                    self.assertEqual(rctx.exception.reason, "file changed before start")
                finally:
                    os.close(fd)
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass

    def test_04_corpus_coverage_negative_edge_cases(self) -> None:
        cc = _load_module(CORPUS_COV_PY, "wcos_test_corpus_cov")

        # Strict JSON parser rejects truncated, duplicate keys, NaN, Infinity.
        for bad_json in ('{"a": 1', '{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}'):
            with self.assertRaises(ValueError):
                cc._loads_strict_json(bad_json)

        with tempfile.TemporaryDirectory(prefix="wcos-cov-neg-") as tmp:
            td = Path(tmp)
            empty_work = td / "empty_work"
            empty_work.mkdir()
            out_ok = td / "cov.json"
            sentinel = td / "sentinel.md"
            sentinel.write_text("COV_SENTINEL\n", encoding="utf-8")

            # Missing peload returns 77 (SKIP).
            r_skip = _run_py(CORPUS_COV_PY, "--peload", str(td / "no-peload"), "--work", str(empty_work))
            self.assertEqual(r_skip.returncode, 77)

            # Clean baseline when wcos-peload is built.
            if PELOAD_BIN.is_file() and os.access(PELOAD_BIN, os.X_OK):
                r_ok = _run_py(
                    CORPUS_COV_PY,
                    "--peload",
                    str(PELOAD_BIN),
                    "--work",
                    str(empty_work),
                    "--out",
                    str(out_ok),
                    "--json",
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
                self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
                doc = json.loads(out_ok.read_text(encoding="utf-8"))
                self.assertEqual(doc["schema"], "wcos-peload/corpus-coverage-v1")
                self.assertEqual(doc["summary"]["parsed"], 0)

                r_chk_skip = _run_py(
                    CORPUS_COV_PY,
                    "--peload",
                    str(PELOAD_BIN),
                    "--work",
                    str(empty_work),
                    "--check",
                )
                self.assertEqual(r_chk_skip.returncode, 77)

            real_dir = td / "real_dir"
            real_dir.mkdir()
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.toml"
            sym_file.symlink_to(sentinel)
            fifo_path = td / "cov.fifo"
            os.mkfifo(fifo_path)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            bad_toml = td / "bad.toml"
            bad_toml.write_text("[[app]\nid = ", encoding="utf-8")
            dup_toml = td / "dup.toml"
            dup_toml.write_text('x = 1\nx = 2\n', encoding="utf-8")
            bad_utf8 = td / "bad_utf8.toml"
            bad_utf8.write_bytes(b"\xff\xfe\x80")
            unreadable = td / "mode0000.toml"
            unreadable.write_text("app = []\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                # Regression: --peload directory must fail closed (rc=2), never exit 0.
                r_pdir = _run_py(CORPUS_COV_PY, "--peload", str(real_dir), "--work", str(empty_work))
                self.assertEqual(r_pdir.returncode, 2, f"--peload dir: expected rc=2, got {r_pdir.returncode}")
                self.assertNotIn("Traceback", r_pdir.stderr)

                # Unsafe --peload / --work paths -> rc=2.
                for flag in ("--peload", "--work"):
                    for bad_arg in (str(sym_file), f"{td}/../escape", "/proc/version", "/dev/null", "/sys/kernel", "   ", f"{td}/bad\x07"):
                        r = _run_py(CORPUS_COV_PY, flag, bad_arg)
                        self.assertEqual(r.returncode, 2, f"{flag} {bad_arg!r}: expected rc=2, got {r.returncode}")
                        self.assertNotIn("Traceback", r.stderr)

                # Bad --corpus inputs -> rc=2, zero output created.
                if PELOAD_BIN.is_file() and os.access(PELOAD_BIN, os.X_OK):
                    for label, bad_c in (
                        ("missing", str(td / "missing.toml")),
                        ("bad_toml", str(bad_toml)),
                        ("dup_toml", str(dup_toml)),
                        ("invalid_utf8", str(bad_utf8)),
                        ("mode_0000", str(unreadable)),
                        ("symlink_file", str(sym_file)),
                        ("symlink_parent", str(sym_dir / "c.toml")),
                        ("directory", str(real_dir)),
                        ("nested_non_dir_anc", str(reg_file / "a" / "b.toml")),
                        ("traversal", f"{td}/../c.toml"),
                        ("proc", "/proc/version"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel"),
                        ("whitespace", "   "),
                        ("ctrl_char", f"{td}/bad\x07.toml"),
                    ):
                        r = _run_py(
                            CORPUS_COV_PY,
                            "--peload",
                            str(PELOAD_BIN),
                            "--work",
                            str(empty_work),
                            "--corpus",
                            bad_c,
                            "--out",
                            str(td / "never.json"),
                            "--json",
                        )
                        self.assertEqual(r.returncode, 2, f"--corpus {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)
                        self.assertFalse((td / "never.json").exists())

                    # Bad --out targets -> rc=2, sentinel untouched.
                    for label, bad_o in (
                        ("symlink_file", str(sym_file)),
                        ("symlink_parent", str(sym_dir / "out.json")),
                        ("directory", str(real_dir)),
                        ("readonly_parent", str(ro_dir / "out.json")),
                        ("fifo", str(fifo_path)),
                        ("nested_non_dir_anc", str(reg_file / "a" / "b.json")),
                        ("traversal", f"{td}/../out.json"),
                        ("proc", "/proc/self/fd/1"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel/out.json"),
                        ("whitespace", "   "),
                        ("ctrl_char", f"{td}/out\x07.json"),
                    ):
                        r = _run_py(
                            CORPUS_COV_PY,
                            "--peload",
                            str(PELOAD_BIN),
                            "--work",
                            str(empty_work),
                            "--out",
                            bad_o,
                            "--json",
                        )
                        self.assertEqual(r.returncode, 2, f"--out {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "COV_SENTINEL\n")

                # Stderr user-path scrubbing.
                fake_home = "/" + "home" + "/grace/private/../c.toml"
                r_scrub = _run_py(CORPUS_COV_PY, "--corpus", fake_home)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("grace", r_scrub.stderr)
                self.assertIn("<user-path>", r_scrub.stderr)
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
