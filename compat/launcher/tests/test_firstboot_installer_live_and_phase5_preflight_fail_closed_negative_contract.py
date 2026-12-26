#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract for WCOS launcher preflight modules.

Covers:
  - compat/launcher/firstboot_migrate.py
  - compat/launcher/installer_preflight.py
  - compat/launcher/live_compat_check.py
  - compat/launcher/phase5_compat_preflight.py
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"

FBM_SCRIPT = LAUNCHER_DIR / "firstboot_migrate.py"
IP_SCRIPT = LAUNCHER_DIR / "installer_preflight.py"
LCC_SCRIPT = LAUNCHER_DIR / "live_compat_check.py"
P5_SCRIPT = LAUNCHER_DIR / "phase5_compat_preflight.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "urllib2",
    "http",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ssl",
    "ftplib",
    "smtplib",
})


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
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }
    return env


def _run_py(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )


def _sample_pii_paths() -> list[str]:
    h = "/" + "Home" + "/sampleuser/secret.json"
    r1 = "/" + "root" + "/secret.json"
    r2 = "/" + "ROOT" + "/secret.json"
    w = "C:" + "\\" + "Users" + "\\" + "SampleUser" + "\\" + "secret.json"
    return [h, r1, r2, w]


def _make_synthetic_pe64() -> bytes:
    e_lfanew = 0x80
    buf = bytearray(e_lfanew + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, 0x8664)
    struct.pack_into("<H", buf, e_lfanew + 24, 0x020B)
    return bytes(buf)


class TestLauncherPreflightFailClosedNegativeContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (FBM_SCRIPT, IP_SCRIPT, LCC_SCRIPT, P5_SCRIPT):
            txt = script.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, script.name)
            tree = ast.parse(txt, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script.name} imports {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script.name} imports {top}")

    def test_02_firstboot_migrate_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("firstboot_migrate_neg", FBM_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-fbm-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "pipe.fifo"
            os.mkfifo(str(fifo_path))

            # Unsafe --windows-profile / --compat-center / --out paths fail closed with exit 2
            bad_cases = [
                ["--windows-profile", str(sym_dir)],
                ["--windows-profile", str(sym_dir / "child")],
                ["--windows-profile", str(reg_file / "child")],
                ["--windows-profile", str(root / ".." / "etc")],
                ["--windows-profile", "/dev/null"],
                ["--windows-profile", "/proc/version"],
                ["--windows-profile", str(fifo_path)],
                ["--out", str(real_dir)],
                ["--out", str(sym_dir / "out.json")],
                ["--out", str(reg_file / "out.json")],
                ["--out", "/dev/null"],
                ["--unknown-flag"],
            ]
            for cli_args in bad_cases:
                proc = _run_py(FBM_SCRIPT, cli_args)
                self.assertEqual(proc.returncode, 2, f"{cli_args}: {proc.stderr}")

            # Malformed / NaN / duplicate-key / non-dict compat_center.json fail closed (non-zero, no traceback)
            for name, payload in (
                ("bad.json", "{not-json"),
                ("nan.json", '{"apps": [NaN]}'),
                ("dup.json", '{"apps": [], "apps": []}'),
                ("list.json", '["not-a-dict"]'),
            ):
                bad_cc = root / name
                bad_cc.write_text(payload, encoding="utf-8")
                proc = _run_py(FBM_SCRIPT, ["--compat-center", str(bad_cc), "--json"])
                self.assertNotEqual(proc.returncode, 0, name)
                self.assertNotIn("Traceback", proc.stderr)

            # Unwritable --out parent refuses cleanly and leaves zero temp files
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o500)
            try:
                proc = _run_py(FBM_SCRIPT, ["--out", str(ro_dir / "handoff.json")])
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Baseline success + 0600 atomic write
            out_file = root / "ok-handoff.json"
            proc_ok = _run_py(FBM_SCRIPT, ["--json", "--out", str(out_file)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            data = json.loads(proc_ok.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["schema"], "wcos-firstboot-migrate-v1")
            self.assertEqual(stat.S_IMODE(os.lstat(str(out_file)).st_mode), 0o600)

    def test_03_installer_preflight_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("installer_preflight_neg", IP_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-ip-neg-") as td:
            root = pathlib.Path(td)
            pe_file = root / "demo.exe"
            pe_file.write_bytes(_make_synthetic_pe64())
            sym_file = root / "sym.exe"
            sym_file.symlink_to(pe_file)
            real_dir = root / "dir"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "inst.fifo"
            os.mkfifo(str(fifo_path))
            empty_file = root / "empty.exe"
            empty_file.write_bytes(b"")
            unreadable = root / "unreadable.exe"
            unreadable.write_bytes(_make_synthetic_pe64())
            os.chmod(unreadable, 0o000)

            try:
                bad_targets = [
                    str(sym_file),
                    str(sym_dir / "x.exe"),
                    str(pe_file / "child.exe"),
                    str(root / ".." / "etc" / "passwd"),
                    "/dev/null",
                    "/proc/version",
                    str(fifo_path),
                    str(real_dir),
                    str(empty_file),
                    str(unreadable),
                    "   ",
                    "bad\npath.exe",
                ]
                for target in bad_targets:
                    proc = _run_py(IP_SCRIPT, [target, "--json"])
                    self.assertEqual(proc.returncode, 2, f"{target!r}: {proc.stderr}")
                    self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            proc_unk = _run_py(IP_SCRIPT, ["--unknown-flag"])
            self.assertEqual(proc_unk.returncode, 2)

            # Baseline success on synthetic x64 PE
            proc_ok = _run_py(IP_SCRIPT, [str(pe_file), "--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            res = json.loads(proc_ok.stdout)
            self.assertTrue(res["ok"])
            self.assertEqual(res["arch"], "x64")
            self.assertEqual(res["try_anyway_via"], "wcos-run")

    def test_04_live_compat_check_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("live_compat_check_neg", LCC_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_paths(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-lcc-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "file.txt"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            sym_file = root / "sym.conf"
            sym_file.symlink_to(reg_file)
            fifo_path = root / "conf.fifo"
            os.mkfifo(str(fifo_path))
            unreadable = root / "unreadable.json"
            unreadable.write_text('{"apps": []}', encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                bad_cases = [
                    ["--binfmt", str(sym_file)],
                    ["--binfmt", str(sym_dir / "a.conf")],
                    ["--binfmt", str(reg_file / "a.conf")],
                    ["--binfmt", str(root / ".." / "etc" / "passwd")],
                    ["--binfmt", "/dev/null"],
                    ["--binfmt", str(fifo_path)],
                    ["--compat-center", str(sym_file)],
                    ["--compat-center", str(reg_file / "cc.json")],
                    ["--compat-center", str(real_dir)],
                    ["--compat-center", str(unreadable)],
                    ["--compat-center", "/proc/version"],
                    ["--unknown-flag"],
                ]
                for cli_args in bad_cases:
                    proc = _run_py(LCC_SCRIPT, cli_args)
                    self.assertEqual(proc.returncode, 2, f"{cli_args}: {proc.stderr}")
                    self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            for name, payload in (
                ("bad.json", "{bad"),
                ("nan.json", '{"apps": [NaN]}'),
                ("dup.json", '{"apps": [], "apps": []}'),
                ("list.json", '[]'),
            ):
                bad_cc = root / name
                bad_cc.write_text(payload, encoding="utf-8")
                proc = _run_py(LCC_SCRIPT, ["--compat-center", str(bad_cc)])
                self.assertEqual(proc.returncode, 2, f"{name}: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Baseline success
            proc_ok = _run_py(LCC_SCRIPT, ["--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            res = json.loads(proc_ok.stdout)
            self.assertTrue(res["ok"])
            self.assertTrue(res["binfmt"]["ok"])

    def test_05_phase5_compat_preflight_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("phase5_compat_preflight_neg", P5_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-p5-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "ev.fifo"
            os.mkfifo(str(fifo_path))

            bad_cases = [
                ["--windows-profile", str(sym_dir)],
                ["--windows-profile", str(reg_file / "child")],
                ["--windows-profile", str(root / ".." / "etc")],
                ["--windows-profile", "/dev/null"],
                ["--bundle-dir", str(reg_file)],
                ["--bundle-dir", str(sym_dir / "bundle")],
                ["--bundle-dir", "/proc/version"],
                ["--out", str(real_dir)],
                ["--out", str(sym_dir / "ev.json")],
                ["--out", str(reg_file / "ev.json")],
                ["--out", str(fifo_path)],
                ["--out", "/sys/kernel/notes"],
                ["--unknown-flag"],
            ]
            for cli_args in bad_cases:
                proc = _run_py(P5_SCRIPT, cli_args)
                self.assertEqual(proc.returncode, 2, f"{cli_args}: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Unwritable --out parent refuses cleanly and leaves zero temp files
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o500)
            try:
                proc = _run_py(P5_SCRIPT, ["--out", str(ro_dir / "ev.json")])
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Baseline success + 0600 atomic write
            out_file = root / "ev.json"
            proc_ok = _run_py(P5_SCRIPT, ["--json", "--out", str(out_file)])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            ev = json.loads(proc_ok.stdout)
            self.assertTrue(ev["ok"])
            self.assertEqual(ev["schema"], "wcos-phase5-compat-preflight-v1")
            self.assertEqual(stat.S_IMODE(os.lstat(str(out_file)).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
