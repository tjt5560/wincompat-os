#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
- compat/launcher/installer_preflight.py
- compat/launcher/live_compat_check.py
- compat/launcher/wcos_firstboot.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU, and zero network.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
PREFLIGHT_PY = REPO_ROOT / "compat" / "launcher" / "installer_preflight.py"
LIVE_COMPAT_PY = REPO_ROOT / "compat" / "launcher" / "live_compat_check.py"
FIRSTBOOT_PY = REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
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
        timeout=30,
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


def _make_pe(machine: int, opt_magic: int, extra: bytes = b"") -> bytes:
    e_lfanew = 0x80
    buf = bytearray(e_lfanew + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, machine)
    struct.pack_into("<H", buf, e_lfanew + 24, opt_magic)
    return bytes(buf) + extra


class TestInstallerPreflightLiveCompatAndFirstbootFailClosedNegativeContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (PREFLIGHT_PY, LIVE_COMPAT_PY, FIRSTBOOT_PY):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300])
            imports = _top_level_imports(script)
            self.assertEqual(sorted(imports & FORBIDDEN_NET_MODULES), [], f"network imports in {script.name}")

    def test_02_installer_preflight_negative_and_positive_contracts(self) -> None:
        pf = _load_module(PREFLIGHT_PY, "wcos_test_installer_preflight")

        # CLI missing / unknown / whitespace / control-char args fail closed (rc=2, zero traceback).
        for args in ((), ("--unknown",), ("",), ("   ",), ("bad\x07.exe",)):
            r = _run_py(PREFLIGHT_PY, *args)
            self.assertEqual(r.returncode, 2, f"args {args}: expected rc=2, got {r.returncode}")
            self.assertNotIn("Traceback", r.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-pf-neg-") as tmp:
            td = Path(tmp)
            exe = td / "app.exe"
            exe.write_bytes(_make_pe(pf.IMAGE_FILE_MACHINE_AMD64, pf.PE32PLUS_MAGIC))
            msi = td / "pkg.msi"
            msi.write_bytes(pf.OLE2_MSI_MAGIC + b"\x00" * 64)
            inno = td / "setup_inno.exe"
            inno.write_bytes(_make_pe(pf.IMAGE_FILE_MACHINE_I386, pf.PE32_MAGIC, b"Inno Setup Setup Data"))
            empty = td / "empty.exe"
            empty.write_bytes(b"")
            not_mz = td / "plain.txt"
            not_mz.write_text("hello world\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.exe"
            sym_file.symlink_to(exe)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(unreadable, 0o000)

            try:
                for label, bad_p in (
                    ("missing", str(td / "missing.exe")),
                    ("traversal", f"{td}/../escape.exe"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("symlink", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "x.exe")),
                    ("dir", str(real_dir)),
                    ("fifo", str(fifo_path)),
                    ("mode_0000", str(unreadable)),
                    ("empty", str(empty)),
                    ("nested_non_dir", str(exe / "child.exe")),
                ):
                    r = _run_py(PREFLIGHT_PY, "--json", bad_p)
                    self.assertEqual(r.returncode, 2, f"pf {label}: expected rc=2, got {r.returncode}: {r.stdout}{r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)
                    payload = json.loads(r.stdout)
                    self.assertFalse(payload["ok"])
                    self.assertFalse(payload["can_try_anyway"])

                # .msi is always refused fail-closed (can_try_anyway=False, msi-unsupported).
                r_msi = _run_py(PREFLIGHT_PY, "--json", str(msi))
                self.assertEqual(r_msi.returncode, 0)
                d_msi = json.loads(r_msi.stdout)
                self.assertEqual(d_msi["code"], "msi-unsupported")
                self.assertFalse(d_msi["can_try_anyway"])

                # Inno Setup PE routes try-anyway through wcos-run.
                r_inno = _run_py(PREFLIGHT_PY, "--json", str(inno))
                self.assertEqual(r_inno.returncode, 0)
                d_inno = json.loads(r_inno.stdout)
                self.assertEqual(d_inno["installer_kind"], "inno")
                self.assertEqual(d_inno["try_anyway_via"], "wcos-run")

                # Non-MZ text file classified as other/not-mz.
                r_txt = _run_py(PREFLIGHT_PY, "--json", str(not_mz))
                self.assertEqual(r_txt.returncode, 0)
                self.assertEqual(json.loads(r_txt.stdout)["code"], "not-mz")

                # User path scrubbing on invalid result.
                fake_home = "/" + "home" + "/dora/private/../bad.exe"
                res_scrub = pf.classify_installer(fake_home)
                self.assertNotIn("dora", json.dumps(res_scrub))
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass

    def test_03_live_compat_check_negative_and_baseline_contracts(self) -> None:
        # Unknown flag -> rc=2.
        self.assertEqual(_run_py(LIVE_COMPAT_PY, "--unknown").returncode, 2)

        # Clean default repo baseline passes offline under HOME=/nonexistent.
        r_ok = _run_py(LIVE_COMPAT_PY, "--json")
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        d_ok = json.loads(r_ok.stdout)
        self.assertTrue(d_ok["ok"])

        with tempfile.TemporaryDirectory(prefix="wcos-lcc-neg-") as tmp:
            td = Path(tmp)
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.json"
            sym_file.symlink_to(reg_file)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.json"
            unreadable.write_text("{}", encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                # Unsafe paths on --binfmt and --compat-center fail closed (rc=2, zero traceback).
                for flag in ("--binfmt", "--compat-center"):
                    for label, bp in (
                        ("empty", ""),
                        ("whitespace", "   "),
                        ("ctrl", f"{td}/bad\x07.json"),
                        ("traversal", f"{td}/../esc.json"),
                        ("proc", "/proc/version"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel"),
                        ("symlink", str(sym_file)),
                        ("symlink_parent", str(sym_dir / "x.json")),
                        ("fifo", str(fifo_path)),
                        ("nested_non_dir", str(reg_file / "a" / "b.json")),
                    ):
                        r = _run_py(LIVE_COMPAT_PY, flag, bp)
                        self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stdout}{r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                # Malformed/truncated/NaN/duplicate-key/wrong-schema --compat-center -> rc=2, zero traceback.
                for name, body in (
                    ("truncated", '{"apps": ['),
                    ("nan", '{"apps": NaN}'),
                    ("dup_key", '{"apps": [], "apps": []}'),
                    ("wrong_root", '["not-a-dict"]'),
                    ("missing_apps", '{"schema": "x"}'),
                    ("bad_entry", '{"apps": ["not-a-dict"]}'),
                ):
                    p = td / f"cc_{name}.json"
                    p.write_text(body, encoding="utf-8")
                    r = _run_py(LIVE_COMPAT_PY, "--compat-center", str(p))
                    self.assertEqual(r.returncode, 2, f"cc {name}: expected rc=2, got {r.returncode}: {r.stdout}{r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # Unreadable --compat-center -> rc=2.
                r_unr = _run_py(LIVE_COMPAT_PY, "--compat-center", str(unreadable))
                self.assertEqual(r_unr.returncode, 2)
                self.assertNotIn("Traceback", r_unr.stderr)

                # Malformed binfmt rule (dispatches raw wine instead of wcos-run) -> rc=1 (FAIL).
                bad_bf = td / "bad.binfmt.conf"
                bad_bf.write_text(":wine:M::MZ::/usr/bin/wine:F\n", encoding="utf-8")
                r_bf = _run_py(LIVE_COMPAT_PY, "--binfmt", str(bad_bf))
                self.assertEqual(r_bf.returncode, 1)
                self.assertIn("LIVE-COMPAT-CHECK: FAIL", r_bf.stdout)

                # User-path scrubbing on CLI stderr.
                fake_home = "/" + "home" + "/eric/private/../cc.json"
                r_scrub = _run_py(LIVE_COMPAT_PY, "--compat-center", fake_home)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("eric", r_scrub.stderr)
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass

    def test_04_wcos_firstboot_negative_edge_cases(self) -> None:
        fb = _load_module(FIRSTBOOT_PY, "wcos_test_wcos_firstboot")

        with tempfile.TemporaryDirectory(prefix="wcos-fb-neg-") as tmp:
            td = Path(tmp)
            home = td / "home"
            home.mkdir()
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(home)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            unreadable = td / "mode0000.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(unreadable, 0o000)

            try:
                # validate_prefix_dir rejects unsafe/virtual/symlink/non-dir/ro prefix paths.
                for bad_pref in (
                    "",
                    "   ",
                    f"{td}/bad\x07",
                    f"{td}/../escape",
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_dir),
                    str(sym_dir / "wine"),
                    str(reg_file),
                    str(reg_file / "wine"),
                    str(fifo_path),
                    str(ro_dir),
                ):
                    with self.assertRaises(fb.PrefixError, msg=f"prefix {bad_pref!r}"):
                        fb.validate_prefix_dir(str(home), bad_pref)

                # Corrupt system.reg inside prefix fails closed with prefix-corrupt.
                bad_pref_dir = home / "bad_wine"
                bad_pref_dir.mkdir()
                (bad_pref_dir / "system.reg").write_text("NOT A REGISTRY\n", encoding="utf-8")
                with self.assertRaises(fb.PrefixError) as cm:
                    fb.validate_prefix_dir(str(home), str(bad_pref_dir))
                self.assertEqual(cm.exception.code, "prefix-corrupt")

                # install_file_associations rejects control-char/empty wcos_open_bin and unsafe XDG dirs.
                for bad_bin in ("", "   ", "/usr/bin/wcos-open\nExec=evil"):
                    with self.assertRaises(ValueError):
                        fb.install_file_associations(home / "xdg", wcos_open_bin=bad_bin)
                for bad_xdg in (sym_dir, ro_dir / "xdg", Path("/dev/null"), reg_file / "xdg"):
                    with self.assertRaises((OSError, ValueError)):
                        fb.install_file_associations(bad_xdg)

                # classify_windows_target fails closed on unsafe/mode-0000/FIFO/symlink/empty and scrubs paths.
                for bad_t in (str(unreadable), str(fifo_path), str(sym_dir), f"{td}/../esc.exe", "/proc/version"):
                    res = fb.classify_windows_target(bad_t)
                    self.assertEqual(res["kind"], "invalid")
                    self.assertFalse(res["supported"])

                fake_home = "/" + "home" + "/frank/missing.exe"
                res_s = fb.classify_windows_target(fake_home)
                self.assertNotIn("frank", res_s["message"])
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
