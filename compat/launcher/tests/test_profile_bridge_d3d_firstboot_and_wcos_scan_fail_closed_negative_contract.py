#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract for core WCOS launcher modules.

Covers:
  - compat/launcher/profile_bridge.py
  - compat/launcher/wcos_d3d.py
  - compat/launcher/wcos_firstboot.py
  - compat/launcher/wcos_scan.py
"""

from __future__ import annotations

import ast
import importlib.util
import json
import math
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"

PB_SCRIPT = LAUNCHER_DIR / "profile_bridge.py"
D3D_SCRIPT = LAUNCHER_DIR / "wcos_d3d.py"
FB_SCRIPT = LAUNCHER_DIR / "wcos_firstboot.py"
SCAN_SCRIPT = LAUNCHER_DIR / "wcos_scan.py"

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
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }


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


class TestProfileBridgeD3DFirstbootAndScanFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (PB_SCRIPT, D3D_SCRIPT, FB_SCRIPT, SCAN_SCRIPT):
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

    def test_02_profile_bridge_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("profile_bridge_neg", PB_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        # Invalid DPI / scale_factor bounds
        for kwargs in (
            {"dpi_override": 96, "scale_factor": 1.0},
            {"scale_factor": float("nan")},
            {"scale_factor": float("inf")},
            {"scale_factor": 0.5},
            {"scale_factor": 5.0},
            {"scale_factor": True},
            {"dpi_override": 48},
            {"dpi_override": 999},
            {"dpi_override": False},
        ):
            with self.assertRaises(mod.BridgeError):
                mod.compute_dpi_scaling(**kwargs)

        with tempfile.TemporaryDirectory(prefix="wcos-pb-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "prefix"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "pipe.fifo"
            os.mkfifo(str(fifo_path))

            # Non-directory ancestor, symlink, traversal, system paths, FIFO fail closed
            for bad_path in (
                reg_file / "child",
                sym_dir,
                sym_dir / "child",
                root / ".." / "etc",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/version"),
                fifo_path,
            ):
                with self.assertRaises(mod.BridgeError):
                    mod._assert_safe_path(bad_path)

            # Unwritable prefix refuses apply-dpi with zero partial temp files
            ro_dir = root / "ro_prefix"
            ro_dir.mkdir(mode=0o500)
            try:
                proc = _run_py(PB_SCRIPT, ["apply-dpi", str(ro_dir), "--dpi", "144"])
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Unknown CLI flag
            self.assertEqual(_run_py(PB_SCRIPT, ["--unknown-flag"]).returncode, 2)

            # Baseline apply-dpi writes 0600 .wcos-dpi.reg cleanly
            proc_ok = _run_py(PB_SCRIPT, ["apply-dpi", str(real_dir), "--dpi", "144"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            reg_out = real_dir / ".wcos-dpi.reg"
            self.assertTrue(reg_out.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(str(reg_out)).st_mode), 0o600)

    def test_03_wcos_d3d_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("wcos_d3d_neg", D3D_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-d3d-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "dir"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            sym_file = root / "sym.json"
            sym_file.symlink_to(reg_file)
            fifo_path = root / "hw.fifo"
            os.mkfifo(str(fifo_path))
            unreadable = root / "unreadable.json"
            unreadable.write_text('{"tier": "Full"}', encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                # Every malformed/unsafe hwcheck report fails closed to Unsupported (valid=False)
                for bad_hw in (
                    sym_file,
                    sym_dir / "hw.json",
                    reg_file / "hw.json",
                    root / ".." / "etc" / "passwd",
                    pathlib.Path("/dev/null"),
                    fifo_path,
                    real_dir,
                    unreadable,
                ):
                    rep = mod.read_hwcheck_report(bad_hw)
                    self.assertFalse(rep["valid"], str(bad_hw))
                    self.assertEqual(rep["tier"], "Unsupported")
            finally:
                os.chmod(unreadable, 0o600)

            for name, payload in (
                ("bad.json", "{bad"),
                ("nan.json", '{"tier": NaN}'),
                ("dup.json", '{"tier": "Full", "tier": "Full"}'),
                ("list.json", '["Full"]'),
                ("unk.json", '{"tier": "BogusTier"}'),
            ):
                p = root / name
                p.write_text(payload, encoding="utf-8")
                rep = mod.read_hwcheck_report(p)
                self.assertFalse(rep["valid"], name)
                self.assertEqual(rep["tier"], "Unsupported")

            # CLI refuses unsafe --compat-center / --exe / traversal / unknown flag with exit 2
            for cli_args in (
                ["--compat-center", str(sym_file)],
                ["--compat-center", str(reg_file / "cc.json")],
                ["--compat-center", "/dev/null"],
                ["--hwcheck", str(root / ".." / "etc" / "passwd")],
                ["--hwcheck", "   "],
                ["--exe", str(fifo_path)],
                ["--unknown-flag"],
            ):
                proc = _run_py(D3D_SCRIPT, cli_args)
                self.assertEqual(proc.returncode, 2, f"{cli_args}: {proc.stderr}")

            # Baseline valid hwcheck JSON
            good_hw = root / "hwcheck.json"
            good_hw.write_text(json.dumps({"tier": "virtual-kms", "gpus": []}), encoding="utf-8")
            proc_ok = _run_py(D3D_SCRIPT, ["--hwcheck", str(good_hw), "--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            out = json.loads(proc_ok.stdout)
            self.assertTrue(out["hwcheck_valid"])
            self.assertEqual(out["host_tier"], "virtual-kms")

    def test_04_wcos_firstboot_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("wcos_firstboot_neg", FB_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-fb-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "pipe.fifo"
            os.mkfifo(str(fifo_path))

            # Unsafe target classification fails closed with supported=False
            for bad_target in (
                str(sym_dir),
                str(sym_dir / "a.exe"),
                str(reg_file / "a.exe"),
                str(root / ".." / "etc" / "passwd"),
                "/dev/null",
                "/proc/version",
                str(fifo_path),
                "   ",
                "bad\npath.exe",
            ):
                res = mod.classify_windows_target(bad_target)
                self.assertFalse(res["supported"], bad_target)
                self.assertEqual(res["kind"], "invalid", bad_target)

            # Unwritable XDG_DATA_HOME refuses install_file_associations with zero partial files
            ro_xdg = root / "ro_xdg"
            ro_xdg.mkdir(mode=0o500)
            try:
                with self.assertRaises((mod.PrefixError, PermissionError)):
                    mod.install_file_associations(ro_xdg)
                self.assertEqual(list(ro_xdg.iterdir()), [])
            finally:
                os.chmod(ro_xdg, 0o700)

            # Baseline classify_windows_target on MZ file + install_file_associations
            exe = root / "ok.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            ok_res = mod.classify_windows_target(str(exe))
            self.assertTrue(ok_res["supported"])
            self.assertEqual(ok_res["kind"], "exe")

            xdg = root / "xdg"
            assoc = mod.install_file_associations(xdg)
            self.assertTrue(pathlib.Path(assoc["desktop_file"]).is_file())
            self.assertTrue(pathlib.Path(assoc["mimeapps"]).is_file())

    def test_05_wcos_scan_fail_closed_and_baseline(self) -> None:
        mod = _load_mod("wcos_scan_neg", SCAN_SCRIPT)
        for sample in _sample_pii_paths():
            scrubbed = mod._scrub_user_path(f"err at {sample}")
            self.assertNotIn("sampleuser", scrubbed.casefold())
            self.assertNotIn("/root", scrubbed.casefold())

        # Test-only env vars refused outside test switch
        with self.assertRaises(mod.NotAllowed):
            mod.bus_settings(False, {"WCOS_SECURITY_BUS_ADDRESS": "unix:path=/tmp/x"})
        with self.assertRaises(mod.NotAllowed):
            mod.bus_settings(False, {"WCOS_SCAN_TEST_TIMEOUT": "1"})
        # Invalid timeout / control-char address refused even under test switch
        for bad_env in (
            {"WCOS_SECURITY_BUS_ADDRESS": "unix:path=/tmp/bad\n"},
            {"WCOS_SCAN_TEST_TIMEOUT": "nan"},
            {"WCOS_SCAN_TEST_TIMEOUT": "inf"},
            {"WCOS_SCAN_TEST_TIMEOUT": "-1"},
            {"WCOS_SCAN_TEST_TIMEOUT": "999"},
        ):
            with self.assertRaises(mod.NotAllowed):
                mod.bus_settings(True, bad_env)

        # Malformed ScanHook init arguments fail closed with Blocked
        with self.assertRaises(mod.Blocked):
            mod.ScanHook("/tmp/x.exe", "not-a-dict")
        for bad_t in (float("nan"), float("inf"), 0, -1, True):
            with self.assertRaises(mod.Blocked):
                mod.ScanHook("/tmp/x.exe", {}, timeout=bad_t)

        with tempfile.TemporaryDirectory(prefix="wcos-scan-neg-") as td:
            root = pathlib.Path(td)
            exe = root / "app.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 32)
            sym_exe = root / "sym.exe"
            sym_exe.symlink_to(exe)
            real_dir = root / "dir"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "app.fifo"
            os.mkfifo(str(fifo_path))
            unreadable = root / "unreadable.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 32)
            os.chmod(unreadable, 0o000)

            try:
                for bad_path in (
                    "",
                    "   ",
                    "bad\npath.exe",
                    str(sym_exe),
                    str(sym_dir / "a.exe"),
                    str(exe / "child.exe"),
                    str(root / ".." / "etc" / "passwd"),
                    "/dev/null",
                    "/proc/version",
                    str(fifo_path),
                    str(real_dir),
                    str(unreadable),
                ):
                    with self.assertRaises(mod.Blocked):
                        mod.open_exe(bad_path)
            finally:
                os.chmod(unreadable, 0o600)

            # Baseline open_exe + recheck passes on clean regular file, then blocks if mutated
            fd, ident = mod.open_exe(str(exe))
            try:
                mod.recheck(str(exe), fd, ident)
                exe.write_bytes(b"MZ" + b"\x01" * 40)
                with self.assertRaises(mod.Blocked):
                    mod.recheck(str(exe), fd, ident)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
