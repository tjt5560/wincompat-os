#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for the 5 WCOS launcher scripts:
- compat/launcher/wcos-gate
- compat/launcher/wcos-scan-step
- compat/launcher/wcos-run
- compat/launcher/wcos-open
- compat/launcher/wcos-run-helper
"""

import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = ROOT / "compat" / "launcher"


def _load_script_module(name: str, script_path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(script_path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestWcosGateBoundary(unittest.TestCase):
    SCRIPT = LAUNCHER_DIR / "wcos-gate"

    def test_sh_syntax_clean(self) -> None:
        cp = subprocess.run(["sh", "-n", str(self.SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_rejects_empty_relative_traversal_virtual_fs_symlink_and_non_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            reg = base / "regular.txt"
            reg.write_text("go\n", encoding="utf-8")

            real_fifo = base / "gate.fifo"
            os.mkfifo(real_fifo, 0o600)

            sym_fifo = base / "sym.fifo"
            sym_fifo.symlink_to(real_fifo)

            real_dir = base / "realdir"
            real_dir.mkdir(mode=0o700)
            dir_fifo = real_dir / "inner.fifo"
            os.mkfifo(dir_fifo, 0o600)
            sym_dir = base / "symdir"
            sym_dir.symlink_to(real_dir)

            bad_cases = [
                [],
                ["", "--", "/bin/true"],
                ["relative.fifo", "--", "/bin/true"],
                [str(base / "sub" / ".." / "gate.fifo"), "--", "/bin/true"],
                ["/dev/null", "--", "/bin/true"],
                ["/proc/self/cmdline", "--", "/bin/true"],
                ["/sys/kernel/notes", "--", "/bin/true"],
                [str(reg), "--", "/bin/true"],
                [str(sym_fifo), "--", "/bin/true"],
                [str(sym_dir / "inner.fifo"), "--", "/bin/true"],
                [str(real_fifo), "--"],
            ]
            for args in bad_cases:
                cp = subprocess.run(
                    ["sh", str(self.SCRIPT), *args],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(cp.returncode, 126, f"expected 126 for {args}, got {cp.returncode}")


class TestWcosScanStepBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script_module("_wcos_scan_step_boundary", LAUNCHER_DIR / "wcos-scan-step")

    def test_own_scope_ok_rejects_fifo_symlink_oversize_and_nul(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            good = base / "cgroup"
            good.write_text("0::/wcos.slice/app-7zip.scope\n", encoding="utf-8")
            self.assertTrue(self.mod.own_scope_ok("7zip", str(good)))

            sym = base / "sym_cg"
            sym.symlink_to(good)
            self.assertFalse(self.mod.own_scope_ok("7zip", str(sym)))

            fifo = base / "cg.fifo"
            os.mkfifo(fifo, 0o600)
            self.assertFalse(self.mod.own_scope_ok("7zip", str(fifo)))

            big = base / "big_cg"
            big.write_bytes(b"0::/wcos.slice/app-7zip.scope\n" + b"a" * 70000)
            self.assertFalse(self.mod.own_scope_ok("7zip", str(big)))

            self.assertFalse(self.mod.own_scope_ok("7zip", str(good) + "\x00"))

    def test_run_rejects_virtual_fs_and_traversal_in_exe_or_cmd(self) -> None:
        self.assertEqual(self.mod.run(["7zip", "/dev/null", "--", "/bin/true"]), 2)
        self.assertEqual(self.mod.run(["7zip", "/proc/self/exe", "--", "/bin/true"]), 2)
        self.assertEqual(self.mod.run(["7zip", "/tmp/a.exe", "--", "/dev/null"]), 2)
        self.assertEqual(self.mod.run(["7zip", "/tmp/a.exe", "--", "/usr/../bin/true"]), 2)


class TestWcosRunBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script_module("_wcos_run_boundary", LAUNCHER_DIR / "wcos-run")

    def test_in_app_scope_rejects_fifo_symlink_oversize_and_nul(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            good = base / "cg"
            good.write_text("0::/wcos.slice/app-7zip.scope\n", encoding="utf-8")
            self.assertTrue(self.mod.in_app_scope(str(good)))

            sym = base / "sym"
            sym.symlink_to(good)
            self.assertFalse(self.mod.in_app_scope(str(sym)))

            fifo = base / "cg.fifo"
            os.mkfifo(fifo, 0o600)
            self.assertFalse(self.mod.in_app_scope(str(fifo)))

            big = base / "big"
            big.write_bytes(b"0::/wcos.slice/app-7zip.scope\n" + b"x" * 70000)
            self.assertFalse(self.mod.in_app_scope(str(big)))

            self.assertFalse(self.mod.in_app_scope(str(good) + "\x00"))

    def test_main_rejects_virtual_fs_and_nul_exe(self) -> None:
        self.assertEqual(self.mod.main(["--dry-run", "/dev/null"]), 2)
        self.assertEqual(self.mod.main(["--dry-run", "/proc/self/exe"]), 2)
        self.assertEqual(self.mod.main(["--dry-run", "/sys/kernel/notes"]), 2)
        self.assertEqual(self.mod.main(["--dry-run", "/tmp/bad\x00.exe"]), 2)


class TestWcosOpenBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script_module("_wcos_open_boundary", LAUNCHER_DIR / "wcos-open")

    def test_load_apps_rejects_symlink_fifo_virtual_fs_and_strict_json_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            valid = base / "apps.json"
            valid.write_text(json.dumps({"format": 1, "apps": [{"id": "demo", "exe": "demo.exe"}]}), encoding="utf-8")
            self.assertEqual(len(self.mod.load_apps(str(valid))), 1)

            sym = base / "sym.json"
            sym.symlink_to(valid)
            self.assertEqual(self.mod.load_apps(str(sym)), [])

            fifo = base / "apps.fifo"
            os.mkfifo(fifo, 0o600)
            self.assertEqual(self.mod.load_apps(str(fifo)), [])

            dup = base / "dup.json"
            dup.write_text('{"format": 1, "format": 1, "apps": []}', encoding="utf-8")
            self.assertEqual(self.mod.load_apps(str(dup)), [])

            nan_f = base / "nan.json"
            nan_f.write_text('{"format": 1, "apps": [], "score": NaN}', encoding="utf-8")
            self.assertEqual(self.mod.load_apps(str(nan_f)), [])

            self.assertEqual(self.mod.load_apps("/proc/self/cmdline"), [])

    def test_state_atomic_0600_and_refuses_symlink_or_dir_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            old_env = os.environ.get("XDG_STATE_HOME")
            os.environ["XDG_STATE_HOME"] = str(base)
            try:
                exe = base / "demo.exe"
                exe.write_bytes(b"MZ" + b"\x00" * 64)
                app = {"id": "demo-app"}
                with self.mod.State(str(exe), app) as st:
                    st["muted"] = True
                state_file = base / "wcos" / "apps" / "state.json"
                self.assertTrue(state_file.is_file())
                self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

                # Replace state.json with a directory target -> __exit__ refuses
                state_file.unlink()
                state_file.mkdir()
                with self.assertRaises(ValueError):
                    with self.mod.State(str(exe), app) as st:
                        st["muted"] = False
            finally:
                if old_env is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_env

    def test_main_rejects_virtual_fs_and_nul(self) -> None:
        self.assertEqual(self.mod.main(["status", "/dev/null"]), 2)
        self.assertEqual(self.mod.main(["status", "/proc/self/exe"]), 2)
        self.assertEqual(self.mod.main(["status", "/tmp/bad\x00.exe"]), 2)


class TestWcosRunHelperBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script_module("_wcos_run_helper_boundary", LAUNCHER_DIR / "wcos-run-helper")

    def test_load_conf_rejects_fifo_traversal_symlink_ancestor_virtual_fs_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fifo = base / "conf.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(self.mod.Reject) as cm:
                self.mod.load_conf(str(fifo), True)
            self.assertEqual(cm.exception.code, "conf-unsafe")

            real_dir = base / "real"
            real_dir.mkdir(mode=0o700)
            conf = real_dir / "launcher.conf"
            conf.write_text('display = "none"\n', encoding="utf-8")
            sym_dir = base / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(self.mod.Reject) as cm2:
                self.mod.load_conf(str(sym_dir / "launcher.conf"), True)
            self.assertEqual(cm2.exception.code, "conf-unsafe")

            for bad in ("", "/tmp/a\x00b", str(base / "x" / ".." / "launcher.conf"), "/dev/null", "/proc/self/cmdline"):
                with self.assertRaises(self.mod.Reject) as cm3:
                    self.mod.load_conf(bad, True)
                self.assertEqual(cm3.exception.code, "conf-unsafe")

            big = base / "big.conf"
            big.write_bytes(b"#" * (256 * 1024 + 16))
            with self.assertRaises(self.mod.Reject) as cm4:
                self.mod.load_conf(str(big), True)
            self.assertEqual(cm4.exception.code, "conf-unsafe")

    def test_validate_exe_rejects_virtual_fs(self) -> None:
        conf = dict(self.mod.DEFAULTS)
        for bad in ("/dev/null", "/proc/self/exe", "/sys/kernel/notes"):
            with self.assertRaises(self.mod.Reject):
                self.mod.validate_exe(bad, conf, os.getuid())


if __name__ == "__main__":
    unittest.main()
