#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract for core compat/apps modules.

Covers:
  - compat/apps/app_installer.py
  - compat/apps/compat_cli.py
  - compat/apps/compat_gate.py
  - compat/apps/compat_profile.py
  - compat/apps/compat_report.py
"""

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

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"

INSTALLER_SCRIPT = APPS_DIR / "app_installer.py"
CLI_SCRIPT = APPS_DIR / "compat_cli.py"
GATE_SCRIPT = APPS_DIR / "compat_gate.py"
PROFILE_SCRIPT = APPS_DIR / "compat_profile.py"
REPORT_SCRIPT = APPS_DIR / "compat_report.py"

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
    r0 = "/" + "root"
    r1 = "/" + "root" + "/sampleuser/secret.json"
    r2 = "/" + "ROOT" + "/secret.json"
    u = "/" + "Users" + "/SampleUser/secret.json"
    w = "C:" + "\\" + "Users" + "\\" + "SampleUser" + "\\" + "secret.json"
    return [h, r0, r1, r2, u, w]


class TestCompatAppsCoreFailClosedNegativeContract(unittest.TestCase):
    def test_01_spdx_headers_zero_net_imports_and_pii_scrubbing(self) -> None:
        for script in (INSTALLER_SCRIPT, CLI_SCRIPT, GATE_SCRIPT, PROFILE_SCRIPT, REPORT_SCRIPT):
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

            mod = _load_mod(f"mod_{script.stem}", script)
            for sample in _sample_pii_paths():
                scrubbed = mod._scrub_user_path(f"err at {sample} done")
                self.assertNotIn("sampleuser", scrubbed.casefold(), f"{script.name}: {sample}")
                self.assertNotIn("/root", scrubbed.casefold(), f"{script.name}: {sample}")

    def test_02_app_installer_fail_closed_and_zero_mutation(self) -> None:
        mod = _load_mod("app_installer_neg", INSTALLER_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-ai-neg-") as td:
            root = pathlib.Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "dir"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "app.fifo"
            os.mkfifo(str(fifo_path))
            sym_exe = root / "sym.exe"
            sym_exe.symlink_to(reg_file)

            # Unsafe paths, symlinks, non-directory ancestors, FIFO, traversal refused
            for bad_src in (
                sym_exe,
                sym_dir / "a.exe",
                reg_file / "a.exe",
                root / ".." / "etc" / "passwd",
                pathlib.Path("/dev/null"),
                fifo_path,
                real_dir,
            ):
                with self.assertRaises(mod.InstallError):
                    mod.install_app(app_id="demo-app", display_name="Demo App", source_exe=bad_src, state_root=state_root, desktop_dir=desktop_dir)
            # Zero state mutation on failure
            self.assertFalse(state_root.exists())
            self.assertFalse(desktop_dir.exists())

            # Symlink in metadata dir refused by list_installed_apps
            meta_dir = state_root / "metadata"
            meta_dir.mkdir(parents=True)
            (meta_dir / "evil.json").symlink_to(reg_file)
            with self.assertRaises(mod.InstallError):
                mod.list_apps(state_root=state_root)

            # Unknown CLI flag fails closed with exit 2
            self.assertEqual(_run_py(INSTALLER_SCRIPT, ["--unknown-flag"]).returncode, 2)

    def test_03_compat_cli_fail_closed_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            sym_file = root / "sym.json"
            sym_file.symlink_to(reg_file)
            fifo_path = root / "cc.fifo"
            os.mkfifo(str(fifo_path))

            for args in (
                ["--compat-center", str(sym_file), "summary"],
                ["--compat-center", str(reg_file / "cc.json"), "summary"],
                ["--compat-center", "/dev/null", "summary"],
                ["--compat-center", str(fifo_path), "summary"],
                ["--compat-center", str(root / ".." / "etc" / "passwd"), "summary"],
                ["--unknown-flag"],
            ):
                proc = _run_py(CLI_SCRIPT, args)
                self.assertEqual(proc.returncode, 2, f"{args}: {proc.stderr}")

            # Baseline valid list against repo compat_center.json
            proc_ok = _run_py(CLI_SCRIPT, ["--compat-center", str(APPS_DIR / "compat_center.json"), "summary"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    def test_04_compat_gate_fail_closed_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            sym_file = root / "sym.toml"
            sym_file.symlink_to(reg_file)
            fifo_path = root / "corpus.fifo"
            os.mkfifo(str(fifo_path))
            bad_json = root / "bad.json"
            bad_json.write_text('{"apps": NaN}', encoding="utf-8")

            for args in (
                ["--corpus", str(sym_file)],
                ["--corpus", str(reg_file / "corpus.toml")],
                ["--corpus", "/dev/null"],
                ["--corpus", str(fifo_path)],
                ["--corpus", str(root / ".." / "etc" / "passwd")],
                ["--compat-center", str(bad_json)],
                ["--unknown-flag"],
            ):
                proc = _run_py(GATE_SCRIPT, args)
                self.assertNotEqual(proc.returncode, 0, f"{args}: stdout={proc.stdout}")

            # Baseline gate passes on repo files
            proc_ok = _run_py(GATE_SCRIPT, [])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

    def test_05_compat_profile_and_compat_report_fail_closed_and_baseline(self) -> None:
        cp_mod = _load_mod("compat_profile_neg", PROFILE_SCRIPT)
        cr_mod = _load_mod("compat_report_neg", REPORT_SCRIPT)

        with tempfile.TemporaryDirectory(prefix="wcos-pr-neg-") as td:
            root = pathlib.Path(td)
            reg_file = root / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = root / "profiles"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "p.fifo"
            os.mkfifo(str(fifo_path))

            # compat_profile: unsafe dirs, symlink entry, oversized/corrupt JSON, unwritable save
            for bad_dir in (sym_dir, reg_file / "sub", root / ".." / "etc", pathlib.Path("/dev/null"), fifo_path):
                with self.assertRaises(cp_mod.ProfileError):
                    cp_mod.load_profile(bad_dir, "demo-app")

            bad_prof = real_dir / "bad-app.json"
            bad_prof.write_text('{"schema": "wcos-app-profile-v1", "app_id": "bad-app", "dpi_override": NaN}', encoding="utf-8")
            with self.assertRaises(cp_mod.ProfileError):
                cp_mod.load_profile(real_dir, "bad-app")

            ro_dir = root / "ro_profiles"
            ro_dir.mkdir(mode=0o500)
            try:
                with self.assertRaises((cp_mod.ProfileError, PermissionError)):
                    cp_mod.save_profile(ro_dir, cp_mod.default_profile("demo-app"))
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # compat_report: symlink, FIFO, non-directory ancestor, traversal, malformed JSON fail closed
            sym_rep = root / "sym.json"
            sym_rep.symlink_to(reg_file)
            for bad_rep in (sym_rep, reg_file / "r.json", root / ".." / "etc" / "passwd", pathlib.Path("/dev/null"), fifo_path):
                parsed, findings = cr_mod.load_and_verify_report_file(bad_rep)
                self.assertIsNone(parsed, str(bad_rep))
                self.assertTrue(findings, str(bad_rep))

            bad_rep_json = root / "nan.json"
            bad_rep_json.write_text('{"schema": NaN}', encoding="utf-8")
            parsed, findings = cr_mod.load_and_verify_report_file(bad_rep_json)
            self.assertIsNone(parsed)
            self.assertTrue(findings)

            # Unwritable output directory for compat_report leaves zero partial files
            ro_out = root / "ro_out"
            ro_out.mkdir(mode=0o500)
            try:
                rep = cr_mod.build_report_preview(
                    app_id="7zip",
                    app_version="24.09",
                    wcos_version="0.1.0",
                    wine_version="9.0",
                    observed_status="works",
                    gpu_tier="virtual-kms",
                )
                with self.assertRaises((ValueError, PermissionError, OSError)):
                    cr_mod.export_opt_in_report(rep, ro_out / "report.json", opt_in=True)
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o700)

            # Baseline save + load for both compat_profile and compat_report
            saved_prof = cp_mod.save_profile(real_dir, cp_mod.default_profile("demo-app"))
            self.assertEqual(stat.S_IMODE(os.lstat(str(saved_prof)).st_mode), 0o600)
            loaded_prof = cp_mod.load_profile(real_dir, "demo-app")
            self.assertEqual(loaded_prof["app_id"], "demo-app")

            out_rep = root / "ok_report.json"
            rep = cr_mod.build_report_preview(
                app_id="7zip",
                app_version="24.09",
                wcos_version="0.1.0",
                wine_version="9.0",
                observed_status="works",
                gpu_tier="virtual-kms",
            )
            cr_mod.export_opt_in_report(rep, out_rep, opt_in=True)
            self.assertEqual(stat.S_IMODE(os.lstat(str(out_rep)).st_mode), 0o600)
            parsed_ok, findings_ok = cr_mod.load_and_verify_report_file(out_rep)
            self.assertIsNotNone(parsed_ok)
            self.assertEqual(findings_ok, [])


if __name__ == "__main__":
    unittest.main()
