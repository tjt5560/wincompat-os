#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract for /root + user-path PII scrubbers across compat/apps.

Covers:
  - compat/apps/demo_smoke_plan.py
  - compat/apps/gen_compat_center.py
  - compat/apps/setup_manifest.py
  - compat/apps/desktop/guest_npp.py
  - compat/apps/crash_explainer.py
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"

DEMO_SCRIPT = APPS_DIR / "demo_smoke_plan.py"
GEN_SCRIPT = APPS_DIR / "gen_compat_center.py"
SETUP_SCRIPT = APPS_DIR / "setup_manifest.py"
NPP_SCRIPT = APPS_DIR / "desktop" / "guest_npp.py"
CRASH_SCRIPT = APPS_DIR / "crash_explainer.py"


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


class TestRootPiiScrubbersCompatApps(unittest.TestCase):
    def test_01_spdx_headers_and_all_five_scrubbers(self) -> None:
        for script in (DEMO_SCRIPT, GEN_SCRIPT, SETUP_SCRIPT, NPP_SCRIPT, CRASH_SCRIPT):
            head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, script.name)

            mod = _load_mod(f"scrub_{script.stem}", script)
            scrub_fn = getattr(mod, "_scrub_user_path", None) or getattr(mod, "_scrub_user_paths")
            for sample in _sample_pii_paths():
                out = scrub_fn(f"failed at {sample} now")
                self.assertNotIn("sampleuser", out.casefold(), f"{script.name}: {sample}")
                self.assertNotIn("/root", out.casefold(), f"{script.name}: {sample}")

        # Verify crash_explainer secondary UNIX_HOME_RE and scrub_pii() scrub bare /root + /root/<subpath>
        ce = _load_mod("ce_unix", CRASH_SCRIPT)
        for sample in _sample_pii_paths():
            out_unix = ce.UNIX_HOME_RE.sub("/home/<user>", f"err {sample} end")
            out_pii = ce.scrub_pii(f"err {sample} end")
            self.assertNotIn("/root", out_pii.casefold(), sample)
            self.assertNotIn("sampleuser", out_pii.casefold(), sample)
            if sample.casefold().startswith(("/home/", "/users/", "/root")):
                self.assertNotIn("/root", out_unix.casefold(), sample)
                self.assertNotIn("sampleuser", out_unix.casefold(), sample)

    def test_02_demo_smoke_plan_cli_scrubs_root_and_rejects_unsafe(self) -> None:
        bad_root_path = "/" + "root" + "/nonexistent_demo_plan.toml"
        proc = _run_py(DEMO_SCRIPT, ["--compat-center", bad_root_path])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn("/root", proc.stderr.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-dsp-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "notadir"
            reg.write_text("x", encoding="utf-8")
            sym = root / "sym.toml"
            sym.symlink_to(reg)
            self.assertEqual(_run_py(DEMO_SCRIPT, ["--compat-center", str(sym)]).returncode, 2)
            self.assertEqual(_run_py(DEMO_SCRIPT, ["--compat-center", str(reg / "c.json")]).returncode, 2)
            self.assertEqual(_run_py(DEMO_SCRIPT, ["--unknown-flag"]).returncode, 2)

    def test_03_gen_compat_center_cli_scrubs_root_and_rejects_unsafe(self) -> None:
        bad_root_path = "/" + "root" + "/nonexistent_corpus.toml"
        proc = _run_py(GEN_SCRIPT, ["--corpus", bad_root_path, "--check"])
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("/root", proc.stderr.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-gcc-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "notadir"
            reg.write_text("x", encoding="utf-8")
            sym = root / "sym.toml"
            sym.symlink_to(reg)
            self.assertNotEqual(_run_py(GEN_SCRIPT, ["--corpus", str(sym), "--check"]).returncode, 0)
            self.assertNotEqual(_run_py(GEN_SCRIPT, ["--corpus", str(reg / "c.toml"), "--check"]).returncode, 0)
            self.assertEqual(_run_py(GEN_SCRIPT, ["--unknown-flag"]).returncode, 2)

    def test_04_setup_manifest_cli_scrubs_root_and_rejects_unsafe(self) -> None:
        bad_root_path = "/" + "root" + "/nonexistent_manifest.json"
        proc = _run_py(SETUP_SCRIPT, ["inspect", bad_root_path])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn("/root", proc.stderr.casefold())

        # Also verify username containing letters r/e/i/g/n/o/c/a/s is fully redacted
        mod = _load_mod("sm_re_check", SETUP_SCRIPT)
        sample_ign = "/" + "home" + "/ignorecaseuser/file.json"
        scrubbed = mod._scrub_user_path(f"err {sample_ign}")
        self.assertNotIn("ignorecaseuser", scrubbed.casefold())

        with tempfile.TemporaryDirectory(prefix="wcos-sm-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "notadir"
            reg.write_text("x", encoding="utf-8")
            sym = root / "sym.json"
            sym.symlink_to(reg)
            self.assertEqual(_run_py(SETUP_SCRIPT, ["inspect", str(sym)]).returncode, 2)
            self.assertEqual(_run_py(SETUP_SCRIPT, ["inspect", str(reg / "m.json")]).returncode, 2)
            self.assertEqual(_run_py(SETUP_SCRIPT, ["--unknown-flag"]).returncode, 2)

    def test_05_guest_npp_and_crash_explainer_fail_closed(self) -> None:
        npp = _load_mod("npp_neg", NPP_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-npp-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "notadir"
            reg.write_text("x", encoding="utf-8")
            sym = root / "sym.txt"
            sym.symlink_to(reg)
            for bad in (sym, reg / "child", root / ".." / "etc" / "passwd", "/dev/null"):
                with self.assertRaises(ValueError):
                    npp._assert_safe_path(bad, "test")

        bad_root_stderr = "/" + "root" + "/nonexistent_stderr.log"
        proc = _run_py(CRASH_SCRIPT, ["--app-id", "demo", "--exit-code", "1", "--stderr-file", bad_root_stderr])
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn("/root", proc.stderr.casefold())


if __name__ == "__main__":
    unittest.main()
