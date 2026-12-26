#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract for /root + user-path PII scrubbers in launcher scripts and wcos-wintext.c.

Covers:
  - compat/launcher/wcos-open
  - compat/launcher/wcos-run
  - compat/launcher/wcos-run-helper
  - compat/launcher/wcos-scan-step
  - compat/apps/helpers/wcos-wintext.c
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"

WCOS_OPEN = LAUNCHER_DIR / "wcos-open"
WCOS_RUN = LAUNCHER_DIR / "wcos-run"
WCOS_RUN_HELPER = LAUNCHER_DIR / "wcos-run-helper"
WCOS_SCAN_STEP = LAUNCHER_DIR / "wcos-scan-step"
WINTEXT_C = REPO_ROOT / "compat" / "apps" / "helpers" / "wcos-wintext.c"


def _load_script_mod(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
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


def _sample_pii_cases() -> list[tuple[str, str]]:
    h = "/" + "Home" + "/sampleuser/app.exe"
    r0 = "/" + "root"
    r1 = "/" + "ROOT"
    r2 = "/" + "root" + "/"
    r3 = "/" + "root" + "/sampleuser/app.exe"
    r4 = "/" + "ROOT" + "/sampleuser/app.exe"
    r5 = "[" + "/" + "root" + "]"
    u = "/" + "Users" + "/SampleUser/app.exe"
    w = "C:" + "\\" + "Users" + "\\" + "SampleUser" + "\\" + "app.exe"
    return [
        ("home", h),
        ("bare_root", r0),
        ("bare_ROOT", r1),
        ("root_slash", r2),
        ("root_subpath", r3),
        ("ROOT_subpath", r4),
        ("root_bracket", r5),
        ("macos_users", u),
        ("win_users", w),
    ]


class TestLauncherScriptsAndWintextRootPii(unittest.TestCase):
    def test_01_spdx_headers_modes_and_launcher_scrubbers(self) -> None:
        for script in (WCOS_OPEN, WCOS_RUN, WCOS_RUN_HELPER, WCOS_SCAN_STEP):
            mode = script.stat().st_mode & 0o777
            self.assertEqual(mode, 0o755, f"{script.name} mode should be 0755")
            head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, script.name)

            mod = _load_script_mod(f"scrub_{script.stem.replace('-', '_')}", script)
            scrub = mod._scrub_user_path
            for label, sample in _sample_pii_cases():
                out = scrub(f"err {sample} end")
                self.assertNotIn("sampleuser", out.casefold(), f"{script.name} {label}: {out}")
                self.assertNotIn("/root", out.casefold(), f"{script.name} {label}: {out}")
                self.assertIn("/<user-dir>", out, f"{script.name} {label}: {out}")

    def test_02_wcos_run_helper_and_wcos_scan_step_cli_scrub_root(self) -> None:
        bad_root_exe = "/" + "root" + "/sampleuser/app.exe"
        proc_helper = _run_py(WCOS_RUN_HELPER, ["--plan", "--exec", bad_root_exe])
        self.assertNotEqual(proc_helper.returncode, 0)
        combined_helper = (proc_helper.stdout + "\n" + proc_helper.stderr).casefold()
        self.assertNotIn("/root", combined_helper)
        self.assertNotIn("sampleuser", combined_helper)

        bad_bare_root = "/" + "root"
        proc_bare = _run_py(WCOS_RUN_HELPER, ["--plan", "--exec", bad_bare_root])
        self.assertNotEqual(proc_bare.returncode, 0)
        self.assertNotIn("/root", (proc_bare.stdout + "\n" + proc_bare.stderr).casefold())

        proc_scan = _run_py(WCOS_SCAN_STEP, ["demo", bad_root_exe, "--", "/bin/true"])
        self.assertNotEqual(proc_scan.returncode, 0)
        combined_scan = (proc_scan.stdout + "\n" + proc_scan.stderr).casefold()
        self.assertNotIn("/root", combined_scan)
        self.assertNotIn("sampleuser", combined_scan)

    def test_03_wcos_open_and_wcos_run_cli_fail_closed_and_scrub_root(self) -> None:
        bad_root_exe = "/" + "root" + "/sampleuser/app.exe"
        proc_open = _run_py(WCOS_OPEN, ["status", bad_root_exe])
        combined_open = (proc_open.stdout + "\n" + proc_open.stderr).casefold()
        self.assertNotIn("/root", combined_open)
        self.assertNotIn("sampleuser", combined_open)

        proc_run = _run_py(WCOS_RUN, ["--", bad_root_exe])
        self.assertNotEqual(proc_run.returncode, 0)
        combined_run = (proc_run.stdout + "\n" + proc_run.stderr).casefold()
        self.assertNotIn("/root", combined_run)
        self.assertNotIn("sampleuser", combined_run)

    def test_04_wcos_wintext_c_scrub_user_path_utf8_handles_root_and_user_paths(self) -> None:
        src = WINTEXT_C.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        self.assertIn('"/root/"', src)

        # Extract wt_is_path_delim + scrub_user_path_utf8 directly from wcos-wintext.c and test with gcc
        m = re.search(
            r"(static int wt_is_path_delim\(unsigned char c\).*?^}\n\nstatic void scrub_user_path_utf8\(.*?^}\n)",
            src,
            re.S | re.M,
        )
        self.assertIsNotNone(m, "could not extract scrub_user_path_utf8 from wcos-wintext.c")
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required to verify wcos-wintext.c scrubber")

        harness = (
            "#include <stdio.h>\n"
            "#include <string.h>\n\n"
            + m.group(1)
            + "\nint main(int argc, char **argv) {\n"
            "    char buf[1024];\n"
            "    for (int i = 1; i < argc; i++) {\n"
            "        scrub_user_path_utf8(argv[i], buf, sizeof buf);\n"
            "        puts(buf);\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wcos-wintext-scrub-") as td:
            c_file = pathlib.Path(td) / "harness.c"
            bin_file = pathlib.Path(td) / "harness"
            c_file.write_text(harness, encoding="utf-8")
            comp = subprocess.run(
                [gcc, "-Wall", "-Wextra", "-Werror", "-O2", str(c_file), "-o", str(bin_file)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(comp.returncode, 0, f"gcc failed: {comp.stderr}")

            cases = _sample_pii_cases()
            inputs = [f"err {sample} end" for _, sample in cases]
            run = subprocess.run(
                [str(bin_file), *inputs],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            outs = run.stdout.splitlines()
            self.assertEqual(len(outs), len(cases))
            for (label, _), out in zip(cases, outs):
                self.assertNotIn("/root", out.casefold(), f"wintext.c {label}: {out}")
                self.assertNotIn("sampleuser", out.casefold(), f"wintext.c {label}: {out}")
                self.assertIn("/<user-dir>", out, f"wintext.c {label}: {out}")


if __name__ == "__main__":
    unittest.main()
