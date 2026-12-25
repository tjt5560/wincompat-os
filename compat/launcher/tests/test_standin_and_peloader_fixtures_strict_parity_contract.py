#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for standin scripts and peloader fixture C sources."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
STANDIN_WINE = (
    REPO_ROOT
    / "compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wine"
)
STANDIN_WINESERVER = (
    REPO_ROOT
    / "compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wineserver"
)
PHASE1_STANDIN = (
    REPO_ROOT
    / "compat/launcher/guest/phase1-scopes-units/usr/libexec/wcos-scopetest/standin"
)
FIXTURE_SRC_DIR = REPO_ROOT / "compat/peloader/fixtures/src"
FIXTURE_C_FILES = (
    FIXTURE_SRC_DIR / "hello_crt.c",
    FIXTURE_SRC_DIR / "hello_min.c",
    FIXTURE_SRC_DIR / "msgbox.c",
    FIXTURE_SRC_DIR / "unimpl.c",
)

WIN32_STUB_H = r"""
#ifndef WCOS_TEST_WINDOWS_STUB_H
#define WCOS_TEST_WINDOWS_STUB_H
#include <stddef.h>
#include <stdint.h>
#define __stdcall
typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define MB_OK 0
#define IDOK 1
HANDLE GetStdHandle(DWORD nStdHandle);
int lstrlenA(const char *s);
BOOL WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *ov);
void ExitProcess(unsigned int code);
int MessageBoxA(void *hwnd, const char *text, const char *caption, unsigned int type);
BOOL Beep(DWORD freq, DWORD dur);
#endif
"""


class StandinAndPeloaderFixturesStrictParityTests(unittest.TestCase):
    def test_standin_scripts_spdx_strict_mode_and_sh_syntax(self) -> None:
        for script in (STANDIN_WINE, STANDIN_WINESERVER, PHASE1_STANDIN):
            src = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, script.name)
            self.assertIn("set -eu", src, script.name)
            self.assertIn("IFS=", src, script.name)
            self.assertIn("umask 077", src, script.name)
            self.assertTrue(os.access(script, os.X_OK), f"{script} must be executable")
            r = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"sh -n {script}: {r.stderr}")

    def test_standin_scripts_fail_closed_exit_2_on_unsafe_args(self) -> None:
        bad_cases = [
            (STANDIN_WINE, [""]),
            (STANDIN_WINE, ["/tmp/bad\n.exe"]),
            (STANDIN_WINE, ["/tmp/bad\x7f.exe"]),
            (STANDIN_WINE, ["../escape.exe"]),
            (STANDIN_WINE, ["/dev/null"]),
            (STANDIN_WINE, ["/proc/self/exe"]),
            (STANDIN_WINE, ["/sys/kernel/notes"]),
            (STANDIN_WINESERVER, [""]),
            (STANDIN_WINESERVER, ["--evil"]),
            (STANDIN_WINESERVER, ["-p", "bad\narg"]),
            (PHASE1_STANDIN, ["/tmp/bad\n.exe"]),
            (PHASE1_STANDIN, ["/tmp/bad\x7f.exe"]),
        ]
        for script, argv in bad_cases:
            r = subprocess.run([str(script), *argv], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 2, f"{script.name} {argv!r} -> rc={r.returncode} stderr={r.stderr!r}")

        ok = subprocess.run([str(STANDIN_WINE), "/tmp/demo.exe"], capture_output=True, text=True, check=False)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("WCOS-LAUNCHSCAN-APP: started", ok.stdout)
        self.assertIn("exe=/tmp/demo.exe", ok.stdout)

    def test_peloader_fixture_c_sources_spdx_and_strict_gcc_compile(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peloader-fix-strict-") as tmp:
            t = Path(tmp)
            stub_inc = t / "inc"
            stub_inc.mkdir(mode=0o700)
            (stub_inc / "windows.h").write_text(WIN32_STUB_H, encoding="utf-8")

            for cf in FIXTURE_C_FILES:
                src = cf.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src, cf.name)

            # Native compile & run hello_crt.c with strict warnings
            hello_bin = t / "hello_crt"
            r = subprocess.run(
                [
                    "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(FIXTURE_SRC_DIR / "hello_crt.c"), "-o", str(hello_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"hello_crt.c gcc failed: {r.stderr}")
            run_r = subprocess.run([str(hello_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(run_r.returncode, 0, run_r.stderr)
            self.assertIn("hello, world (argc=1,", run_r.stdout)

            # Strict -c compile for the 3 Win32 fixture C sources against stub <windows.h>
            for name in ("hello_min.c", "msgbox.c", "unimpl.c"):
                obj = t / (name + ".o")
                rc = subprocess.run(
                    [
                        "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I", str(stub_inc), "-c", str(FIXTURE_SRC_DIR / name), "-o", str(obj),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rc.returncode, 0, f"{name} gcc -Werror failed: {rc.stderr}")


if __name__ == "__main__":
    unittest.main()
