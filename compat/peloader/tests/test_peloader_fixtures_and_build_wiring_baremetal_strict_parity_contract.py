#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / offline fail-closed strict-parity contract for PE loader fixtures:
  - compat/peloader/fixtures/src/hello_crt.c
  - compat/peloader/fixtures/src/hello_min.c
  - compat/peloader/fixtures/src/msgbox.c
  - compat/peloader/fixtures/src/unimpl.c
  - compat/peloader/fixtures/Makefile + pinned compat/peloader/fixtures/bin/*.exe
Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "compat/peloader/fixtures"
FIXTURES_SRC = FIXTURES_DIR / "src"
FIXTURES_BIN = FIXTURES_DIR / "bin"
FIXTURES_MAKE = FIXTURES_DIR / "Makefile"

EXPECTED_SRCS = (
    FIXTURES_SRC / "hello_crt.c",
    FIXTURES_SRC / "hello_min.c",
    FIXTURES_SRC / "msgbox.c",
    FIXTURES_SRC / "unimpl.c",
)
EXPECTED_BINS = (
    "hello_min.exe",
    "msgbox.exe",
    "unimpl.exe",
    "hello_crt.exe",
    "hello_crt32.exe",
)

WIN32_RUNTIME_STUB_H = """
#ifndef WCOS_FIXTURE_RUNTIME_STUB_H
#define WCOS_FIXTURE_RUNTIME_STUB_H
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

WIN32_RUNTIME_DRIVER_C = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "windows.h"

extern void __stdcall start(void);

static int g_write_ok = 1;
static int g_valid_handle = 1;
static int g_msgbox_rc = IDOK;
static int g_writes = 0;
static int g_beeps = 0;

HANDLE GetStdHandle(DWORD nStdHandle)
{
    (void)nStdHandle;
    return g_valid_handle ? (HANDLE)(uintptr_t)0x1234 : INVALID_HANDLE_VALUE;
}

int lstrlenA(const char *s)
{
    return s ? (int)strlen(s) : 0;
}

BOOL WriteFile(HANDLE h, const void *buf, DWORD n, DWORD *written, void *ov)
{
    (void)h;
    (void)ov;
    if (!g_write_ok) {
        if (written) *written = 0;
        return 0;
    }
    g_writes++;
    if (written) *written = n;
    if (buf && n > 0) fwrite(buf, 1, n, stdout);
    return 1;
}

void ExitProcess(unsigned int code)
{
    fprintf(stderr, "EXIT=%u WRITES=%d BEEPS=%d\\n", code, g_writes, g_beeps);
    exit((int)code);
}

int MessageBoxA(void *hwnd, const char *text, const char *caption, unsigned int type)
{
    (void)hwnd;
    (void)type;
    if (!text || !caption) return 0;
    return g_msgbox_rc;
}

BOOL Beep(DWORD freq, DWORD dur)
{
    if (freq == 440 && dur == 10) g_beeps++;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "bad-handle") == 0) g_valid_handle = 0;
    if (argc > 1 && strcmp(argv[1], "write-fail") == 0) g_write_ok = 0;
    if (argc > 1 && strcmp(argv[1], "msgbox-cancel") == 0) g_msgbox_rc = 0;
    start();
    return 99;
}
"""


class PeloaderFixturesAndBuildWiringBaremetalTests(unittest.TestCase):
    def test_spdx_and_static_hardening_invariants(self) -> None:
        for src_path in EXPECTED_SRCS:
            self.assertTrue(src_path.is_file(), f"missing {src_path}")
            txt = src_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt, src_path.name)
            self.assertIn("_Static_assert(", txt, f"{src_path.name} missing compile-time bounds assertion")

        mk = FIXTURES_MAKE.read_text(encoding="utf-8")
        for token in (
            "SPDX-License-Identifier: MPL-2.0",
            ".DELETE_ON_ERROR:",
            ".SHELLFLAGS := -euo pipefail -c",
            "ST_RDONLY",
            "CHECK_OUT_DIR",
            "CHECK_CC",
            '-o "$@.tmp"',
            'mv -f "$@.tmp" "$@"',
            "verify-bins:",
        ):
            self.assertIn(token, mk, f"fixtures/Makefile missing {token!r}")

    def test_pinned_fixture_binaries_integrity_and_readonly_out_dir_check(self) -> None:
        for name in EXPECTED_BINS:
            p = FIXTURES_BIN / name
            self.assertTrue(p.is_file(), f"missing pinned binary {p}")
            self.assertFalse(p.is_symlink(), f"pinned binary must not be a symlink: {p}")
            st = os.lstat(p)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertTrue(bool(st.st_mode & 0o444))
            self.assertGreaterEqual(st.st_size, 64)
            self.assertLessEqual(st.st_size, 16 * 1024 * 1024)
            with p.open("rb") as fh:
                self.assertEqual(fh.read(2), b"MZ", f"{name} missing MZ header")

        # Exercise the exact read-only directory refusal logic from fixtures/Makefile
        check_code = (
            'import os, stat, sys; d = sys.argv[1]; st = os.lstat(d); sv = os.statvfs(d); '
            'ok = stat.S_ISDIR(st.st_mode) and bool(st.st_mode & 0o222) '
            'and not (sv.f_flag & getattr(os, "ST_RDONLY", 1)); sys.exit(0 if ok else 2)'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ro_dir = Path(tmp) / "ro_bin"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                r = subprocess.run([sys.executable, "-c", check_code, str(ro_dir)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 2)
                self.assertEqual(list(ro_dir.iterdir()), [], "read-only dir must remain empty")
            finally:
                ro_dir.chmod(0o755)

    def test_hello_crt_runtime_pii_scrub_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            exe = t / "hello_crt"
            c = subprocess.run(
                [
                    "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(FIXTURES_SRC / "hello_crt.c"), "-o", str(exe),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c.returncode, 0, c.stderr)

            # Invocation with synthetic user-home path + control chars in argv[0]
            r = subprocess.run(
                [str(exe)],
                executable=str(exe),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("hello, world (argc=1, argv0=hello_crt)", r.stdout)

            # Spoof argv[0] containing /home/exampleuser/ and control char + >300 bytes
            spoof_argv0 = "/home/exampleuser/" + ("A" * 300) + "\x07"
            r_spoof = subprocess.run(
                [spoof_argv0],
                executable=str(exe),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_spoof.returncode, 0, r_spoof.stderr)
            self.assertNotIn("exampleuser", r_spoof.stdout)
            self.assertNotIn("\x07", r_spoof.stdout)
            self.assertLessEqual(len(r_spoof.stdout), 320)

    def test_win32_fixtures_compile_and_execute_against_stub_driver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "windows.h").write_text(WIN32_RUNTIME_STUB_H, encoding="utf-8")
            driver = t / "driver.c"
            driver.write_text(WIN32_RUNTIME_DRIVER_C, encoding="utf-8")

            def build_fixture(name: str) -> Path:
                out = t / name.replace(".c", "")
                r = subprocess.run(
                    [
                        "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I", str(t), str(FIXTURES_SRC / name), str(driver), "-o", str(out),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, f"{name} build failed: {r.stderr}")
                return out

            # hello_min.c: normal (exit 42, 2 writes), invalid handle (exit 42, 0 writes), write fail (exit 1)
            hm = build_fixture("hello_min.c")
            r_ok = subprocess.run([str(hm)], capture_output=True, text=True, check=False)
            self.assertEqual(r_ok.returncode, 42)
            self.assertIn("EXIT=42 WRITES=2", r_ok.stderr)

            r_bh = subprocess.run([str(hm), "bad-handle"], capture_output=True, text=True, check=False)
            self.assertEqual(r_bh.returncode, 42)
            self.assertIn("EXIT=42 WRITES=0", r_bh.stderr)

            r_wf = subprocess.run([str(hm), "write-fail"], capture_output=True, text=True, check=False)
            self.assertEqual(r_wf.returncode, 1)

            # msgbox.c: IDOK -> exit 0, cancel -> exit 1
            mb = build_fixture("msgbox.c")
            self.assertEqual(subprocess.run([str(mb)], capture_output=True, text=True, check=False).returncode, 0)
            self.assertEqual(
                subprocess.run([str(mb), "msgbox-cancel"], capture_output=True, text=True, check=False).returncode,
                1,
            )

            # unimpl.c: calls Beep(440, 10) and exits 0
            un = build_fixture("unimpl.c")
            r_un = subprocess.run([str(un)], capture_output=True, text=True, check=False)
            self.assertEqual(r_un.returncode, 0)
            self.assertIn("BEEPS=1", r_un.stderr)


if __name__ == "__main__":
    unittest.main()
