#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict boundary-parity contract tests for open_hook.c and ticker.c.

Compiles both C targets with `gcc -std=c11 -O2 -Wall -Wextra -Werror`
(using a minimal in-tempdir POSIX stub for `<windows.h>` on Linux host for ticker.c)
and verifies positive runs and fail-closed exit-2 CLI/path/numeric boundaries.

Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMP_DIR = REPO_ROOT / "kernel" / "systemd-image" / "open-hook-compare"
OPEN_HOOK_C = COMP_DIR / "open_hook.c"
TICKER_C = COMP_DIR / "ticker.c"

WINDOWS_H_STUB = r"""
#ifndef WCOS_TEST_WINDOWS_H_STUB
#define WCOS_TEST_WINDOWS_H_STUB
#include <stdint.h>
#include <stddef.h>

typedef uint32_t DWORD;
typedef uint64_t ULONGLONG;
typedef void *HANDLE;
typedef int BOOL;
typedef DWORD (*LPTHREAD_START_ROUTINE)(void *);

#define WINAPI
#define TRUE 1
#define FALSE 0
#define INFINITE 0xffffffffU
#define WAIT_OBJECT_0 0U

static ULONGLONG wcos_stub_clock_ms = 1000ULL;
static DWORD wcos_stub_last_rc = 0U;

static inline ULONGLONG GetTickCount64(void) {
    wcos_stub_clock_ms += 500ULL;
    return wcos_stub_clock_ms;
}

static inline HANDLE CreateEventW(void *sec, BOOL manual, BOOL init, const void *name) {
    (void)sec; (void)manual; (void)init; (void)name;
    return (HANDLE)(uintptr_t)1;
}

static inline BOOL CloseHandle(HANDLE h) {
    return h != NULL;
}

static inline void Sleep(DWORD ms) {
    wcos_stub_clock_ms += (ULONGLONG)ms;
}

static inline HANDLE CreateThread(
    void *sec, size_t stack, LPTHREAD_START_ROUTINE fn, void *arg, DWORD flags, DWORD *tid
) {
    (void)sec; (void)stack; (void)flags;
    if (tid) *tid = 1U;
    wcos_stub_last_rc = fn ? fn(arg) : 0U;
    return (HANDLE)(uintptr_t)2;
}

static inline DWORD WaitForSingleObject(HANDLE h, DWORD ms) {
    (void)ms;
    return h ? WAIT_OBJECT_0 : 1U;
}

static inline BOOL GetExitCodeThread(HANDLE h, DWORD *out) {
    if (!h || !out) return FALSE;
    *out = wcos_stub_last_rc;
    return TRUE;
}
#endif
"""


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)


class TestOpenHookAndTickerCStrictParityContract(unittest.TestCase):
    def test_spdx_and_static_hardening_invariants(self) -> None:
        oh = OPEN_HOOK_C.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", oh[:120])
        for tok in (
            "umask(077);",
            "is_whitespace_only(",
            "has_control_chars(",
            "has_dotdot_component(",
            "has_symlink_ancestor(",
            "is_virtual_sys_path(",
            "access(path, X_OK)",
            "MAX_ARGC",
            "MAX_ARG_LEN",
            "O_NOCTTY",
            "O_NONBLOCK",
            "errno == EINTR",
        ):
            self.assertIn(tok, oh, f"open_hook.c missing {tok}")

        tk = TICKER_C.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", tk[:120])
        self.assertNotIn("atoi(", tk)
        for tok in (
            "TICKER_MAX_ARG_LEN",
            "TICKER_MAX_SECONDS",
            "ULLONG_MAX",
            "parse_seconds",
            "strtoul(",
            "ERANGE",
            "if (argc > 2)",
            "return 2;",
            "WAIT_OBJECT_0",
            "CloseHandle(t);",
        ):
            self.assertIn(tok, tk, f"ticker.c missing {tok}")

    def test_open_hook_c_strict_compile_and_fail_closed_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_path = root / "open_hook"
            comp = _run([
                "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-o", str(bin_path), str(OPEN_HOOK_C),
            ])
            self.assertEqual(comp.returncode, 0, f"gcc open_hook.c failed:\n{comp.stderr}")

            work_dir = root / "work"
            work_dir.mkdir()
            helper = root / "ok.sh"
            helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            helper.chmod(0o700)

            non_exec = root / "noexec.sh"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o600)

            fifo = root / "pipe"
            os.mkfifo(fifo)
            sym_dir = root / "sym_work"
            sym_dir.symlink_to(work_dir)
            sym_cmd = root / "sym_cmd"
            sym_cmd.symlink_to(helper)

            bad_cmds = [
                [str(bin_path)],
                [str(bin_path), "none", str(work_dir)],
                [str(bin_path), "bogus", str(work_dir), str(helper)],
                [str(bin_path), "none\x01", str(work_dir), str(helper)],
                [str(bin_path), "none", "", str(helper)],
                [str(bin_path), "none", "   ", str(helper)],
                [str(bin_path), "none", "/tmp/bad\x7fdir", str(helper)],
                [str(bin_path), "none", str(work_dir / ".." / "work"), str(helper)],
                [str(bin_path), "none", "/proc/self", str(helper)],
                [str(bin_path), "none", str(sym_dir), str(helper)],
                [str(bin_path), "none", str(fifo), str(helper)],
                [str(bin_path), "none", str(work_dir), ""],
                [str(bin_path), "none", str(work_dir), "   "],
                [str(bin_path), "none", str(work_dir), str(sym_cmd)],
                [str(bin_path), "none", str(work_dir), str(fifo)],
                [str(bin_path), "none", str(work_dir), str(non_exec)],
                [str(bin_path), "none", str(work_dir), "/dev/null"],
                [str(bin_path), "none", str(work_dir), str(helper), *(["x"] * 260)],
            ]
            for cmd in bad_cmds:
                r = _run(cmd)
                self.assertEqual(r.returncode, 2, f"cmd={cmd[:5]} rc={r.returncode} stderr={r.stderr!r}")

            ok = _run([str(bin_path), "none", str(work_dir), str(helper)])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("HOOK mode=none ", ok.stdout)
            self.assertIn(" rc=0", ok.stdout)

    def test_ticker_c_strict_compile_with_stub_and_fail_closed_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            inc = root / "inc"
            inc.mkdir()
            (inc / "windows.h").write_text(WINDOWS_H_STUB, encoding="utf-8")
            bin_path = root / "ticker"
            comp = _run([
                "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", str(inc), "-o", str(bin_path), str(TICKER_C),
            ])
            self.assertEqual(comp.returncode, 0, f"gcc ticker.c failed:\n{comp.stderr}")

            bad_args = [
                ["1", "2"],
                [""],
                ["   "],
                ["0"],
                ["-1"],
                ["+1"],
                ["3601"],
                ["99999999999999999"],
                ["10abc"],
                ["1\x7f"],
            ]
            for args in bad_args:
                r = _run([str(bin_path), *args])
                self.assertEqual(r.returncode, 2, f"ticker args={args!r} rc={r.returncode} stderr={r.stderr!r}")

            ok = _run([str(bin_path), "1"])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("TICK READY", ok.stdout)
            self.assertIn("TICK DONE server_gap_ms=", ok.stdout)


if __name__ == "__main__":
    unittest.main()
