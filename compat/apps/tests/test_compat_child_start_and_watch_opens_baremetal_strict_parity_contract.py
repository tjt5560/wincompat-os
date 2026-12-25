#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / offline fail-closed contract for child-start C helpers and watch_opens.py.

Covers:
- compat/launcher/guest/child-start/child.c
- compat/launcher/guest/child-start/childstart.c
- compat/launcher/guest/child-start/parent.c
- compat/launcher/guest/child-start/watch_opens.py
"""
from __future__ import annotations

import ctypes
import errno
import importlib.util
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
CHILD_START_DIR = ROOT / "compat/launcher/guest/child-start"
CHILD_C = CHILD_START_DIR / "child.c"
CHILDSTART_C = CHILD_START_DIR / "childstart.c"
PARENT_C = CHILD_START_DIR / "parent.c"
WATCH_OPENS = CHILD_START_DIR / "watch_opens.py"

STUB_WINDOWS_H = r"""
#ifndef TEST_STUB_WINDOWS_H
#define TEST_STUB_WINDOWS_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>

typedef uint32_t DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *HMODULE;
typedef void *HINSTANCE;
typedef void *LPVOID;
typedef void (*FARPROC)(void);
typedef struct { DWORD cb; } STARTUPINFOW;
typedef struct { HANDLE hProcess; HANDLE hThread; } PROCESS_INFORMATION;

#define MAX_PATH 260
#define TRUE 1
#define FALSE 0
#define WAIT_OBJECT_0 0U
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFU
#define FILE_ATTRIBUTE_DIRECTORY 0x10U
#define FILE_ATTRIBUTE_REPARSE_POINT 0x400U
#define FILE_ATTRIBUTE_NORMAL 0x80U
#define ZeroMemory(p, n) memset((p), 0, (n))

extern DWORD g_stub_attrs;
extern DWORD g_stub_mod_len;
extern wchar_t g_stub_mod_path[MAX_PATH];

static inline DWORD GetCurrentProcessId(void) { return 1234U; }
static inline void Sleep(DWORD ms) { (void)ms; }
static inline DWORD GetLastError(void) { return 5U; }
static inline DWORD GetFileAttributesW(const wchar_t *p) { (void)p; return g_stub_attrs; }
static inline DWORD GetModuleFileNameW(HMODULE m, wchar_t *out, DWORD cap) {
    (void)m;
    if (g_stub_mod_len == 0 || g_stub_mod_len >= cap) return 0;
    wmemcpy(out, g_stub_mod_path, g_stub_mod_len + 1);
    return g_stub_mod_len;
}
static inline HMODULE LoadLibraryW(const wchar_t *p) { (void)p; return NULL; }
static inline FARPROC GetProcAddress(HMODULE m, const char *n) { (void)m; (void)n; return NULL; }
static inline BOOL FreeLibrary(HMODULE m) { (void)m; return TRUE; }
static inline BOOL CreateProcessW(const wchar_t *a, wchar_t *b, void *c, void *d, BOOL e,
                                  DWORD f, void *g, const wchar_t *h, STARTUPINFOW *i, PROCESS_INFORMATION *j) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j;
    return FALSE;
}
static inline DWORD WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; return WAIT_OBJECT_0; }
static inline BOOL GetExitCodeProcess(HANDLE h, DWORD *c) { (void)h; *c = 7U; return TRUE; }
static inline BOOL TerminateProcess(HANDLE h, unsigned int c) { (void)h; (void)c; return TRUE; }
static inline BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
#endif
"""


def _load_watch_opens():
    spec = importlib.util.spec_from_file_location("wcos_watch_opens_bm", str(WATCH_OPENS))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ChildStartCCodeBareMetalContractTest(unittest.TestCase):
    def test_childstart_c_compiles_cleanly_with_werror_and_returns_42(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required on host")
        with tempfile.TemporaryDirectory() as td:
            driver = pathlib.Path(td) / "driver.c"
            out = pathlib.Path(td) / "driver"
            driver.write_text(
                '#include <stdio.h>\n'
                'extern int childstart_value(void);\n'
                'int main(void) { return childstart_value() == 42 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            res = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", str(CHILDSTART_C), str(driver), "-o", str(out)],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(run.returncode, 0)

    def test_child_and_parent_c_compile_with_werror_and_reject_unsafe_inputs(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required on host")
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "windows.h").write_text(STUB_WINDOWS_H, encoding="utf-8")

            # Compile and test child.c
            child_src = CHILD_C.read_text(encoding="utf-8").replace("int main(", "int child_main(")
            (d / "child_unit.c").write_text(child_src, encoding="utf-8")
            child_harness = d / "test_child.c"
            child_harness.write_text(
                '#include <windows.h>\n'
                'DWORD g_stub_attrs = FILE_ATTRIBUTE_NORMAL;\n'
                'DWORD g_stub_mod_len = 0;\n'
                'wchar_t g_stub_mod_path[MAX_PATH];\n'
                '#include "child_unit.c"\n'
                'int main(void) {\n'
                '    char *bad1[] = {""};\n'
                '    char *bad2[] = {"child\\n.exe"};\n'
                '    char *extra[] = {"child.exe", "extra"};\n'
                '    char *ok[] = {"child.exe"};\n'
                '    if (child_main(1, bad1) != 2) return 10;\n'
                '    if (child_main(1, bad2) != 2) return 11;\n'
                '    if (child_main(2, extra) != 2) return 12;\n'
                '    if (child_main(1, ok) != 7) return 13;\n'
                '    return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            child_bin = d / "test_child"
            r1 = subprocess.run(
                [
                    gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    f"-I{d}", str(child_harness), "-o", str(child_bin),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(subprocess.run([str(child_bin)], capture_output=True, timeout=10, check=False).returncode, 0)

            # Compile and test parent.c including valid_sibling_name + is_safe_regular_win_file
            parent_harness = d / "test_parent.c"
            parent_src = PARENT_C.read_text(encoding="utf-8").replace("int main(", "int parent_main(")
            (d / "parent_unit.c").write_text(parent_src, encoding="utf-8")
            parent_harness.write_text(
                '#include <windows.h>\n'
                'DWORD g_stub_attrs = FILE_ATTRIBUTE_NORMAL;\n'
                'DWORD g_stub_mod_len = 0;\n'
                'wchar_t g_stub_mod_path[MAX_PATH];\n'
                '#include "parent_unit.c"\n'
                'int main(void) {\n'
                '    if (valid_sibling_name(L"foo:stream.dll") != 0) return 20;\n'
                '    if (valid_sibling_name(L"../evil.dll") != 0) return 21;\n'
                '    if (valid_sibling_name(L"a\\\\b.dll") != 0) return 22;\n'
                '    if (valid_sibling_name(L"childstart.dll") != 1) return 23;\n'
                '    g_stub_attrs = FILE_ATTRIBUTE_REPARSE_POINT;\n'
                '    if (is_safe_regular_win_file(L"C:\\\\child.exe") != 0) return 24;\n'
                '    g_stub_attrs = FILE_ATTRIBUTE_DIRECTORY;\n'
                '    if (is_safe_regular_win_file(L"C:\\\\child.exe") != 0) return 25;\n'
                '    g_stub_attrs = INVALID_FILE_ATTRIBUTES;\n'
                '    if (is_safe_regular_win_file(L"C:\\\\child.exe") != 0) return 26;\n'
                '    g_stub_attrs = FILE_ATTRIBUTE_NORMAL;\n'
                '    if (is_safe_regular_win_file(L"C:\\\\child.exe") != 1) return 27;\n'
                '    char *bad_ctl[] = {"parent\\x07.exe"};\n'
                '    if (parent_main(1, bad_ctl) != 2) return 28;\n'
                '    return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            parent_bin = d / "test_parent"
            r2 = subprocess.run(
                [
                    gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    f"-I{d}", str(parent_harness), "-o", str(parent_bin),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(subprocess.run([str(parent_bin)], capture_output=True, timeout=10, check=False).returncode, 0)


class WatchOpensBareMetalContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_watch_opens()

    def test_assert_safe_watch_path_refuses_unreadable_fifo_symlink_and_sys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            f = d / "target.exe"
            f.write_bytes(b"MZ")
            f.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    self.mod._assert_safe_watch_path(str(f))
            finally:
                f.chmod(0o644)

            fifo = d / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                self.mod._assert_safe_watch_path(str(fifo))

            sym = d / "link.exe"
            sym.symlink_to(f)
            with self.assertRaises(ValueError):
                self.mod._assert_safe_watch_path(str(sym))

            with self.assertRaises(ValueError):
                self.mod._assert_safe_watch_path("/proc/self/exe")

    def test_cli_bounds_watch_file_count_and_scrubs_pii(self) -> None:
        too_many = [f"/tmp/f{i}" for i in range(self.mod._MAX_WATCH_FILES + 1)] + ["--", "/bin/true"]
        buf = io.StringIO()
        with mock.patch("sys.stderr", buf):
            rc = self.mod.main(too_many)
        self.assertEqual(rc, 2)
        self.assertIn("too many watch files", buf.getvalue())

        with tempfile.TemporaryDirectory() as td:
            fake_home = pathlib.Path(td) / "home" / "eve_pii_test"
            fake_home.mkdir(parents=True)
            real = fake_home / "a.exe"
            real.write_bytes(b"MZ")
            sym = fake_home / "sym.exe"
            sym.symlink_to(real)
            res = subprocess.run(
                [sys.executable, str(WATCH_OPENS), str(sym), "--", "/bin/true"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn("eve_pii_test", res.stderr)
            self.assertIn("/<user-dir>", res.stderr)

    def test_fanotify_init_and_missing_command_fail_closed_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = pathlib.Path(td) / "home" / "frank_pii_test"
            fake_home.mkdir(parents=True)
            target = fake_home / "app.exe"
            target.write_bytes(b"MZ")

            fake_libc = mock.MagicMock()
            fake_libc.fanotify_init.return_value = -1
            buf = io.StringIO()
            with mock.patch.object(ctypes, "CDLL", return_value=fake_libc), \
                 mock.patch.object(ctypes, "get_errno", return_value=errno.EPERM), \
                 mock.patch("sys.stderr", buf):
                rc = self.mod.main([str(target), "--", "/bin/true"])
            self.assertEqual(rc, 1)
            self.assertIn("fanotify_init", buf.getvalue())

            # Simulate fanotify_init returning a pipe fd, then missing COMMAND -> exit 127, scrubbed stderr
            rfd, wfd = os.pipe()
            try:
                fake_libc2 = mock.MagicMock()
                fake_libc2.fanotify_init.return_value = rfd
                fake_libc2.fanotify_mark.return_value = 0
                buf2 = io.StringIO()
                with mock.patch.object(ctypes, "CDLL", return_value=fake_libc2), \
                     mock.patch("sys.stderr", buf2):
                    rc2 = self.mod.main([str(target), "--", str(fake_home / "no_such_bin")])
                self.assertEqual(rc2, 127)
                self.assertNotIn("frank_pii_test", buf2.getvalue())
                self.assertIn("/<user-dir>", buf2.getvalue())
            finally:
                os.close(wfd)


if __name__ == "__main__":
    unittest.main()
