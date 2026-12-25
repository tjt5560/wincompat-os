#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for the 5 Compat C helper sources."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CHILD_C = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "child.c"
CHILDSTART_C = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "childstart.c"
PARENT_C = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "parent.c"
HUNG_C = REPO_ROOT / "compat" / "launcher" / "hung" / "wcos-hung.c"
WINTEXT_C = REPO_ROOT / "compat" / "apps" / "helpers" / "wcos-wintext.c"

ALL_C = [CHILD_C, CHILDSTART_C, PARENT_C, HUNG_C, WINTEXT_C]
FORBIDDEN_NET_HEADERS = (
    "winsock",
    "wininet",
    "winhttp",
    "<sys/socket.h>",
    "<netdb.h>",
    "<arpa/inet.h>",
    "<curl/curl.h>",
)

MOCK_WINDOWS_H = r"""
#ifndef MOCK_WINDOWS_H
#define MOCK_WINDOWS_H
#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HMODULE;
typedef void (*FARPROC)(void);
typedef intptr_t LPARAM;
typedef uintptr_t WPARAM;
typedef intptr_t LRESULT;
typedef struct { long left, top, right, bottom; } RECT;
typedef struct { DWORD cb; } STARTUPINFOW;
typedef struct { HANDLE hProcess, hThread; } PROCESS_INFORMATION;
typedef struct { WORD wVk, wScan; DWORD dwFlags; } KEYBDINPUT;
typedef struct { DWORD type; KEYBDINPUT ki; } INPUT;

#define TRUE 1
#define FALSE 0
#define MAX_PATH 260
#define CALLBACK
#define CP_UTF8 65001
#define CSTR_EQUAL 2
#define WAIT_OBJECT_0 0
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#define INPUT_KEYBOARD 1
#define KEYEVENTF_KEYUP 0x0002
#define KEYEVENTF_UNICODE 0x0004
#define VK_CONTROL 0x11
#define VK_MENU 0x12
#define VK_RETURN 0x0D
#define GW_OWNER 4
#define WM_CLOSE 0x0010
#define WM_COMMAND 0x0111
#define WM_CHAR 0x0102
#define WM_GETTEXT 0x000D
#define WM_GETTEXTLENGTH 0x000E
#define WM_SETTEXT 0x000C
#define IDOK 1
#define IDYES 6
#define ZeroMemory(p, n) memset((p), 0, (n))

typedef BOOL (*WNDENUMPROC)(HWND, LPARAM);

static inline int _wcsicmp(const wchar_t *a, const wchar_t *b) {
    while (*a && *b) {
        wint_t ca = towlower((wint_t)*a++), cb = towlower((wint_t)*b++);
        if (ca != cb) return (int)ca - (int)cb;
    }
    return (int)towlower((wint_t)*a) - (int)towlower((wint_t)*b);
}
static inline int _wcsnicmp(const wchar_t *a, const wchar_t *b, size_t n) {
    for (size_t i = 0; i < n && (*a || *b); i++) {
        wint_t ca = towlower((wint_t)*a++), cb = towlower((wint_t)*b++);
        if (ca != cb) return (int)ca - (int)cb;
    }
    return 0;
}

static inline DWORD GetCurrentProcessId(void) { return 1234; }
static inline DWORD GetCurrentThreadId(void) { return 1; }
static inline DWORD GetLastError(void) { return 0; }
static inline void Sleep(DWORD ms) { (void)ms; }
static inline DWORD GetModuleFileNameW(HMODULE m, wchar_t *buf, DWORD cap) {
    (void)m;
    const wchar_t *p = L"C:\\test\\parent.exe";
    size_t n = wcslen(p);
    if (n + 1 > cap) return 0;
    wmemcpy(buf, p, n + 1);
    return (DWORD)n;
}
static inline HMODULE LoadLibraryW(const wchar_t *p) { (void)p; return NULL; }
static inline FARPROC GetProcAddress(HMODULE m, const char *n) { (void)m; (void)n; return NULL; }
static inline BOOL FreeLibrary(HMODULE m) { (void)m; return TRUE; }
static inline BOOL CreateProcessW(const wchar_t *a, wchar_t *b, void *c, void *d, BOOL e, DWORD f, void *g, const wchar_t *h, STARTUPINFOW *i, PROCESS_INFORMATION *j) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; return FALSE;
}
static inline DWORD WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; return WAIT_OBJECT_0; }
static inline BOOL GetExitCodeProcess(HANDLE h, DWORD *c) { (void)h; *c = 0; return TRUE; }
static inline BOOL TerminateProcess(HANDLE h, unsigned int c) { (void)h; (void)c; return TRUE; }
static inline BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
static inline BOOL IsWindowVisible(HWND h) { (void)h; return FALSE; }
static inline BOOL IsWindowEnabled(HWND h) { (void)h; return FALSE; }
static inline BOOL IsWindow(HWND h) { (void)h; return FALSE; }
static inline BOOL IsHungAppWindow(HWND h) { (void)h; return FALSE; }
static inline DWORD GetWindowThreadProcessId(HWND h, DWORD *p) { (void)h; if (p) *p = 0; return 0; }
static inline HANDLE OpenProcess(DWORD a, BOOL b, DWORD c) { (void)a; (void)b; (void)c; return NULL; }
static inline BOOL QueryFullProcessImageNameW(HANDLE h, DWORD f, wchar_t *b, DWORD *s) { (void)h; (void)f; (void)b; (void)s; return FALSE; }
static inline int CompareStringOrdinal(const wchar_t *a, int la, const wchar_t *b, int lb, BOOL ci) {
    (void)la; (void)lb;
    return (ci ? _wcsicmp(a, b) : wcscmp(a, b)) == 0 ? CSTR_EQUAL : 1;
}
static inline BOOL EnumWindows(WNDENUMPROC cb, LPARAM lp) { (void)cb; (void)lp; return TRUE; }
static inline BOOL EnumChildWindows(HWND h, WNDENUMPROC cb, LPARAM lp) { (void)h; (void)cb; (void)lp; return TRUE; }
static inline int WideCharToMultiByte(unsigned int cp, DWORD fl, const wchar_t *w, int wl, char *out, int ol, const char *dc, BOOL *ud) {
    (void)cp; (void)fl; (void)w; (void)wl; (void)dc; (void)ud;
    if (out && ol > 0) out[0] = '\0';
    return 1;
}
static inline unsigned int SendInput(unsigned int n, INPUT *in, int sz) { (void)n; (void)in; (void)sz; return 0; }
static inline HWND GetForegroundWindow(void) { return NULL; }
static inline BOOL AttachThreadInput(DWORD a, DWORD b, BOOL c) { (void)a; (void)b; (void)c; return TRUE; }
static inline BOOL SetForegroundWindow(HWND h) { (void)h; return TRUE; }
static inline BOOL BringWindowToTop(HWND h) { (void)h; return TRUE; }
static inline int GetClassNameW(HWND h, wchar_t *b, int cap) { (void)h; if (b && cap > 0) b[0] = 0; return 0; }
static inline int GetWindowTextW(HWND h, wchar_t *b, int cap) { (void)h; if (b && cap > 0) b[0] = 0; return 0; }
static inline BOOL GetWindowRect(HWND h, RECT *r) { (void)h; memset(r, 0, sizeof *r); return TRUE; }
static inline LRESULT SendMessageW(HWND h, unsigned int m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return 0; }
static inline LRESULT SendMessageA(HWND h, unsigned int m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return 0; }
static inline BOOL PostMessageW(HWND h, unsigned int m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return TRUE; }
static inline HWND GetWindow(HWND h, unsigned int cmd) { (void)h; (void)cmd; return NULL; }

#endif
"""


class CompatCHelpersStrictParityContractTests(unittest.TestCase):
    def test_static_spdx_zero_network_and_boundary_invariants(self) -> None:
        for cf in ALL_C:
            src = cf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, cf.name)
            low = src.lower()
            for hdr in FORBIDDEN_NET_HEADERS:
                self.assertNotIn(hdr, low, f"{cf.name} must not reference {hdr}")

        self.assertIn("if (argc != 1 || !argv || !argv[0]) return 2;", CHILD_C.read_text(encoding="utf-8"))
        self.assertIn("CHILDSTART_EXPORT_VALUE 42", CHILDSTART_C.read_text(encoding="utf-8"))
        self.assertIn("__declspec(dllexport)", CHILDSTART_C.read_text(encoding="utf-8"))

        parent_src = PARENT_C.read_text(encoding="utf-8")
        self.assertIn("if (argc != 1 || !argv || !argv[0]) return 2;", parent_src)
        self.assertIn("if (out[i] < 0x20 || out[i] == 0x7f) return 0;", parent_src)
        self.assertIn("if (n == 0) return 0;", parent_src)

        hung_src = HUNG_C.read_text(encoding="utf-8")
        self.assertIn("if (!argv) return 2;", hung_src)
        self.assertIn("if (argc != 2 || !argv[1] || !valid_exe_name(argv[1])) return 2;", hung_src)
        self.assertIn("path[size] = L'\\0';", hung_src)

        wintext_src = WINTEXT_C.read_text(encoding="utf-8")
        self.assertIn("if (argc <= 0 || !argv) return 2;", wintext_src)
        self.assertIn("valid_safe_arg_wstr", wintext_src)
        self.assertIn("sanitize_utf8_inplace", wintext_src)
        self.assertIn("if (!(s[0] >= L'0' && s[0] <= L'9')", wintext_src)

    def test_host_gcc_werror_and_runtime_cli_boundary_checks(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required for host C contract verification")
        with tempfile.TemporaryDirectory(prefix="wcos-c-helpers-strict-") as tmp:
            t = Path(tmp)
            inc = t / "inc"
            inc.mkdir()
            (inc / "windows.h").write_text(MOCK_WINDOWS_H, encoding="utf-8")

            # 1. Native host compile + run of childstart.c (no mock needed)
            cs_drv = t / "cs_drv.c"
            cs_drv.write_text(
                "extern int childstart_value(void);\n"
                "int main(void) { return childstart_value() == 42 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            cs_bin = t / "cs_drv"
            r = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", str(cs_bin), str(CHILDSTART_C), str(cs_drv)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(cs_bin)], check=False).returncode, 0)

            # 2. Compile + run child.c with mock windows.h (extra arg -> exit 2)
            child_bin = t / "child_host"
            r = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{inc}", "-o", str(child_bin), str(CHILD_C)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(child_bin), "extra"], capture_output=True, check=False).returncode, 2)
            self.assertEqual(subprocess.run([str(child_bin)], capture_output=True, check=False).returncode, 7)

            # 3. Compile + run parent.c with mock windows.h (extra arg -> exit 2)
            parent_bin = t / "parent_host"
            r = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{inc}", "-o", str(parent_bin), str(PARENT_C)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(parent_bin), "extra"], capture_output=True, check=False).returncode, 2)

            # 4. Compile + run wcos-hung.c with mock windows.h and wmain test harness
            hung_drv = t / "hung_drv.c"
            hung_drv.write_text(
                "#include <assert.h>\n"
                "#include <wchar.h>\n"
                "extern int wmain(int argc, wchar_t **argv);\n"
                "int main(void) {\n"
                "    wchar_t *a_empty[] = {L\"wcos-hung\", L\"\"};\n"
                "    wchar_t *a_ctrl[] = {L\"wcos-hung\", L\"bad\\n.exe\"};\n"
                "    wchar_t *a_del[] = {L\"wcos-hung\", L\"bad\\x7f.exe\"};\n"
                "    wchar_t *a_slash[] = {L\"wcos-hung\", L\"../bad.exe\"};\n"
                "    wchar_t *a_ok[] = {L\"wcos-hung\", L\"notepad.exe\"};\n"
                "    assert(wmain(1, a_empty) == 2);\n"
                "    assert(wmain(2, a_empty) == 2);\n"
                "    assert(wmain(2, a_ctrl) == 2);\n"
                "    assert(wmain(2, a_del) == 2);\n"
                "    assert(wmain(2, a_slash) == 2);\n"
                "    assert(wmain(2, a_ok) == 0);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            hung_bin = t / "hung_drv"
            r = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{inc}", "-o", str(hung_bin), str(HUNG_C), str(hung_drv)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(hung_bin)], capture_output=True, check=False).returncode, 0)

            # 5. Compile + run wcos-wintext.c with mock windows.h and wmain test harness
            wt_drv = t / "wt_drv.c"
            wt_drv.write_text(
                "#include <assert.h>\n"
                "#include <wchar.h>\n"
                "extern int wmain(int argc, wchar_t **argv);\n"
                "int main(void) {\n"
                "    wchar_t *a_empty[] = {L\"wcos-wintext\", L\"\"};\n"
                "    wchar_t *a_ctrl_title[] = {L\"wcos-wintext\", L\"bad\\ntitle\"};\n"
                "    wchar_t *a_ctrl_cls[] = {L\"wcos-wintext\", L\"--class\", L\"bad\\rcls\", L\"Title\"};\n"
                "    wchar_t *a_empty_saveas[] = {L\"wcos-wintext\", L\"--saveas\", L\"\", L\"Title\"};\n"
                "    wchar_t *a_ctrl_saveas[] = {L\"wcos-wintext\", L\"--saveas\", L\"C:\\\\a\\x7f.txt\", L\"Title\"};\n"
                "    wchar_t *a_ctrl_timeout[] = {L\"wcos-wintext\", L\"Title\", L\"\\n5\"};\n"
                "    assert(wmain(0, a_empty) == 2);\n"
                "    assert(wmain(2, a_empty) == 2);\n"
                "    assert(wmain(2, a_ctrl_title) == 2);\n"
                "    assert(wmain(4, a_ctrl_cls) == 2);\n"
                "    assert(wmain(4, a_empty_saveas) == 2);\n"
                "    assert(wmain(4, a_ctrl_saveas) == 2);\n"
                "    assert(wmain(3, a_ctrl_timeout) == 2);\n"
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            wt_bin = t / "wt_drv"
            r = subprocess.run(
                [gcc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{inc}", "-o", str(wt_bin), str(WINTEXT_C), str(wt_drv)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(subprocess.run([str(wt_bin)], capture_output=True, check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
