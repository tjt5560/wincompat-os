#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Repo-wide compat/ strict v2 bare-metal parity closure contract.

Self-contained (zero PYTHONPATH):
  1. Audits every tracked non-test .py, .sh, and .c file under compat/ for
     approved SPDX headers, syntax cleanliness (py_compile / bash -n),
     case-insensitive PII path scrubbing, FAT32/exFAT ENOSYS chmod tolerance,
     and isinstance(..., int) ST_RDONLY guards.
  2. Exercises compat/apps/fetch-apps.sh and compat/apps/overlay-boot.sh in a
     clean non-.git archive with HOME=/nonexistent for repeated-slash and
     backslash virtual-fs refusal, backslash '..' traversal refusal, 0o555
     read-only dir refusal, 0o000 unreadable log refusal, symlink refusal, and
     case-insensitive POSIX + Windows + /root PII scrubbing (preserving
     /rootfs-wine).
  3. Compiles compat/apps/helpers/wcos-wintext.c offline with
     gcc -std=c11 -O2 -Wall -Wextra -Werror against a minimal stub windows.h
     and verifies scrub_user_path_utf8(), has_dotdot_wpath(), and wmain()
     fail-closed argument validation.
"""

from __future__ import annotations

import os
import pathlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

_STUB_WINDOWS_H = r"""
#ifndef WCOS_WINTEXT_STUB_WINDOWS_H
#define WCOS_WINTEXT_STUB_WINDOWS_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef unsigned short WORD;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef intptr_t LPARAM;
typedef uintptr_t WPARAM;
typedef intptr_t LRESULT;
typedef void *HWND;
typedef struct { long left, top, right, bottom; } RECT;
typedef struct { WORD wVk; WORD wScan; DWORD dwFlags; DWORD time; uintptr_t dwExtraInfo; } KEYBDINPUT;
typedef struct { DWORD type; union { KEYBDINPUT ki; }; } INPUT;
typedef BOOL (*WNDENUMPROC)(HWND, LPARAM);

#define TRUE 1
#define FALSE 0
#define CALLBACK
#define CP_UTF8 65001U
#define INPUT_KEYBOARD 1U
#define KEYEVENTF_KEYUP 0x0002U
#define KEYEVENTF_UNICODE 0x0004U
#define VK_CONTROL 0x11
#define VK_MENU 0x12
#define VK_RETURN 0x0D
#define WM_CLOSE 0x0010U
#define WM_GETTEXT 0x000DU
#define WM_GETTEXTLENGTH 0x000EU
#define WM_SETTEXT 0x000CU
#define WM_COMMAND 0x0111U
#define WM_CHAR 0x0102U
#define GW_OWNER 4U
#define IDOK 1
#define IDYES 6
#define SW_RESTORE 9

static inline void Sleep(DWORD ms) { (void)ms; }
static inline BOOL IsWindow(HWND h) { (void)h; return FALSE; }
static inline BOOL IsWindowVisible(HWND h) { (void)h; return FALSE; }
static inline BOOL IsWindowEnabled(HWND h) { (void)h; return TRUE; }
static inline BOOL IsIconic(HWND h) { (void)h; return FALSE; }
static inline BOOL ShowWindow(HWND h, int c) { (void)h; (void)c; return TRUE; }
static inline BOOL SetForegroundWindow(HWND h) { (void)h; return TRUE; }
static inline BOOL BringWindowToTop(HWND h) { (void)h; return TRUE; }
static inline int GetWindowTextW(HWND h, wchar_t *b, int n) { (void)h; if (b && n > 0) b[0] = 0; return 0; }
static inline int GetClassNameW(HWND h, wchar_t *b, int n) { (void)h; if (b && n > 0) b[0] = 0; return 0; }
static inline BOOL GetClientRect(HWND h, RECT *r) { (void)h; if (r) memset(r, 0, sizeof *r); return TRUE; }
static inline BOOL GetWindowRect(HWND h, RECT *r) { (void)h; if (r) memset(r, 0, sizeof *r); return TRUE; }
static inline HWND GetForegroundWindow(void) { return NULL; }
static inline DWORD GetCurrentThreadId(void) { return 1; }
static inline BOOL AttachThreadInput(DWORD a, DWORD b, BOOL f) { (void)a; (void)b; (void)f; return TRUE; }
static inline int _wcsicmp(const wchar_t *a, const wchar_t *b) { return wcscmp(a, b); }
static inline int _wcsnicmp(const wchar_t *a, const wchar_t *b, size_t n) { return wcsncmp(a, b, n); }
static inline HWND GetWindow(HWND h, UINT u) { (void)h; (void)u; return NULL; }
static inline DWORD GetWindowThreadProcessId(HWND h, DWORD *pid) { (void)h; if (pid) *pid = 1; return 1; }
static inline BOOL EnumWindows(WNDENUMPROC fn, LPARAM lp) { (void)fn; (void)lp; return TRUE; }
static inline BOOL EnumChildWindows(HWND h, WNDENUMPROC fn, LPARAM lp) { (void)h; (void)fn; (void)lp; return TRUE; }
static inline LRESULT SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return 0; }
static inline LRESULT SendMessageA(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return 0; }
static inline BOOL PostMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return TRUE; }
static inline UINT SendInput(UINT n, INPUT *in, int sz) { (void)in; (void)sz; return n; }
static inline int WideCharToMultiByte(UINT cp, DWORD fl, const wchar_t *w, int wl, char *out, int ol, const char *d, BOOL *u) {
    (void)cp; (void)fl; (void)wl; (void)d; (void)u;
    size_t len = w ? wcslen(w) : 0;
    if (!out || ol == 0) return (int)(len + 1);
    size_t i = 0;
    for (; i < len && (int)(i + 1) < ol; i++) out[i] = (w[i] < 128) ? (char)w[i] : '?';
    out[i] = '\0';
    return (int)(i + 1);
}
#endif
"""

_WINTEXT_HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include "wcos-wintext.c"

int main(void)
{
    char out[256];
    scrub_user_path_utf8("/HOME/AliceExample/notes.txt", out, sizeof out);
    if (strstr(out, "AliceExample") || !strstr(out, "/<user-dir>")) return 10;

    scrub_user_path_utf8("/root/secret/key.txt", out, sizeof out);
    if (strstr(out, "/root/") || !strstr(out, "/<user-dir>")) return 11;

    scrub_user_path_utf8("/rootfs-wine/app.exe", out, sizeof out);
    if (strcmp(out, "/rootfs-wine/app.exe") != 0) return 12;

    scrub_user_path_utf8("C:\\Users\\AliceExample\\Desktop\\doc.txt", out, sizeof out);
    if (strstr(out, "AliceExample") || !strstr(out, "/<user-dir>")) return 13;

    scrub_user_path_utf8("d:/users/bobexample/Downloads/a.exe", out, sizeof out);
    if (strstr(out, "bobexample") || !strstr(out, "/<user-dir>")) return 14;

    if (!has_dotdot_wpath(L"a\\..\\b.txt")) return 15;
    if (has_dotdot_wpath(L"C:\\safe\\file.txt")) return 16;

    wchar_t *bad_saveas[] = {L"wcos-wintext", L"--saveas", L"a\\..\\b.txt", L"Notepad"};
    if (wmain(4, bad_saveas) != 2) return 17;

    wchar_t *bad_cmd[] = {L"wcos-wintext", L"--cmd", L"999999", L"Notepad"};
    if (wmain(4, bad_cmd) != 2) return 18;

    wchar_t *no_title[] = {L"wcos-wintext"};
    if (wmain(1, no_title) != 2) return 19;

    return 0;
}
"""


class TestCompatRepoWideStrictV2Closure(unittest.TestCase):
    def test_repo_wide_compat_spdx_syntax_and_strict_v2_invariants(self) -> None:
        tracked = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "compat/"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        src_files = [
            f for f in tracked
            if f.endswith((".py", ".sh", ".c"))
            and "/tests/" not in f
            and not pathlib.Path(f).name.startswith("test_")
        ]
        self.assertGreaterEqual(len(src_files), 48)

        with tempfile.TemporaryDirectory(prefix="wcos-compat-closure-py-") as td:
            for rel in src_files:
                p = REPO_ROOT / rel
                txt = p.read_text(encoding="utf-8")
                self.assertRegex(
                    txt[:400],
                    r"SPDX-License-Identifier:\s*(?:MPL-2\.0|MIT)",
                    f"{rel} missing approved SPDX header",
                )
                if rel.endswith(".sh"):
                    res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
                    self.assertEqual(res.returncode, 0, f"bash -n failed on {rel}: {res.stderr}")
                    if "sed " in txt and "/home/" in txt:
                        self.assertTrue(
                            "#gI" in txt or "/gI" in txt,
                            f"{rel} sed PII scrub is not case-insensitive",
                        )
                elif rel.endswith(".py"):
                    cfile = pathlib.Path(td) / (rel.replace("/", "_") + "c")
                    py_compile.compile(str(p), cfile=str(cfile), doraise=True)
                    if ("chmod(" in txt or "fchmod(" in txt) and any(
                        tok in txt for tok in ("EOPNOTSUPP", "EINVAL", "EPERM")
                    ):
                        self.assertIn("ENOSYS", txt, f"{rel} chmod helper missing ENOSYS tolerance")
                    if "_USER_PATH_RE" in txt:
                        self.assertIn("IGNORECASE", txt, f"{rel} _USER_PATH_RE missing re.IGNORECASE")
                    if "ST_RDONLY" in txt:
                        self.assertIn("isinstance(", txt, f"{rel} ST_RDONLY missing isinstance(..., int) guard")

    def test_fetch_apps_and_overlay_boot_sh_strict_v2_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-compat-sh-v2-") as td:
            arch = pathlib.Path(td) / "archive"
            for rel in ("compat/apps/fetch-apps.sh", "compat/apps/overlay-boot.sh"):
                dst = arch / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(REPO_ROOT / rel, dst)
                dst.chmod(0o755)
            assert not (arch / ".git").exists()

            base_env = dict(os.environ, HOME="/nonexistent")
            base_env.pop("PYTHONPATH", None)
            fetch = str(arch / "compat/apps/fetch-apps.sh")
            overlay = str(arch / "compat/apps/overlay-boot.sh")
            bs = chr(92)

            # fetch-apps.sh: extra args, virtual-fs (///proc, \\sys), backslash .., 0o555 dir, PII scrub
            r_extra = subprocess.run(["bash", fetch, "unexpected"], env=base_env, capture_output=True, text=True)
            self.assertEqual(r_extra.returncode, 2)

            for bad_dir in (
                "///proc/self/environ",
                f"{bs}{bs}sys{bs}kernel",
                f"/HOME/AliceExample/a{bs}..{bs}b",
                "/root/secret/..",
            ):
                env = dict(base_env, WCOS_APPS_DIR=bad_dir, WCOS_APPS_CACHE=str(arch / "cache"))
                r = subprocess.run(["bash", fetch], env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, f"fetch-apps accepted {bad_dir!r}: {r.stderr}")
                self.assertNotIn("AliceExample", r.stderr)
                self.assertNotIn("/root/", r.stderr)

            ro_dir = arch / "ro_apps"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                env = dict(base_env, WCOS_APPS_DIR=str(ro_dir), WCOS_APPS_CACHE=str(arch / "cache"))
                r_ro = subprocess.run(["bash", fetch], env=env, capture_output=True, text=True)
                self.assertEqual(r_ro.returncode, 2, r_ro.stderr)
            finally:
                ro_dir.chmod(0o755)

            # overlay-boot.sh --judge: virtual-fs, backslash .., symlink, mode 0000, PII scrub
            for bad_log in (
                "///proc/self/environ",
                f"{bs}{bs}dev{bs}null",
                f"/HOME/AliceExample/a{bs}..{bs}b.log",
                "/root/secret/..",
            ):
                r = subprocess.run(["bash", overlay, "--judge", bad_log], env=base_env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, f"overlay-boot accepted {bad_log!r}: {r.stdout + r.stderr}")
                self.assertNotIn("AliceExample", r.stdout + r.stderr)
                self.assertNotIn("/root/", r.stdout + r.stderr)

            log0 = arch / "unreadable.log"
            log0.write_text("WCOS-CPU avx2 4 of 4\n", encoding="utf-8")
            log0.chmod(0o000)
            try:
                r0 = subprocess.run(["bash", overlay, "--judge", str(log0)], env=base_env, capture_output=True, text=True)
                self.assertEqual(r0.returncode, 2, r0.stdout)
            finally:
                log0.chmod(0o600)

            sym = arch / "sym.log"
            sym.symlink_to(log0)
            r_sym = subprocess.run(["bash", overlay, "--judge", str(sym)], env=base_env, capture_output=True, text=True)
            self.assertEqual(r_sym.returncode, 2, r_sym.stdout)

            # Verify scrub_path preserves /rootfs-wine in both scripts
            for script in (fetch, overlay):
                probe = subprocess.run(
                    [
                        "bash", "-c",
                        f'eval "$(sed -n "/^scrub_path()/,/^}}/p" "{script}")"; '
                        'scrub_path "/rootfs-wine/a.exe /HOME/AliceExample/b /root/c"',
                    ],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("/rootfs-wine/a.exe", probe.stdout)
                self.assertNotIn("AliceExample", probe.stdout)
                self.assertNotIn("/root/", probe.stdout)

    def test_wcos_wintext_c_offline_gcc_werror_and_pii_scrub(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required for offline wcos-wintext.c parity check")
        with tempfile.TemporaryDirectory(prefix="wcos-wintext-v2-") as td:
            tpath = pathlib.Path(td)
            shutil.copyfile(REPO_ROOT / "compat/apps/helpers/wcos-wintext.c", tpath / "wcos-wintext.c")
            (tpath / "windows.h").write_text(_STUB_WINDOWS_H, encoding="utf-8")
            (tpath / "harness.c").write_text(_WINTEXT_HARNESS, encoding="utf-8")
            bin_path = tpath / "test_wintext"
            subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-I{tpath}", str(tpath / "harness.c"), "-o", str(bin_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"wcos-wintext harness failed rc={run.returncode}: {run.stderr}")


if __name__ == "__main__":
    unittest.main()
