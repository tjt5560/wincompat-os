#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for the remaining compat/launcher/ files:
  1. compat/launcher/installer_preflight.py
  2. compat/launcher/wcos_scan.py
  3. compat/launcher/guest/child-start/watch_opens.py
  4. compat/launcher/guest/child-start/child.c
  5. compat/launcher/guest/child-start/childstart.c
  6. compat/launcher/guest/child-start/parent.c

Self-contained (zero PYTHONPATH): copies all targets into a clean non-.git
temporary archive, runs with HOME=/nonexistent, verifies SPDX headers, zero
network imports/includes, unified case-insensitive POSIX + Windows + /root PII
scrubbing (preserving /rootfs-wine), repeated-slash and backslash virtual-fs
refusal, backslash '..' traversal refusal, pre-open mode 0000 refusal,
symlinked-target/ancestor refusal with scrubbed error paths, and offline
gcc -std=c11 -O2 -Wall -Wextra -Werror compilation and fail-closed runtime
checks of child.c, childstart.c, and parent.c.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_FILES = (
    ("compat/launcher/installer_preflight.py", "SPDX-License-Identifier: MPL-2.0"),
    ("compat/launcher/wcos_scan.py", "SPDX-License-Identifier: MPL-2.0"),
    ("compat/launcher/guest/child-start/watch_opens.py", "SPDX-License-Identifier: MIT"),
    ("compat/launcher/guest/child-start/child.c", "SPDX-License-Identifier: MIT"),
    ("compat/launcher/guest/child-start/childstart.c", "SPDX-License-Identifier: MIT"),
    ("compat/launcher/guest/child-start/parent.c", "SPDX-License-Identifier: MIT"),
)

_STUB_WINDOWS_H = r"""
#ifndef WCOS_STUB_WINDOWS_H
#define WCOS_STUB_WINDOWS_H
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <unistd.h>

typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef void *HINSTANCE;
typedef void *HMODULE;
typedef void *LPVOID;
typedef void (*FARPROC)(void);

#define TRUE 1
#define FALSE 0
#define MAX_PATH 260
#define WINAPI
#define DLL_PROCESS_ATTACH 1
#define INVALID_FILE_ATTRIBUTES ((DWORD)0xFFFFFFFFUL)
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define FILE_ATTRIBUTE_DIRECTORY 0x10UL
#define FILE_ATTRIBUTE_NORMAL 0x80UL
#define FILE_ATTRIBUTE_REPARSE_POINT 0x400UL
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000UL
#define GENERIC_READ 0x80000000UL
#define FILE_SHARE_READ 0x00000001UL
#define OPEN_EXISTING 3UL
#define FILE_TYPE_DISK 1UL
#define WAIT_OBJECT_0 0UL

typedef struct { DWORD dwFileAttributes; } BY_HANDLE_FILE_INFORMATION;
typedef struct { DWORD cb; } STARTUPINFOW;
typedef struct { HANDLE hProcess; HANDLE hThread; } PROCESS_INFORMATION;

#define ZeroMemory(ptr, len) memset((ptr), 0, (len))

static inline DWORD GetCurrentProcessId(void) { return (DWORD)getpid(); }
static inline void Sleep(DWORD ms) { (void)ms; }
static inline BOOL DisableThreadLibraryCalls(HMODULE m) { (void)m; return TRUE; }
static inline DWORD GetLastError(void) { return 0; }
static inline BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
static inline BOOL FreeLibrary(HMODULE m) { (void)m; return TRUE; }
static inline BOOL TerminateProcess(HANDLE h, unsigned int c) { (void)h; (void)c; return TRUE; }

static inline DWORD GetModuleFileNameW(HMODULE m, wchar_t *out, DWORD cap) {
    (void)m;
    const wchar_t *sample = L"Z:\\tmp\\childstart\\parent.exe";
    size_t len = wcslen(sample);
    if (len + 1 > (size_t)cap) return 0;
    wmemcpy(out, sample, len + 1);
    return (DWORD)len;
}

static inline DWORD GetFileAttributesW(const wchar_t *p) {
    (void)p;
    if (getenv("WCOS_STUB_REPARSE")) return FILE_ATTRIBUTE_REPARSE_POINT;
    return FILE_ATTRIBUTE_NORMAL;
}

static inline HANDLE CreateFileW(const wchar_t *p, DWORD a, DWORD s, void *sec, DWORD d, DWORD fl, HANDLE t) {
    (void)p; (void)a; (void)s; (void)sec; (void)d; (void)fl; (void)t;
    return (HANDLE)(intptr_t)1;
}

static inline DWORD GetFileType(HANDLE h) { (void)h; return FILE_TYPE_DISK; }

static inline BOOL GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION *info) {
    (void)h;
    info->dwFileAttributes = getenv("WCOS_STUB_REPARSE") ? FILE_ATTRIBUTE_REPARSE_POINT : FILE_ATTRIBUTE_NORMAL;
    return TRUE;
}

static inline int wcos_stub_dll_fn(void) { return 42; }

static inline HMODULE LoadLibraryW(const wchar_t *p) {
    (void)p;
    return (HMODULE)(intptr_t)2;
}

static inline FARPROC GetProcAddress(HMODULE m, const char *name) {
    (void)m;
    if (name && strcmp(name, "childstart_value") == 0) {
        return (FARPROC)(void (*)(void))wcos_stub_dll_fn;
    }
    return NULL;
}

static inline BOOL CreateProcessW(
    const wchar_t *exe, wchar_t *cmd, void *pa, void *ta, BOOL inh,
    DWORD flags, void *env, const wchar_t *cwd, STARTUPINFOW *si, PROCESS_INFORMATION *pi
) {
    (void)exe; (void)cmd; (void)pa; (void)ta; (void)inh;
    (void)flags; (void)env; (void)cwd; (void)si;
    pi->hProcess = (HANDLE)(intptr_t)3;
    pi->hThread = (HANDLE)(intptr_t)4;
    return TRUE;
}

static inline DWORD WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; return WAIT_OBJECT_0; }
static inline BOOL GetExitCodeProcess(HANDLE h, DWORD *code) { (void)h; *code = 7U; return TRUE; }

#endif
"""


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_bs_sample() -> str:
    bs = chr(92)
    return f"C:{bs}Users{bs}AliceExample{bs}Desktop{bs}setup.exe"


def _win_user_fwd_sample() -> str:
    return "d:/users/bobexample/Downloads/tool.exe"


class TestLauncherRemainingAndChildStartStrictV2Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-launcher-rem-v2-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.arch = pathlib.Path(cls._tmp.name) / "archive"
        for rel, _ in TARGET_FILES:
            dst = cls.arch / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / rel, dst)
        assert not (cls.arch / ".git").exists()

        cls._orig_home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent"
        cls.addClassCleanup(cls._restore_home)

        cls.preflight = _load_module(
            "wcos_rem_installer_preflight",
            cls.arch / "compat/launcher/installer_preflight.py",
        )
        cls.scan = _load_module(
            "wcos_rem_wcos_scan",
            cls.arch / "compat/launcher/wcos_scan.py",
        )
        cls.watch = _load_module(
            "wcos_rem_watch_opens",
            cls.arch / "compat/launcher/guest/child-start/watch_opens.py",
        )
        for mod_name in ("wcos_rem_installer_preflight", "wcos_rem_wcos_scan", "wcos_rem_watch_opens"):
            cls.addClassCleanup(lambda n=mod_name: sys.modules.pop(n, None))

    @classmethod
    def _restore_home(cls) -> None:
        if cls._orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = cls._orig_home

    def test_spdx_headers_and_zero_network_all_six(self) -> None:
        net_py = re.compile(r"^\s*(?:import|from)\s+(?:urllib|http|requests|socket|ftplib|smtplib)\b", re.M)
        net_c = re.compile(r"^\s*#\s*include\s*<(?:sys/socket|netdb|arpa/inet|curl/|winsock)", re.M)
        for rel, spdx in TARGET_FILES:
            txt = (self.arch / rel).read_text(encoding="utf-8")
            self.assertIn(spdx, txt[:300], f"{rel} missing {spdx}")
            if rel.endswith(".py"):
                self.assertIsNone(net_py.search(txt), f"{rel} has network import")
            else:
                self.assertIsNone(net_c.search(txt), f"{rel} has network include")

    def test_installer_preflight_strict_v2_parity(self) -> None:
        scrub = self.preflight._scrub_user_path
        for sample, leak in (
            ("/HOME/AliceExample/Downloads/app.exe", "AliceExample"),
            ("/USERS/BobExample/app.exe", "BobExample"),
            ("/root/secret/app.exe", "/root/"),
            (_win_user_bs_sample(), "AliceExample"),
            (_win_user_fwd_sample(), "bobexample"),
        ):
            out = scrub(sample)
            self.assertNotIn(leak, out)
            self.assertIn("/<user-dir>", out)
        self.assertEqual(scrub("/rootfs-wine/app.exe"), "/rootfs-wine/app.exe")

        bs = chr(92)
        for bad in (
            "///proc/self/environ",
            "//dev/null",
            f"{bs}{bs}sys{bs}kernel{bs}notes",
            f"foo{bs}..{bs}bar.exe",
        ):
            res = self.preflight.classify_installer(bad)
            self.assertFalse(res["ok"], f"classify_installer accepted {bad!r}")
            self.assertEqual(res["code"], "unsafe-path")
            gap = self.preflight.inspect_pe_known_gaps(bad)
            self.assertFalse(gap["ok"], f"inspect_pe_known_gaps accepted {bad!r}")
            self.assertEqual(gap["parse_status"], "unsafe-path")

        with tempfile.TemporaryDirectory(prefix="wcos-pre-v2-") as td:
            f0 = pathlib.Path(td) / "unreadable.exe"
            f0.write_bytes(b"MZ" + b"\x00" * 64)
            f0.chmod(0o000)
            try:
                res0 = self.preflight.classify_installer(str(f0))
                self.assertFalse(res0["ok"])
                self.assertEqual(res0["code"], "unreadable")
                gap0 = self.preflight.inspect_pe_known_gaps(str(f0))
                self.assertFalse(gap0["ok"])
                self.assertEqual(gap0["parse_status"], "unreadable")
            finally:
                f0.chmod(0o600)

        env = dict(os.environ, HOME="/nonexistent")
        env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, str(self.arch / "compat/launcher/installer_preflight.py"), "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_wcos_scan_strict_v2_parity(self) -> None:
        scrub = self.scan._scrub_user_path
        for sample, leak in (
            ("/HOME/AliceExample/app.exe", "AliceExample"),
            ("/root/private/app.exe", "/root/"),
            (_win_user_bs_sample(), "AliceExample"),
            (_win_user_fwd_sample(), "bobexample"),
        ):
            out = scrub(sample)
            self.assertNotIn(leak, out)
            self.assertIn("/<user-dir>", out)
        self.assertEqual(scrub("/rootfs-wine/app.exe"), "/rootfs-wine/app.exe")

        bs = chr(92)
        for bad in (
            "///proc/self/exe",
            "//dev/zero",
            f"{bs}{bs}sys{bs}kernel",
            f"/home/AliceExample/dir{bs}..{bs}app.exe",
        ):
            with self.assertRaises(self.scan.Blocked) as ctx:
                self.scan._check_safe_exe_path(bad)
            self.assertNotIn("AliceExample", ctx.exception.detail)

        with tempfile.TemporaryDirectory(prefix="wcos-scan-v2-") as td:
            f0 = pathlib.Path(td) / "mode0.exe"
            f0.write_bytes(b"MZ" + b"\x00" * 64)
            f0.chmod(0o000)
            try:
                with self.assertRaises(self.scan.Blocked) as ctx0:
                    self.scan._check_safe_exe_path(str(f0))
                self.assertIn("mode 0000", ctx0.exception.detail)
            finally:
                f0.chmod(0o600)

            real_dir = pathlib.Path(td) / "real"
            real_dir.mkdir()
            sym_dir = pathlib.Path(td) / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(self.scan.Blocked):
                self.scan._check_safe_exe_path(str(sym_dir / "app.exe"))

    def test_watch_opens_strict_v2_parity(self) -> None:
        scrub = self.watch._scrub_user_paths
        for sample, leak in (
            ("/HOME/AliceExample/app.exe", "AliceExample"),
            ("/root/private/app.exe", "/root/"),
            (_win_user_bs_sample(), "AliceExample"),
            (_win_user_fwd_sample(), "bobexample"),
        ):
            out = scrub(sample)
            self.assertNotIn(leak, out)
            self.assertIn("/<user-dir>", out)
        self.assertEqual(scrub("/rootfs-wine/app.exe"), "/rootfs-wine/app.exe")

        bs = chr(92)
        for bad in (
            "///proc/self/exe",
            "//dev/null",
            f"{bs}{bs}sys{bs}class",
            f"/home/AliceExample/a{bs}..{bs}b.exe",
        ):
            with self.assertRaises(ValueError) as ctx:
                self.watch._assert_safe_watch_path(bad)
            self.assertNotIn("AliceExample", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-watch-v2-") as td:
            f0 = pathlib.Path(td) / "unreadable.exe"
            f0.write_bytes(b"MZ" + b"\x00" * 16)
            f0.chmod(0o000)
            try:
                with mock.patch.object(self.watch.os, "open", side_effect=AssertionError("must fail before os.open")):
                    with self.assertRaises(PermissionError):
                        self.watch._assert_safe_watch_path(str(f0))
            finally:
                f0.chmod(0o600)

            sym = pathlib.Path(td) / "link.exe"
            sym.symlink_to(f0)
            with self.assertRaises(ValueError):
                self.watch._assert_safe_watch_path(str(sym))

    def test_child_start_c_sources_offline_gcc_werror_and_fail_closed(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required for offline C parity compilation")
        c_dir = self.arch / "compat/launcher/guest/child-start"
        with tempfile.TemporaryDirectory(prefix="wcos-cstart-build-") as td:
            tpath = pathlib.Path(td)
            (tpath / "windows.h").write_text(_STUB_WINDOWS_H, encoding="utf-8")

            # 1) childstart.c compiles natively as C11 and returns 42
            driver = tpath / "drv.c"
            driver.write_text(
                "extern int childstart_value(void);\nint main(void){return childstart_value()==42?0:1;}\n",
                encoding="utf-8",
            )
            dll_bin = tpath / "test_dll"
            subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 str(c_dir / "childstart.c"), str(driver), "-o", str(dll_bin)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(subprocess.run([str(dll_bin)], check=False).returncode, 0)

            # 2) child.c compiles with stub windows.h and fails closed on bad args/argv[0]
            child_bin = tpath / "child_bin"
            subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 f"-I{tpath}", str(c_dir / "child.c"), "-o", str(child_bin)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(subprocess.run([str(child_bin), "extra"], check=False).returncode, 2)
            ch_ok = subprocess.run(
                [str(child_bin)], executable=str(child_bin), capture_output=True, text=True, check=False
            )
            self.assertEqual(ch_ok.returncode, 7)
            self.assertIn("CHILDSTART child pid=", ch_ok.stdout)
            self.assertEqual(
                subprocess.run(["a/../child"], executable=str(child_bin), check=False).returncode,
                2,
            )

            # 3) parent.c compiles with stub windows.h, succeeds on clean sibling, fails closed on reparse point
            parent_bin = tpath / "parent_bin"
            subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 f"-I{tpath}", str(c_dir / "parent.c"), "-o", str(parent_bin)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(subprocess.run([str(parent_bin), "extra"], check=False).returncode, 2)
            self.assertEqual(
                subprocess.run(["a\\..\\parent"], executable=str(parent_bin), check=False).returncode,
                2,
            )
            ok_run = subprocess.run([str(parent_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(ok_run.returncode, 0, ok_run.stdout + ok_run.stderr)
            self.assertIn("CHILDSTART OK", ok_run.stdout)

            rep_env = dict(os.environ, WCOS_STUB_REPARSE="1")
            rep_run = subprocess.run(
                [str(parent_bin)], env=rep_env, capture_output=True, text=True, check=False
            )
            self.assertEqual(rep_run.returncode, 1)
            self.assertIn("CHILDSTART FAIL unsafe-sibling", rep_run.stdout)


if __name__ == "__main__":
    unittest.main()
