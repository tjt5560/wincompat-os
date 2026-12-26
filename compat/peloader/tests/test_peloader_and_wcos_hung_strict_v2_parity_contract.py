#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for:
  - compat/peloader/src/{loader,main,pe,win32}.c
  - compat/peloader/tools/corpus_coverage.py
  - compat/peloader/tests/{cli_tests,fuzz_run}.sh
  - compat/launcher/hung/wcos-hung.c

Runs completely offline in a clean non-.git archive with HOME=/nonexistent.
"""

from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_FILES = (
    "compat/peloader/src/loader.c",
    "compat/peloader/src/main.c",
    "compat/peloader/src/pe.c",
    "compat/peloader/src/win32.c",
    "compat/peloader/tools/corpus_coverage.py",
    "compat/peloader/tests/cli_tests.sh",
    "compat/peloader/tests/fuzz_run.sh",
    "compat/launcher/hung/wcos-hung.c",
)
HEADER_FILES = (
    "compat/peloader/src/pe.h",
    "compat/peloader/src/loader.h",
    "compat/peloader/src/win32.h",
)


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "HOME"}
    env["HOME"] = "/nonexistent"
    return env


class TestPeloaderAndWcosHungStrictV2Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="wcos-peloader-v2-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.arch = pathlib.Path(cls._tmp.name) / "archive"
        for rel in TARGET_FILES + HEADER_FILES:
            src = REPO_ROOT / rel
            if src.is_file():
                dst = cls.arch / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        assert not (cls.arch / ".git").exists()

        cls.peload_bin = pathlib.Path(cls._tmp.name) / "wcos-peload"
        subprocess.run(
            [
                "gcc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{cls.arch / 'compat/peloader/src'}",
                str(cls.arch / "compat/peloader/src/main.c"),
                str(cls.arch / "compat/peloader/src/pe.c"),
                str(cls.arch / "compat/peloader/src/loader.c"),
                str(cls.arch / "compat/peloader/src/win32.c"),
                "-o",
                str(cls.peload_bin),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        # Build wcos-hung.c with a minimal offline Win32 stub header under -Wall -Wextra -Werror
        stub_dir = pathlib.Path(cls._tmp.name) / "win32_stub"
        stub_dir.mkdir()
        (stub_dir / "windows.h").write_text(
            """#pragma once
#include <wchar.h>
#include <wctype.h>
#include <stdlib.h>
#include <string.h>
typedef int BOOL;
typedef unsigned int DWORD;
typedef long LPARAM;
typedef void *HWND;
typedef void *HANDLE;
#define TRUE 1
#define FALSE 0
#define CALLBACK
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#define CSTR_EQUAL 2
typedef BOOL (CALLBACK *WNDENUMPROC)(HWND, LPARAM);
static int _stub_mode = 0;
static inline BOOL IsWindowVisible(HWND w) { (void)w; return TRUE; }
static inline DWORD GetWindowThreadProcessId(HWND w, DWORD *pid) { (void)w; if (pid) *pid = 100; return 1; }
static inline HANDLE OpenProcess(DWORD acc, BOOL inh, DWORD pid) { (void)acc; (void)inh; (void)pid; return (HANDLE)1; }
static inline BOOL QueryFullProcessImageNameW(HANDLE h, DWORD fl, wchar_t *buf, DWORD *sz) {
    (void)h; (void)fl;
    const wchar_t *p = L"C:\\\\Program Files\\\\notepad.exe";
    size_t n = wcslen(p);
    if (!sz || *sz <= n) return FALSE;
    wcscpy(buf, p);
    *sz = (DWORD)n;
    return TRUE;
}
static inline BOOL CloseHandle(HANDLE h) { (void)h; return TRUE; }
static inline int CompareStringOrdinal(const wchar_t *a, int la, const wchar_t *b, int lb, BOOL ci) {
    (void)la; (void)lb; (void)ci;
    while (*a && *b) {
        if (towlower((wint_t)*a) != towlower((wint_t)*b)) return 1;
        a++; b++;
    }
    return (*a == L'\\0' && *b == L'\\0') ? CSTR_EQUAL : 1;
}
static inline BOOL IsHungAppWindow(HWND w) { (void)w; return _stub_mode == 1 ? TRUE : FALSE; }
static inline BOOL EnumWindows(WNDENUMPROC cb, LPARAM lp) {
    if (_stub_mode == 2) return FALSE;
    cb((HWND)1, lp);
    return TRUE;
}
""",
            encoding="utf-8",
        )
        wrapper = stub_dir / "wcos_hung_harness.c"
        wrapper.write_text(
            """#include "wcos-hung.c"
int main(int argc, char **argv) {
    const char *m = getenv("WCOS_HUNG_STUB_MODE");
    if (m) _stub_mode = atoi(m);
    wchar_t **wargv = calloc((size_t)(argc + 1), sizeof(wchar_t *));
    for (int i = 0; i < argc; i++) {
        size_t n = strlen(argv[i]);
        wargv[i] = calloc(n + 1, sizeof(wchar_t));
        for (size_t j = 0; j < n; j++) wargv[i][j] = (wchar_t)(unsigned char)argv[i][j];
    }
    int rc = wmain(argc, wargv);
    for (int i = 0; i < argc; i++) free(wargv[i]);
    free(wargv);
    return rc;
}
""",
            encoding="utf-8",
        )
        cls.hung_bin = pathlib.Path(cls._tmp.name) / "wcos-hung-test"
        subprocess.run(
            [
                "gcc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{stub_dir}",
                f"-I{cls.arch / 'compat/launcher/hung'}",
                str(wrapper),
                "-o",
                str(cls.hung_bin),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        cls.cc = _load_module(
            "_wcos_peload_v2_corpus_coverage",
            cls.arch / "compat/peloader/tools/corpus_coverage.py",
        )

    def test_spdx_headers_all_eight(self) -> None:
        for rel in TARGET_FILES:
            head = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in head),
                f"{rel} missing MPL-2.0 SPDX",
            )

    def test_peload_c_binary_virtual_fs_traversal_0000_and_case_insensitive_pii(self) -> None:
        bs = chr(92)
        env = _clean_env()
        for bad in ("///proc/1/environ", "//dev/null", f"{bs}{bs}sys{bs}kernel", f"a{bs}..{bs}b"):
            proc = subprocess.run(
                [str(self.peload_bin), bad],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"peload allowed {bad}")

        # Case-insensitive POSIX, boundary-safe /root, and Windows PII scrubbing
        pii_paths = (
            "/HOME/AliceExample/missing.exe",
            "/users/BobExample/missing.exe",
            "/RUN/MEDIA/CarolExample/missing.exe",
            "/root/secret.exe",
            f"C:{bs}Users{bs}DanaExample{bs}missing.exe",
        )
        for pii in pii_paths:
            proc = subprocess.run(
                [str(self.peload_bin), pii],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            combined = proc.stdout + proc.stderr
            self.assertIn("/<user-dir>", combined, f"failed to scrub {pii}: {combined!r}")
            for leak in ("AliceExample", "BobExample", "CarolExample", "DanaExample"):
                self.assertNotIn(leak, combined)

        # Preserve /rootfs-wine (must NOT scrub /rootfs-wine into /<user-dir>fs-wine)
        proc = subprocess.run(
            [str(self.peload_bin), "/rootfs-wine/nonexistent.exe"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertIn("/rootfs-wine/nonexistent.exe", proc.stderr)

        # Pre-open 0o000 unreadable file refused
        with tempfile.TemporaryDirectory(prefix="wcos-peload-0000-") as td:
            f = pathlib.Path(td) / "no_read.exe"
            f.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(f, 0o000)
            try:
                proc = subprocess.run(
                    [str(self.peload_bin), str(f)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
            finally:
                os.chmod(f, 0o600)

    def test_wcos_hung_c_offline_compile_and_fail_closed_args(self) -> None:
        env = _clean_env()
        # Invalid args -> exit 2, zero PII echo
        bad_args = (
            [],
            ["a.exe", "b.exe"],
            [""],
            ["   "],
            ["bad\x07.exe"],
            [".."],
            ["."],
            ["/home/AliceExample/app.exe"],
            ["C:" + chr(92) + "Users" + chr(92) + "BobExample" + chr(92) + "app.exe"],
            ["a" * 265],
        )
        for args in bad_args:
            proc = subprocess.run(
                [str(self.hung_bin), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, f"wcos-hung allowed {args!r}")
            self.assertEqual(proc.stdout + proc.stderr, "")

        # Valid exe name -> responding / hung / unknown
        for mode, want_rc, want_out in (
            ("0", 0, "wcos-hung: responding"),
            ("1", 0, "wcos-hung: hung"),
            ("2", 1, ""),
        ):
            e2 = dict(env, WCOS_HUNG_STUB_MODE=mode)
            proc = subprocess.run(
                [str(self.hung_bin), "notepad.exe"],
                env=e2,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, want_rc)
            self.assertEqual(proc.stdout.strip(), want_out)

    def test_corpus_coverage_py_strict_v2_parity(self) -> None:
        bs = chr(92)
        # PII scrubbing + /rootfs-wine preservation
        for sample in (
            "/HOME/AliceExample/a",
            "/users/BobExample/b",
            "/root/secret",
            f"C:{bs}Users{bs}CarolExample{bs}c",
            "d:/users/danaexample/d",
        ):
            out = self.cc._scrub_user_path(sample)
            self.assertIn("<user-path>", out)
            for leak in ("AliceExample", "BobExample", "CarolExample", "danaexample"):
                self.assertNotIn(leak, out)
        self.assertEqual(self.cc._scrub_user_path("/rootfs-wine/x"), "/rootfs-wine/x")

        # Virtual-fs & backslash traversal
        for bad in ("///proc/1/environ", "//dev/null", f"{bs}sys{bs}kernel", f"foo{bs}..{bs}bar"):
            with self.assertRaises(ValueError):
                self.cc._assert_safe_path(bad, "test")

        # Mode 0000, ST_RDONLY, non-int f_flag, 0o555 zero-residue, ENOSYS fchmod
        class _FakeRO:
            f_flag = getattr(os, "ST_RDONLY", 1)

        class _FakeNonInt:
            f_flag = "non-int"

        with tempfile.TemporaryDirectory(prefix="wcos-cc-v2-") as td:
            base = pathlib.Path(td)
            f0 = base / "zero.bin"
            f0.write_bytes(b"hello")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises(ValueError):
                    self.cc._read_regular_bytes(f0, "test")
                with self.assertRaises(ValueError):
                    self.cc.sha256(f0)
            finally:
                os.chmod(f0, 0o600)

            with mock.patch("os.statvfs", return_value=_FakeRO()):
                with self.assertRaises(PermissionError):
                    self.cc._atomic_write_text(base / "sub" / "out.md", "hi")
                self.assertFalse((base / "sub").exists())

            with mock.patch("os.statvfs", return_value=_FakeNonInt()):
                with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "fat32")):
                    self.cc._atomic_write_text(base / "ok" / "out.md", "hi")
            self.assertEqual((base / "ok" / "out.md").read_text(encoding="utf-8"), "hi")

            ro = base / "ro_parent"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    self.cc._atomic_write_text(ro / "nested" / "out.md", "hi")
                self.assertFalse((ro / "nested").exists())
            finally:
                os.chmod(ro, 0o755)

    def test_shell_scripts_syntax_virtual_fs_and_readonly_tmpdir(self) -> None:
        bs = chr(92)
        env = _clean_env()
        for rel in ("compat/peloader/tests/cli_tests.sh", "compat/peloader/tests/fuzz_run.sh"):
            script = self.arch / rel
            subprocess.run(["bash", "-n", str(script)], check=True)
            for bad in ("///proc/1/environ", "//dev/null", f"foo{bs}..{bs}bar"):
                proc = subprocess.run(
                    ["bash", str(script), bad, str(self.arch)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"{rel} allowed {bad}")

        with tempfile.TemporaryDirectory(prefix="wcos-sh-ro-") as td:
            ro = pathlib.Path(td) / "ro_tmp"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                env_ro = dict(env, TMPDIR=str(ro))
                proc = subprocess.run(
                    ["bash", str(self.arch / "compat/peloader/tests/cli_tests.sh"), str(self.peload_bin), str(self.arch)],
                    env=env_ro,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("read-only", proc.stderr)
            finally:
                os.chmod(ro, 0o755)


if __name__ == "__main__":
    unittest.main()
