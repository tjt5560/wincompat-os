#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: one Windows x64 program using KERNEL32 file management and file search."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c", "main.c")]

PROGRAM = r"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const WCHAR dir[] = L"資料-😀";
static const WCHAR draft[] = L"資料-😀/draft.txt";
static const WCHAR first[] = L"資料-😀/Été-😀.txt";
static const WCHAR second[] = L"資料-😀/日本語.txt";
static const WCHAR other[] = L"資料-😀/keep.bin";

static void output(DWORD which, const char *s, DWORD n) {
    DWORD written = 0;
    if (!WriteFile(GetStdHandle(which), s, n, &written, 0) || written != n) ExitProcess(99);
}
static void say(const char *s) {
    DWORD n = 0;
    while (s[n]) n++;
    output(STD_OUTPUT_HANDLE, s, n);
}
static void number(DWORD which, DWORD n) {
    char b[16];
    int i = 15;
    b[i] = 0;
    do { b[--i] = (char)('0' + n % 10); n /= 10; } while (n && i > 0);
    output(which, b + i, (DWORD)(15 - i));
}
static void fail(DWORD line) __attribute__((noreturn));
static void fail(DWORD line) {
    const char msg[] = "check failed at line ";
    output(STD_ERROR_HANDLE, msg, sizeof(msg) - 1);
    number(STD_ERROR_HANDLE, line);
    output(STD_ERROR_HANDLE, "\n", 1);
    ExitProcess(90);
}
#define CHECK(c) do { if (!(c)) fail(__LINE__); } while (0)

static int equal(const WCHAR *a, const WCHAR *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void print_name(const char *label, const WCHAR *name) {
    char b[1100];
    int n = WideCharToMultiByte(CP_UTF8, 0, name, -1, b, sizeof(b), 0, 0);
    CHECK(n > 0);
    say(label);
    output(STD_OUTPUT_HANDLE, b, (DWORD)(n - 1));
    say("\n");
}
static void create(const WCHAR *path, const char *data, DWORD size) {
    DWORD n = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(WriteFile(h, data, size, &n, 0) && n == size);
    CHECK(CloseHandle(h));
}
static void missing(const WCHAR *pattern, DWORD error) {
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW(pattern, &d);
    CHECK(h == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == error);
}
static void closed(HANDLE h) {
    WIN32_FIND_DATAW d;
    CHECK(!FindNextFileW(h, &d));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!FindClose(h));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);
}
static int enumerate(const WCHAR *pattern, const char *label) {
    WIN32_FIND_DATAW d;
    int count = 0;
    HANDLE h = FindFirstFileW(pattern, &d);
    CHECK(h != INVALID_HANDLE_VALUE);
    do {
        print_name(label, d.cFileName);
        CHECK(++count < 20);
    } while (FindNextFileW(h, &d));
    CHECK(GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(h));
    closed(h);
    return count;
}

void start(void) {
    WIN32_FIND_DATAW a, b;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE search, independent, file, handles[64];
    int i, count = 0;
    WCHAR original[1024];
    DWORD length;

    if (GetFileAttributesW(L"existing.txt") != INVALID_FILE_ATTRIBUTES) {
        /* A preexisting directory and file must survive a conflicting creation. */
        CHECK(!CreateDirectoryW(dir, 0));
        CHECK(GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES);
        search = FindFirstFileW(L"資料-😀/draft.txt", &a);
        CHECK(search != INVALID_HANDLE_VALUE);
        CHECK(equal(a.cFileName, L"draft.txt"));
        CHECK(FindClose(search));
        file = CreateFileW(draft, GENERIC_WRITE, 0, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
        CHECK(file == INVALID_HANDLE_VALUE);
        CHECK(!RemoveDirectoryW(dir));
        missing(L"資料-😀/absent.txt", ERROR_FILE_NOT_FOUND);
        say("existing files preserved\n");
        ExitProcess(17);
    }

    missing(L"資料-😀/*", ERROR_PATH_NOT_FOUND);
    CHECK(GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND);

    CHECK(CreateDirectoryW(dir, 0));
    CHECK(GetFileAttributesW(dir) & FILE_ATTRIBUTE_DIRECTORY);
    missing(L"資料-😀/*.txt", ERROR_FILE_NOT_FOUND);

    create(draft, "first content", 13);
    create(second, "second", 6);
    create(other, "keep", 4);

    /* An independent search remains usable while another search is closed. */
    independent = FindFirstFileW(L"資料-😀/draft.txt", &a);
    CHECK(independent != INVALID_HANDLE_VALUE);
    CHECK(equal(a.cFileName, L"draft.txt"));
    search = FindFirstFileW(L"資料-😀/*.bin", &b);
    CHECK(search != INVALID_HANDLE_VALUE && search != independent);
    CHECK(equal(b.cFileName, L"keep.bin"));
    CHECK(FindClose(search));
    closed(search);
    CHECK(!FindNextFileW(independent, &a));
    CHECK(GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(independent));
    closed(independent);

    CHECK(MoveFileW(draft, first));
    missing(draft, ERROR_FILE_NOT_FOUND);
    CHECK(GetFileAttributesW(draft) == INVALID_FILE_ATTRIBUTES);
    CHECK(GetLastError() == ERROR_FILE_NOT_FOUND);

    CHECK(enumerate(L"資料-😀\\*.TXT", "text: ") == 2);
    CHECK(enumerate(L"資料-😀/???.txt", "three: ") == 1);
    CHECK(enumerate(L"資料-😀/été-?.txt", "unicode: ") == 1);

    search = FindFirstFileW(first, &a);
    CHECK(search != INVALID_HANDLE_VALUE);
    CHECK(equal(a.cFileName, L"Été-😀.txt"));
    CHECK(a.nFileSizeHigh == 0 && a.nFileSizeLow == 13);
    file = CreateFileW(first, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandle(file, &info));
    CHECK(info.nFileSizeHigh == a.nFileSizeHigh && info.nFileSizeLow == a.nFileSizeLow);
    CHECK(info.dwFileAttributes == a.dwFileAttributes);
    CHECK(!FindClose(file));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!CloseHandle(search));
    CHECK(!FindNextFileW(search, &b));
    CHECK(GetLastError() == ERROR_NO_MORE_FILES);
    CHECK(FindClose(search));
    closed(search);
    CHECK(CloseHandle(file));
    CHECK(!GetFileInformationByHandle(file, &info));
    CHECK(GetLastError() == ERROR_INVALID_HANDLE);
    closed(0);
    closed(INVALID_HANDLE_VALUE);

    /* Closing searches must free capacity for repeated searches. */
    for (i = 0; i < 64; i++) {
        handles[i] = FindFirstFileW(first, &a);
        CHECK(handles[i] != INVALID_HANDLE_VALUE);
    }
    search = FindFirstFileW(first, &a);
    CHECK(search == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_TOO_MANY_OPEN_FILES);
    for (i = 0; i < 64; i++) CHECK(FindClose(handles[i]));
    for (i = 0; i < 100; i++) {
        search = FindFirstFileW(second, &a);
        CHECK(search != INVALID_HANDLE_VALUE);
        CHECK(equal(a.cFileName, L"日本語.txt"));
        CHECK(FindClose(search));
    }

    length = GetCurrentDirectoryW(1024, original);
    CHECK(length > 0 && length < 1024);
    CHECK(SetCurrentDirectoryW(dir));
    CHECK(enumerate(L"日本語.txt", "relative: ") == 1);
    CHECK(SetCurrentDirectoryW(original));

    if (GetFileAttributesW(L"preserve-mode") != INVALID_FILE_ATTRIBUTES) {
        /* Leave the created files in place and exit with one search still open. */
        search = FindFirstFileW(L"資料-😀/*", &a);
        CHECK(search != INVALID_HANDLE_VALUE);
        say("files retained\n");
        ExitProcess(0);
    }

    CHECK(!RemoveDirectoryW(dir));
    CHECK(DeleteFileW(first));
    missing(first, ERROR_FILE_NOT_FOUND);
    CHECK(DeleteFileW(second));
    count = enumerate(L"資料-😀/*.bin", "remaining: ");
    CHECK(count == 1);
    CHECK(DeleteFileW(other));
    CHECK(RemoveDirectoryW(dir));
    missing(L"資料-😀/*", ERROR_PATH_NOT_FOUND);
    CHECK(GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES);
    say("cleanup complete\n");
    ExitProcess(0);
}
"""


class PeloaderKernel32FilesSearchIntegrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="wcos-peloader-combined-", dir="/tmp")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.base = Path(cls.temp.name)
        cls.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        cls.env.update(
            HOME=str(cls.base), TMPDIR=str(cls.base),
            ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
            UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1",
        )
        cross = shutil.which("x86_64-w64-mingw32-gcc")
        host = shutil.which("gcc")
        if not cross or not host:
            raise AssertionError("gcc and x86_64-w64-mingw32-gcc are required")
        source = cls.base / "program.c"
        source.write_text(PROGRAM, encoding="utf-8")
        cls.image = cls.base / "program.exe"
        cls.compile([
            cross, "-O1", "-Wall", "-Wextra", "-Werror", "-nostdlib",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-mno-stack-arg-probe", "-e", "start",
            "-Wl,--dynamicbase,--high-entropy-va", "-o", str(cls.image),
            str(source), "-lkernel32",
        ])
        data = cls.image.read_bytes()
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[offset:offset + 4] != b"PE\0\0" or struct.unpack_from("<H", data, offset + 4)[0] != 0x8664:
            raise AssertionError("generated program is not a Windows x64 PE image")
        cls.loaders = {}
        for name, flags in (
            ("normal", []),
            ("sanitizer", ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                           "-fno-omit-frame-pointer"]),
        ):
            loader = cls.base / ("wcos-peload-" + name)
            cls.compile([
                host, "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror",
                *flags, f"-I{PE / 'src'}", "-o", str(loader), *map(str, CORE),
            ])
            cls.loaders[name] = loader

    @classmethod
    def compile(cls, cmd):
        p = subprocess.run(cmd, cwd=cls.base, env=cls.env, capture_output=True,
                           text=True, timeout=120, check=False)
        if p.returncode != 0:
            raise AssertionError(f"compilation failed: {cmd!r}\n{p.stdout}{p.stderr}")

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="case-", dir=self.base)
        self.addCleanup(td.cleanup)
        self.case = Path(td.name)

    def work(self, name):
        path = self.case / name
        path.mkdir()
        return path

    def run_program(self, build, work):
        p = subprocess.run(
            [str(self.loaders[build]), "--run", "--force-relocate", str(self.image)],
            input=b'', cwd=work, env=self.env, capture_output=True,
            timeout=30, check=False,
        )
        detail = f"{build}: exit={p.returncode}\nstdout={p.stdout!r}\nstderr={p.stderr!r}"
        for marker in (b"AddressSanitizer", b"LeakSanitizer", b"runtime error:", b"UndefinedBehaviorSanitizer"):
            self.assertNotIn(marker, p.stderr, detail)
        return p, detail

    def snapshot(self, work):
        return {
            p.relative_to(work).as_posix(): (None if p.is_dir() else p.read_bytes())
            for p in work.rglob("*")
        }

    def check_cleanup(self, build):
        work = self.work(build)
        (work / "unrelated.txt").write_bytes(b"unrelated")
        p, detail = self.run_program(build, work)
        self.assertEqual(p.returncode, 0, detail)
        self.assertEqual(p.stderr, b"", detail)
        lines = p.stdout.decode("utf-8").splitlines()
        self.assertEqual(sorted(lines[:2]), sorted(["text: 日本語.txt", "text: Été-😀.txt"]), detail)
        self.assertEqual(lines[2:], [
            "three: 日本語.txt",
            "unicode: Été-😀.txt",
            "relative: 日本語.txt",
            "remaining: keep.bin",
            "cleanup complete",
        ], detail)
        self.assertEqual(self.snapshot(work), {"unrelated.txt": b"unrelated"})

    def check_retained(self, build):
        work = self.work(build)
        (work / "preserve-mode").write_bytes(b"")
        p, detail = self.run_program(build, work)
        self.assertEqual(p.returncode, 0, detail)
        self.assertEqual(p.stderr, b"", detail)
        lines = p.stdout.decode("utf-8").splitlines()
        self.assertEqual(sorted(lines[:2]), sorted(["text: 日本語.txt", "text: Été-😀.txt"]), detail)
        self.assertEqual(lines[2:], [
            "three: 日本語.txt",
            "unicode: Été-😀.txt",
            "relative: 日本語.txt",
            "files retained",
        ], detail)
        self.assertEqual(self.snapshot(work), {
            "preserve-mode": b"",
            "資料-😀": None,
            "資料-😀/Été-😀.txt": b"first content",
            "資料-😀/日本語.txt": b"second",
            "資料-😀/keep.bin": b"keep",
        })

    def check_existing(self, build):
        work = self.work(build)
        (work / "existing.txt").write_bytes(b"marker")
        directory = work / "資料-😀"
        directory.mkdir()
        (directory / "draft.txt").write_bytes(b"preexisting\x00\xff")
        before = self.snapshot(work)
        p, detail = self.run_program(build, work)
        self.assertEqual(p.returncode, 17, detail)
        self.assertEqual(p.stdout, b"existing files preserved\n", detail)
        self.assertEqual(p.stderr, b"", detail)
        self.assertEqual(self.snapshot(work), before)


for _build in ("normal", "sanitizer"):
    for _case in ("cleanup", "retained", "existing"):
        def _test(self, build=_build, case=_case):
            getattr(self, "check_" + case)(build)
        _test.__name__ = f"test_{_build}_{_case}"
        setattr(PeloaderKernel32FilesSearchIntegrationContract, _test.__name__, _test)


if __name__ == "__main__":
    unittest.main()
