#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: one Windows x64 program using MSVCRT and KERNEL32 files."""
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

PROGRAM = r"""typedef unsigned long DWORD;
typedef int BOOL;
typedef unsigned short WCHAR;
typedef void *HANDLE;
typedef void (*callback)(void);
#define IMP __declspec(dllimport)
IMP BOOL CreateDirectoryW(const WCHAR *, void *);
IMP HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
IMP BOOL WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP BOOL ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
IMP BOOL CloseHandle(HANDLE);
IMP BOOL MoveFileW(const WCHAR *, const WCHAR *);
IMP BOOL DeleteFileW(const WCHAR *);
IMP DWORD GetLastError(void);
IMP int __getmainargs(int *, char ***, char ***, int, void *);
IMP void _initterm(callback *, callback *);
IMP callback _onexit(callback);
IMP void exit(int) __attribute__((noreturn));
IMP void _exit(int) __attribute__((noreturn));
IMP int fputs(const char *, void *);
IMP int fputc(int, void *);
IMP int fgetc(void *);
IMP int fflush(void *);
IMP int strcmp(const char *, const char *);
IMP unsigned char _iob[];

static const WCHAR directory[] = L"results";
static const WCHAR temporary[] = L"results/draft.txt";
static const WCHAR destination[] = L"results/final.txt";
static int created;
static int moved;

static void *out(void) { return _iob + 48; }
static void *err(void) { return _iob + 96; }

static void cleanup(void) {
    if (created && !moved) {
        if (!DeleteFileW(temporary)) {
            fputs("cleanup failed\n", err());
            _exit(90);
        }
        created = 0;
        fputs("cleanup removed draft\n", out());
    }
    fputs("exit first registered\n", out());
}
static void nested(void) { fputs("exit nested\n", out()); }
static void second(void) {
    fputs("exit second registered\n", err());
    if (_onexit(nested) != nested) _exit(91);
}
static void initialize(void) {
    fputs("initialize\n", out());
    if (_onexit(cleanup) != cleanup || _onexit(second) != second) _exit(92);
}
static void initialize_second(void) { fputs("initialize second\n", out()); }
static callback initializers[] = {initialize, 0, initialize_second};

static void fail(const char *message, int code) __attribute__((noreturn));
static void fail(const char *message, int code) {
    fputs(message, err());
    exit(code);
}

void start(void) {
    int argc = 0;
    char **argv = 0, **envp = 0;
    char data[128];
    DWORD length = 0, count = 0;
    HANDLE file;
    int ch;

    if (__getmainargs(&argc, &argv, &envp, 0, 0) != 0 || argc != 2 || !argv || argv[2])
        fail("error: invalid arguments\n", 2);
    _initterm(initializers, initializers + 3);
    if (strcmp(argv[1], "save") != 0) fail("error: unknown command\n", 2);

    while ((ch = fgetc(_iob)) != -1) {
        if (length >= sizeof(data) - 1) fail("error: input too long\n", 3);
        data[length++] = (char)ch;
    }
    data[length] = 0;

    if (!CreateDirectoryW(directory, 0)) {
        if (GetLastError() != 183) fail("error: cannot create directory\n", 4);
    }
    file = CreateFileW(temporary, 0x40000000UL, 0, 0, 1, 0x80, 0);
    if (file == (HANDLE)(long long)-1) fail("error: cannot create draft\n", 5);
    created = 1;
    if (!WriteFile(file, data, length, &count, 0) || count != length) {
        CloseHandle(file);
        fail("error: cannot write draft\n", 6);
    }
    if (!CloseHandle(file)) fail("error: cannot close draft\n", 6);
    if (!MoveFileW(temporary, destination))
        fail("error: cannot move file; destination preserved\n", 17);
    moved = 1;

    file = CreateFileW(destination, 0x80000000UL, 0, 0, 3, 0x80, 0);
    if (file == (HANDLE)(long long)-1) fail("error: cannot read result\n", 7);
    count = 0;
    if (!ReadFile(file, data, sizeof(data) - 1, &count, 0) || count != length) {
        CloseHandle(file);
        fail("error: cannot read result\n", 7);
    }
    if (!CloseHandle(file)) fail("error: cannot close result\n", 7);
    data[count] = 0;
    fputs("saved: ", out());
    fputs(data, out());
    fputc('\n', out());
    if (fflush(out()) != 0) _exit(8);
    exit(0);
}
"""

STARTUP = "initialize\ninitialize second\n"


class PeloaderMsvcrtFilesIntegrationContract(unittest.TestCase):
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
            str(source), "-lkernel32", "-lmsvcrt",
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

    def run_program(self, build, work, data, *args):
        p = subprocess.run(
            [str(self.loaders[build]), "--run", "--force-relocate", str(self.image), *args],
            input=data, cwd=work, env=self.env, capture_output=True,
            timeout=30, check=False,
        )
        detail = f"{build}: exit={p.returncode}\nstdout={p.stdout!r}\nstderr={p.stderr!r}"
        for marker in (b"AddressSanitizer", b"LeakSanitizer", b"runtime error:", b"UndefinedBehaviorSanitizer"):
            self.assertNotIn(marker, p.stderr, detail)
        return p, detail

    def check_success(self, build):
        work = self.work(build)
        data = "synthetic content: café".encode("utf-8")
        p, detail = self.run_program(build, work, data, "save")
        self.assertEqual(p.returncode, 0, detail)
        self.assertEqual(
            p.stdout.decode("utf-8"),
            STARTUP + "saved: " + data.decode("utf-8") + "\n"
            + "exit nested\nexit first registered\n",
            detail,
        )
        self.assertEqual(p.stderr, b"exit second registered\n", detail)
        self.assertEqual(sorted(x.relative_to(work).as_posix() for x in work.rglob("*")),
                         ["results", "results/final.txt"])
        self.assertEqual((work / "results/final.txt").read_bytes(), data)

    def check_existing_destination(self, build):
        work = self.work(build)
        directory = work / "results"
        directory.mkdir()
        destination = directory / "final.txt"
        original = b"existing content must remain\x00\xff\n"
        destination.write_bytes(original)
        before = destination.stat()

        p, detail = self.run_program(build, work, b"replacement content", "save")
        self.assertEqual(p.returncode, 17, detail)
        self.assertEqual(
            p.stdout.decode("utf-8"),
            STARTUP + "exit nested\ncleanup removed draft\nexit first registered\n",
            detail,
        )
        self.assertEqual(
            p.stderr,
            b"error: cannot move file; destination preserved\nexit second registered\n",
            detail,
        )
        self.assertEqual(destination.read_bytes(), original)
        after = destination.stat()
        self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))
        self.assertEqual(sorted(x.relative_to(work).as_posix() for x in work.rglob("*")),
                         ["results", "results/final.txt"])

    def check_existing_draft(self, build):
        work = self.work(build)
        directory = work / "results"
        directory.mkdir()
        draft = directory / "draft.txt"
        draft.write_bytes(b"preexisting draft")
        p, detail = self.run_program(build, work, b"new content", "save")
        self.assertEqual(p.returncode, 5, detail)
        self.assertEqual(p.stdout.decode("utf-8"),
                         STARTUP + "exit nested\nexit first registered\n", detail)
        self.assertEqual(p.stderr, b"error: cannot create draft\nexit second registered\n", detail)
        self.assertEqual(draft.read_bytes(), b"preexisting draft")
        self.assertEqual([x.name for x in directory.iterdir()], ["draft.txt"])

    def check_invalid_arguments(self, build):
        work = self.work(build)
        existing = work / "existing.txt"
        existing.write_bytes(b"keep")
        p, detail = self.run_program(build, work, b"unused")
        self.assertEqual(p.returncode, 2, detail)
        self.assertEqual(p.stdout, b"", detail)
        self.assertEqual(p.stderr, b"error: invalid arguments\n", detail)
        p, detail = self.run_program(build, work, b"unused", "unknown")
        self.assertEqual(p.returncode, 2, detail)
        self.assertEqual(p.stdout.decode("utf-8"),
                         STARTUP + "exit nested\nexit first registered\n", detail)
        self.assertEqual(p.stderr, b"error: unknown command\nexit second registered\n", detail)
        self.assertEqual([x.name for x in work.iterdir()], ["existing.txt"])
        self.assertEqual(existing.read_bytes(), b"keep")

    def test_normal_success(self):
        self.check_success("normal")

    def test_normal_existing_destination(self):
        self.check_existing_destination("normal")

    def test_normal_existing_draft(self):
        self.check_existing_draft("normal")

    def test_normal_invalid_arguments(self):
        self.check_invalid_arguments("normal")

    def test_sanitizer_success(self):
        self.check_success("sanitizer")

    def test_sanitizer_existing_destination(self):
        self.check_existing_destination("sanitizer")

    def test_sanitizer_existing_draft(self):
        self.check_existing_draft("sanitizer")

    def test_sanitizer_invalid_arguments(self):
        self.check_invalid_arguments("sanitizer")


if __name__ == "__main__":
    unittest.main()
