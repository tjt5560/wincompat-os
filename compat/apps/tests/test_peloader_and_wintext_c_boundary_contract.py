#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only C boundary contract tests for:
- compat/peloader/src/pe.h
- compat/peloader/src/loader.c
- compat/peloader/src/win32.c
- compat/apps/helpers/wcos-wintext.c
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PELOADER_SRC = ROOT / "compat" / "peloader" / "src"
WINTEXT_C = ROOT / "compat" / "apps" / "helpers" / "wcos-wintext.c"

HARNESS_C = r"""
#define _GNU_SOURCE
#include "pe.h"
#include "win32.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void *(__attribute__((ms_abi)) *heap_alloc_fn)(void *, uint32_t, size_t);
typedef int (__attribute__((ms_abi)) *write_file_fn)(void *, const void *, uint32_t, uint32_t *, void *);
typedef void *(__attribute__((ms_abi)) *get_std_handle_fn)(uint32_t);

int main(void) {
    char err[256];
    pe_loaded out;
    pe_load_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.force_relocate = 1;

    /* 1. pe_load NULL and bounds guards */
    assert(pe_load(NULL, &opts, &out, err, sizeof err) == -1);
    assert(pe_load(NULL, NULL, NULL, err, sizeof err) == -1);
    pe_unload(NULL);

    uint8_t buf[8192];
    memset(buf, 0, sizeof buf);
    pe_image img;
    memset(&img, 0, sizeof img);
    img.data = buf;
    img.size = sizeof buf;
    img.machine = PE_MACHINE_AMD64;
    img.is64 = 1;
    img.image_base = 0x140000000ULL;
    img.section_alignment = 4096;
    img.file_alignment = 512;
    img.size_of_headers = 512;
    img.entry_rva = 0x1000;

    /* SizeOfImage == 0 and > PE_MAX_IMAGE_SIZE */
    img.size_of_image = 0;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);
    img.size_of_image = PE_MAX_IMAGE_SIZE + 4096U;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);

    /* nsections > PE_MAX_SECTIONS */
    img.size_of_image = 0x4000;
    img.nsections = PE_MAX_SECTIONS + 1;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);
    img.nsections = 0;

    /* size_of_headers > img.size */
    img.size_of_headers = (uint32_t)(sizeof buf + 512);
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);
    img.size_of_headers = 512;

    /* entry_rva >= image size */
    img.entry_rva = 0x5000;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);
    img.entry_rva = 0x1000;

    /* Section raw range exceeding file size */
    img.nsections = 1;
    strcpy(img.sections[0].name, ".text");
    img.sections[0].virtual_address = 0x1000;
    img.sections[0].virtual_size = 0x1000;
    img.sections[0].raw_offset = (uint32_t)sizeof buf;
    img.sections[0].raw_size = 512;
    img.sections[0].characteristics = PE_SCN_MEM_READ | PE_SCN_MEM_EXECUTE;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);

    /* Section virtual range exceeding image size */
    img.sections[0].raw_offset = 512;
    img.sections[0].raw_size = 512;
    img.sections[0].virtual_address = 0x4000;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);

    /* Unaligned virtual_address when section_alignment >= page size */
    img.sections[0].virtual_address = 0x1234;
    img.sections[0].virtual_size = 0x200;
    assert(pe_load(&img, &opts, &out, err, sizeof err) == -1);

    /* 2. win32.c boundary guards */
    assert(win32_resolve(NULL, "ExitProcess", 0, 0) == NULL);
    assert(win32_resolve("kernel32.dll", NULL, 0, 0) == NULL);
    const char *dll = "sentinel";
    assert(win32_export_name(-1, &dll) == NULL && dll == NULL);
    dll = "sentinel";
    assert(win32_export_name(win32_export_count(), &dll) == NULL && dll == NULL);
    assert(win32_run_exe(NULL, "") == -1);

    heap_alloc_fn halloc = (heap_alloc_fn)win32_resolve("kernel32.dll", "HeapAlloc", 0, 0);
    assert(halloc != NULL);
    assert(halloc(NULL, 0, (size_t)64U * 1024U * 1024U + 1U) == NULL);

    get_std_handle_fn gsh = (get_std_handle_fn)win32_resolve("kernel32.dll", "GetStdHandle", 0, 0);
    write_file_fn wf = (write_file_fn)win32_resolve("kernel32.dll", "WriteFile", 0, 0);
    assert(gsh != NULL && wf != NULL);
    uint32_t written = 99;
    assert(wf(gsh((uint32_t)-11), NULL, 4, &written, NULL) == 0 && written == 0);

    printf("PELOADER_C_BOUNDARY_OK\n");
    return 0;
}
"""


class TestPeloaderCBoundary(unittest.TestCase):
    def test_spdx_headers_present(self) -> None:
        for fname in ("pe.h", "loader.c", "win32.c"):
            text = (PELOADER_SRC / fname).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200], fname)

    def test_compile_and_run_c_boundary_harness_and_peload_binary(self) -> None:
        gcc = shutil.which("gcc")
        if gcc is None:
            self.skipTest("gcc not available on host")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            harness_src = tmp / "harness.c"
            harness_bin = tmp / "harness"
            peload_bin = tmp / "wcos-peload"
            harness_src.write_text(HARNESS_C, encoding="utf-8")

            cp_peload = subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-I{PELOADER_SRC}",
                    str(PELOADER_SRC / "pe.c"),
                    str(PELOADER_SRC / "loader.c"),
                    str(PELOADER_SRC / "win32.c"),
                    str(PELOADER_SRC / "main.c"),
                    "-o", str(peload_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_peload.returncode, 0, cp_peload.stderr)

            cp_build = subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    f"-I{PELOADER_SRC}",
                    str(PELOADER_SRC / "pe.c"),
                    str(PELOADER_SRC / "loader.c"),
                    str(PELOADER_SRC / "win32.c"),
                    str(harness_src),
                    "-o", str(harness_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_build.returncode, 0, cp_build.stderr)

            cp_run = subprocess.run([str(harness_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(cp_run.returncode, 0, cp_run.stderr)
            self.assertIn("PELOADER_C_BOUNDARY_OK", cp_run.stdout)


class TestWcosWintextCBoundaryContract(unittest.TestCase):
    def setUp(self) -> None:
        self.src = WINTEXT_C.read_text(encoding="utf-8")

    def test_spdx_and_zero_network_headers(self) -> None:
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.src[:200])
        lower = self.src.lower()
        for forbidden in ("winsock", "wininet", "winhttp", "urlmon", "ws2_32"):
            self.assertNotIn(forbidden, lower)

    def test_strict_bounded_cli_parsing_and_no_wtoi(self) -> None:
        self.assertNotIn("_wtoi(", self.src)
        self.assertIn("parse_bounded_int(", self.src)
        self.assertIn("WINTEXT_MAX_TIMEOUT_SECS", self.src)
        self.assertIn("WINTEXT_MAX_CMD_ID", self.src)
        self.assertIn("WINTEXT_MAX_ARG_WCHARS", self.src)
        self.assertIn("valid_arg_wstr(", self.src)
        self.assertIn("unexpected extra argument", self.src)

    def test_edit_and_scintilla_bounds_overflow_and_control_char_guards(self) -> None:
        # Both Scintilla and Edit paths guard negative WM_GETTEXTLENGTH
        self.assertGreaterEqual(self.src.count("if (n < 0) n = 0;"), 2)
        # 64-bit area arithmetic avoids 32-bit Windows long overflow
        self.assertIn("static long long g_sci_area;", self.src)
        self.assertIn("long long area = w * hh;", self.src)
        # put_utf8 escapes control bytes and bounds allocation
        self.assertIn("if (n <= 0 || n > (4 << 20))", self.src)
        self.assertIn("if (*p < 0x20 || *p == 0x7f)", self.src)
        # dump callbacks explicitly NUL-terminate buffers
        self.assertIn("u[sizeof u - 1] = 0;", self.src)
        self.assertIn("ut[sizeof ut - 1] = uc[sizeof uc - 1] = 0;", self.src)


if __name__ == "__main__":
    unittest.main()
