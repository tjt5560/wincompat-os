#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only C boundary contract for wcos-hung.c, pe.c, and peloader main.c.

Compiles and executes runtime C boundary probes for pe.c + main.c (NULL-pointer
guards, SizeOfImage cap, path traversal / symlinked-ancestor / virtual-FS /
FIFO refusal, overflow-safe command-line assembly) and verifies static
boundary invariants on the Windows-only wcos-hung.c helper. Zero network, zero
QEMU.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PELOADER_SRC = REPO / "compat" / "peloader" / "src"
HUNG_C = REPO / "compat" / "launcher" / "hung" / "wcos-hung.c"
PE_C = PELOADER_SRC / "pe.c"
MAIN_C = PELOADER_SRC / "main.c"
FIXTURE_EXE = REPO / "compat" / "peloader" / "fixtures" / "bin" / "hello_min.exe"


class HungPeAndMainCBoundaryContractTests(unittest.TestCase):
    def test_wcos_hung_c_static_boundary_invariants(self) -> None:
        src = HUNG_C.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("#define WCOS_HUNG_MAX_NAME 260", src)
        self.assertIn("valid_exe_name(", src)
        self.assertIn("if (argc != 2 || !argv[1] || !valid_exe_name(argv[1])) return 2;", src)
        self.assertIn("ch < 0x20 || ch == 0x7f", src)
        self.assertIn('wcscmp(s, L"..") == 0', src)
        self.assertIn("static unsigned int hung, fine;", src)
        self.assertIn("if (hung < UINT_MAX) hung++;", src)
        self.assertIn("if (!ok || size == 0 || size >= (DWORD)(sizeof path / sizeof path[0]))", src)

    def test_pe_c_and_main_c_static_invariants(self) -> None:
        pe_src = PE_C.read_text(encoding="utf-8")
        main_src = MAIN_C.read_text(encoding="utf-8")
        self.assertIn("if (!img || !d) return fail(", pe_src)
        self.assertIn("PE_MAX_IMAGE_SIZE", pe_src)
        self.assertIn("PE_MAX_IMPORTS", pe_src)
        self.assertIn("PE_MAX_RELOCS", pe_src)
        self.assertIn("has_dotdot_component(", main_src)
        self.assertIn("has_symlink_ancestor(", main_src)
        self.assertIn("PE_MAX_IMAGE_SIZE", main_src)
        self.assertNotIn("strncat(cmd,", main_src)

    def test_pe_c_and_main_c_compile_and_runtime_boundaries(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc must be installed on host")
        with tempfile.TemporaryDirectory(prefix="wcos-pe-main-c-test-") as td:
            tdp = Path(td)
            bin_path = tdp / "wcos-peload"
            c_build = subprocess.run(
                [
                    gcc,
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-I{PELOADER_SRC}",
                    str(PELOADER_SRC / "pe.c"),
                    str(PELOADER_SRC / "loader.c"),
                    str(PELOADER_SRC / "win32.c"),
                    str(PELOADER_SRC / "main.c"),
                    "-o",
                    str(bin_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c_build.returncode, 0, c_build.stderr)

            # 1. Empty path, .. traversal, virtual FS, symlinked ancestor, FIFO refused with rc=2
            real_dir = tdp / "real"
            real_dir.mkdir()
            copied = real_dir / "hello.exe"
            shutil.copy2(FIXTURE_EXE, copied)
            link_dir = tdp / "linkdir"
            link_dir.symlink_to(real_dir)
            fifo_path = tdp / "pipe.exe"
            os.mkfifo(fifo_path)

            bad_inputs = [
                "",
                f"{real_dir}/../real/hello.exe",
                "/proc/self/cmdline",
                "/dev/null",
                "/sys/kernel/osrelease",
                str(link_dir / "hello.exe"),
                str(fifo_path),
            ]
            for bad in bad_inputs:
                res = subprocess.run(
                    [str(bin_path), "--json", bad],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {bad!r}, got {res.returncode}")

            # 2. Long argv (> 4096 bytes total) must not crash or overflow cmd[] in --run mode
            long_arg = "A" * 5000
            run_res = subprocess.run(
                [str(bin_path), "--run", str(copied), long_arg, long_arg],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_res.returncode, 42, run_res.stderr)

            # 3. Runtime C harness for pe.c NULL guards and SizeOfImage > PE_MAX_IMAGE_SIZE
            probe_c = tdp / "probe_pe.c"
            probe_bin = tdp / "probe_pe"
            probe_c.write_text(
                r'''#include "pe.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    char err[128];
    pe_image img;
    pe_export_info ei;
    uint8_t dummy[64] = {0};

    assert(pe_parse(NULL, dummy, sizeof dummy, err, sizeof err) != 0);
    assert(pe_parse(&img, NULL, sizeof dummy, err, sizeof err) != 0);
    assert(pe_section_for_rva(NULL, 0) == NULL);
    assert(pe_rva_ptr(NULL, 0, 1) == NULL);
    assert(pe_foreach_import(NULL, NULL, NULL, err, sizeof err) < 0);
    assert(pe_foreach_reloc(NULL, NULL, NULL, err, sizeof err) < 0);
    assert(pe_export_header(NULL, &ei, err, sizeof err) != 0);
    assert(pe_export_header(&img, NULL, err, sizeof err) != 0);

    /* Minimal synthetic PE32+ with SizeOfImage = PE_MAX_IMAGE_SIZE + 0x1000 must fail. */
    uint8_t pe[512];
    memset(pe, 0, sizeof pe);
    pe[0] = 'M'; pe[1] = 'Z';
    pe[0x3c] = 0x40;
    memcpy(pe + 0x40, "PE\0\0", 4);
    pe[0x40 + 4] = 0x64; pe[0x40 + 5] = 0x86; /* AMD64 */
    pe[0x40 + 20] = 240; /* SizeOfOptionalHeader */
    uint8_t *oh = pe + 0x40 + 24;
    oh[0] = 0x0b; oh[1] = 0x02; /* PE32+ */
    oh[32] = 0x00; oh[33] = 0x10; /* SectionAlignment = 0x1000 */
    oh[36] = 0x00; oh[37] = 0x02; /* FileAlignment = 0x200 */
    uint32_t bad_sz = PE_MAX_IMAGE_SIZE + 0x1000U;
    oh[56] = (uint8_t)(bad_sz & 0xff);
    oh[57] = (uint8_t)((bad_sz >> 8) & 0xff);
    oh[58] = (uint8_t)((bad_sz >> 16) & 0xff);
    oh[59] = (uint8_t)((bad_sz >> 24) & 0xff);
    oh[60] = 0x00; oh[61] = 0x02; /* SizeOfHeaders = 0x200 */
    assert(pe_parse(&img, pe, sizeof pe, err, sizeof err) != 0);
    puts("PROBE_PE_OK");
    return 0;
}
''',
                encoding="utf-8",
            )
            p_build = subprocess.run(
                [
                    gcc,
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-I{PELOADER_SRC}",
                    str(PELOADER_SRC / "pe.c"),
                    str(probe_c),
                    "-o",
                    str(probe_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_build.returncode, 0, p_build.stderr)
            p_run = subprocess.run([str(probe_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(p_run.returncode, 0, p_run.stderr)
            self.assertIn("PROBE_PE_OK", p_run.stdout)


if __name__ == "__main__":
    unittest.main()
