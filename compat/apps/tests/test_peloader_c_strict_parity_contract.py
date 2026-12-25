#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for compat/peloader/src C sources."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER_SRC = REPO_ROOT / "compat" / "peloader" / "src"
FIXTURES_BIN = REPO_ROOT / "compat" / "peloader" / "fixtures" / "bin"

C_FILES = [
    PELOADER_SRC / "main.c",
    PELOADER_SRC / "pe.c",
    PELOADER_SRC / "loader.c",
    PELOADER_SRC / "win32.c",
]

FORBIDDEN_NET_HEADERS = (
    "<sys/socket.h>",
    "<netdb.h>",
    "<arpa/inet.h>",
    "<netinet/in.h>",
    "<curl/curl.h>",
)


def _strict_json_loads(raw: str) -> object:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key: {k}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> object:
        raise ValueError(f"non-finite JSON constant: {tok}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_const)


class PeloaderCStrictParityContractTests(unittest.TestCase):
    def test_static_spdx_zero_network_and_strict_parity_invariants(self) -> None:
        for cf in C_FILES:
            src = cf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, cf.name)
            for hdr in FORBIDDEN_NET_HEADERS:
                self.assertNotIn(hdr, src, f"{cf.name} must not include {hdr}")

        main_src = (PELOADER_SRC / "main.c").read_text(encoding="utf-8")
        self.assertIn("O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY", main_src)
        self.assertIn("has_control_chars", main_src)
        self.assertIn("has_dotdot_component", main_src)
        self.assertIn("is_forbidden_sys_path", main_src)
        self.assertIn("has_symlink_ancestor", main_src)

        pe_src = (PELOADER_SRC / "pe.c").read_text(encoding="utf-8")
        self.assertIn("n > PE_MAX_IMAGE_SIZE", pe_src)
        self.assertIn("(uint64_t)rva + len > img->size_of_image", pe_src)
        self.assertIn("(uint64_t)info.ordinal_base + i > UINT32_MAX", pe_src)
        self.assertIn("delay import count exceeds limit", pe_src)
        self.assertIn("if (!img || !t) return fail(err, errlen, \"null image or tls info\");", pe_src)

        loader_src = (PELOADER_SRC / "loader.c").read_text(encoding="utf-8")
        self.assertIn("lenient mode requires unimplemented_stub", loader_src)
        self.assertIn("img->size == 0", loader_src)
        self.assertIn("img->entry_rva >= img->size_of_image", loader_src)
        self.assertIn("SizeOfHeaders page rounding overflow", loader_src)

        win32_src = (PELOADER_SRC / "win32.c").read_text(encoding="utf-8")
        self.assertIn("WIN32_MAX_WRITE_BYTES", win32_src)
        self.assertIn("WIN32_MAX_HEAP_ALLOC", win32_src)
        self.assertIn("strnlen(s, (size_t)INT_MAX)", win32_src)
        self.assertIn("errno == EINTR", win32_src)
        self.assertIn("!dll || !*dll || by_ordinal || !name || !*name", win32_src)

    def test_compile_werror_and_cli_fail_closed_boundaries(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required for host peloader C tests")
        with tempfile.TemporaryDirectory(prefix="wcos-peload-strict-") as tmp:
            t = Path(tmp)
            peload = t / "wcos-peload"
            comp = subprocess.run(
                [
                    gcc,
                    "-O2",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-unused-parameter",
                    "-o",
                    str(peload),
                    str(PELOADER_SRC / "pe.c"),
                    str(PELOADER_SRC / "loader.c"),
                    str(PELOADER_SRC / "win32.c"),
                    str(PELOADER_SRC / "main.c"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            # Empty and control-character paths must fail closed with exit 2 and valid JSON error.
            for bad_path in ("", "/tmp/bad\n.exe", "/tmp/bad\r.exe", "/tmp/bad\x1b.exe", "/tmp/bad\x7f.exe"):
                res = subprocess.run(
                    [str(peload), "--json", bad_path],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad_path!r}")
                parsed = _strict_json_loads(res.stdout)
                self.assertIsInstance(parsed, dict)
                self.assertIn("error", parsed)

            # Virtual FS, traversal, symlink, symlinked ancestor, directory, and FIFO must exit 2.
            real_exe = FIXTURES_BIN / "hello_min.exe"
            sym_exe = t / "link.exe"
            os.symlink(real_exe, sym_exe)
            real_dir = t / "real_dir"
            real_dir.mkdir()
            shutil.copyfile(real_exe, real_dir / "copy.exe")
            sym_dir = t / "sym_dir"
            os.symlink(real_dir, sym_dir)
            fifo = t / "pipe.exe"
            os.mkfifo(fifo, 0o600)

            for bad_path in (
                "/dev/null",
                "/proc/self/cmdline",
                f"{t}/../etc/passwd",
                str(sym_exe),
                str(sym_dir / "copy.exe"),
                str(real_dir),
                str(fifo),
            ):
                res = subprocess.run(
                    [str(peload), "--json", bad_path],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual(res.returncode, 2, f"expected exit 2 for {bad_path!r}")
                parsed = _strict_json_loads(res.stdout)
                self.assertIsInstance(parsed, dict)
                self.assertIn("error", parsed)

            # Valid fixture succeeds with strict JSON output.
            ok = subprocess.run(
                [str(peload), "--json", "--coverage", str(real_exe)],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            doc = _strict_json_loads(ok.stdout)
            self.assertIsInstance(doc, dict)
            self.assertEqual(doc["schema"], "wcos-peload/report-v1")

    def test_c_api_overflow_null_and_lenient_stub_boundaries(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required for host peloader C tests")
        unimpl_exe = FIXTURES_BIN / "unimpl.exe"
        self.assertTrue(unimpl_exe.is_file())

        driver_c = r"""
#include "pe.h"
#include "win32.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char err[256] = {0};
    pe_image img;
    memset(&img, 0, sizeof img);

    /* 1. Null and oversized input checks in pe.c */
    static const uint8_t tiny[64] = {'M', 'Z'};
    assert(pe_parse(&img, tiny, (size_t)PE_MAX_IMAGE_SIZE + 1, err, sizeof err) == -1);
    assert(pe_tls_read(NULL, NULL, err, sizeof err) == -1);
    assert(pe_tls_read(&img, NULL, err, sizeof err) == -1);
    assert(pe_foreach_delay_import(NULL, NULL, NULL, err, sizeof err) == -1);

    /* 2. Empty-string and valid checks in win32.c */
    assert(win32_resolve("", "ExitProcess", 0, 0) == NULL);
    assert(win32_resolve("kernel32.dll", "", 0, 0) == NULL);
    assert(win32_resolve("kernel32.dll", "ExitProcess", 0, 0) != NULL);

    /* 3. loader.c fail-closed on empty image, entry >= size_of_image, lenient without stub */
    pe_load_opts opts = {0};
    pe_loaded loaded;
    assert(pe_load(&img, &opts, &loaded, err, sizeof err) == -1);

    assert(argc == 2);
    FILE *fp = fopen(argv[1], "rb");
    assert(fp != NULL);
    assert(fseek(fp, 0, SEEK_END) == 0);
    long fsz = ftell(fp);
    assert(fsz > 0 && fsz < 1024 * 1024);
    rewind(fp);
    uint8_t *buf = malloc((size_t)fsz);
    assert(buf != NULL);
    assert(fread(buf, 1, (size_t)fsz, fp) == (size_t)fsz);
    fclose(fp);

    assert(pe_parse(&img, buf, (size_t)fsz, err, sizeof err) == 0);

    /* Tamper entry_rva >= size_of_image -> pe_load must fail closed */
    pe_image bad_entry = img;
    bad_entry.entry_rva = bad_entry.size_of_image;
    opts.resolve = win32_resolve;
    opts.lenient = 1;
    opts.unimplemented_stub = win32_unimplemented_stub();
    assert(pe_load(&bad_entry, &opts, &loaded, err, sizeof err) == -1);

    /* Lenient mode with NULL unimplemented_stub on unimpl.exe must fail closed */
    opts.unimplemented_stub = NULL;
    assert(pe_load(&img, &opts, &loaded, err, sizeof err) == -1);

    free(buf);
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="wcos-peload-api-") as tmp:
            t = Path(tmp)
            drv = t / "driver.c"
            drv_bin = t / "driver"
            drv.write_text(driver_c, encoding="utf-8")
            comp = subprocess.run(
                [
                    gcc,
                    "-O2",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-unused-parameter",
                    f"-I{PELOADER_SRC}",
                    "-o",
                    str(drv_bin),
                    str(PELOADER_SRC / "pe.c"),
                    str(PELOADER_SRC / "loader.c"),
                    str(PELOADER_SRC / "win32.c"),
                    str(drv),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            run = subprocess.run(
                [str(drv_bin), str(unimpl_exe)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == "__main__":
    unittest.main()
