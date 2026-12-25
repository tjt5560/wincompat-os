#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract
for compat/peloader/src/{main.c,pe.c,loader.c,win32.c}.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO / "compat/peloader/src"
MAIN_C = SRC_DIR / "main.c"
PE_C = SRC_DIR / "pe.c"
LOADER_C = SRC_DIR / "loader.c"
WIN32_C = SRC_DIR / "win32.c"
HELLO_MIN = REPO / "compat/peloader/fixtures/bin/hello_min.exe"


class CompatPeloaderCToctouBoundsPiiContractTest(unittest.TestCase):
    def test_spdx_headers_and_source_guards(self) -> None:
        for p in (MAIN_C, PE_C, LOADER_C, WIN32_C):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, str(p))

        main_src = MAIN_C.read_text(encoding="utf-8")
        self.assertIn("O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY", main_src)
        self.assertIn("st.st_dev != lst.st_dev || st.st_ino != lst.st_ino", main_src)
        self.assertIn("(st.st_mode & 0444) == 0", main_src)
        self.assertIn("scrub_user_path(", main_src)

        pe_src = PE_C.read_text(encoding="utf-8")
        self.assertIn("if (!ilt || !iat) return fail(", pe_src)
        self.assertIn("if ((uint64_t)o->nfunctions * 4 > UINT32_MAX", pe_src)
        self.assertIn("if (sec_off > n || (uint64_t)img->nsections * 40 > n - sec_off)", pe_src)

        loader_src = LOADER_C.read_text(encoding="utf-8")
        self.assertIn("imp->iat_rva == 0 || (uint64_t)imp->iat_rva > c->l->size || c->l->size - imp->iat_rva < 8", loader_src)
        self.assertIn("if (len > size || (uint64_t)s->virtual_address > size - len)", loader_src)

        win32_src = WIN32_C.read_text(encoding="utf-8")
        self.assertIn("static volatile sig_atomic_t g_in_run;", win32_src)
        self.assertIn("WIN32_MAX_SLEEP_MS", win32_src)
        self.assertIn("ERROR_WRITE_FAULT", win32_src)

    def test_werror_build_toctou_readonly_usb_unreadable_and_pii_scrub(self) -> None:
        self.assertTrue(shutil.which("gcc"), "gcc is required on host")
        with tempfile.TemporaryDirectory(prefix="wcos-peload-bm-") as td:
            bin_path = pathlib.Path(td) / "wcos-peload"
            build = subprocess.run(
                [
                    "gcc",
                    "-O2",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-o",
                    str(bin_path),
                    str(PE_C),
                    str(LOADER_C),
                    str(WIN32_C),
                    str(MAIN_C),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(build.returncode, 0, f"gcc failed: {build.stderr}")

            # 0o444 PE on 0o555 read-only Live USB dir reports cleanly without writing anything.
            ro_dir = pathlib.Path(td) / "ro-usb"
            ro_dir.mkdir(mode=0o700)
            ro_exe = ro_dir / "hello_min.exe"
            shutil.copyfile(HELLO_MIN, ro_exe)
            os.chmod(ro_exe, 0o444)
            os.chmod(ro_dir, 0o555)
            try:
                proc_ro = subprocess.run(
                    [str(bin_path), "--report", str(ro_exe)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc_ro.returncode, 0, proc_ro.stderr)
                self.assertIn("PE image: PE32+ x86-64", proc_ro.stdout)
            finally:
                os.chmod(ro_dir, 0o700)
                os.chmod(ro_exe, 0o600)

            # Symlink refused fail-closed.
            sym = pathlib.Path(td) / "link.exe"
            os.symlink(str(HELLO_MIN), str(sym))
            proc_sym = subprocess.run([str(bin_path), "--report", str(sym)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_sym.returncode, 2)

            # FIFO refused non-blocking fail-closed.
            fifo = pathlib.Path(td) / "pipe.exe"
            os.mkfifo(str(fifo))
            proc_fifo = subprocess.run([str(bin_path), "--report", str(fifo)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_fifo.returncode, 2)

            # Unreadable 0o000 file refused fail-closed even as root.
            unr = pathlib.Path(td) / "unreadable.exe"
            shutil.copyfile(HELLO_MIN, unr)
            os.chmod(unr, 0o000)
            try:
                proc_unr = subprocess.run([str(bin_path), "--report", str(unr)], capture_output=True, text=True, timeout=15)
                self.assertEqual(proc_unr.returncode, 2)
            finally:
                os.chmod(unr, 0o600)

            # Malformed PE header fails closed with exit 2 and zero crash.
            bad_pe = pathlib.Path(td) / "bad.exe"
            bad_pe.write_bytes(b"MZ" + b"\x00" * 62 + b"PE\x00\x00" + b"\xff" * 64)
            proc_bad = subprocess.run([str(bin_path), "--report", str(bad_pe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_bad.returncode, 2)

            # User-path PII scrubbed on CLI stderr.
            for fake_path, needle in (
                ("/home/alice-demo/Downloads/missing.exe", "alice-demo"),
                ("/run/media/bob-demo/USB/missing.exe", "bob-demo"),
            ):
                proc_pii = subprocess.run([str(bin_path), "--report", fake_path], capture_output=True, text=True, timeout=15)
                self.assertEqual(proc_pii.returncode, 2)
                self.assertNotIn(needle, proc_pii.stderr)
                self.assertIn("/<user-dir>", proc_pii.stderr)


if __name__ == "__main__":
    unittest.main()
