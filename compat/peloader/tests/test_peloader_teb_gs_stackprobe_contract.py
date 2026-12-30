#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for the loader's minimal per-thread TEB exposed through the GS base."""

import hashlib
import os
import pathlib
import random
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PELOADER = REPO / "compat" / "peloader"
SRC = PELOADER / "src"
TEST_C = PELOADER / "tests" / "test_win32_teb_gs_stackprobe.c"
COMMON_SRCS = [str(SRC / "pe.c"), str(SRC / "loader.c"), str(SRC / "win32.c")]
WARN = ["-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", f"-I{SRC}"]
# Optional, git-ignored pinned app; the live check is skipped when it is absent.
SEVENZA = REPO / "kernel" / "boot" / "work" / "apps" / "7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"


def _gcc(out: pathlib.Path, *args: str) -> None:
    subprocess.run(["gcc", *args, "-o", str(out)], check=True, capture_output=True, text=True)


class PeloaderTebGsStackprobeContractTest(unittest.TestCase):
    def test_unit_and_sanitized_builds_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-teb-") as td:
            normal_bin = pathlib.Path(td) / "test_teb"
            san_bin = pathlib.Path(td) / "test_teb_san"
            _gcc(normal_bin, "-O2", "-g", *WARN, str(TEST_C), *COMMON_SRCS)
            r1 = subprocess.run([str(normal_bin)], check=True, capture_output=True, text=True)
            self.assertIn(" 0 failures", r1.stdout)
            _gcc(
                san_bin, "-O1", "-g", *WARN,
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                str(TEST_C), *COMMON_SRCS,
            )
            env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1")
            r2 = subprocess.run([str(san_bin)], check=True, capture_output=True, text=True, env=env)
            self.assertIn(" 0 failures", r2.stdout)

    def test_cli_runs_gs_reading_stack_probe_pe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-teb-cli-") as td:
            peload = pathlib.Path(td) / "wcos-peload"
            emitter = pathlib.Path(td) / "emit_teb"
            pe_file = pathlib.Path(td) / "synth_teb.exe"
            _gcc(peload, "-O2", "-g", *WARN, *COMMON_SRCS, str(SRC / "main.c"))
            _gcc(emitter, "-O2", "-g", *WARN, str(TEST_C), *COMMON_SRCS)
            subprocess.run([str(emitter), "--emit", str(pe_file)], check=True)
            res = subprocess.run([str(peload), "--run", str(pe_file)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 42, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_source_sets_and_clears_gs_per_thread(self) -> None:
        text = (SRC / "win32.c").read_text(encoding="latin-1")
        self.assertIn("ARCH_SET_GS", text)
        self.assertIn("static int teb_install(void)", text)
        self.assertIn("static void teb_remove(void)", text)
        self.assertGreaterEqual(text.count("teb_install()"), 2)
        self.assertGreaterEqual(text.count("teb_remove();"), 2)
        # StackLimit is the stack floor, not the page of the current sp: the
        # guest probe zeroes a byte per page below StackLimit, so a StackLimit
        # above live frames corrupted them (intermittent multi-threaded .7z
        # decode failures).
        self.assertIn("uintptr_t limit = (lo + page - 1) & ~(page - 1);", text)
        self.assertNotIn("uintptr_t limit = sp & ~(page - 1);", text)

    def test_pinned_7za_tests_and_extracts_7z_when_present(self) -> None:
        if not SEVENZA.is_file():
            self.skipTest("pinned 7za.exe is not staged on this host")
        if hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
            self.skipTest("staged 7za.exe does not match the pinned SHA-256")
        with tempfile.TemporaryDirectory(prefix="wcos-peload-teb-7za-") as td:
            work = pathlib.Path(td)
            peload = work / "wcos-peload"
            _gcc(peload, "-O2", "-g", *WARN, *COMMON_SRCS, str(SRC / "main.c"))
            payload = b"teb gs stack probe\n" * 64
            (work / "in.txt").write_bytes(payload)

            def run(*args: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [str(peload), "--run", str(SEVENZA), *args],
                    cwd=work, capture_output=True, text=True, timeout=120,
                )

            for args in (("a", "-t7z", "-mmt1", "t.7z", "in.txt"), ("t", "t.7z"), ("x", "-oout", "t.7z")):
                r = run(*args)
                self.assertEqual(r.returncode, 0, f"{args}: stdout={r.stdout[-400:]!r} stderr={r.stderr[-400:]!r}")
            self.assertEqual((work / "out" / "in.txt").read_bytes(), payload)

    def test_pinned_7za_multithreaded_7z_test_is_stable_when_present(self) -> None:
        """Repeated multi-threaded LZMA2 `t` runs; about 1 in 20 failed before the StackLimit fix."""
        if not SEVENZA.is_file():
            self.skipTest("pinned 7za.exe is not staged on this host")
        if hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
            self.skipTest("staged 7za.exe does not match the pinned SHA-256")
        with tempfile.TemporaryDirectory(prefix="wcos-peload-teb-7za-mt-") as td:
            work = pathlib.Path(td)
            peload = work / "wcos-peload"
            _gcc(peload, "-O2", "-g", *WARN, *COMMON_SRCS, str(SRC / "main.c"))
            (work / "big.bin").write_bytes(random.Random(0x7A7A).randbytes(300 * 1024))

            def run(*args: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [str(peload), "--run", str(SEVENZA), *args],
                    cwd=work, capture_output=True, text=True, timeout=120,
                )

            r = run("a", "-t7z", "mt.7z", "big.bin")
            self.assertEqual(r.returncode, 0, f"create: stdout={r.stdout[-400:]!r} stderr={r.stderr[-400:]!r}")
            failures = []
            for i in range(60):
                r = run("t", "mt.7z")
                if r.returncode != 0 or "Everything is Ok" not in r.stdout:
                    failures.append(f"run {i}: rc={r.returncode} stderr={r.stderr[-200:]!r}")
            self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
