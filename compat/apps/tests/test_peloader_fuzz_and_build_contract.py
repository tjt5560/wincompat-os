#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for compat/peloader fuzzing, build, and fixture hygiene.

Covers:
  - compat/peloader/tests/fuzz_run.sh (bash -n, sanitizer env, pass/fail filtering)
  - compat/peloader/Makefile and tests/fuzz_pe.c / tests/cli_tests.sh
  - compat/peloader/fixtures/Makefile, fixtures/src/*.c, fixtures/bin/*.exe
  - SPDX headers, clean-room markers, and zero-network invariants across compat/peloader/

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import stat
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PELOADER = REPO / "compat" / "peloader"

MAKEFILE = PELOADER / "Makefile"
FIXTURES_MAKEFILE = PELOADER / "fixtures" / "Makefile"
FIXTURES_BIN = PELOADER / "fixtures" / "bin"
FIXTURES_SRC = PELOADER / "fixtures" / "src"
FUZZ_RUN = PELOADER / "tests" / "fuzz_run.sh"
CLI_TESTS = PELOADER / "tests" / "cli_tests.sh"
FUZZ_PE_C = PELOADER / "tests" / "fuzz_pe.c"
CORPUS_COV = PELOADER / "tools" / "corpus_coverage.py"
TEST_CORPUS_COV = PELOADER / "tests" / "test_corpus_coverage.py"

EXPECTED_FIXTURES = {
    "hello_min.exe": (0x8664, 0x020B),
    "msgbox.exe": (0x8664, 0x020B),
    "unimpl.exe": (0x8664, 0x020B),
    "hello_crt.exe": (0x8664, 0x020B),
    "hello_crt32.exe": (0x014C, 0x010B),
}
EXPECTED_FIXTURE_SRCS = ("hello_min.c", "msgbox.c", "unimpl.c", "hello_crt.c")

SPDX_CODE_FILES = (
    PELOADER / "src" / "loader.c",
    PELOADER / "src" / "main.c",
    PELOADER / "src" / "pe.c",
    PELOADER / "src" / "pe.h",
    PELOADER / "src" / "win32.c",
    PELOADER / "src" / "win32.h",
    FIXTURES_SRC / "hello_crt.c",
    FIXTURES_SRC / "hello_min.c",
    FIXTURES_SRC / "msgbox.c",
    FIXTURES_SRC / "unimpl.c",
    CLI_TESTS,
    FUZZ_PE_C,
    FUZZ_RUN,
    TEST_CORPUS_COV,
    PELOADER / "tests" / "test_pe.c",
    PELOADER / "tests" / "test_pe_dirs.c",
    CORPUS_COV,
)

FORBIDDEN_PY_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)
FORBIDDEN_TEXT_NET_TOKENS = (
    "sys/socket.h",
    "netdb.h",
    "arpa/inet.h",
    "netinet/in.h",
    "winsock",
    "ws2_32",
    "wininet",
    "winhttp",
    "http://",
    "https://",
    "curl ",
    "wget ",
    "netcat",
    "socat",
)


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


class TestPeloaderFuzzAndBuildContract(unittest.TestCase):
    def test_fuzz_run_sh_syntax_and_behavior(self) -> None:
        self.assertTrue(FUZZ_RUN.is_file())
        self.assertTrue(_is_executable(FUZZ_RUN), "fuzz_run.sh must be executable")
        src = FUZZ_RUN.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/usr/bin/env bash\n"))
        for token in (
            "set -euo pipefail",
            "iters=${3:-30000}",
            "seed=${4:-1214}",
            "ASAN_OPTIONS=detect_leaks=0",
            "UBSAN_OPTIONS=print_stacktrace=1",
            "trap 'rm -f \"$log\"' EXIT",
        ):
            self.assertIn(token, src, f"fuzz_run.sh missing {token!r}")

        chk = subprocess.run(
            ["bash", "-n", str(FUZZ_RUN)], capture_output=True, text=True, check=False
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            seeds = t / "seeds"
            seeds.mkdir()

            pass_stub = t / "stub_pass.sh"
            pass_stub.write_text(
                "#!/bin/sh\n"
                "echo 'warning: unresolved import foo.dll!Bar'\n"
                "echo \"fuzz_pe: $2 iterations seed=$3 ok\"\n"
                "exit 0\n",
                encoding="utf-8",
            )
            pass_stub.chmod(0o755)
            r_ok = subprocess.run(
                [str(FUZZ_RUN), str(pass_stub), str(seeds), "10", "42"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertIn("fuzz_pe: 10 iterations seed=42 ok", r_ok.stdout)
            self.assertNotIn("unresolved import", r_ok.stdout)

            fail_stub = t / "stub_fail.sh"
            fail_stub.write_text(
                "#!/bin/sh\n"
                "echo 'warning: unresolved import foo.dll!Bar'\n"
                "echo 'ERROR: AddressSanitizer: heap-buffer-overflow'\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fail_stub.chmod(0o755)
            r_fail = subprocess.run(
                [str(FUZZ_RUN), str(fail_stub), str(seeds), "10", "42"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_fail.returncode, 1)
            self.assertIn("fuzz_pe FAILED (exit 1", r_fail.stdout)
            self.assertIn("AddressSanitizer: heap-buffer-overflow", r_fail.stdout)
            self.assertNotIn("unresolved import", r_fail.stdout)

    def test_peloader_makefile_and_fuzz_flags_contract(self) -> None:
        mk = MAKEFILE.read_text(encoding="utf-8")
        for token in (
            "CC ?= gcc",
            "-std=c11",
            "-Wall -Wextra",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
            "-DWCOS_FUZZ_STANDALONE",
            "FUZZ_ITERS ?= 30000",
            "FUZZ_SEED ?= 1214",
            "FUZZ_SECONDS ?= 60",
            "FUZZ_JOBS ?= 4",
            "FUZZ_JOB_SECONDS ?= 900",
            "-max_len=65536",
            "./tests/fuzz_run.sh",
            "./tests/cli_tests.sh",
            "python3 tests/test_corpus_coverage.py",
        ):
            self.assertIn(token, mk, f"compat/peloader/Makefile missing {token!r}")

        self.assertTrue(_is_executable(CLI_TESTS), "cli_tests.sh must be executable")
        chk = subprocess.run(
            ["bash", "-n", str(CLI_TESTS)], capture_output=True, text=True, check=False
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)

        fuzz_c = FUZZ_PE_C.read_text(encoding="utf-8")
        for token in ("LLVMFuzzerTestOneInput", "WCOS_FUZZ_STANDALONE", "pe_parse", "pe_load", "pe_unload"):
            self.assertIn(token, fuzz_c, f"fuzz_pe.c missing {token!r}")

    def test_fixtures_makefile_and_committed_pe_headers(self) -> None:
        fmk = FIXTURES_MAKEFILE.read_text(encoding="utf-8")
        for token in (
            "x86_64-w64-mingw32-gcc",
            "i686-w64-mingw32-gcc",
            "--dynamicbase,--high-entropy-va",
        ):
            self.assertIn(token, fmk, f"fixtures/Makefile missing {token!r}")

        actual_exes = sorted(p.name for p in FIXTURES_BIN.glob("*.exe"))
        self.assertEqual(actual_exes, sorted(EXPECTED_FIXTURES.keys()))

        actual_srcs = sorted(p.name for p in FIXTURES_SRC.glob("*.c"))
        self.assertEqual(actual_srcs, sorted(EXPECTED_FIXTURE_SRCS))

        for name, (exp_machine, exp_opt_magic) in EXPECTED_FIXTURES.items():
            self.assertIn(f"bin/{name}", fmk)
            data = (FIXTURES_BIN / name).read_bytes()
            self.assertGreater(len(data), 0x100, f"{name} unexpectedly small")
            self.assertEqual(data[:2], b"MZ", f"{name} missing MZ header")
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            self.assertEqual(data[e_lfanew : e_lfanew + 4], b"PE\x00\x00", f"{name} missing PE sig")
            machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
            opt_magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
            self.assertEqual(machine, exp_machine, f"{name} machine mismatch")
            self.assertEqual(opt_magic, exp_opt_magic, f"{name} optional header magic mismatch")

    def test_spdx_headers_across_peloader_sources_and_tools(self) -> None:
        for path in SPDX_CODE_FILES:
            self.assertTrue(path.is_file(), f"missing {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )
        for py_path in (CORPUS_COV, TEST_CORPUS_COV):
            ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))

    def test_clean_room_and_zero_network_invariants(self) -> None:
        for py_path in (Path(__file__), CORPUS_COV, TEST_CORPUS_COV):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_PY_NET_MODULES, f"{py_path.name}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_PY_NET_MODULES, f"{py_path.name}: {root}")

        text_targets = (MAKEFILE, FIXTURES_MAKEFILE, *SPDX_CODE_FILES)
        for path in text_targets:
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            self.assertNotIn("copyright (c) microsoft", lower, f"{path.name}: Microsoft copyright")
            if path.suffix != ".py":
                for tok in FORBIDDEN_TEXT_NET_TOKENS:
                    self.assertNotIn(tok, lower, f"{path.name}: unexpected network token {tok!r}")


if __name__ == "__main__":
    unittest.main()
