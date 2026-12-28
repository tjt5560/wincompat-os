#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for KERNEL32 MoveFileWithProgressW/CreateHardLinkW/FindFirstStreamW/FindNextStreamW/GetLogicalDriveStringsW/DeviceIoControl."""

import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PELOADER = REPO / "compat" / "peloader"
SRC = PELOADER / "src"
TEST_C = PELOADER / "tests" / "test_win32_kernel32_fs_volume.c"
COMMON_SRCS = [str(SRC / "pe.c"), str(SRC / "loader.c"), str(SRC / "win32.c")]


class PeloaderKernel32FsVolumeContractTest(unittest.TestCase):
    def test_unit_and_sanitized_builds_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-fsvol-") as td:
            normal_bin = pathlib.Path(td) / "test_fsvol"
            san_bin = pathlib.Path(td) / "test_fsvol_san"

            subprocess.run(
                [
                    "gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra",
                    "-Wno-unused-parameter", "-Werror",
                    f"-I{SRC}", "-o", str(normal_bin), str(TEST_C), *COMMON_SRCS,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            r1 = subprocess.run([str(normal_bin)], check=True, capture_output=True, text=True)
            self.assertIn("0 failures", r1.stdout)

            subprocess.run(
                [
                    "gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra",
                    "-Wno-unused-parameter", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    f"-I{SRC}", "-o", str(san_bin), str(TEST_C), *COMMON_SRCS,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            r2 = subprocess.run([str(san_bin)], check=True, capture_output=True, text=True)
            self.assertIn("0 failures", r2.stdout)

    def test_cli_runs_emitted_synthetic_pe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-fsvol-cli-") as td:
            peload = pathlib.Path(td) / "wcos-peload"
            emitter = pathlib.Path(td) / "emit_fsvol"
            pe_file = pathlib.Path(td) / "synth_fsvol.exe"

            subprocess.run(
                [
                    "gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra",
                    "-Wno-unused-parameter", "-Werror",
                    f"-I{SRC}", "-o", str(peload), *COMMON_SRCS, str(SRC / "main.c"),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    "gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra",
                    "-Wno-unused-parameter", "-Werror",
                    f"-I{SRC}", "-o", str(emitter), str(TEST_C), *COMMON_SRCS,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run([str(emitter), "--emit", str(pe_file)], check=True)
            res = subprocess.run([str(peload), "--run", str(pe_file)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 31, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
