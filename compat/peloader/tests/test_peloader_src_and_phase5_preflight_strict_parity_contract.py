#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for phase5_compat_preflight.py and compat/peloader/src/*.c."""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PELOADER_SRC = REPO / "compat" / "peloader" / "src"
PELOADER_C_FILES = (
    PELOADER_SRC / "main.c",
    PELOADER_SRC / "pe.c",
    PELOADER_SRC / "loader.c",
    PELOADER_SRC / "win32.c",
)
PHASE5_SCRIPT = REPO / "compat" / "launcher" / "phase5_compat_preflight.py"

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "http", "socket", "ssl", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


class PeloaderSrcAndPhase5PreflightStrictParityContractTest(unittest.TestCase):
    def test_spdx_and_static_parity_markers(self) -> None:
        for path in (*PELOADER_C_FILES, PHASE5_SCRIPT):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200], str(path))

        main_src = (PELOADER_SRC / "main.c").read_text(encoding="utf-8")
        for token in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "O_NOCTTY",
            "S_ISREG",
            "is_whitespace_only",
            "has_control_chars",
            "has_dotdot_component",
            "has_symlink_ancestor",
            "is_forbidden_sys_path",
        ):
            self.assertIn(token, main_src, f"main.c missing {token}")

        loader_src = (PELOADER_SRC / "loader.c").read_text(encoding="utf-8")
        for token in ("PE_MAX_IMAGE_SIZE", "PE_MAX_SECTIONS", "PE_MAX_RELOCS", "PE_MAX_IMPORTS"):
            self.assertIn(token, loader_src, f"loader.c missing {token}")

        win32_src = (PELOADER_SRC / "win32.c").read_text(encoding="utf-8")
        for token in ("WIN32_MAX_HEAP_ALLOC", "WIN32_MAX_WRITE_BYTES", "g_exit_code = 0"):
            self.assertIn(token, win32_src, f"win32.c missing {token}")

        p5_src = PHASE5_SCRIPT.read_text(encoding="utf-8")
        for token in ("O_NOFOLLOW", "O_CLOEXEC", "O_NOCTTY", "allow_nan=False", "not raw.strip()"):
            self.assertIn(token, p5_src, f"phase5_compat_preflight.py missing {token}")

        tree = ast.parse(p5_src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NET_IMPORTS, set())

    def test_strict_c11_build_and_wcos_peload_fail_closed_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-src-strict-") as td:
            td_path = pathlib.Path(td)
            bin_path = td_path / "wcos-peload"
            build = subprocess.run(
                [
                    "gcc",
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    *(str(p) for p in PELOADER_C_FILES),
                    "-o",
                    str(bin_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(build.returncode, 0, f"strict C11 build failed:\n{build.stderr}")

            real_dir = td_path / "real"
            real_dir.mkdir()
            dummy = real_dir / "dummy.exe"
            dummy.write_bytes(b"MZ" + b"\x00" * 62)

            sym_file = td_path / "sym.exe"
            sym_file.symlink_to(dummy)
            sym_dir = td_path / "symdir"
            sym_dir.symlink_to(real_dir)
            fifo_path = td_path / "pipe.exe"
            os.mkfifo(fifo_path)

            bad_invocations = [
                [],
                ["--unknown-flag", str(dummy)],
                ["--json", "--run", str(dummy)],
                [""],
                ["   "],
                ["bad\x01name.exe"],
                [str(td_path / ".." / "escape.exe")],
                ["/dev/null"],
                ["/proc/self/cmdline"],
                [str(sym_file)],
                [str(sym_dir / "dummy.exe")],
                [str(fifo_path)],
                [str(real_dir)],
            ]
            for argv in bad_invocations:
                proc = subprocess.run(
                    [str(bin_path), *argv],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    2,
                    f"wcos-peload {argv!r} expected exit 2, got {proc.returncode} (stderr={proc.stderr!r})",
                )

    def test_phase5_compat_preflight_cli_fail_closed_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-strict-") as td:
            td_path = pathlib.Path(td)
            real_dir = td_path / "real"
            real_dir.mkdir()
            sym_dir = td_path / "symdir"
            sym_dir.symlink_to(real_dir)
            sym_file = td_path / "link.json"
            sym_file.symlink_to(real_dir / "ev.json")
            fifo_path = td_path / "ev.fifo"
            os.mkfifo(fifo_path)

            bad_invocations = [
                ["--out", ""],
                ["--out", "   "],
                ["--out", str(td_path / "bad\x01.json")],
                ["--out", str(td_path / ".." / "ev.json")],
                ["--out", "/dev/null"],
                ["--out", "/proc/self/cmdline"],
                ["--out", str(sym_file)],
                ["--out", str(sym_dir / "ev.json")],
                ["--out", str(fifo_path)],
                ["--out", str(real_dir)],
                ["--windows-profile", ""],
                ["--windows-profile", "   "],
                ["--windows-profile", "/dev/null"],
                ["--bundle-dir", ""],
                ["--bundle-dir", "   "],
                ["--bundle-dir", "/dev/null"],
                ["--bundle-dir", str(sym_dir / "bundle")],
            ]
            for argv in bad_invocations:
                proc = subprocess.run(
                    [sys.executable, str(PHASE5_SCRIPT), *argv],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    2,
                    f"phase5_compat_preflight.py {argv!r} expected exit 2, got {proc.returncode} (stderr={proc.stderr!r})",
                )

        sys.path.insert(0, str(PHASE5_SCRIPT.parent))
        import phase5_compat_preflight as p5  # noqa: E402

        with self.assertRaises(ValueError):
            p5.run_phase5_compat_preflight(binfmt_path=pathlib.Path("/dev/null"))
        with self.assertRaises(ValueError):
            p5.run_phase5_compat_preflight(windows_profile_dir=pathlib.Path("   "))


if __name__ == "__main__":
    unittest.main(verbosity=2)
