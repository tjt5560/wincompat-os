#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for check_test_only.py, open_hook.c, ticker.c, and make_live_iso.sh.

Zero network, zero QEMU. Exercises live Python/C/Bash fail-closed path, symlink,
ancestor, FIFO, virtual-FS, bounds, integer, and permission invariants.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CHECK_TEST_ONLY = REPO / "kernel" / "preview" / "check_test_only.py"
OPEN_HOOK_C = REPO / "kernel" / "systemd-image" / "open-hook-compare" / "open_hook.c"
TICKER_C = REPO / "kernel" / "systemd-image" / "open-hook-compare" / "ticker.c"
MAKE_LIVE_ISO = REPO / "installer" / "make_live_iso.sh"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


class TestPreviewOpenHookAndLiveIsoBoundaryContract(unittest.TestCase):
    def test_check_test_only_rejects_unsafe_paths_and_corrupt_gpt(self) -> None:
        src = CHECK_TEST_ONLY.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY", "MAX_GPT_ENTRIES"):
            self.assertIn(token, src)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            img = root / "ok.img"
            img.write_bytes(b"\x00" * 4096)
            sym = root / "sym.img"
            sym.symlink_to(img)
            fifo = root / "pipe.img"
            os.mkfifo(fifo)
            real_sub = root / "sub"
            real_sub.mkdir()
            sym_sub = root / "sym-sub"
            sym_sub.symlink_to(real_sub)
            (real_sub / "a.img").write_bytes(b"\x00" * 4096)

            # Corrupt GPT header with huge entry count (4 billion) must fail fast with exit 2
            bad_gpt = root / "bad_gpt.img"
            buf = bytearray(2 * (1 << 20))
            buf[512:520] = b"EFI PART"
            struct.pack_into("<QII", buf, 512 + 72, 2, 0xFFFFFFFF, 128)
            bad_gpt.write_bytes(buf)

            for target in (
                str(sym),
                str(fifo),
                str(sym_sub / "a.img"),
                "/dev/null",
                "/proc/version",
                str(root / ".." / "escape.img"),
                "bad\nname.img",
                str(bad_gpt),
            ):
                with self.subTest(target=target):
                    res = _run([sys.executable, str(CHECK_TEST_ONLY), target])
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_open_hook_c_compiles_strict_and_enforces_cli_boundaries(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required for host-only open_hook.c boundary verification")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bin_path = root / "open_hook"
            comp = _run([gcc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(bin_path), str(OPEN_HOOK_C)])
            self.assertEqual(comp.returncode, 0, comp.stderr)

            work_dir = root / "work"
            work_dir.mkdir()
            sym_dir = root / "sym-work"
            sym_dir.symlink_to(work_dir)
            fifo_cmd = root / "cmd.fifo"
            os.mkfifo(fifo_cmd)
            helper = root / "ok.sh"
            helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            helper.chmod(0o700)
            sym_cmd = root / "sym-cmd"
            sym_cmd.symlink_to(helper)

            bad_cases = [
                [str(bin_path)],
                [str(bin_path), "bogus", str(work_dir), str(helper)],
                [str(bin_path), "none", str(sym_dir), str(helper)],
                [str(bin_path), "none", "/proc", str(helper)],
                [str(bin_path), "none", str(root / ".." / "work"), str(helper)],
                [str(bin_path), "none", str(work_dir), str(sym_cmd)],
                [str(bin_path), "none", str(work_dir), str(fifo_cmd)],
                [str(bin_path), "none", str(work_dir), "/dev/null"],
            ]
            for cmd in bad_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            ok_res = _run([str(bin_path), "none", str(work_dir), str(helper)])
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertIn("HOOK mode=none ", ok_res.stdout)
            self.assertIn(" rc=0", ok_res.stdout)

    def test_ticker_c_hardening_invariants(self) -> None:
        src = TICKER_C.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier:", src)
        self.assertNotIn("atoi(", src)
        for token in (
            "parse_seconds",
            "strtoul(",
            "ERANGE",
            "TICKER_MAX_SECONDS",
            "if (argc > 2)",
            "return 2;",
            "now >= last",
            "WAIT_OBJECT_0",
            "CloseHandle(t);",
        ):
            self.assertIn(token, src)

    def test_make_live_iso_boundary_and_permissions(self) -> None:
        src = MAKE_LIVE_ISO.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        for token in ("umask 077", "_reject_unsafe_path", "trap cleanup EXIT INT TERM", "allow_nan=False"):
            self.assertIn(token, src)
        self.assertNotIn("cp -L ", src)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            k = root / "bzImage-wcos"
            i = root / "initramfs.cpio.gz"
            e = root / "systemd-bootx64.efi"
            k.write_bytes(b"MZ" + b"\x00" * 1022)
            i.write_bytes(b"\x1f\x8b" + b"\x00" * 1022)
            e.write_bytes(b"MZ" + b"\x00" * 1022)

            sym_k = root / "sym-k"
            sym_k.symlink_to(k)
            fifo_i = root / "fifo-i"
            os.mkfifo(fifo_i)
            real_sub = root / "sub"
            real_sub.mkdir()
            sym_sub = root / "sym-sub"
            sym_sub.symlink_to(real_sub)

            base = [
                "bash", str(MAKE_LIVE_ISO), "--dry-run",
                "--kernel", str(k), "--initramfs", str(i), "--efi-boot", str(e),
                "--out-dir", str(root / "out"),
            ]

            bad_cases = [
                ["bash", str(MAKE_LIVE_ISO), "--dry-run", "--kernel", str(sym_k), "--initramfs", str(i), "--efi-boot", str(e), "--out-dir", str(root / "out")],
                ["bash", str(MAKE_LIVE_ISO), "--dry-run", "--kernel", str(k), "--initramfs", str(fifo_i), "--efi-boot", str(e), "--out-dir", str(root / "out")],
                ["bash", str(MAKE_LIVE_ISO), "--dry-run", "--kernel", str(k), "--initramfs", str(i), "--efi-boot", str(root / ".." / "e.efi"), "--out-dir", str(root / "out")],
                [*base, "--stage-dir", "/proc/self/bad"],
                ["bash", str(MAKE_LIVE_ISO), "--dry-run", "--kernel", str(k), "--initramfs", str(i), "--efi-boot", str(e), "--out-dir", str(sym_sub / "out")],
                [*base, "--timeout", "9999"],
                [*base, "--version", "bad version/1"],
            ]
            for cmd in bad_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            stage = root / "stage-ok"
            ok_res = _run([*base, "--stage-dir", str(stage)])
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertEqual(stage.stat().st_mode & 0o777, 0o700)
            manifest = stage / "iso-root" / "live" / "WCOS_LIVE_MANIFEST.json"
            self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
