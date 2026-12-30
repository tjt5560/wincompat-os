#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract: the image carries gated and ungated PE loader builds, ungated stays the default, selectable later."""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
D = REPO / "kernel/systemd-image/peload"
INSTALL = D / "install-peload-variants.sh"
SELECT = D / "wcos-peload-select"
CHECK = D / "peload_variants_check.py"
BUILD = REPO / "kernel/systemd-image/build-image.sh"
SRC = REPO / "compat/peloader/src"
GATE_SRC = REPO / "security/scanner-proto/pe_prerun_gate.py"


def load():
    spec = importlib.util.spec_from_file_location("wcos_peload_variants_check", CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load()


def fake_root(td: str) -> Path:
    root = Path(td) / "rootfs"
    p = root / MOD.P
    p.mkdir(parents=True)
    (p / "wcos-peload-ungated").write_bytes(b"\x7fELF" + b"\0" * 64 + b"wcos-peload: plain")
    (p / "wcos-peload-gated").write_bytes(b"\x7fELF" + b"\0" * 64 + MOD.GATE.encode() + b"\0" + MOD.BLOCKED)
    shutil.copyfile(SELECT, p / "wcos-peload-select")
    for n in ("wcos-peload-ungated", "wcos-peload-gated", "wcos-peload-select"):
        os.chmod(p / n, 0o755)
    os.symlink("wcos-peload-ungated", p / "wcos-binfmt")
    g = root / MOD.GATE.lstrip("/")
    g.parent.mkdir(parents=True)
    g.write_text("# gate\n", encoding="utf-8")
    b = root / "usr/lib/binfmt.d"
    b.mkdir(parents=True)
    (b / "wcos-wine.conf").write_text(":wcos-wine:M::MZ::/usr/bin/wcos-run:F\n", encoding="utf-8")
    return root


def run(root: Path) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = MOD.main([str(root)])
    return rc, buf.getvalue()


class PeloadGatedVariantContract(unittest.TestCase):
    def test_shapes(self) -> None:
        for p in (INSTALL, SELECT, CHECK):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o755, p.name)
            self.assertIn("SPDX-License-Identifier: MPL-2.0", p.read_text(encoding="utf-8"))
        self.assertIn("os.umask(0o077)", CHECK.read_text(encoding="utf-8"))
        for p in (INSTALL, SELECT):
            self.assertEqual(subprocess.run(["sh" if p == SELECT else "bash", "-n", str(p)]).returncode, 0)

    def test_installer_builds_both_from_unchanged_sources_and_defaults_ungated(self) -> None:
        src = INSTALL.read_text(encoding="utf-8")
        self.assertIn('GATE=/usr/lib/wcos/security/pe_prerun_gate.py', src)
        self.assertIn('"-DWCOS_PE_GATE_PATH=\\"$GATE\\""', src)
        self.assertEqual(src.count("\"-DWCOS_PE_GATE_PATH="), 1)
        self.assertIn('sudo ln -sfn wcos-peload-ungated "$P/wcos-binfmt"', src)
        self.assertIn('sudo python3 -B -I "$HERE/peload_variants_check.py" "$D"', src)
        self.assertNotIn("binfmt.d", src.split("set -euo pipefail", 1)[1])
        self.assertNotIn("/proc/sys/fs/binfmt_misc", src)

    def test_build_image_calls_installer_only_for_wine_images_after_security(self) -> None:
        b = BUILD.read_text(encoding="utf-8")
        call = 'bash "$HERE/peload/install-peload-variants.sh" "$DIR" || {'
        self.assertIn(call, b)
        self.assertLess(b.index('"$ROOT/kernel/boot/install-security.sh" "$DIR"'), b.index(call))
        wine_block = b[b.index('if [ "$WCOS_WINE" = 1 ]; then\n  # Compat\'s launcher'):]
        wine_block = wine_block[:wine_block.index("\nfi\n")]
        self.assertIn(call, wine_block)

    def test_selector(self) -> None:
        s = SELECT.read_text(encoding="utf-8")
        self.assertIn('[ "$(id -u)" = 0 ]', s)
        self.assertIn('mv -T "$P/.wcos-binfmt.new" "$P/wcos-binfmt"', s)
        with tempfile.TemporaryDirectory() as td:
            root = fake_root(td)
            p = root / MOD.P
            local = Path(td) / "select"
            local.write_text(s.replace("P=/usr/lib/wcos/peload", f"P={p}").replace('[ "$(id -u)" = 0 ]', "true"),
                             encoding="utf-8")
            def sel(arg: str) -> subprocess.CompletedProcess:
                return subprocess.run(["sh", str(local), arg], capture_output=True, text=True)
            self.assertEqual(sel("show").stdout.strip(), "wcos-peload-ungated")
            self.assertEqual(sel("gated").stdout.strip(), "wcos-peload-gated")
            self.assertEqual(os.readlink(p / "wcos-binfmt"), "wcos-peload-gated")
            self.assertEqual(run(root)[0], 1, "check must reject a gated default until the team switches it")
            self.assertEqual(sel("ungated").stdout.strip(), "wcos-peload-ungated")
            self.assertEqual(sel("bogus").returncode, 2)
            self.assertEqual(run(root)[0], 0)

    def test_check_passes_and_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, out = run(fake_root(td))
            self.assertEqual(rc, 0, out)
            self.assertIn("default wcos-peload-ungated", out)
        P = Path(MOD.P)
        cases = {
            "no gated": lambda r: (r / P / "wcos-peload-gated").unlink(),
            "no ungated": lambda r: (r / P / "wcos-peload-ungated").unlink(),
            "no selector": lambda r: (r / P / "wcos-peload-select").unlink(),
            "gated without gate": lambda r: (r / P / "wcos-peload-gated").write_bytes(b"\x7fELFplain"),
            "ungated with gate": lambda r: (r / P / "wcos-peload-ungated").write_bytes(
                b"\x7fELF" + MOD.GATE.encode() + MOD.BLOCKED),
            "not elf": lambda r: (r / P / "wcos-peload-ungated").write_bytes(b"#!/bin/sh\n"),
            "mode": lambda r: os.chmod(r / P / "wcos-peload-gated", 0o775),
            "gate missing": lambda r: (r / MOD.GATE.lstrip("/")).unlink(),
            "default gated": lambda r: ((r / P / "wcos-binfmt").unlink(),
                                        os.symlink("wcos-peload-gated", r / P / "wcos-binfmt")),
            "default file": lambda r: ((r / P / "wcos-binfmt").unlink(), (r / P / "wcos-binfmt").write_bytes(b"x")),
            "binfmt": lambda r: (r / "usr/lib/binfmt.d/pe.conf").write_text(
                ":wcos-pe:M::MZ::/usr/lib/wcos/peload/wcos-binfmt:\n", encoding="utf-8"),
        }
        for name, mutate in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                root = fake_root(td)
                mutate(root)
                rc, out = run(root)
                self.assertEqual(rc, 1, out)

    def test_real_builds_are_told_apart(self) -> None:
        gcc = shutil.which("gcc")
        if gcc is None:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory() as td:
            srcs = [str(SRC / n) for n in ("pe.c", "loader.c", "win32.c", "main.c")]
            flags = ["-O1", "-std=c11", "-w"]
            plain, gated = Path(td) / "plain", Path(td) / "gated"
            r1 = subprocess.run([gcc, *flags, "-o", str(plain), *srcs], capture_output=True, text=True)
            r2 = subprocess.run([gcc, *flags, f'-DWCOS_PE_GATE_PATH="{MOD.GATE}"', "-o", str(gated), *srcs],
                                capture_output=True, text=True)
            self.assertEqual((r1.returncode, r2.returncode), (0, 0), r1.stderr + r2.stderr)
            pd, gd = plain.read_bytes(), gated.read_bytes()
            self.assertIn(MOD.GATE.encode(), gd)
            self.assertIn(MOD.BLOCKED, gd)
            self.assertNotIn(MOD.GATE.encode(), pd)
            self.assertNotIn(MOD.BLOCKED, pd)
            self.assertTrue(GATE_SRC.is_file())


if __name__ == "__main__":
    unittest.main()
