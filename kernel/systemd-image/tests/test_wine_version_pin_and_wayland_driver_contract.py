#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract: the Wine image build pins one exact Debian Wine version and requires
Wine's Wayland driver in the staged rootfs (build-image.sh + wine/wine_pin_check.py)."""

from __future__ import annotations

import importlib.util
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
BUILD = REPO / "kernel/systemd-image/build-image.sh"
CHECK = REPO / "kernel/systemd-image/wine/wine_pin_check.py"
VERSION = "10.0~repack-6"


def load():
    spec = importlib.util.spec_from_file_location("wcos_wine_pin_check", CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load()


def make_rootfs(root: Path, version: str = VERSION, skip=(), extra: str = "", drivers=True) -> Path:
    paras = []
    for name, arch in MOD.PINNED_PACKAGES:
        if (name, arch) in skip:
            continue
        paras.append(f"Package: {name}\nStatus: install ok installed\nArchitecture: {arch}\n"
                     f"Version: {version}\nDescription: x\n continuation line: ignored\n")
    status = root / "var/lib/dpkg/status"
    status.parent.mkdir(parents=True)
    status.write_text("\n".join(paras) + extra, encoding="utf-8")
    if drivers:
        for rel in MOD.WAYLAND_DRIVER_FILES:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"MZ")
    return root


class WineVersionPinAndWaylandDriver(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-winepin-")
        self.root = Path(self._td.name) / "rootfs"
        self.root.mkdir()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_build_script_pins_every_wine_package(self) -> None:
        src = BUILD.read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'^WINE_VERSION="([^"]*)"$', src, re.M), [VERSION])
        pins = re.findall(r'^WINE_PINS="([^"]*)"$', src, re.M)
        self.assertEqual(len(pins), 1)
        entries = pins[0].split(",")
        wine_entries = [e for e in entries if re.match(r"(lib)?wine", e)]
        self.assertEqual(len(wine_entries), len(entries))
        # The pins are added only for the Wine variant, after the unpinned names the installer allow-list reads.
        add = '[ "$WCOS_WINE" != 1 ] || PKGS="$PKGS,$WINE_PINS"'
        self.assertEqual(src.count(add), 1)
        self.assertLess(src.index('PKGS="$PKGS,$WINE_PKGS"'), src.index(add))
        self.assertLess(src.index(add), src.index("sudo mmdebstrap --mode=root"))
        names = re.search(r'^WINE_PKGS="([^"]*)"$', src, re.M).group(1).split(",")
        self.assertFalse([n for n in names if "=" in n], "WINE_PKGS stays plain package names")
        self.assertEqual(sorted(wine_entries), sorted([
            "wine=$WINE_VERSION", "wine64=$WINE_VERSION", "wine32:i386=$WINE_VERSION",
            "libwine=$WINE_VERSION", "libwine:i386=$WINE_VERSION"]))
        for name, arch in MOD.PINNED_PACKAGES:
            spec = name if arch in ("all", "amd64") else f"{name}:{arch}"
            self.assertIn(f"{spec}=$WINE_VERSION", entries)

    def test_build_script_runs_the_check_inside_the_wine_block(self) -> None:
        src = BUILD.read_text(encoding="utf-8")
        call = 'sudo python3 -B -I "$WD/wine_pin_check.py" "$DIR" "$WINE_VERSION" || { echo'
        self.assertEqual(src.count(call), 1)
        block = src[src.index("python3-yara not importable in the rootfs"):]
        self.assertLess(block.index(call), block.index("\nfi\n"))
        self.assertLess(src.index('WINE_VERSION="'), src.index("WINE_PINS="))
        self.assertIn("snapshot.debian.org", src)
        self.assertIn("Never drop the pin", src)

    def test_checker_shape(self) -> None:
        self.assertEqual(stat.S_IMODE(CHECK.stat().st_mode), 0o755)
        src = CHECK.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("os.umask(0o077)", src)
        for rel in ("x86_64-windows/winewayland.drv", "x86_64-unix/winewayland.so",
                    "i386-windows/winewayland.drv", "i386-unix/winewayland.so"):
            self.assertTrue(any(f.endswith(rel) for f in MOD.WAYLAND_DRIVER_FILES), rel)

    def test_good_rootfs_passes(self) -> None:
        make_rootfs(self.root)
        self.assertEqual(MOD.check(self.root, VERSION), [])

    def test_wrong_version_missing_package_and_optional_font_mismatch_fail(self) -> None:
        make_rootfs(self.root, version="10.0~repack-7")
        self.assertIn("wine:all is 10.0~repack-7, pinned 10.0~repack-6", MOD.check(self.root, VERSION))
        with tempfile.TemporaryDirectory() as td:
            r = make_rootfs(Path(td), skip={("wine32", "i386")})
            self.assertEqual(MOD.check(r, VERSION), ["wine32:i386 not installed"])
        with tempfile.TemporaryDirectory() as td:
            font = "\nPackage: fonts-wine\nStatus: install ok installed\nArchitecture: all\nVersion: 9.0\n"
            r = make_rootfs(Path(td), extra=font)
            self.assertEqual(MOD.check(r, VERSION), ["fonts-wine:all is 9.0, pinned 10.0~repack-6"])
        with tempfile.TemporaryDirectory() as td:
            gone = "\nPackage: wine64\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1\n"
            r = make_rootfs(Path(td), skip={("wine64", "amd64")}, extra=gone)
            self.assertEqual(MOD.check(r, VERSION), ["wine64:amd64 not installed"])

    def test_missing_empty_or_symlinked_wayland_driver_fails(self) -> None:
        make_rootfs(self.root, drivers=False)
        self.assertEqual(len(MOD.check(self.root, VERSION)), 4)
        with tempfile.TemporaryDirectory() as td:
            r = make_rootfs(Path(td))
            drv = r / MOD.WAYLAND_DRIVER_FILES[0]
            drv.unlink()
            os.symlink(r / MOD.WAYLAND_DRIVER_FILES[2], drv)
            (r / MOD.WAYLAND_DRIVER_FILES[1]).write_bytes(b"")
            self.assertEqual(MOD.check(r, VERSION), [
                f"Wayland driver file missing: /{MOD.WAYLAND_DRIVER_FILES[0]}",
                f"Wayland driver file missing: /{MOD.WAYLAND_DRIVER_FILES[1]}"])
        self.assertEqual(MOD.check(Path(self._td.name) / "nope", VERSION),
                         ["dpkg status missing in the staged rootfs"])

    def test_cli_exit_codes(self) -> None:
        make_rootfs(self.root)
        run = lambda *a: subprocess.run([sys.executable, "-B", "-I", str(CHECK), *a],
                                        capture_output=True, text=True, check=False)
        r = run(str(self.root), VERSION)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith("wine-pin: OK wine 10.0~repack-6"))
        r = run(str(self.root), "10.0~repack-7")
        self.assertEqual(r.returncode, 1)
        self.assertIn("wine-pin: FAIL wine:all is 10.0~repack-6, pinned 10.0~repack-7", r.stdout)
        self.assertEqual(run(str(self.root)).returncode, 2)
        self.assertEqual(run(str(self.root), "").returncode, 2)
        self.assertEqual(run(str(self.root / "missing"), VERSION).returncode, 1)


if __name__ == "__main__":
    unittest.main()
