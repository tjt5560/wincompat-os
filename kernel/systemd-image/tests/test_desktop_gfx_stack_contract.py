#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract: the desktop image build installs the Wine Wayland graphics stack
(EGL, Mesa llvmpipe, GBM, GLES for amd64 and i386, labwc, Xwayland, grim, wtype) and
desktop/desktop_gfx_check.py stops the build when the staged rootfs lacks any of it."""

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
CHECK = REPO / "kernel/systemd-image/desktop/desktop_gfx_check.py"


def load():
    spec = importlib.util.spec_from_file_location("wcos_desktop_gfx_check", CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load()


def make_rootfs(root: Path, skip: frozenset = frozenset()) -> Path:
    for rel in MOD.REQUIRED:
        if rel in skip:
            continue
        name = rel[:-1] + "25.0.7.so" if rel.endswith("*") else rel
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if name.endswith(".so.1") or name.endswith(".so.0") or name.endswith(".so.2"):
            real = p.with_name(p.name + ".0.0")
            real.write_bytes(b"\x7fELF")
            os.symlink(real.name, p)
        else:
            p.write_bytes(b"\x7fELF")
    return root


class DesktopGfxStackContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-gfx-")
        self.base = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_build_installs_the_stack_for_the_desktop_variant_only(self) -> None:
        src = BUILD.read_text(encoding="utf-8")
        found = re.findall(r'^DESKTOP_GFX_PKGS="([^"]*)"$', src, re.M)
        self.assertEqual(len(found), 1)
        pkgs = found[0].split(",")
        for pkg in ("libegl1", "libegl-mesa0", "libgbm1", "libgles2", "libgl1", "libgl1-mesa-dri",
                    "mesa-libgallium", "libwayland-egl1", "xwayland", "grim", "wtype",
                    "libegl1:i386", "libegl-mesa0:i386", "libgbm1:i386", "libgl1:i386",
                    "libgl1-mesa-dri:i386", "libwayland-egl1:i386"):
            self.assertIn(pkg, pkgs)
        self.assertEqual(len(pkgs), len(set(pkgs)))
        self.assertEqual(src.count('[ "$WCOS_DESKTOP" != 1 ] || PKGS="$PKGS,$DESKTOP_GFX_PKGS"'), 1)
        self.assertLess(src.index("PKGS=\"$PKGS,$DESKTOP_GFX_PKGS\""), src.index("sudo mmdebstrap --mode=root"))
        # labwc itself comes from the desktop package list.
        out = subprocess.run(["bash", str(REPO / "kernel/systemd-image/desktop/install-desktop.sh"), "--packages"],
                             capture_output=True, text=True, check=True).stdout.strip().split(",")
        self.assertIn("labwc", out)

    def test_build_runs_the_check_after_the_desktop_install(self) -> None:
        src = BUILD.read_text(encoding="utf-8")
        install = '[ "$WCOS_DESKTOP" != 1 ] || "$HERE/desktop/install-desktop.sh" "$DIR"\n'
        call = ('[ "$WCOS_DESKTOP" != 1 ] || sudo python3 -B -I "$HERE/desktop/desktop_gfx_check.py" "$DIR" '
                '|| { echo "WCOS_DESKTOP=1: graphics stack check failed"; exit 1; }')
        self.assertEqual(src.count(call), 1)
        self.assertEqual(src.index(install) + len(install), src.index(call))

    def test_checker_shape_and_coverage(self) -> None:
        self.assertEqual(stat.S_IMODE(CHECK.stat().st_mode), 0o755)
        src = CHECK.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("os.umask(0o077)", src)
        req = set(MOD.REQUIRED)
        for arch in ("x86_64-linux-gnu", "i386-linux-gnu"):
            for lib in ("libEGL.so.1", "libEGL_mesa.so.0", "libGL.so.1", "libgbm.so.1",
                        "libwayland-egl.so.1", "libgallium-*", "dri/swrast_dri.so"):
                self.assertIn(f"usr/lib/{arch}/{lib}", req)
        for rel in ("usr/share/glvnd/egl_vendor.d/50_mesa.json", "usr/bin/labwc", "usr/bin/Xwayland",
                    "usr/bin/grim", "usr/bin/wtype", "usr/lib/x86_64-linux-gnu/gbm/dri_gbm.so",
                    "usr/lib/x86_64-linux-gnu/dri/virtio_gpu_dri.so"):
            self.assertIn(rel, req)

    def test_complete_rootfs_passes(self) -> None:
        root = make_rootfs(self.base / "ok")
        self.assertEqual(MOD.check(root), [])

    def test_each_missing_piece_fails(self) -> None:
        for i, rel in enumerate(MOD.REQUIRED):
            root = make_rootfs(self.base / f"r{i}", skip=frozenset({rel}))
            self.assertEqual(MOD.check(root), [f"missing /{rel}"], rel)

    def test_empty_dangling_or_escaping_files_fail(self) -> None:
        root = make_rootfs(self.base / "bad")
        egl = root / "usr/lib/i386-linux-gnu/libEGL.so.1"
        (root / "usr/lib/i386-linux-gnu/libEGL.so.1.0.0").write_bytes(b"")
        grim = root / "usr/bin/grim"
        grim.unlink()
        outside = self.base / "outside-grim"
        outside.write_bytes(b"x")
        os.symlink(outside, grim)
        wtype = root / "usr/bin/wtype"
        wtype.unlink()
        os.symlink("nowhere", wtype)
        self.assertEqual(MOD.check(root), [f"missing /{egl.relative_to(root)}", "missing /usr/bin/grim",
                                           "missing /usr/bin/wtype"])

    def test_cli_exit_codes(self) -> None:
        root = make_rootfs(self.base / "cli")
        run = lambda *a: subprocess.run([sys.executable, "-B", "-I", str(CHECK), *a],
                                        capture_output=True, text=True, check=False)
        r = run(str(root))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith("desktop-gfx: OK "))
        (root / "usr/bin/labwc").unlink()
        r = run(str(root))
        self.assertEqual((r.returncode, r.stdout.strip()), (1, "desktop-gfx: FAIL missing /usr/bin/labwc"))
        self.assertEqual(run().returncode, 2)
        self.assertEqual(run(str(self.base / "nope")).returncode, 1)


if __name__ == "__main__":
    unittest.main()
