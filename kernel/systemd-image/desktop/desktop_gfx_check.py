#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Check a staged desktop rootfs has the graphics stack a Wine Wayland app needs.

Usage: desktop_gfx_check.py ROOTFS
Checks files only (no chroot, no network): EGL through libglvnd with the Mesa vendor,
Mesa's gallium library (llvmpipe software rendering under QEMU TCG) and DRI drivers, GBM,
GLES, Wayland EGL for amd64 and i386 (Wine's 32-bit winewayland.so dlopens libEGL too),
and the compositor pieces: labwc, Xwayland, grim (screenshots) and wtype (typed input).
Prints one line per missing file and exits 1, or prints "desktop-gfx: OK ..." and exits 0.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

LIB64 = "usr/lib/x86_64-linux-gnu"
LIB32 = "usr/lib/i386-linux-gnu"
# Each entry is a path relative to the rootfs, or a directory plus a filename prefix
# ("dir/prefix*") for files whose name carries the Mesa version.
REQUIRED = (
    "usr/share/glvnd/egl_vendor.d/50_mesa.json",
    f"{LIB64}/libEGL.so.1", f"{LIB64}/libEGL_mesa.so.0", f"{LIB64}/libGLESv2.so.2",
    f"{LIB64}/libGL.so.1", f"{LIB64}/libgbm.so.1", f"{LIB64}/gbm/dri_gbm.so",
    f"{LIB64}/libwayland-egl.so.1", f"{LIB64}/libgallium-*",
    f"{LIB64}/dri/swrast_dri.so", f"{LIB64}/dri/kms_swrast_dri.so", f"{LIB64}/dri/virtio_gpu_dri.so",
    f"{LIB32}/libEGL.so.1", f"{LIB32}/libEGL_mesa.so.0", f"{LIB32}/libGL.so.1",
    f"{LIB32}/libgbm.so.1", f"{LIB32}/libwayland-egl.so.1", f"{LIB32}/libgallium-*",
    f"{LIB32}/dri/swrast_dri.so",
    "usr/bin/labwc", "usr/bin/Xwayland", "usr/bin/grim", "usr/bin/wtype",
)


def present(rootfs: Path, rel: str) -> bool:
    if rel.endswith("*"):
        parent = rootfs / os.path.dirname(rel)
        prefix = os.path.basename(rel)[:-1]
        if parent.is_symlink() or not parent.is_dir():
            return False
        return any(p.name.startswith(prefix) and p.is_file() and p.stat().st_size > 0 for p in parent.iterdir())
    p = rootfs / rel
    # Library sonames are usually symlinks to the versioned file; follow them, but the
    # target must be a non-empty regular file inside the rootfs.
    try:
        target = p.resolve(strict=True)
        target.relative_to(rootfs.resolve(strict=True))
    except (OSError, ValueError):
        return False
    return target.is_file() and target.stat().st_size > 0


def check(rootfs: Path) -> list[str]:
    return [f"missing /{rel}" for rel in REQUIRED if not present(rootfs, rel)]


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: desktop_gfx_check.py ROOTFS", file=sys.stderr)
        return 2
    rootfs = Path(args[0])
    if rootfs.is_symlink() or not rootfs.is_dir():
        print("desktop-gfx: FAIL rootfs is not a directory")
        return 1
    problems = check(rootfs)
    for p in problems:
        print(f"desktop-gfx: FAIL {p}")
    if problems:
        return 1
    print(f"desktop-gfx: OK {len(REQUIRED)} files (EGL+Mesa llvmpipe amd64+i386, GBM, labwc, Xwayland, grim, wtype)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
