#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Check a staged Wine rootfs: every Wine package at the pinned version and the Wayland driver present.

Usage: wine_pin_check.py ROOTFS VERSION
Reads ROOTFS/var/lib/dpkg/status (no chroot, no network). Prints one line per problem and
exits 1, or prints "wine-pin: OK ..." and exits 0.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Debian Wine packages the image installs, as dpkg names them (name, architecture).
PINNED_PACKAGES = (
    ("wine", "all"), ("wine64", "amd64"), ("wine32", "i386"),
    ("libwine", "amd64"), ("libwine", "i386"),
)
# Pulled in only as a recommendation (desktop variant); when installed it must match too.
OPTIONAL_PINNED_PACKAGES = (("fonts-wine", "all"),)
# Wine's Wayland driver: the PE side and the Unix side, for both 64-bit and 32-bit Wine.
WAYLAND_DRIVER_FILES = (
    "usr/lib/x86_64-linux-gnu/wine/x86_64-windows/winewayland.drv",
    "usr/lib/x86_64-linux-gnu/wine/x86_64-unix/winewayland.so",
    "usr/lib/i386-linux-gnu/wine/i386-windows/winewayland.drv",
    "usr/lib/i386-linux-gnu/wine/i386-unix/winewayland.so",
)


def installed_versions(status_text: str) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    for para in status_text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in para.splitlines():
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip()
        if "Package" not in fields or not fields.get("Status", "").endswith(" installed"):
            continue
        out[(fields["Package"], fields.get("Architecture", ""))] = fields.get("Version", "")
    return out


def check(rootfs: Path, version: str) -> list[str]:
    problems: list[str] = []
    status = rootfs / "var/lib/dpkg/status"
    if status.is_symlink() or not status.is_file():
        return ["dpkg status missing in the staged rootfs"]
    versions = installed_versions(status.read_text(encoding="utf-8", errors="replace"))
    for name, arch in PINNED_PACKAGES:
        got = versions.get((name, arch))
        if got is None:
            problems.append(f"{name}:{arch} not installed")
        elif got != version:
            problems.append(f"{name}:{arch} is {got}, pinned {version}")
    for name, arch in OPTIONAL_PINNED_PACKAGES:
        got = versions.get((name, arch))
        if got is not None and got != version:
            problems.append(f"{name}:{arch} is {got}, pinned {version}")
    for rel in WAYLAND_DRIVER_FILES:
        p = rootfs / rel
        if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
            problems.append(f"Wayland driver file missing: /{rel}")
    return problems


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or not args[1]:
        print("usage: wine_pin_check.py ROOTFS VERSION", file=sys.stderr)
        return 2
    rootfs, version = Path(args[0]), args[1]
    if not rootfs.is_dir():
        print("wine-pin: FAIL rootfs is not a directory")
        return 1
    problems = check(rootfs, version)
    for p in problems:
        print(f"wine-pin: FAIL {p}")
    if problems:
        return 1
    print(f"wine-pin: OK wine {version}, {len(PINNED_PACKAGES)} packages, winewayland.drv present (amd64+i386)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
