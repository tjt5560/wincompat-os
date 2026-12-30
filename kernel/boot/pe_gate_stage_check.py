#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Check that Security's PE pre-run gate and scan service are staged in a rootfs and disabled.

usage: pe_gate_stage_check.py ROOTFS

Staged: the gate, the scan service and client, the archive scan hook, and the scanner modules they
call sit in usr/lib/wcos/security as regular, non-executable files.
Disabled: no systemd unit, drop-in, preset, environment file or binfmt entry in the rootfs names
them, and nothing sets WCOS_PE_GATE_PATH. Turning them on is a separate, reviewed change.
Exit 0 when both hold, 1 otherwise; anything it can't read counts as a failure. Runs without sudo,
reads only, and never follows symlinks out of ROOTFS.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

LIB = "usr/lib/wcos/security"
GATE_MODULES = ("pe_prerun_gate.py", "pe_scan_service.py", "pe_scan_client.py", "archive_scan_hook.py")
SUPPORT_MODULES = ("wcos_scan.py", "archive_scan.py", "quarantine.py", "ipc.py")
CONFIG_DIRS = ("etc/systemd", "usr/lib/systemd/system", "usr/lib/systemd/user", "usr/lib/systemd/system-preset",
               "usr/lib/systemd/user-preset", "etc/environment.d", "usr/lib/environment.d", "etc/profile.d",
               "etc/binfmt.d", "usr/lib/binfmt.d", "etc/default", "usr/libexec/wcos")
CONFIG_FILES = ("etc/environment", "etc/profile", "etc/bash.bashrc")
NEEDLES = (b"pe_prerun_gate", b"pe_scan_service", b"pe_scan_client", b"pe-scan", b"WCOS_PE_GATE_PATH")
MAX_BYTES = 4 << 20


def problems(root: Path) -> list[str]:
    out: list[str] = []
    lib = root / LIB
    for name in GATE_MODULES + SUPPORT_MODULES:
        p = lib / name
        try:
            st = os.lstat(p)
        except OSError:
            out.append(f"missing {LIB}/{name}")
            continue
        if not stat.S_ISREG(st.st_mode):
            out.append(f"not a regular file: {LIB}/{name}")
        elif st.st_mode & 0o111:
            out.append(f"executable bit set: {LIB}/{name}")
        elif st.st_mode & 0o022:
            out.append(f"group/world writable: {LIB}/{name}")
    paths = [root / f for f in CONFIG_FILES]
    for d in CONFIG_DIRS:
        base = root / d
        if base.is_dir() and not base.is_symlink():
            def unreadable(err: OSError) -> None:
                out.append(f"unreadable: {Path(err.filename).relative_to(root).as_posix()}")

            for dirpath, dirnames, filenames in os.walk(base, onerror=unreadable, followlinks=False):
                for fn in filenames:
                    paths.append(Path(dirpath) / fn)
                for dn in dirnames:
                    if (Path(dirpath) / dn).is_symlink():
                        paths.append(Path(dirpath) / dn)
    for p in paths:
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            target = os.readlink(p).encode()
            if any(n in target or n in rel.encode() for n in NEEDLES):
                out.append(f"enabled: {rel} -> {target.decode(errors='replace')}")
            continue
        if any(n in rel.encode() for n in NEEDLES):
            out.append(f"enabled: {rel}")
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            continue
        try:
            data = p.read_bytes()
        except OSError:
            out.append(f"unreadable: {rel}")
            continue
        for n in NEEDLES:
            if n in data:
                out.append(f"enabled: {rel} mentions {n.decode()}")
                break
    return out


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: pe_gate_stage_check.py ROOTFS", file=sys.stderr)
        return 2
    root = Path(args[0])
    if root.is_symlink() or not root.is_dir() or root.resolve() == Path("/"):
        print("pe-gate: ROOTFS must be an existing non-root directory", file=sys.stderr)
        return 2
    found = problems(root)
    for p in found:
        print(f"pe-gate: FAIL {p}")
    if found:
        return 1
    print(f"pe-gate: OK staged {len(GATE_MODULES)} modules, disabled (no unit, no WCOS_PE_GATE_PATH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
