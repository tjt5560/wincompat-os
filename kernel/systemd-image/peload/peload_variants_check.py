#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Check the two PE loader builds in a rootfs: both present, the gated one wired to the gate, ungated default.

usage: peload_variants_check.py ROOTFS

- usr/lib/wcos/peload/wcos-peload-ungated and wcos-peload-gated are regular 0755 ELF files.
- The gated build embeds /usr/lib/wcos/security/pe_prerun_gate.py and its blocked message; the ungated
  build embeds neither.
- The gate itself is staged at that path.
- wcos-binfmt is a relative symlink to wcos-peload-ungated (the default until the guest smokes pass gated).
- wcos-peload-select is present, 0755.
- No binfmt.d entry names the PE loader: wcos-run stays the only MZ handler.
Exit 0 when all hold, 1 otherwise. Reads only.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

P = "usr/lib/wcos/peload"
GATE = "/usr/lib/wcos/security/pe_prerun_gate.py"
BLOCKED = b"blocked by security scan"
VARIANTS = ("wcos-peload-ungated", "wcos-peload-gated")
DEFAULT = "wcos-peload-ungated"


def problems(root: Path) -> list[str]:
    out: list[str] = []
    blobs: dict[str, bytes] = {}
    for name in VARIANTS + ("wcos-peload-select",):
        p = root / P / name
        try:
            st = os.lstat(p)
        except OSError:
            out.append(f"missing {P}/{name}")
            continue
        if not stat.S_ISREG(st.st_mode):
            out.append(f"not a regular file: {P}/{name}")
            continue
        if stat.S_IMODE(st.st_mode) != 0o755:
            out.append(f"mode {stat.S_IMODE(st.st_mode):o} != 755: {P}/{name}")
        if name in VARIANTS:
            data = p.read_bytes()
            if not data.startswith(b"\x7fELF"):
                out.append(f"not ELF: {P}/{name}")
            blobs[name] = data
    gated, ungated = blobs.get("wcos-peload-gated"), blobs.get("wcos-peload-ungated")
    if gated is not None and (GATE.encode() not in gated or BLOCKED not in gated):
        out.append("gated build does not embed the gate path")
    if ungated is not None and (GATE.encode() in ungated or BLOCKED in ungated):
        out.append("ungated build embeds the gate")
    g = root / GATE.lstrip("/")
    if g.is_symlink() or not g.is_file():
        out.append(f"gate not staged at {GATE}")
    link = root / P / "wcos-binfmt"
    if not link.is_symlink():
        out.append(f"{P}/wcos-binfmt is not a symlink")
    elif os.readlink(link) != DEFAULT:
        out.append(f"default is {os.readlink(link)}, expected {DEFAULT}")
    for d in ("etc/binfmt.d", "usr/lib/binfmt.d"):
        base = root / d
        if base.is_dir() and not base.is_symlink():
            for f in sorted(base.iterdir()):
                if f.is_file() and not f.is_symlink() and b"peload" in f.read_bytes():
                    out.append(f"binfmt entry names the PE loader: {d}/{f.name}")
    return out


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: peload_variants_check.py ROOTFS", file=sys.stderr)
        return 2
    root = Path(args[0])
    if root.is_symlink() or not root.is_dir() or root.resolve() == Path("/"):
        print("peload-variants: ROOTFS must be an existing non-root directory", file=sys.stderr)
        return 2
    found = problems(root)
    for p in found:
        print(f"peload-variants: FAIL {p}")
    if found:
        return 1
    print(f"peload-variants: OK gated+ungated present, default {DEFAULT}, gate {GATE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
