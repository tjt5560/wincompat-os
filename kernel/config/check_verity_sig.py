#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline check for CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE (new in Linux 7.4).

Kconfig silently drops an option whose symbol or dependencies are missing, so a fragment that asks
for forced dm-verity root hash signatures can still produce a kernel that does not enforce them.
This turns that into an error. A config that does not ask for the option passes unchanged.

  check_verity_sig.py [--kconfig <linux>/drivers/md/Kconfig] [--resolved <linux>/.config] FRAGMENT...

Exit: 0 = ok or not requested, 1 = requested but would not be enforced, 2 = usage or unreadable file.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

FORCE = "DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE"
SIG = "DM_VERITY_VERIFY_ROOTHASH_SIG"
SET = re.compile(r"^CONFIG_(\w+)=(.*)$")
UNSET = re.compile(r"^# CONFIG_(\w+) is not set$")


def parse(paths: list[Path]) -> dict[str, str]:
    """Merge config files the way merge_config.sh does: the last setting of a symbol wins."""
    out: dict[str, str] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if m := SET.match(line):
                out[m[1]] = m[2]
            elif m := UNSET.match(line):
                out[m[1]] = "n"
    return out


def check(want: dict[str, str], kconfig: str | None, got: dict[str, str] | None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if want.get("DM_VERITY") not in ("y", "m"):
        errors.append("fragments must also set CONFIG_DM_VERITY=y (or =m)")
    if want.get(SIG) != "y":
        errors.append(f"fragments must also set CONFIG_{SIG}=y")
    if kconfig is not None and not re.search(rf"^config {FORCE}$", kconfig, re.M):
        errors.append(f"this kernel tree has no {FORCE} symbol (added in Linux 7.4)")
    if got is not None:
        for sym in ("MD", "BLK_DEV_DM", "DM_VERITY"):
            if got.get(sym) not in ("y", "m"):
                errors.append(f"resolved config does not enable CONFIG_{sym}")
        for sym in (SIG, FORCE):
            if got.get(sym) != "y":
                errors.append(f"resolved config does not have CONFIG_{sym}=y")
    conf = want if got is None else got
    if conf.get("SYSTEM_TRUSTED_KEYS", '""') == '""' and conf.get("SECONDARY_TRUSTED_KEYRING") != "y":
        warnings.append("no CONFIG_SYSTEM_TRUSTED_KEYS certificate and no secondary keyring: "
                        "images signed with a separate WCOS key would be rejected")
    return errors, warnings


def main() -> int:
    ap = argparse.ArgumentParser(description="Check that forced dm-verity signatures would take effect")
    ap.add_argument("fragments", nargs="+", type=Path)
    ap.add_argument("--kconfig", type=Path)
    ap.add_argument("--resolved", type=Path)
    a = ap.parse_args()
    try:
        want = parse(a.fragments)
        kconfig = a.kconfig.read_text(encoding="utf-8") if a.kconfig else None
        got = parse([a.resolved]) if a.resolved else None
    except (OSError, UnicodeDecodeError) as e:
        print(f"verity-sig-check: ERROR: {e}", file=sys.stderr)
        return 2
    if want.get(FORCE) != "y":
        print("verity-sig-check: not requested")
        return 0
    errors, warnings = check(want, kconfig, got)
    for w in warnings:
        print(f"verity-sig-check: WARN: {w}")
    for e in errors:
        print(f"verity-sig-check: FAIL: {e}")
    if not errors:
        print("verity-sig-check: ok" + ("" if got is not None else " (fragments only; resolved .config not checked)"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
