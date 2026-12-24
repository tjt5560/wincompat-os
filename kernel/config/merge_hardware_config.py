#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validate and merge WCOS bare-metal hardware kernel config fragments.

Merges kernel/config/hardware/*.config on top of kernel/config/wcos.config
without ever modifying wcos.config, ensuring minimal QEMU boot and security
invariants stay intact. Host-only, zero network.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import tempfile
from typing import Iterable

CONFIG_LINE_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
UNSET_LINE_RE = re.compile(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is\s+not\s+set$")

# Baseline wcos.config options that hardware fragments must never weaken or disable.
PROTECTED_BASE_BUILTINS: tuple[str, ...] = (
    "CONFIG_BINFMT_ELF",
    "CONFIG_BINFMT_MISC",
    "CONFIG_NTSYNC",
    "CONFIG_SECCOMP_FILTER",
    "CONFIG_USER_NS",
    "CONFIG_DRM",
    "CONFIG_DRM_BOCHS",
    "CONFIG_DRM_VIRTIO_GPU",
    "CONFIG_FANOTIFY",
    "CONFIG_FANOTIFY_ACCESS_PERMISSIONS",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_BPF_LSM",
    "CONFIG_CGROUP_BPF",
    "CONFIG_SECURITY_LANDLOCK",
    "CONFIG_SECURITY_YAMA",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
    "CONFIG_NF_TABLES",
    "CONFIG_NF_TABLES_INET",
    "CONFIG_FORTIFY_SOURCE",
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
)

# Options that must remain loadable modules (=m) so Safe Mode / sysext blacklisting works.
REQUIRED_MODULES: tuple[str, ...] = (
    "CONFIG_DRM_NOUVEAU",
)


def default_paths() -> tuple[pathlib.Path, pathlib.Path]:
    config_dir = pathlib.Path(__file__).resolve().parent
    return config_dir / "wcos.config", config_dir / "hardware"


def parse_config_fragment(path: pathlib.Path) -> tuple[dict[str, str], list[str]]:
    """Parse a kconfig fragment, returning (options_map, parse_errors)."""
    if path.is_symlink() or not path.is_file():
        return {}, [f"{path.name}: must be a regular non-symlink file"]
    opts: dict[str, str] = {}
    errors: list[str] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m_unset = UNSET_LINE_RE.match(line)
        if m_unset:
            key = m_unset.group(1)
            if key in opts and opts[key] != "n":
                errors.append(f"{path.name}:{lineno}: duplicate conflicting key {key}")
            opts[key] = "n"
            continue
        if line.startswith("#"):
            continue
        m_set = CONFIG_LINE_RE.match(line)
        if not m_set:
            errors.append(f"{path.name}:{lineno}: invalid kconfig line: {line!r}")
            continue
        key, val = m_set.group(1), m_set.group(2)
        if key in opts and opts[key] != val:
            errors.append(f"{path.name}:{lineno}: duplicate conflicting key {key} ({opts[key]} vs {val})")
        opts[key] = val
    return opts, errors


def list_fragments(hardware_dir: pathlib.Path, selected: Iterable[str] | None = None) -> list[pathlib.Path]:
    if not hardware_dir.is_dir():
        return []
    all_frags = sorted(p for p in hardware_dir.iterdir() if p.suffix == ".config")
    if not selected:
        return all_frags
    wanted = set(selected)
    chosen = [p for p in all_frags if p.name in wanted or p.stem in wanted]
    found_keys = {p.name for p in chosen} | {p.stem for p in chosen}
    missing = sorted(wanted - found_keys)
    if missing:
        raise ValueError(f"unknown hardware fragment(s): {', '.join(missing)}")
    return chosen


def validate_and_merge(
    base_config: pathlib.Path,
    fragment_paths: list[pathlib.Path],
) -> tuple[dict[str, str], list[str], dict[str, int]]:
    """Validate base + hardware fragments and return (merged_opts, errors, stats)."""
    errors: list[str] = []
    base_opts, base_errs = parse_config_fragment(base_config)
    errors.extend(base_errs)

    for key in PROTECTED_BASE_BUILTINS:
        if base_opts.get(key) != "y":
            errors.append(f"base config {base_config.name} missing required built-in {key}=y")

    if not fragment_paths:
        errors.append("no hardware fragments found")

    hw_opts: dict[str, tuple[str, str]] = {}
    for frag in fragment_paths:
        f_opts, f_errs = parse_config_fragment(frag)
        errors.extend(f_errs)
        if not f_opts:
            errors.append(f"{frag.name}: fragment contains zero CONFIG_* entries")
        for key, val in f_opts.items():
            if key in PROTECTED_BASE_BUILTINS and val != "y":
                errors.append(
                    f"{frag.name}: forbidden override of protected QEMU/security built-in {key}={val}"
                )
            if key in base_opts and base_opts[key] != val:
                errors.append(
                    f"{frag.name}: conflicts with {base_config.name} on {key} ({base_opts[key]} vs {val})"
                )
            if key in hw_opts and hw_opts[key][0] != val:
                prev_val, prev_frag = hw_opts[key]
                errors.append(
                    f"{frag.name}: conflicts with {prev_frag} on {key} ({prev_val} vs {val})"
                )
            hw_opts[key] = (val, frag.name)

    merged: dict[str, str] = dict(base_opts)
    for key, (val, _frag_name) in hw_opts.items():
        merged[key] = val

    for key in REQUIRED_MODULES:
        if key in hw_opts and hw_opts[key][0] != "m":
            errors.append(f"{hw_opts[key][1]}: {key} must stay =m (got {hw_opts[key][0]})")

    stats = {
        "base_options": len(base_opts),
        "fragment_count": len(fragment_paths),
        "hardware_options": len(hw_opts),
        "merged_options": len(merged),
        "module_options": sum(1 for v in merged.values() if v == "m"),
        "builtin_options": sum(1 for v in merged.values() if v == "y"),
    }
    return merged, errors, stats


def render_merged_config(
    base_config: pathlib.Path,
    fragment_paths: list[pathlib.Path],
    merged: dict[str, str],
) -> str:
    lines = [
        "# SPDX-License-Identifier: MPL-2.0",
        "# Generated by kernel/config/merge_hardware_config.py (do not edit by hand).",
        f"# Base: {base_config.name}",
        f"# Hardware fragments ({len(fragment_paths)}): {', '.join(p.name for p in fragment_paths)}",
        "",
    ]
    for key in sorted(merged):
        val = merged[key]
        if val == "n":
            lines.append(f"# {key} is not set")
        else:
            lines.append(f"{key}={val}")
    lines.append("")
    return "\n".join(lines)


def write_atomic(out_path: pathlib.Path, content: str) -> None:
    if out_path.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wcos-hwcfg-", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, out_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def main(argv: list[str] | None = None) -> int:
    default_base, default_hw_dir = default_paths()
    ap = argparse.ArgumentParser(
        description="Validate and merge WCOS bare-metal hardware kernel config fragments."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="List available hardware fragments")
    mode.add_argument("--check", action="store_true", help="Validate fragments against wcos.config")
    mode.add_argument("--merge", action="store_true", help="Validate and write merged config")
    ap.add_argument("--base", type=pathlib.Path, default=default_base, help="Base wcos.config path")
    ap.add_argument("--hardware-dir", type=pathlib.Path, default=default_hw_dir, help="Hardware fragments directory")
    ap.add_argument("--fragments", nargs="+", help="Optional subset of fragment filenames/stems")
    ap.add_argument("--out", type=pathlib.Path, help="Output file path for --merge")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = ap.parse_args(argv)

    try:
        frags = list_fragments(args.hardware_dir, args.fragments)
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        else:
            print(f"HARDWARE-CONFIG: ERROR - {exc}", file=sys.stderr)
        return 2

    if args.list:
        payload = {"ok": True, "fragments": [p.name for p in frags], "count": len(frags)}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            for name in payload["fragments"]:
                print(name)
        return 0

    merged, errors, stats = validate_and_merge(args.base, frags)
    if errors:
        payload = {"ok": False, "errors": errors, "stats": stats}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"HARDWARE-CONFIG: FAIL ({len(errors)} error(s))", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
        return 1

    if args.merge:
        if not args.out:
            print("HARDWARE-CONFIG: ERROR - --merge requires --out <path>", file=sys.stderr)
            return 2
        if args.out.resolve() == args.base.resolve():
            print("HARDWARE-CONFIG: ERROR - refusing to overwrite base wcos.config", file=sys.stderr)
            return 2
        write_atomic(args.out, render_merged_config(args.base, frags, merged))

    payload = {
        "ok": True,
        "fragments": [p.name for p in frags],
        "stats": stats,
        "out": str(args.out) if args.merge and args.out else None,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        action = "MERGE" if args.merge else "CHECK"
        print(
            f"HARDWARE-CONFIG ({action}): PASS "
            f"(fragments={stats['fragment_count']}, base={stats['base_options']}, "
            f"hardware={stats['hardware_options']}, merged={stats['merged_options']}, "
            f"modules={stats['module_options']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
