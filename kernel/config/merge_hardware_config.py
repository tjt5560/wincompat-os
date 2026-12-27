#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validate and merge WCOS bare-metal hardware kernel config fragments.

Merges kernel/config/hardware/*.config on top of kernel/config/wcos.config
without ever modifying wcos.config, ensuring minimal QEMU boot and security
invariants stay intact. Host-only, zero network.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import pathlib
import secrets
import re
import stat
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


FORBIDDEN_PREFIXES: tuple[str, ...] = ("/dev", "/proc", "/sys")
MAX_FRAGMENT_BYTES: int = 8 * 1024 * 1024


USER_PATH_PII_RE = re.compile(
    r"""([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'"\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))""",
    re.IGNORECASE,
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text: str) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "/<user-dir>"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _is_readonly_fs(path: pathlib.Path) -> bool:
    probe = path
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    try:
        lst = os.lstat(str(probe))
    except OSError:
        return False
    if stat.S_ISLNK(lst.st_mode):
        return False
    if stat.S_ISDIR(lst.st_mode) and (stat.S_IMODE(lst.st_mode) & 0o222) == 0:
        return True
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    flag = getattr(st, "f_flag", None)
    return isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1))


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, NUL, or control-char path refused")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: path traversal refused: {_redact_user_path(raw)}")
    if path.is_symlink():
        raise ValueError(f"{label}: symlink refused: {_redact_user_path(raw)}")
    try:
        lst = os.lstat(raw)
    except OSError:
        lst = None
    if lst is not None and (stat.S_ISFIFO(lst.st_mode) or stat.S_ISSOCK(lst.st_mode) or stat.S_ISCHR(lst.st_mode) or stat.S_ISBLK(lst.st_mode)):
        raise ValueError(f"{label}: special file refused: {_redact_user_path(raw)}")
    for ancestor in path.parents:
        if ancestor == pathlib.Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {ancestor}")
    for candidate in (raw, raw.replace("\\", "/"), os.path.normpath(raw), str(path.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_redact_user_path(raw)}")


def _read_bounded_text(path: pathlib.Path, label: str = "fragment", max_bytes: int = MAX_FRAGMENT_BYTES) -> str:
    _assert_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: must be a regular non-symlink file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise ValueError(f"{label}: unreadable file permissions: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte cap: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeded {max_bytes} byte cap while reading: {path}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def parse_config_fragment(path: pathlib.Path) -> tuple[dict[str, str], list[str]]:
    """Parse a kconfig fragment, returning (options_map, parse_errors)."""
    try:
        text = _read_bounded_text(path, path.name or "fragment")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return {}, [f"{path.name}: {exc}"]
    opts: dict[str, str] = {}
    errors: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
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
        if key in opts:
            if opts[key] != val:
                errors.append(f"{path.name}:{lineno}: duplicate conflicting key {key} ({opts[key]} vs {val})")
            else:
                errors.append(f"{path.name}:{lineno}: duplicate key {key}={val}")
        opts[key] = val
    return opts, errors


def list_fragments(hardware_dir: pathlib.Path, selected: Iterable[str] | None = None) -> list[pathlib.Path]:
    _assert_safe_path(hardware_dir, "hardware_dir")
    if not hardware_dir.is_dir():
        raise ValueError(f"hardware_dir: must be an existing directory: {_redact_user_path(hardware_dir)}")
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
    _assert_safe_path(out_path, "out_path")
    if out_path.exists() and out_path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {out_path}")
    if _is_readonly_fs(out_path.parent):
        raise ValueError(f"output directory is on a read-only filesystem: {out_path.parent}")
    out_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_name = str(out_path.parent / f".wcos-hwcfg-{os.getpid()}-{secrets.token_hex(6)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp_name, flags, 0o600)
    try:
        _best_effort_fchmod(fd, 0o600)
        raw = content.encode("utf-8")
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"short write to {tmp_name}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, out_path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)
        raise


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    default_base, default_hw_dir = default_paths()
    ap = argparse.ArgumentParser(
        description="Validate and merge WCOS bare-metal hardware kernel config fragments."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="List available hardware fragments")
    mode.add_argument("--check", action="store_true", help="Validate fragments against wcos.config")
    mode.add_argument("--merge", action="store_true", help="Validate and write merged config")
    def _cli_path(raw: str) -> pathlib.Path:
        if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
            raise argparse.ArgumentTypeError("empty, whitespace, or control-char path refused")
        return pathlib.Path(raw)
    ap.add_argument("--base", type=_cli_path, default=default_base, help="Base wcos.config path")
    ap.add_argument("--hardware-dir", type=_cli_path, default=default_hw_dir, help="Hardware fragments directory")
    ap.add_argument("--fragments", nargs="+", help="Optional subset of fragment filenames/stems")
    ap.add_argument("--out", type=_cli_path, help="Output file path for --merge")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = ap.parse_args(argv)

    try:
        _assert_safe_path(args.base, "base")
        if args.base.exists() and not stat.S_ISREG(args.base.lstat().st_mode):
            raise ValueError(f"base: must be a regular non-symlink file: {args.base}")
        if args.out is not None:
            _assert_safe_path(args.out, "out")
        frags = list_fragments(args.hardware_dir, args.fragments)
    except (ValueError, OSError) as exc:
        msg = _redact_user_path(str(exc))
        if args.json:
            print(json.dumps({"ok": False, "errors": [msg]}, indent=2, allow_nan=False))
        else:
            print(f"HARDWARE-CONFIG: ERROR - {msg}", file=sys.stderr)
        return 2

    if args.list:
        payload = {"ok": True, "fragments": [p.name for p in frags], "count": len(frags)}
        if args.json:
            print(json.dumps(payload, indent=2, allow_nan=False))
        else:
            for name in payload["fragments"]:
                print(name)
        return 0

    merged, errors, stats = validate_and_merge(args.base, frags)
    if errors:
        scrubbed_errors = [_redact_user_path(err) for err in errors]
        payload = {"ok": False, "errors": scrubbed_errors, "stats": stats}
        if args.json:
            print(json.dumps(payload, indent=2, allow_nan=False))
        else:
            print(f"HARDWARE-CONFIG: FAIL ({len(scrubbed_errors)} error(s))", file=sys.stderr)
            for err in scrubbed_errors:
                print(f"  - {err}", file=sys.stderr)
        return 1

    if args.merge:
        if not args.out:
            print("HARDWARE-CONFIG: ERROR - --merge requires --out <path>", file=sys.stderr)
            return 2
        if args.out.resolve() == args.base.resolve():
            print("HARDWARE-CONFIG: ERROR - refusing to overwrite base wcos.config", file=sys.stderr)
            return 2
        try:
            write_atomic(args.out, render_merged_config(args.base, frags, merged))
        except (OSError, ValueError) as exc:
            msg = _redact_user_path(str(exc))
            if args.json:
                print(json.dumps({"ok": False, "errors": [msg]}, indent=2, allow_nan=False))
            else:
                print(f"HARDWARE-CONFIG: ERROR - {msg}", file=sys.stderr)
            return 2

    payload = {
        "ok": True,
        "fragments": [p.name for p in frags],
        "stats": stats,
        "out": str(args.out) if args.merge and args.out else None,
    }
    if args.json:
        print(json.dumps(payload, indent=2, allow_nan=False))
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
