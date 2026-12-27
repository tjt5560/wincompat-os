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
import os
import re
import stat
import sys
from pathlib import Path

FORCE = "DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE"
SIG = "DM_VERITY_VERIFY_ROOTHASH_SIG"
SET = re.compile(r"^CONFIG_(\w+)=(.*)$")
UNSET = re.compile(r"^# CONFIG_(\w+) is not set$")


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_CONFIG_BYTES = 8 * 1024 * 1024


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


def _assert_safe_path(path: Path, label: str = "path") -> None:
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
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {_redact_user_path(ancestor)}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {_redact_user_path(ancestor)}")
    for candidate in (raw, raw.replace("\\", "/"), os.path.normpath(raw), str(path.resolve(strict=False))):
        norm = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        for forbidden in FORBIDDEN_PREFIXES:
            if norm == forbidden or norm.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_redact_user_path(raw)}")


def _read_bounded_text(path: Path, label: str = "config", max_bytes: int = MAX_CONFIG_BYTES) -> str:
    _assert_safe_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: not a regular file: {_redact_user_path(path)}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise ValueError(f"{label}: unreadable file permissions: {_redact_user_path(path)}")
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


def parse(paths: list[Path]) -> dict[str, str]:
    """Merge config files the way merge_config.sh does: the last setting of a symbol wins."""
    out: dict[str, str] = {}
    for path in paths:
        for line in _read_bounded_text(path, "fragment").splitlines():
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


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Check that forced dm-verity signatures would take effect")
    def _cli_path(raw: str) -> Path:
        if not raw.strip() or "\x00" in raw or any(ord(c) < 32 or ord(c) == 0x7F for c in raw):
            raise argparse.ArgumentTypeError("empty, whitespace, or control-char path refused")
        return Path(raw)
    ap.add_argument("fragments", nargs="+", type=_cli_path)
    ap.add_argument("--kconfig", type=_cli_path)
    ap.add_argument("--resolved", type=_cli_path)
    a = ap.parse_args(argv)
    try:
        want = parse(a.fragments)
        kconfig = _read_bounded_text(a.kconfig, "kconfig") if a.kconfig else None
        got = parse([a.resolved]) if a.resolved else None
    except (OSError, UnicodeDecodeError, ValueError) as e:
        print(f"verity-sig-check: ERROR: {_redact_user_path(str(e))}", file=sys.stderr)
        return 2
    if want.get(FORCE) != "y":
        print("verity-sig-check: not requested")
        return 0
    errors, warnings = check(want, kconfig, got)
    for w in warnings:
        print(f"verity-sig-check: WARN: {_redact_user_path(w)}")
    for e in errors:
        print(f"verity-sig-check: FAIL: {_redact_user_path(e)}")
    if not errors:
        print("verity-sig-check: ok" + ("" if got is not None else " (fragments only; resolved .config not checked)"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
