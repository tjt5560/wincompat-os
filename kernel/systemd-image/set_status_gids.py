#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Let the wcos-users group read the security status in a built root folder (DN-0001).

systemd-sysusers picks the group's number, so it is looked up in ROOTFS/etc/group and written to
status_gids in ROOTFS/etc/wcos/security/broker.json. Any doubt stops the build: without the right number
the broker lets only root read the status, and with a wrong one it lets the wrong group in.

Usage: set_status_gids.py ROOTFS   (as root, after systemd-sysusers and install-security.sh)
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path

GROUP = "wcos-users"
APP = "wcos-app"      # Windows apps run as this account; it must not be able to read the status
FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_FILE_BYTES = 1 * 1024 * 1024


USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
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


def _redact_user_path(text: object) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _is_readonly_target(directory: Path) -> bool:
    cur = directory
    while not os.path.lexists(str(cur)) and cur != cur.parent:
        cur = cur.parent
    if cur.is_symlink():
        return False
    try:
        st_vfs = os.statvfs(str(cur))
        flag = getattr(st_vfs, "f_flag", None)
        if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
            return True
    except OSError:
        pass
    try:
        st = os.lstat(str(cur))
        if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _assert_safe_path(path: Path, label: str = "path") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label} is empty or contains NUL/control characters")
    safe_raw = _redact_user_path(raw)
    if ".." in path.parts or ".." in str(path).replace("\\", "/").split("/"):
        raise ValueError(f"path traversal refused for {label}: {safe_raw}")
    if path.is_symlink():
        raise ValueError(f"symlink refused for {label}: {safe_raw}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"symlinked ancestor refused for {label}: {_redact_user_path(ancestor)}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"non-directory ancestor refused for {label}: {_redact_user_path(ancestor)}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for candidate in (raw, norm_raw, str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"forbidden system path refused for {label}: {safe_raw}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"special file refused for {label}: {safe_raw}")
        if label == "rootfs" and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"non-directory rootfs refused: {safe_raw}")


def _read_regular_text(path: Path, label: str, max_bytes: int = MAX_FILE_BYTES) -> str:
    _assert_safe_path(path, label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"non-regular file refused for {label}: {_redact_user_path(path)}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"unreadable file refused for {label}: {_redact_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds size cap ({max_bytes} bytes)")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds size cap ({max_bytes} bytes)")
    return data.decode("utf-8")


def _strict_json_loads(raw: str, label: str) -> object:
    def _no_dup(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> None:
        raise ValueError(f"non-standard JSON constant {tok!r} in {label}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _write_atomic_text(path: Path, payload: str, mode: int = 0o644) -> None:
    _assert_safe_path(path, "broker.json")
    if _is_readonly_target(path.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", _redact_user_path(path.parent))
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    tmp_path = path.parent / f".set-status-gids.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    fd = os.open(str(tmp_path), flags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def group_id(group_text, passwd_text):
    rows = [x.split(":") for x in group_text.splitlines() if x.strip()]
    if any(len(r) != 4 for r in rows):
        raise ValueError("etc/group has a malformed line")
    found = [r for r in rows if r[0] == GROUP]
    if len(found) != 1:
        raise ValueError(f"expected one {GROUP} group, found {len(found)}")
    number, members = found[0][2], found[0][3].split(",")
    if not (number.isascii() and number.isdigit()):
        raise ValueError(f"{GROUP} has a bad number: {number!r}")
    gid = int(number)
    if gid <= 0 or gid >= 4294967295:
        raise ValueError(f"{GROUP} has a bad number: {number!r}")
    if [r[0] for r in rows if r[2].isascii() and r[2].isdigit() and int(r[2]) == gid] != [GROUP]:
        raise ValueError(f"another group shares number {number}")
    app = [x.split(":") for x in passwd_text.splitlines() if x.startswith(APP + ":")]
    if any(len(r) < 4 for r in app):
        raise ValueError(f"etc/passwd has a malformed {APP} line")
    if APP in members or any(r[3].isascii() and r[3].isdigit() and int(r[3]) == gid for r in app):
        raise ValueError(f"{APP} is in {GROUP}")
    return gid


def main(argv):
    os.umask(0o077)
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    if not argv[0].strip():
        print("error: can't set status_gids: rootfs path is empty", file=sys.stderr)
        return 1
    root = Path(argv[0])
    broker_path = root / "etc" / "wcos" / "security" / "broker.json"
    group_path = root / "etc" / "group"
    passwd_path = root / "etc" / "passwd"
    try:
        _assert_safe_path(root, "rootfs")
        group_text = _read_regular_text(group_path, "etc/group")
        passwd_text = _read_regular_text(passwd_path, "etc/passwd")
        gid = group_id(group_text, passwd_text)
        broker_raw = _read_regular_text(broker_path, "broker.json")
        config = _strict_json_loads(broker_raw, "broker.json")
        if not isinstance(config, dict):
            raise ValueError("broker.json isn't a JSON object")
        config["status_gids"] = [gid]
        _write_atomic_text(broker_path, json.dumps(config, indent=2, allow_nan=False) + "\n", mode=0o644)
    except (OSError, ValueError, UnicodeDecodeError) as e:
        print(f"error: can't set status_gids: {_redact_user_path(e)}", file=sys.stderr)
        return 1
    print(f"status_gids: {GROUP} is {gid}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
