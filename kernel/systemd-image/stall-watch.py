#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stall watcher for run-uefi-qemu.sh (QEMU_STALL_SECS). Usage: stall-watch.py SOCK LOG SECS MAX OUT
If LOG has not changed for SECS seconds, append the HMP state ("info status", "info registers -a")
to OUT and send system_reset, at most MAX times. Stdlib only; ends with its parent script."""
import errno
import os
import re
import socket
import stat
import sys
import time
from pathlib import Path

FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_HMP_BYTES = 1024 * 1024
USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
)
_FAT_FCHMOD_ERRNOS = frozenset(
    e
    for e in (
        errno.EPERM,
        errno.EOPNOTSUPP,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        errno.ENOSYS,
        errno.EINVAL,
    )
    if e is not None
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


def _scrub_path(text):
    raw = str(text)
    cleaned = None
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub("/<user-dir>", dec)
            if dec_out != dec:
                cleaned = dec_out
    if cleaned is None:
        cleaned = USER_PATH_PII_RE.sub("/<user-dir>", raw)
    return "".join(ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) else " " for ch in cleaned)


def _best_effort_fchmod(fd, mode):
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_FCHMOD_ERRNOS:
            raise


def _reject_readonly_target(dest_path):
    p = Path(dest_path)
    if os.path.lexists(str(p)):
        st = os.lstat(str(p))
        if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
            raise OSError(errno.EROFS, f"out: read-only target refused: {_scrub_path(p)}")
    cur = p.parent if str(p.parent) not in ("", ".") else Path(".")
    while True:
        if os.path.lexists(str(cur)):
            st = os.lstat(str(cur))
            if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
                raise OSError(errno.EROFS, f"out: read-only directory refused: {_scrub_path(cur)}")
            try:
                vfs = os.statvfs(str(cur))
            except OSError:
                vfs = None
            flag = getattr(vfs, "f_flag", None) if vfs is not None else None
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                raise OSError(errno.EROFS, f"out: read-only filesystem refused: {_scrub_path(cur)}")
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _assert_safe_path(raw_path, label="path"):
    s = str(raw_path)
    if not s.strip() or "\x00" in s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    p = Path(s)
    if ".." in p.parts or ".." in s.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: path traversal refused: {_scrub_path(s)}")
    if p.is_symlink():
        raise ValueError(f"{label}: symlink refused: {_scrub_path(s)}")
    for ancestor in p.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {_scrub_path(ancestor)}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {_scrub_path(ancestor)}")
    norm_s = re.sub(r"/+", "/", s.replace("\\", "/"))
    for candidate in (s, norm_s, os.path.normpath(s), str(p.resolve(strict=False))):
        for forbidden in FORBIDDEN_PREFIXES:
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {_scrub_path(s)}")
    if os.path.lexists(s):
        st = os.lstat(s)
        if label in ("out", "log"):
            allowed = stat.S_ISREG(st.st_mode)
        elif label == "sock":
            allowed = stat.S_ISSOCK(st.st_mode)
        else:
            allowed = stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)
        if not allowed:
            raise ValueError(f"{label}: invalid file type refused: {_scrub_path(s)}")
    return p


def _append_safe_text(out_path, text):
    dest = _assert_safe_path(out_path, "out")
    _reject_readonly_target(dest)
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(dest), flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"out: not a regular file: {_scrub_path(dest)}")
        _best_effort_fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
    finally:
        if fd >= 0:
            os.close(fd)


def hmp(sock, cmds):
    _assert_safe_path(sock, "sock")
    st = os.lstat(str(sock))
    if not stat.S_ISSOCK(st.st_mode):
        raise ValueError(f"sock: not a unix socket: {_scrub_path(sock)}")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(2)
        s.connect(str(sock))

        def rd():
            buf = b""
            try:
                while len(buf) < MAX_HMP_BYTES:
                    c = s.recv(65536)
                    if not c:
                        break
                    buf += c[: MAX_HMP_BYTES - len(buf)]
            except OSError:
                pass
            return buf.decode(errors="replace")

        rd()
        res = []
        for c in cmds:
            s.sendall((c + "\n").encode())
            time.sleep(1)
            res.append("== %s\n%s" % (c, rd()))
        return res


def main(argv=None):
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 5:
        sys.stderr.write("stall-watch: usage: stall-watch.py SOCK LOG SECS MAX OUT\n")
        return 2
    sock, log, secs_s, mx_s, out = args
    try:
        _assert_safe_path(sock, "sock")
        _assert_safe_path(log, "log")
        dest = _assert_safe_path(out, "out")
        _reject_readonly_target(dest)
        secs = int(secs_s)
        mx = int(mx_s)
        if secs <= 0 or mx < 0:
            raise ValueError("secs must be > 0 and max must be >= 0")
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"stall-watch: {_scrub_path(exc)}\n")
        return 2

    fired, last_fire = 0, 0.0
    while fired < mx:
        time.sleep(5)
        try:
            sst = os.lstat(sock)
            if not stat.S_ISSOCK(sst.st_mode):
                continue
        except OSError:
            continue
        try:
            lst = os.lstat(log)
            if not stat.S_ISREG(lst.st_mode):
                continue
            age = time.time() - max(lst.st_mtime, last_fire)
        except OSError:
            continue
        if age <= secs:
            continue
        try:
            res = hmp(sock, ["info status", "info registers -a", "system_reset"])
        except (OSError, ValueError):
            continue
        fired += 1
        last_fire = time.time()
        try:
            _append_safe_text(
                out,
                "stall %d: no serial output for %ds at %s, sent system_reset\n" % (fired, secs, time.ctime())
                + "\n".join(res)
                + "\n",
            )
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"stall-watch: {_scrub_path(exc)}\n")
            return 2
        print(
            "run-uefi-qemu: serial stalled %ds, sent system_reset (%d/%d), state in %s"
            % (secs, fired, mx, _scrub_path(out)),
            file=sys.stderr,
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
