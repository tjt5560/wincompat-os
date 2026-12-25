#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stall watcher for run-uefi-qemu.sh (QEMU_STALL_SECS). Usage: stall-watch.py SOCK LOG SECS MAX OUT
If LOG has not changed for SECS seconds, append the HMP state ("info status", "info registers -a")
to OUT and send system_reset, at most MAX times. Stdlib only; ends with its parent script."""
import os
import socket
import stat
import sys
import time
from pathlib import Path

FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_HMP_BYTES = 1024 * 1024


def _assert_safe_path(raw_path, label="path"):
    s = str(raw_path)
    if not s.strip() or "\x00" in s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        raise ValueError(f"{label}: empty, NUL, or control-character path refused")
    p = Path(s)
    if ".." in p.parts:
        raise ValueError(f"{label}: path traversal refused: {s}")
    if p.is_symlink():
        raise ValueError(f"{label}: symlink refused: {s}")
    for ancestor in p.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label}: symlinked ancestor refused: {ancestor}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {ancestor}")
    for candidate in (s, os.path.normpath(s), str(p.resolve(strict=False))):
        for forbidden in FORBIDDEN_PREFIXES:
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise ValueError(f"{label}: system path refused: {s}")
    if os.path.lexists(s):
        st = os.lstat(s)
        allowed = stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode) or (label == "sock" and stat.S_ISSOCK(st.st_mode))
        if not allowed:
            raise ValueError(f"{label}: special file refused: {s}")
    return p


def _append_safe_text(out_path, text):
    dest = _assert_safe_path(out_path, "out")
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
            raise ValueError(f"out: not a regular file: {dest}")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
    finally:
        if fd >= 0:
            os.close(fd)


def hmp(sock, cmds):
    _assert_safe_path(sock, "sock")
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
        _assert_safe_path(out, "out")
        secs = int(secs_s)
        mx = int(mx_s)
        if secs <= 0 or mx < 0:
            raise ValueError("secs must be > 0 and max must be >= 0")
    except ValueError as exc:
        sys.stderr.write(f"stall-watch: {exc}\n")
        return 2

    fired, last_fire = 0, 0.0
    while fired < mx:
        time.sleep(5)
        if not os.path.exists(sock):
            continue
        try:
            age = time.time() - max(os.stat(log).st_mtime, last_fire)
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
        _append_safe_text(
            out,
            "stall %d: no serial output for %ds at %s, sent system_reset\n" % (fired, secs, time.ctime())
            + "\n".join(res)
            + "\n",
        )
        print(
            "run-uefi-qemu: serial stalled %ds, sent system_reset (%d/%d), state in %s" % (secs, fired, mx, out),
            file=sys.stderr,
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
