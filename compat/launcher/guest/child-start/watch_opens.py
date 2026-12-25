#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Watch files with fanotify while a command runs, and print which kinds of open each file got.

  watch_opens.py FILE... -- COMMAND [ARG...]      (needs root)

Uses the notify-only events FAN_OPEN and FAN_OPEN_EXEC, so it never blocks anything. They fire at the same
points as the permission events FAN_OPEN_PERM and FAN_OPEN_EXEC_PERM."""
import ctypes
import os
import pathlib
import select
import stat
import struct
import subprocess
import sys

FAN_NONBLOCK, FAN_CLOEXEC = 0x2, 0x1
FAN_MARK_ADD = 0x1
FAN_OPEN, FAN_OPEN_EXEC = 0x20, 0x1000
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _assert_safe_watch_path(raw: str) -> str:
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError("watch path: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise ValueError(f"watch path: refusing parent traversal {raw}")
    for cand in (raw, os.path.abspath(raw), str(p.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"watch path: refusing system path {raw}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            anc_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"watch path: refusing non-directory ancestor {anc}") from exc
        if stat.S_ISLNK(anc_st.st_mode):
            raise ValueError(f"watch path: refusing symlinked ancestor {anc}")
        if not stat.S_ISDIR(anc_st.st_mode):
            raise ValueError(f"watch path: refusing non-directory ancestor {anc}")
    try:
        t_st = os.lstat(raw)
    except NotADirectoryError as exc:
        raise ValueError(f"watch path: refusing non-directory ancestor in {raw}") from exc
    if stat.S_ISLNK(t_st.st_mode):
        raise ValueError(f"watch path: refusing symlink {raw}")
    if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
        raise ValueError(f"watch path: refusing special file {raw}")
    fd = os.open(
        raw,
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"watch path: refusing non-regular file {raw}")
    finally:
        os.close(fd)
    return os.path.realpath(raw)


def main(argv=None):
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else list(argv)
    if "--" not in args:
        sys.exit(__doc__)
    cut = args.index("--")
    raw_files, cmd = args[:cut], args[cut + 1:]
    if not raw_files or not cmd or any((not a or any(ord(c) < 0x20 or ord(c) == 0x7F for c in a)) for a in cmd):
        print("watch_opens: error: require safe FILE and COMMAND arguments", file=sys.stderr)
        return 2
    try:
        files = [_assert_safe_watch_path(f) for f in raw_files]
    except (OSError, ValueError) as exc:
        print(f"watch_opens: error: {exc}", file=sys.stderr)
        return 2
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    fan = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_CLOEXEC)
    if fan < 0:
        sys.exit("fanotify_init: " + os.strerror(ctypes.get_errno()))
    try:
        for f in files:
            if libc.fanotify_mark(fan, FAN_MARK_ADD, FAN_OPEN | FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(f)) < 0:
                sys.exit("fanotify_mark %s: %s" % (f, os.strerror(ctypes.get_errno())))
        seen = {f: [0, 0] for f in files}

        def drain(timeout):
            while select.select([fan], [], [], timeout)[0]:
                buf, off = os.read(fan, 65536), 0
                while off + META.size <= len(buf):
                    size, _, _, _, mask, fd, _ = META.unpack_from(buf, off)
                    if size < META.size or off + size > len(buf):
                        break
                    off += size
                    if fd < 0:
                        sys.exit("fanotify: event queue overflow")
                    try:
                        path = os.readlink("/proc/self/fd/%d" % fd)
                    finally:
                        os.close(fd)
                    if path in seen:
                        seen[path][0] += bool(mask & FAN_OPEN)
                        seen[path][1] += bool(mask & FAN_OPEN_EXEC)

        proc = subprocess.Popen(cmd)
        while proc.poll() is None:
            drain(0.1)
        drain(0.2)
        for f in files:
            print("WATCH %s open=%d open_exec=%d" % (os.path.basename(f), *seen[f]))
        return proc.returncode if proc.returncode >= 0 else 128 - proc.returncode
    finally:
        os.close(fan)


if __name__ == "__main__":
    sys.exit(main())
