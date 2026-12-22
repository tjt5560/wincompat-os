#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Watch files with fanotify while a command runs, and print which kinds of open each file got.

  watch_opens.py FILE... -- COMMAND [ARG...]      (needs root)

Uses the notify-only events FAN_OPEN and FAN_OPEN_EXEC, so it never blocks anything. They fire at the same
points as the permission events FAN_OPEN_PERM and FAN_OPEN_EXEC_PERM."""
import ctypes
import os
import select
import struct
import subprocess
import sys

FAN_NONBLOCK, FAN_CLOEXEC = 0x2, 0x1
FAN_MARK_ADD = 0x1
FAN_OPEN, FAN_OPEN_EXEC = 0x20, 0x1000
AT_FDCWD = -100
META = struct.Struct("=IBBHQii")


def main():
    if "--" not in sys.argv:
        sys.exit(__doc__)
    cut = sys.argv.index("--")
    files, cmd = [os.path.realpath(f) for f in sys.argv[1:cut]], sys.argv[cut + 1:]
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    fan = libc.fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK, os.O_RDONLY | os.O_CLOEXEC)
    if fan < 0:
        sys.exit("fanotify_init: " + os.strerror(ctypes.get_errno()))
    for f in files:
        if libc.fanotify_mark(fan, FAN_MARK_ADD, FAN_OPEN | FAN_OPEN_EXEC, AT_FDCWD, os.fsencode(f)) < 0:
            sys.exit("fanotify_mark %s: %s" % (f, os.strerror(ctypes.get_errno())))
    seen = {f: [0, 0] for f in files}

    def drain(timeout):
        while select.select([fan], [], [], timeout)[0]:
            buf, off = os.read(fan, 65536), 0
            while off < len(buf):
                size, _, _, _, mask, fd, _ = META.unpack_from(buf, off)
                off += size
                if fd < 0:
                    sys.exit("fanotify: event queue overflow")
                path = os.readlink("/proc/self/fd/%d" % fd)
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


if __name__ == "__main__":
    sys.exit(main())
