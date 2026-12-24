#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Stall watcher for run-uefi-qemu.sh (QEMU_STALL_SECS). Usage: stall-watch.py SOCK LOG SECS MAX OUT
If LOG has not changed for SECS seconds, append the HMP state ("info status", "info registers -a")
to OUT and send system_reset, at most MAX times. Stdlib only; ends with its parent script."""
import os, socket, sys, time

sock, log, secs, mx, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]


def hmp(cmds):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(2)
    s.connect(sock)

    def rd():
        buf = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                buf += c
        except OSError:
            pass
        return buf.decode(errors="replace")

    rd()
    res = []
    for c in cmds:
        s.send((c + "\n").encode())
        time.sleep(1)
        res.append("== %s\n%s" % (c, rd()))
    s.close()
    return res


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
        res = hmp(["info status", "info registers -a", "system_reset"])
    except OSError:
        continue
    fired += 1
    last_fire = time.time()
    with open(out, "a") as f:
        f.write("stall %d: no serial output for %ds at %s, sent system_reset\n" % (fired, secs, time.ctime()))
        f.write("\n".join(res) + "\n")
    print("run-uefi-qemu: serial stalled %ds, sent system_reset (%d/%d), state in %s" % (secs, fired, mx, out), file=sys.stderr, flush=True)
