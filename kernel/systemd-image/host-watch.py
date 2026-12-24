#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Records why a guest stopped, for run-uefi-qemu.sh. Usage: host-watch.py MARKER LOG OUT [SOCK]
Samples the QEMU process whose command line contains MARKER once a second and writes to OUT only when something is odd:
  GAP    this recorder itself didn't run, or the wall clock moved: the whole machine was paused or its clock was set
  QUIET  the serial log hasn't grown for QUIET seconds: QEMU's CPU use and what each thread is doing, every 10 s
         (CPU near 0 = QEMU was blocked by the host; CPU busy = the guest or the emulator was spinning)
  FORK   the machine's kernel logged that it was resumed from a snapshot
With SOCK (QEMU's monitor), the first QUIET entry also has the guest's CPU registers. It never resets the guest.
Stdlib only; ends when QEMU does, or with its parent script."""
import os
import signal
import socket
import subprocess
import sys
import time

QUIET = float(os.environ.get("HOST_WATCH_QUIET", "15"))
STEP = float(os.environ.get("HOST_WATCH_STEP", "1"))
TICK = os.sysconf("SC_CLK_TCK")


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def find(marker):
    for p in os.listdir("/proc"):
        if p.isdigit() and int(p) != os.getpid():
            argv = read(f"/proc/{p}/cmdline").split("\0")
            if os.path.basename(argv[0]).startswith("qemu-system") and any(marker in a for a in argv):
                return int(p)
    return None


def cpu(stat):
    """(state, CPU seconds) from a /proc stat line; the name may contain spaces and brackets."""
    f = stat.rpartition(")")[2].split()
    return (f[0], (int(f[11]) + int(f[12])) / TICK) if len(f) > 12 else ("?", 0.0)


def threads(pid):
    out = []
    try:
        tids = sorted(os.listdir(f"/proc/{pid}/task"), key=int)
    except OSError:
        return out
    for t in tids:
        d = f"/proc/{pid}/task/{t}/"
        state, used = cpu(read(d + "stat"))
        out.append(f"{read(d + 'comm').strip()}={state},{used:.2f}s,{read(d + 'wchan').strip() or '-'}")
    return out


def pressure():
    """Seconds since boot in which every runnable task waited for memory or disk; a jump means the machine was starved."""
    out = []
    for kind in ("memory", "io"):
        for line in read(f"/proc/pressure/{kind}").splitlines():
            if line.startswith("full"):
                out.append(f"{kind}-wait {int(line.rpartition('=')[2]) / 1e6:.1f}s")
    return " ".join(out) or "no pressure data"


def forks():
    try:
        r = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode:
        return None
    return [line for line in r.stdout.splitlines() if "virtual machine fork" in line]


def new_forks(now, seen, note):
    for line in now or []:
        if seen is not None and line not in seen:
            note("FORK", line)


def registers(sock):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(sock)
            s.sendall(b"info status\ninfo registers -a\n")
            buf = b""
            try:
                while chunk := s.recv(65536):
                    buf += chunk
            except OSError:
                pass
            return buf.decode(errors="replace")
    except OSError as e:
        return f"no registers: {e}"


def main(marker, log, out, sock=None):
    def note(kind, text):
        with open(out, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {kind} {text}\n")

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))   # still look for FORK lines at the end
    parent = os.getppid()
    pid = None
    for _ in range(100):
        pid = find(marker)
        if pid or os.getppid() != parent:
            break
        time.sleep(0.1)
    if not pid:
        note("ERROR", "didn't find QEMU, nothing was recorded")
        return 1
    seen = forks()
    if seen is None:
        note("INFO", "can't read the kernel log here, so FORK lines are not recorded")
    wall, mono = time.time(), time.monotonic()
    size, grew, next_note, dumped = -1, mono, 0.0, False
    last_cpu = cpu(read(f"/proc/{pid}/stat"))[1]
    while not stop and os.getppid() == parent and cpu(read(f"/proc/{pid}/stat"))[0] not in "?Z":
        time.sleep(STEP)
        w, m = time.time(), time.monotonic()
        used = cpu(read(f"/proc/{pid}/stat"))[1]
        if m - mono > STEP + 2 or abs((w - wall) - (m - mono)) > 1:
            note("GAP", f"expected {STEP:g}s: wall {w - wall:+.1f}s, monotonic {m - mono:+.1f}s, QEMU CPU {used - last_cpu:+.1f}s, {pressure()}")
            now = forks()
            new_forks(now, seen, note)
            seen = now if now is not None else seen
        wall, mono, last_cpu = w, m, used
        try:
            n = os.stat(log).st_size
        except OSError:
            n = size
        if n != size:
            if dumped:
                note("QUIET", f"ended after {m - grew:.0f}s, QEMU CPU {used - quiet_cpu:.1f}s in total since the last output, {pressure()}")
            size, grew, next_note, dumped, quiet_cpu = n, m, m + QUIET, False, used
        elif m >= next_note:
            note("QUIET", f"{m - grew:.0f}s at byte {size}, QEMU CPU {used - quiet_cpu:.1f}s since the last output, "
                          f"load {read('/proc/loadavg').strip()}, {pressure()}, " + " ".join(threads(pid)))
            if sock and not dumped:
                note("REGS", registers(sock))
            dumped, next_note = True, m + 10
    new_forks(forks(), seen, note)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
