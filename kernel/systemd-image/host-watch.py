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
import errno
import math
import os
import re
import signal
import stat
from pathlib import Path
import socket
import subprocess
import sys
import time


def _parse_float_env(name, default, allow_zero=False):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val):
        return default
    if allow_zero:
        return val if val >= 0.0 else default
    return val if val > 0.0 else default


QUIET = _parse_float_env("HOST_WATCH_QUIET", 15.0, allow_zero=True)
STEP = _parse_float_env("HOST_WATCH_STEP", 1.0, allow_zero=False)
TICK = os.sysconf("SC_CLK_TCK")


FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_PROC_READ_BYTES = 256 * 1024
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


def _append_safe_line(out_path, line):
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
            fh.write(line)
    finally:
        if fd >= 0:
            os.close(fd)


def read(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        with os.fdopen(fd, "rb") as f:
            fd = -1
            return f.read(MAX_PROC_READ_BYTES).decode(errors="replace")
    except OSError:
        return ""
    finally:
        if fd >= 0:
            os.close(fd)


def find(marker):
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    for p in entries:
        if p.isdigit() and int(p) != os.getpid():
            argv = read(f"/proc/{p}/cmdline").split("\0")
            if os.path.basename(argv[0]).startswith("qemu-system") and any(marker in a for a in argv):
                return int(p)
    return None


def cpu(stat_line):
    """(state, CPU seconds) from a /proc stat line; the name may contain spaces and brackets."""
    f = stat_line.rpartition(")")[2].split()
    if len(f) <= 12:
        return ("?", 0.0)
    try:
        return (f[0], (int(f[11]) + int(f[12])) / TICK)
    except ValueError:
        return ("?", 0.0)


def threads(pid):
    out = []
    try:
        tids = sorted((t for t in os.listdir(f"/proc/{pid}/task") if t.isdigit()), key=int)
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
                try:
                    val = int(line.rpartition("=")[2])
                except ValueError:
                    continue
                out.append(f"{kind}-wait {val / 1e6:.1f}s")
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
        _assert_safe_path(sock, "sock")
        st = os.lstat(str(sock))
        if not stat.S_ISSOCK(st.st_mode):
            return f"no registers: not a unix socket: {_scrub_path(sock)}"
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(str(sock))
            s.sendall(b"info status\ninfo registers -a\n")
            buf = b""
            try:
                while len(buf) < MAX_HMP_BYTES and (chunk := s.recv(65536)):
                    buf += chunk[: MAX_HMP_BYTES - len(buf)]
            except OSError:
                pass
            return buf.decode(errors="replace")
    except (OSError, ValueError) as e:
        return f"no registers: {_scrub_path(e)}"


def main(marker, log, out, sock=None):
    os.umask(0o077)
    try:
        if not str(marker).strip() or "\x00" in str(marker) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in str(marker)):
            raise ValueError("marker: empty, NUL, or control-character marker refused")
        _assert_safe_path(log, "log")
        dest = _assert_safe_path(out, "out")
        _reject_readonly_target(dest)
        if sock is not None:
            _assert_safe_path(sock, "sock")
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"host-watch: {_scrub_path(exc)}\n")
        return 2

    def note(kind, text):
        _append_safe_line(out, f"{time.strftime('%Y-%m-%d %H:%M:%S')} {kind} {text}\n")

    try:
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
        quiet_cpu = last_cpu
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
                lst = os.lstat(log)
                n = lst.st_size if stat.S_ISREG(lst.st_mode) else size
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
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"host-watch: {_scrub_path(exc)}\n")
        return 2


if __name__ == "__main__":
    if len(sys.argv) < 4 or len(sys.argv) > 5:
        sys.stderr.write("host-watch: usage: host-watch.py MARKER LOG OUT [SOCK]\n")
        sys.exit(2)
    sys.exit(main(*sys.argv[1:5]))
