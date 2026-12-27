# SPDX-License-Identifier: MPL-2.0
"""Process sandbox for the unprivileged engine worker (Linux x86-64 skeleton).

apply() is called by the worker after it has loaded rules and warmed up, and before it touches any
untrusted input. Layers, each reported in the returned status dict so the broker (and later the
Security Center) can show what is actually in force:

  rlimits        address space, CPU time, open files, file size 0, no core dumps
  net_ns         empty network namespace: unshare(CLONE_NEWNET) first while still root; if that fails, the
                 CLONE_NEWUSER|CLONE_NEWNET fallback AFTER the uid drop (no capability needed)
  uid_dropped    setgroups([]) + setgid + setuid to an unprivileged id, done in the starting user namespace
                 before any user-namespace fallback; proven (ids, setuid(0) refused, no caps left) or the
                 worker fails (exit 4). With require_uid_drop a non-root worker without CAP_SETUID fails too
  no_new_privs   prctl(PR_SET_NO_NEW_PRIVS)
  seccomp        classic-BPF filter: ALLOW-LIST (default EPERM). Allows only the small set of x86-64
                 syscalls the warmed-up engine worker needs (I/O on already-open fds, memory, signal
                 handlers, clocks/sleep, pid/uid queries, futex, getrandom, exit), a small allow-list
                 of read-only/fd-flag ioctls (blocking TIOCSTI, TIOCLINUX and every other ioctl), and
                 signals only to the worker's own pid. Every other syscall — including all path-taking
                 calls (even stat/access/readlink), sockets, exec, fork/clone, ptrace, pidfds, mounts,
                 namespaces, bpf, io_uring, and any unknown or future syscall — fails closed with EPERM.

Because the filter denies every open(), the worker must have imported and initialised everything
it needs beforehand (rule compilation and a warm-up scan do that). A missed lazy import fails
closed with EPERM and becomes an "error" verdict, never a clean one.
"""
from __future__ import annotations

import ctypes
import errno
import os
import re
import platform
import resource
import stat
import struct
import sys

AUDIT_ARCH_X86_64 = 0xC000003E
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
EPERM = 1

# x86-64 syscall numbers (Linux ABI is stable).
# Allow-list of syscalls the warmed-up engine worker needs after sandbox.apply(). Everything not listed
# here (or in the two argument-filtered rules below) returns EPERM, including all path-taking calls
# (open, openat, stat, lstat, newfstatat, statx, access, readlink, unlink, mkdir, ...), socket creation,
# exec, fork/clone, ptrace, pidfds, mounts, namespaces, bpf, io_uring, and any unknown/future syscall.
ALLOWED = {
    # I/O on already-open fds (inherited IPC socket, passed read-only scan fd, stderr, pipes)
    "read": 0, "write": 1, "close": 3, "fstat": 5, "poll": 7, "lseek": 8,
    "pread64": 17, "readv": 19, "writev": 20, "pipe": 22, "select": 23,
    "dup": 32, "dup2": 33, "dup3": 292,
    "sendto": 44, "recvfrom": 45, "sendmsg": 46, "recvmsg": 47, "shutdown": 48,
    "getsockname": 51, "getpeername": 52, "getsockopt": 55,
    "fcntl": 72,
    "epoll_wait": 232, "epoll_pwait": 281, "pselect6": 270, "ppoll": 271,
    "pipe2": 293, "close_range": 436,
    # memory management (Python allocator, YARA, archive decompression)
    "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12, "mremap": 25, "madvise": 28,
    # signal handlers (sending signals is restricted to self below)
    "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15, "sigaltstack": 131,
    # clocks and sleep
    "nanosleep": 35, "gettimeofday": 96, "clock_gettime": 228, "clock_getres": 229, "clock_nanosleep": 230,
    # process identity, threading, randomness, exit
    "sched_yield": 24, "getpid": 39, "exit": 60,
    "getuid": 102, "getgid": 104, "geteuid": 107, "getegid": 108, "getppid": 110,
    "gettid": 186, "futex": 202, "sched_getaffinity": 204, "restart_syscall": 219,
    "exit_group": 231, "set_robust_list": 273, "get_robust_list": 274,
    "getrandom": 318, "rseq": 334,
}

# Argument-filtered calls.
# ioctl: only a small allow-list of read-only tty/queue queries and fd flags is permitted. Every other
# request — including TIOCSTI and TIOCLINUX (terminal input injection) — gets EPERM. The kernel takes
# the request as a 32-bit unsigned int, so only the low 32 bits of args[1] are compared; setting high
# bits cannot slip past or trick the check.
# Signals: kill, tgkill, rt_sigqueueinfo and rt_tgsigqueueinfo are allowed only for the worker's own pid
# (so os.abort() still works); anything else, including pid 0, -1 and other processes of the same uid,
# gets EPERM. Same low-32-bit rule (pid_t is an int).
IOCTL_NR = 16
TIOCSTI = 0x5412
TIOCLINUX = 0x541C
ALLOWED_IOCTLS = {
    "TCGETS": 0x5401,
    "TIOCOUTQ": 0x5411,
    "TIOCGWINSZ": 0x5413,
    "FIONREAD": 0x541B,
    "FIONBIO": 0x5421,
    "FIONCLEX": 0x5450,
    "FIOCLEX": 0x5451,
}
SELF_SIGNAL_NRS = {"kill": 62, "tgkill": 234, "rt_sigqueueinfo": 129, "rt_tgsigqueueinfo": 297}

CLONE_NEWNET = 0x40000000
CLONE_NEWUSER = 0x10000000


def _assemble(prog) -> bytes:
    """prog: list of (code, jt, jf, k) where jt/jf may be label names; ("label", name) entries mark targets."""
    pos, labels = 0, {}
    for ins in prog:
        if ins[0] == "label":
            labels[ins[1]] = pos
        else:
            pos += 1
    out, pos = [], 0
    for ins in prog:
        if ins[0] == "label":
            continue
        code, jt, jf, k = ins
        jt = labels[jt] - pos - 1 if isinstance(jt, str) else jt
        jf = labels[jf] - pos - 1 if isinstance(jf, str) else jf
        if not (0 <= jt <= 255 and 0 <= jf <= 255):
            raise ValueError("seccomp filter jump out of range")
        out.append(struct.pack("<HBBI", code, jt, jf, k))
        pos += 1
    return b"".join(out)


# seccomp_data offsets (x86-64, little-endian): nr 0, arch 4, ip 8, args[i] at 16 + 8*i (low word first).
_LD_ABS, _JEQ, _JSET, _RET = 0x20, 0x15, 0x45, 0x06


def build_filter(allowed=None, pid=None) -> bytes:
    """Classic-BPF allow-list: arch check (else kill), x32 deny, argument rules (ALLOWED_IOCTLS and
    SELF_SIGNAL_NRS), then the ALLOWED list -> ALLOW, everything else -> EPERM. pid: the worker's own
    pid for the signal rule (default: os.getpid() at build time)."""
    nrs = sorted(set((ALLOWED if allowed is None else allowed).values())
                 - {IOCTL_NR} - set(SELF_SIGNAL_NRS.values()))
    pid = os.getpid() if pid is None else pid
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 <= pid <= 0x7FFFFFFF):
        raise ValueError(f"invalid pid for seccomp self-signal filter: {pid!r}")
    p = [(_LD_ABS, 0, 0, 4),
         (_JEQ, 1, 0, AUDIT_ARCH_X86_64),
         (_RET, 0, 0, SECCOMP_RET_KILL_PROCESS),
         (_LD_ABS, 0, 0, 0),
         (_JSET, "deny", 0, 0x40000000),                      # x32 ABI
         (_JEQ, "ioctl", 0, IOCTL_NR)]
    for nr in sorted(SELF_SIGNAL_NRS.values()):
        p.append((_JEQ, "self_signal", 0, nr))
    for nr in nrs:
        p.append((_JEQ, "allow", 0, nr))
    p += [(_RET, 0, 0, SECCOMP_RET_ERRNO | EPERM),            # default deny
          ("label", "ioctl"),
          (_LD_ABS, 0, 0, 16 + 8 * 1)]                         # args[1] low 32 bits: the request
    for req in sorted(ALLOWED_IOCTLS.values()):
        p.append((_JEQ, "allow", 0, req))
    p += [(_RET, 0, 0, SECCOMP_RET_ERRNO | EPERM),
          ("label", "self_signal"),
          (_LD_ABS, 0, 0, 16),                                 # args[0] low 32 bits: the pid / tgid
          (_JEQ, "allow", "deny", pid & 0xFFFFFFFF),
          ("label", "allow"),
          (_RET, 0, 0, SECCOMP_RET_ALLOW),
          ("label", "deny"),
          (_RET, 0, 0, SECCOMP_RET_ERRNO | EPERM)]
    return _assemble(p)


class _Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def install_seccomp() -> None:
    prog = build_filter()
    buf = ctypes.create_string_buffer(prog, len(prog))
    fprog = _Fprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p).value)
    if _libc().prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:     # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        e = ctypes.get_errno()
        raise OSError(e, "seccomp filter install failed: " + os.strerror(e))


# Capability numbers (linux/capability.h).
CAP_SETGID = 6
CAP_SETUID = 7
CAP_SYS_ADMIN = 21

_CAP_KEYS = ("Uid", "Gid", "PPid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")


class SandboxError(Exception):
    """The sandbox could not be completed. The worker exits with status 4 and the broker refuses to
    scan: a failed privilege drop is never turned into an unsandboxed engine."""


def _errname(e) -> str:
    n = getattr(e, "errno", None)
    return errno.errorcode.get(n, str(n)) if n else type(e).__name__


_ALLOWED_PROC_WRITES = frozenset({
    "/proc/self/setgroups",
    "/proc/self/gid_map",
    "/proc/self/uid_map",
})

_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s\'\"`:;,)\]]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _read_file(path: str, limit: int = 4096) -> str:
    if (
        not isinstance(path, str)
        or not path.strip()
        or "\x00" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
        or ".." in path.replace("\\", "/").split("/")
    ):
        return ""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        return ""
    try:
        lst = os.lstat(path)
        if (
            stat.S_ISLNK(lst.st_mode)
            or stat.S_ISFIFO(lst.st_mode)
            or stat.S_ISSOCK(lst.st_mode)
            or stat.S_ISBLK(lst.st_mode)
            or stat.S_ISCHR(lst.st_mode)
        ):
            return ""
    except OSError:
        return ""
    cap = min(limit, 1 << 20)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
            os.close(fd)
            return ""
        with os.fdopen(fd, "rb") as f:
            return f.read(cap).decode("utf-8", "replace")
    except OSError:
        return ""


def _write_proc(path: str, text: str) -> None:
    if path not in _ALLOWED_PROC_WRITES:
        raise ValueError(f"refusing _write_proc target: {_scrub_user_path(path)!r}")
    if not isinstance(text, str) or not text or "\x00" in text or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise ValueError("invalid _write_proc payload")
    flags = (
        os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(path, flags)
    try:
        raw = text.encode("ascii")
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to procfs")
            written += n
    finally:
        os.close(fd)


def proc_status() -> dict:
    """The fields of /proc/self/status that matter for the privilege drop."""
    out = {}
    for line in _read_file("/proc/self/status", 8192).splitlines():
        k, _, v = line.partition(":")
        if k in _CAP_KEYS:
            out[k] = " ".join(v.split())
    return out


def thread_count() -> int:
    """Threads in this process. Raises OSError when /proc cannot be read."""
    return len(os.listdir("/proc/self/task"))


def require_single_thread(d: dict) -> None:
    """The seccomp filter, no_new_privs and unshare below cover only the calling thread and what it creates
    later, so a thread that already exists would stay outside the sandbox. Refuse to go on unless this is
    the only thread; not being able to tell counts as a failure."""
    try:
        n = thread_count()
    except OSError as e:
        raise SandboxError(f"cannot count threads: {_errname(e)}") from e
    d["threads"] = str(n)
    if n != 1:
        raise SandboxError(f"sandbox must be applied while single-threaded, found {n} threads")


def has_cap(bit: int, status: dict, field: str = "CapEff") -> bool:
    try:
        return bool((int(status.get(field, "0"), 16) >> bit) & 1)
    except ValueError:
        return False


def caps_line(ps: dict = None) -> str:
    """All five capability sets plus the three capabilities the engine start needs, on one short line.
    CapPrm lacking a bit while CapBnd has it means the bit was dropped for good (an exec under
    NoNewPrivs cannot regain it); CapEff lacking it while CapPrm has it means it was only lowered."""
    ps = proc_status() if ps is None else ps
    need = " ".join(f"{n}={'yes' if has_cap(b, ps, 'CapPrm') and has_cap(b, ps) else 'no'}"
                    for n, b in (("CAP_SETUID", CAP_SETUID), ("CAP_SETGID", CAP_SETGID), ("CAP_SYS_ADMIN", CAP_SYS_ADMIN)))
    sets = " ".join(f"{k}={ps.get(k, '?')}" for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
    return f"euid={os.geteuid()} {sets} {need}"


def _ids() -> str:
    try:
        ru, eu, su = os.getresuid()
        rg, eg, sg = os.getresgid()
        return f"ru/eu/su={ru}/{eu}/{su} rg/eg/sg={rg}/{eg}/{sg}"
    except (OSError, AttributeError) as e:
        return f"unknown ({_errname(e)})"


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def clear_capabilities() -> None:
    """Empty the effective, permitted and inheritable sets (capset, x86-64 syscall 126). Used after the
    user-namespace fallback, where unshare(CLONE_NEWUSER) hands the process a full set inside the new
    namespace. Runs before seccomp, which denies capset."""
    hdr = _CapHeader(0x20080522, 0)                      # _LINUX_CAPABILITY_VERSION_3
    data = (_CapData * 2)()
    if _libc().syscall(126, ctypes.byref(hdr), data) != 0:
        e = ctypes.get_errno()
        raise OSError(e, "capset failed: " + os.strerror(e))


def _drop_ids(uid: int, gid: int, d: dict, ps: dict) -> None:
    """setgroups([]), setgid, setuid, in the namespace we started in (so no user-namespace id mapping is
    involved), then prove the drop took and cannot be undone. Any failure raises SandboxError."""
    step = "setgroups"
    try:
        os.setgroups([])
        step = "setgid"
        os.setgid(gid)
        step = "setuid"
        os.setuid(uid)
    except OSError as e:
        d["drop"] = f"{step} {_errname(e)}"
        cap = "setuid" if step == "setuid" else "setgid"
        want = CAP_SETUID if step == "setuid" else CAP_SETGID
        raise SandboxError(
            f"cannot drop privileges to {uid}: {step}() failed with {_errname(e)}; euid={os.geteuid()} "
            f"CapEff={ps.get('CapEff', '?')} CapPrm={ps.get('CapPrm', '?')} "
            f"CAP_{cap.upper()}={'yes' if has_cap(want, ps) else 'no'}") from e
    ru, eu, su = os.getresuid()
    rg, eg, sg = os.getresgid()
    if (ru, eu, su) != (uid,) * 3 or (rg, eg, sg) != (gid,) * 3:
        d["drop"] = "ids differ after drop"
        raise SandboxError(f"uid drop did not take: {_ids()}")
    try:
        os.setuid(0)
    except OSError:
        pass
    else:
        d["drop"] = "reversible"
        raise SandboxError("uid drop is reversible: setuid(0) succeeded after the drop")
    after = proc_status()
    if int(after.get("CapEff", "0"), 16) or int(after.get("CapPrm", "0"), 16):
        d["drop"] = "caps kept"
        raise SandboxError(f"capabilities survived the uid drop: CapEff={after.get('CapEff')} CapPrm={after.get('CapPrm')}")
    d["drop"] = "ok (setgroups, setgid, setuid)"


def _userns_net_fallback(uid: int, gid: int, d: dict) -> bool:
    """Unprivileged route to an empty network namespace: CLONE_NEWUSER|CLONE_NEWNET. Run AFTER the uid
    drop (it needs no capability), so the id change never happens inside a namespace without maps."""
    try:
        os.unshare(CLONE_NEWUSER | CLONE_NEWNET)
    except (OSError, AttributeError) as e:
        d["unshare_second"] = f"NEWUSER|NEWNET {_errname(e)}"
        return False
    d["unshare"] = "userns+netns"
    try:
        _write_proc("/proc/self/setgroups", "deny")
        _write_proc("/proc/self/gid_map", f"{gid} {gid} 1")
        _write_proc("/proc/self/uid_map", f"{uid} {uid} 1")
        d["maps"] = "written"
    except OSError as e:
        d["maps"] = f"failed {_errname(e)}"
    try:
        clear_capabilities()
        d["userns_caps"] = "cleared"
    except OSError as e:
        d["userns_caps"] = f"clear failed {_errname(e)}"
    return True


def diag_lines(d: dict) -> list:
    """The diagnostics as three short lines (the broker logs each worker stderr line, cut at 300 chars)."""
    groups = (("before", "caps", "ppid", "threads", "error"),
              ("unshare", "unshare_first", "unshare_second", "drop", "after", "maps", "userns_caps"),
              ("cgroup", "uid_map", "inherited", "lsm", "safesetid"))
    out = []
    for g in groups:
        line = " ".join(f"{k}={d[k]}" for k in g if d.get(k) not in (None, ""))
        if line:
            out.append(line[:280])
    return out


def _emit(d: dict, prefix: str) -> None:
    for line in diag_lines(d):
        print(f"{prefix}{line}", file=sys.stderr, flush=True)


def apply(address_space_mb: int = 4096, cpu_seconds: int = 300, drop_uid: int = 65534,
          want_net_ns: bool = True, require_uid_drop: bool = False, drop_gid=None) -> dict:
    os.umask(0o077)
    """Apply the sandbox. The process must be single-threaded (checked first, SandboxError otherwise).
    Order (each step is needed by the next):
      1. network namespace with unshare(CLONE_NEWNET), which needs CAP_SYS_ADMIN, so it comes first
         while we are still root (dropping first would drop the capability it needs);
      2. rlimits;
      3. setgroups([]), setgid, setuid, in the original user namespace, and proof that it took;
      4. only if step 1 failed: the unprivileged CLONE_NEWUSER|CLONE_NEWNET fallback, after the drop;
      5. no_new_privs and seccomp.
    A root worker that cannot drop raises SandboxError. With require_uid_drop (set by the broker when
    it runs as the system service), a worker that is not root and has no CAP_SETUID raises too, instead
    of quietly running as whatever uid it happened to get. The diagnostics go into the returned status
    under "diag" and onto stderr (the broker logs them) when anything fails."""
    gid = drop_uid if drop_gid is None else drop_gid
    for name, val, lo, hi in (
        ("address_space_mb", address_space_mb, 1, 1 << 20),
        ("cpu_seconds", cpu_seconds, 1, 86400 * 30),
        ("drop_uid", drop_uid, 0, 0xFFFFFFFF),
        ("drop_gid", gid, 0, 0xFFFFFFFF),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            raise SandboxError(f"invalid {name}: {val!r}")
    if not isinstance(want_net_ns, bool):
        raise SandboxError(f"invalid want_net_ns: {want_net_ns!r}")
    if not isinstance(require_uid_drop, bool):
        raise SandboxError(f"invalid require_uid_drop: {require_uid_drop!r}")
    if require_uid_drop and drop_uid == 0:
        raise SandboxError("refusing drop_uid=0 when require_uid_drop is True")
    st = {"rlimits": False, "net_ns": False, "uid_dropped": False, "no_new_privs": False,
          "seccomp": False, "arch": platform.machine()}
    d = st["diag"] = {}
    try:
        _apply(st, d, address_space_mb, cpu_seconds, drop_uid, gid, want_net_ns, require_uid_drop)
    except Exception as e:
        d["error"] = f"{type(e).__name__}: {e}"[:150]
        _emit(d, "sandbox: ")
        raise
    if not st["seccomp"]:
        _emit(d, "sandbox: ")
    else:
        print("sandbox: ok " + " ".join(f"{k}={d[k]}" for k in ("unshare", "drop", "after") if d.get(k)),
              file=sys.stderr, flush=True)
    return st


def _apply(st, d, address_space_mb, cpu_seconds, drop_uid, gid, want_net_ns, require_uid_drop) -> None:
    require_single_thread(d)
    me, mygid = os.geteuid(), os.getegid()
    ps = proc_status()
    d["before"] = _ids()
    d["caps"] = " ".join(f"{k}={ps.get(k, '?')}" for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
    d["ppid"] = ps.get("PPid", "?")
    d["cgroup"] = " ".join(_read_file("/proc/self/cgroup", 300).split())[:120]
    d["uid_map"] = " ".join(_read_file("/proc/self/uid_map", 200).split())
    d["inherited"] = f"NoNewPrivs={ps.get('NoNewPrivs', '?')} Seccomp={ps.get('Seccomp', '?')}"
    d["lsm"] = " ".join(_read_file("/sys/kernel/security/lsm", 200).split())
    d["safesetid"] = "policy-dir-present" if os.path.isdir("/sys/kernel/security/safesetid") else "no-policy-dir"
    # 1. Real network namespace first: it needs CAP_SYS_ADMIN, which the uid drop removes.
    if want_net_ns:
        try:
            os.unshare(CLONE_NEWNET)
            st["net_ns"] = True
            d["unshare"] = "netns"
        except (OSError, AttributeError) as e:
            d["unshare_first"] = f"NEWNET {_errname(e)}"
    # 2. rlimits
    resource.setrlimit(resource.RLIMIT_AS, (address_space_mb << 20,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    st["rlimits"] = True
    # 3. uid drop, before any user-namespace fallback.
    already = False
    try:
        already = (os.getresuid() == (drop_uid,) * 3 and os.getresgid() == (gid,) * 3)
    except (OSError, AttributeError):
        pass
    if already:
        d["drop"] = "already running as the target ids"
        st["uid_dropped"] = True
    elif me == 0 or has_cap(CAP_SETUID, ps):
        _drop_ids(drop_uid, gid, d, ps)
        st["uid_dropped"] = True
    elif require_uid_drop:
        d["drop"] = "impossible"
        raise SandboxError(f"started as euid={me} without CAP_SETUID: cannot drop to {drop_uid}; "
                           f"CapEff={ps.get('CapEff', '?')} (the broker must start the engine as root)")
    else:
        d["drop"] = f"skipped, not root and no CAP_SETUID (euid={me})"
    d["after"] = _ids()
    # 4. unprivileged namespace fallback, after the drop.
    if want_net_ns and not st["net_ns"]:
        mu, mg = (drop_uid, gid) if st["uid_dropped"] else (me, mygid)     # ids as seen from the parent namespace
        st["net_ns"] = _userns_net_fallback(mu, mg, d)
    if not st["net_ns"]:
        d["unshare"] = d.get("unshare") or "none"
    # 5. no_new_privs, seccomp
    if _libc().prctl(38, 1, 0, 0, 0) == 0:                       # PR_SET_NO_NEW_PRIVS
        st["no_new_privs"] = True
    if platform.machine() == "x86_64" and st["no_new_privs"]:
        try:
            install_seccomp()
            st["seccomp"] = True
        except OSError as e:
            st["seccomp_error"] = str(e)
    else:
        st["seccomp_error"] = f"unsupported architecture {platform.machine()}"
