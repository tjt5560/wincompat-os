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
  seccomp        classic-BPF filter: DENY-LIST skeleton. Blocks opening any path, creating or changing
                 files, sockets, exec, fork/clone, ptrace, pidfds, kcmp, inotify/fanotify, mounts,
                 namespaces, bpf, io_uring, module loading, and ID changes; denies the TIOCSTI and
                 TIOCLINUX ioctls (terminal input injection) and signals to any process but itself;
                 everything else is allowed. The production design
                 is an allow-list (see ENGINE_BROKER_IPC.md); that needs a syscall trace of the
                 engine inside the target image, so it is not done here.

Because the filter denies every open(), the worker must have imported and initialised everything
it needs beforehand (rule compilation and a warm-up scan do that). A missed lazy import fails
closed with EPERM and becomes an "error" verdict, never a clean one.
"""
from __future__ import annotations

import ctypes
import errno
import os
import platform
import resource
import struct
import sys

AUDIT_ARCH_X86_64 = 0xC000003E
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
EPERM = 1

# x86-64 syscall numbers (Linux ABI is stable).
DENIED = {
    # open any path (the engine receives fds; it never opens anything)
    "open": 2, "creat": 85, "openat": 257, "openat2": 437, "open_by_handle_at": 304,
    "name_to_handle_at": 303,
    # network
    "socket": 41, "connect": 42, "accept": 43, "bind": 49, "listen": 50, "accept4": 288, "socketpair": 53,
    # processes
    "execve": 59, "execveat": 322, "fork": 57, "vfork": 58, "clone": 56, "clone3": 435,
    "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
    # mounts, namespaces
    "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "setns": 308, "unshare": 272,
    "move_mount": 429, "open_tree": 428, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
    "mount_setattr": 442,
    # kernel attack surface
    "bpf": 321, "perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249,
    "kexec_load": 246, "kexec_file_load": 320, "init_module": 175, "finit_module": 313,
    "delete_module": 176, "reboot": 169, "swapon": 167, "swapoff": 168, "userfaultfd": 323,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427, "fanotify_init": 300,
    "memfd_create": 319,
    # change the file system
    "mknod": 133, "mknodat": 259, "unlink": 87, "unlinkat": 263, "rmdir": 84, "rename": 82,
    "renameat": 264, "renameat2": 316, "mkdir": 83, "mkdirat": 258, "link": 86, "linkat": 265,
    "symlink": 88, "symlinkat": 266, "chmod": 90, "fchmod": 91, "fchmodat": 268, "fchmodat2": 452,
    "chown": 92, "fchown": 93, "lchown": 94, "fchownat": 260, "truncate": 76, "ftruncate": 77,
    "utime": 132, "utimes": 235, "futimesat": 261, "utimensat": 280, "setxattr": 188,
    "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
    # identity and capabilities
    "setuid": 105, "setgid": 106, "setreuid": 113, "setregid": 114, "setresuid": 117,
    "setresgid": 119, "setfsuid": 122, "setfsgid": 123, "setgroups": 116, "capset": 126,
    "personality": 135,
    # other processes: fd theft and inspection through pidfds, kcmp, process_madvise (Dec 16, 2026)
    "pidfd_open": 434, "pidfd_getfd": 438, "pidfd_send_signal": 424, "process_madvise": 440, "kcmp": 312,
    "tkill": 200,
    # file system watching and quotas, kernel log, legacy and privileged calls (Dec 16, 2026)
    "inotify_init": 253, "inotify_init1": 294, "inotify_add_watch": 254, "fanotify_mark": 301,
    "quotactl": 179, "quotactl_fd": 443, "syslog": 103, "acct": 163, "uselib": 134, "vhangup": 153,
    "iopl": 172, "ioperm": 173, "modify_ldt": 154, "lookup_dcookie": 212, "settimeofday": 164,
    "clock_settime": 227, "adjtimex": 159, "clock_adjtime": 305, "sethostname": 170, "setdomainname": 171,
}

# Argument-filtered calls (Dec 16, 2026). ioctl: the terminal input-injection requests are denied, so a
# compromised engine that inherited a terminal cannot type commands into it (TIOCSTI, and TIOCLINUX, which can
# paste the console selection). The kernel takes the request as a 32-bit unsigned int, so only the low 32 bits of
# the argument are compared; setting high bits cannot slip past. Signals: kill, tgkill, rt_sigqueueinfo and
# rt_tgsigqueueinfo only to the worker's own pid (os.abort() still works); anything else, including pid 0, -1 and
# other processes of the same uid, gets EPERM. Same low-32-bit rule (pid_t is an int).
IOCTL_NR = 16
TIOCSTI = 0x5412
TIOCLINUX = 0x541C
DENIED_IOCTLS = (TIOCSTI, TIOCLINUX)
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


def build_filter(denied=None, pid=None) -> bytes:
    """Classic-BPF program: arch check (else kill), x32 deny, argument rules (see DENIED_IOCTLS and
    SELF_SIGNAL_NRS), then the DENIED list -> EPERM, everything else allowed. pid: the worker's own pid for
    the signal rule (default: os.getpid() at build time)."""
    nrs = sorted(set((denied or DENIED).values()) - {IOCTL_NR} - set(SELF_SIGNAL_NRS.values()))
    pid = os.getpid() if pid is None else pid
    p = [(_LD_ABS, 0, 0, 4),
         (_JEQ, 1, 0, AUDIT_ARCH_X86_64),
         (_RET, 0, 0, SECCOMP_RET_KILL_PROCESS),
         (_LD_ABS, 0, 0, 0),
         (_JSET, "deny", 0, 0x40000000),                      # x32 ABI
         (_JEQ, "ioctl", 0, IOCTL_NR)]
    for nr in sorted(SELF_SIGNAL_NRS.values()):
        p.append((_JEQ, "self_signal", 0, nr))
    for nr in nrs:
        p.append((_JEQ, "deny", 0, nr))
    p += [(_RET, 0, 0, SECCOMP_RET_ALLOW),
          ("label", "ioctl"),
          (_LD_ABS, 0, 0, 16 + 8 * 1)]                         # args[1] low 32 bits: the request
    for req in DENIED_IOCTLS:
        p.append((_JEQ, "deny", 0, req))
    p += [(_RET, 0, 0, SECCOMP_RET_ALLOW),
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


def _read_file(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _write_proc(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, text.encode())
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
    groups = (("before", "caps", "ppid", "error"),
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
    """Apply the sandbox. Order (each step is needed by the next):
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
