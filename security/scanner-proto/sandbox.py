"""Process sandbox for the unprivileged engine worker (Linux x86-64 skeleton).

apply() is called by the worker after it has loaded rules and warmed up, and before it touches any
untrusted input. Layers, each reported in the returned status dict so the broker (and later the
Security Center) can show what is actually in force:

  rlimits        address space, CPU time, open files, file size 0, no core dumps
  net_ns         empty network namespace (unshare, via user namespace if unprivileged)
  uid_dropped    setgroups([]) + setgid + setuid to an unprivileged id (only possible when started as root)
  no_new_privs   prctl(PR_SET_NO_NEW_PRIVS)
  seccomp        classic-BPF filter: DENY-LIST skeleton. Blocks opening any path, creating or changing
                 files, sockets, exec, fork/clone, ptrace, mounts, namespaces, bpf, io_uring,
                 module loading, and ID changes; everything else is allowed. The production design
                 is an allow-list (see ENGINE_BROKER_IPC.md); that needs a syscall trace of the
                 engine inside the target image, so it is not done here.

Because the filter denies every open(), the worker must have imported and initialised everything
it needs beforehand (rule compilation and a warm-up scan do that). A missed lazy import fails
closed with EPERM and becomes an "error" verdict, never a clean one.
"""
from __future__ import annotations

import ctypes
import os
import platform
import resource
import struct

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
}

CLONE_NEWNET = 0x40000000
CLONE_NEWUSER = 0x10000000


def build_filter(denied=None) -> bytes:
    nrs = sorted(set((denied or DENIED).values()))
    n = len(nrs)
    ins = [struct.pack("<HBBI", 0x20, 0, 0, 4),                         # ld arch
           struct.pack("<HBBI", 0x15, 1, 0, AUDIT_ARCH_X86_64),         # jeq x86-64, skip kill
           struct.pack("<HBBI", 0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
           struct.pack("<HBBI", 0x20, 0, 0, 0),                         # ld syscall nr
           struct.pack("<HBBI", 0x45, n + 1, 0, 0x40000000)]            # jset x32 bit -> deny
    for k, nr in enumerate(nrs):
        ins.append(struct.pack("<HBBI", 0x15, n - k, 0, nr))            # jeq nr -> deny
    ins.append(struct.pack("<HBBI", 0x06, 0, 0, SECCOMP_RET_ALLOW))
    ins.append(struct.pack("<HBBI", 0x06, 0, 0, SECCOMP_RET_ERRNO | EPERM))
    return b"".join(ins)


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


def apply(address_space_mb: int = 4096, cpu_seconds: int = 300, drop_uid: int = 65534,
          want_net_ns: bool = True) -> dict:
    st = {"rlimits": False, "net_ns": False, "uid_dropped": False, "no_new_privs": False,
          "seccomp": False, "arch": platform.machine()}
    if want_net_ns:
        for flags in (CLONE_NEWNET, CLONE_NEWUSER | CLONE_NEWNET):
            try:
                os.unshare(flags)
                st["net_ns"] = True
                break
            except (OSError, AttributeError):
                continue
    resource.setrlimit(resource.RLIMIT_AS, (address_space_mb << 20,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    st["rlimits"] = True
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(drop_uid)
        os.setuid(drop_uid)
        st["uid_dropped"] = True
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
    return st
