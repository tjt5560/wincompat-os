#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The engine's seccomp allow-list program, run through a small classic-BPF interpreter (no kernel needed).

Checks every syscall number 0..512 (plus future/unallocated numbers), wrong architecture, x32 ABI,
the ioctl allow-list (including high-bit variants), and self-only signals. The live-kernel side is in
test_broker.py (SandboxEnforcement probes).
"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import sandbox  # noqa: E402

ALLOW, KILL, EPERM = sandbox.SECCOMP_RET_ALLOW, sandbox.SECCOMP_RET_KILL_PROCESS, sandbox.SECCOMP_RET_ERRNO | 1
AUDIT_ARCH_I386 = 0x40000003
PID = 4242


def run(prog: bytes, nr: int, args=(0,) * 6, arch=sandbox.AUDIT_ARCH_X86_64) -> int:
    data = struct.pack("<iIQ6Q", nr, arch, 0, *(list(args) + [0] * (6 - len(args))))
    ins = [struct.unpack_from("<HBBI", prog, i) for i in range(0, len(prog), 8)]
    pc, acc, steps = 0, 0, 0
    while True:
        steps += 1
        assert steps < 10000 and 0 <= pc < len(ins), "ran off the program"
        code, jt, jf, k = ins[pc]
        if code == 0x20:                                   # ld [k] (32-bit, absolute)
            acc = struct.unpack_from("<I", data, k)[0]
        elif code == 0x15:                                 # jeq
            pc += jt if acc == k else jf
        elif code == 0x45:                                 # jset
            pc += jt if acc & k else jf
        elif code == 0x06:                                 # ret
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")
        pc += 1


class Filter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prog = sandbox.build_filter(pid=PID)

    def test_fits_the_kernel_limits(self):
        self.assertEqual(len(self.prog) % 8, 0)
        self.assertLessEqual(len(self.prog) // 8, 4096)

    def test_wrong_arch_and_x32_never_allowed(self):
        self.assertEqual(run(self.prog, 0, arch=AUDIT_ARCH_I386), KILL)
        self.assertEqual(run(self.prog, 0x40000000 | 0), EPERM)          # x32 read
        self.assertEqual(run(self.prog, 0x40000000 | sandbox.IOCTL_NR), EPERM)

    def test_default_deny_across_entire_syscall_table(self):
        allowed_nrs = set(sandbox.ALLOWED.values())
        special_nrs = {sandbox.IOCTL_NR} | set(sandbox.SELF_SIGNAL_NRS.values())
        for name, nr in sandbox.ALLOWED.items():
            self.assertNotIn(nr, special_nrs, f"{name} must not bypass argument filter")
            self.assertEqual(run(self.prog, nr), ALLOW, name)
        for nr in list(range(513)) + [600, 999, 0xFFFF]:
            if nr in allowed_nrs or nr in special_nrs:
                continue
            self.assertEqual(run(self.prog, nr), EPERM, f"unlisted syscall {nr} must be denied")

    def test_sensitive_and_path_metadata_syscalls_denied(self):
        # Explicitly verify dangerous syscalls and metadata-only path calls are not in ALLOWED.
        must_deny = {
            "open": 2, "stat": 4, "lstat": 6, "access": 21, "socket": 41, "connect": 42,
            "clone": 56, "fork": 57, "execve": 59, "readlink": 89, "ptrace": 101,
            "setuid": 105, "prctl": 157, "mount": 165, "getxattr": 191, "tkill": 200,
            "openat": 257, "newfstatat": 262, "readlinkat": 267, "faccessat": 269,
            "unshare": 272, "fanotify_init": 300, "kcmp": 312, "seccomp": 317,
            "memfd_create": 319, "bpf": 321, "execveat": 322, "statx": 332,
            "io_uring_setup": 425, "pidfd_open": 434, "clone3": 435, "openat2": 437,
            "pidfd_getfd": 438, "process_madvise": 440,
        }
        for name, nr in must_deny.items():
            self.assertNotIn(nr, sandbox.ALLOWED.values(), name)
            self.assertEqual(run(self.prog, nr), EPERM, name)

    def test_ioctl_allowlist_and_terminal_injection_denied(self):
        for name, req in sandbox.ALLOWED_IOCTLS.items():
            self.assertEqual(run(self.prog, sandbox.IOCTL_NR, (0, req, 0)), ALLOW, name)
        for req in (sandbox.TIOCSTI, sandbox.TIOCLINUX, 0x5402, 0x5403, 0x5404, 0x0, 0x1234):
            for hi in (0, 1 << 32, 0xFFFFFFFF << 32):
                self.assertEqual(run(self.prog, sandbox.IOCTL_NR, (0, hi | req, 0)), EPERM, hex(hi | req))

    def test_signals_only_to_self(self):
        for name, nr in sandbox.SELF_SIGNAL_NRS.items():
            self.assertEqual(run(self.prog, nr, (PID, 6)), ALLOW, name)
            self.assertEqual(run(self.prog, nr, ((0xFFFFFFFF << 32) | PID, 6)), ALLOW, name)  # kernel uses the int
            for other in (0, 1, PID + 1, 0xFFFFFFFF, (1 << 64) - 1, -PID & 0xFFFFFFFF):
                self.assertEqual(run(self.prog, nr, (other, 9)), EPERM, f"{name}({other:#x})")

    def test_default_pid_is_the_caller(self):
        prog = sandbox.build_filter()
        self.assertEqual(run(prog, sandbox.SELF_SIGNAL_NRS["kill"], (os.getpid(), 0)), ALLOW)
        self.assertEqual(run(prog, sandbox.SELF_SIGNAL_NRS["kill"], (os.getppid(), 0)), EPERM)

    def test_too_long_allow_list_fails_loudly(self):
        with self.assertRaises(ValueError):
            sandbox.build_filter(allowed={f"x{i}": 1000 + i for i in range(400)})



class LiveSeccompEnforcement(unittest.TestCase):
    """M2 #5: live non-root child-process enforcement of sandbox.install_seccomp() / sandbox.apply()."""

    def _run_child(self, mode):
        import json
        import subprocess
        import tempfile

        self.assertNotEqual(os.getuid(), 0, "live seccomp test must run non-root")
        with tempfile.NamedTemporaryFile(prefix="wcos-seccomp-", delete=False) as tf:
            tf.write(b"wcos-seccomp-ok")
            tpath = tf.name
        self.addCleanup(lambda: os.path.exists(tpath) and os.unlink(tpath))

        child_code = r"""
import errno, json, os, socket, sys, time
sys.path.insert(0, sys.argv[1])
import sandbox

mode, tpath = sys.argv[2], sys.argv[3]
assert os.getuid() != 0, f"expected non-root uid, got {os.getuid()}"

# Pre-open fds before entering seccomp (no openat/socket allowed afterwards).
data_fd = os.open(tpath, os.O_RDONLY)
status_fd = os.open("/proc/self/status", os.O_RDONLY)
pre_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

if mode == "install_seccomp":
    assert sandbox._libc().prctl(38, 1, 0, 0, 0) == 0
    sandbox.install_seccomp()
elif mode == "apply":
    sandbox.apply(drop_uid=os.getuid(), drop_gid=os.getgid(), want_net_ns=False, require_uid_drop=False)
else:
    raise ValueError(mode)

def expect_eperm(fn):
    try:
        fn()
    except OSError as e:
        return e.errno
    return None

# Read /proc/self/status from pre-opened fd (no openat).
status_txt = os.pread(status_fd, 8192, 0).decode("utf-8", "replace")
seccomp_mode = None
no_new_privs = None
for line in status_txt.splitlines():
    if line.startswith("Seccomp:"):
        seccomp_mode = line.split(":", 1)[1].strip()
    elif line.startswith("NoNewPrivs:"):
        no_new_privs = line.split(":", 1)[1].strip()

out = {
    "uid": os.getuid(),
    "seccomp_mode": seccomp_mode,
    "no_new_privs": no_new_privs,
    "socket": expect_eperm(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM)),
    "connect": expect_eperm(lambda: pre_sock.connect(("127.0.0.1", 1))),
    "execve": expect_eperm(lambda: os.execve("/bin/true", ["true"], {})),
    "openat_etc": expect_eperm(lambda: os.open("/etc/hostname", os.O_RDONLY)),
    "openat_tmp": expect_eperm(lambda: os.open(tpath, os.O_RDONLY)),
    "allowed_pread": os.pread(data_fd, 32, 0).decode("ascii"),
    "allowed_fstat_size": os.fstat(data_fd).st_size,
    "allowed_pid": os.getpid(),
    "allowed_monotonic_ok": time.monotonic() > 0,
    "eperm": errno.EPERM,
}
os.write(1, (json.dumps(out) + chr(10)).encode("utf-8"))
os._exit(0)
"""
        cp = subprocess.run(
            [sys.executable, "-c", child_code, os.path.dirname(os.path.dirname(os.path.abspath(__file__))), mode, tpath],
            capture_output=True, text=True, timeout=15,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(cp.returncode, 0, f"child failed (rc={cp.returncode}): stderr={cp.stderr!r} stdout={cp.stdout!r}")
        res = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertNotEqual(res["uid"], 0)
        self.assertEqual(res["seccomp_mode"], "2", f"expected SECCOMP_MODE_FILTER (2), got {res['seccomp_mode']!r}")
        self.assertEqual(res["no_new_privs"], "1")
        eperm = res["eperm"]
        for key in ("socket", "connect", "execve", "openat_etc", "openat_tmp"):
            self.assertEqual(res[key], eperm, f"{key} must fail with EPERM ({eperm}), got {res[key]!r}")
        self.assertEqual(res["allowed_pread"], "wcos-seccomp-ok")
        self.assertEqual(res["allowed_fstat_size"], len(b"wcos-seccomp-ok"))
        self.assertTrue(res["allowed_monotonic_ok"])

    def test_live_child_seccomp_denies_socket_connect_execve_openat(self):
        self._run_child("install_seccomp")

    def test_live_child_sandbox_apply_enforces_seccomp_and_no_new_privs(self):
        self._run_child("apply")

if __name__ == "__main__":
    unittest.main()
