#!/usr/bin/env python3
"""The engine's seccomp program, run through a small classic-BPF interpreter (no kernel needed).

Checks the decision for every listed syscall plus the argument rules added Dec 16, 2026: the TIOCSTI and
TIOCLINUX ioctls are denied (also with high bits set in the 64-bit argument, which the kernel ignores), other
ioctls are allowed, and signals reach only the worker's own pid. The live-kernel side is in test_broker.py
(SandboxEnforcement probes).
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

    def test_every_listed_syscall_denied_and_ordinary_ones_allowed(self):
        for name, nr in sandbox.DENIED.items():
            if nr in sandbox.SELF_SIGNAL_NRS.values():
                continue
            self.assertEqual(run(self.prog, nr), EPERM, name)
        for name, nr in {"read": 0, "write": 1, "close": 3, "fstat": 5, "mmap": 9, "futex": 202,
                         "recvmsg": 47, "sendmsg": 46, "exit_group": 231, "pipe2": 293}.items():
            self.assertEqual(run(self.prog, nr), ALLOW, name)

    def test_new_denials_dec_16(self):
        for name in ("pidfd_open", "pidfd_getfd", "pidfd_send_signal", "process_madvise", "kcmp", "tkill",
                     "inotify_add_watch", "fanotify_mark", "syslog", "modify_ldt", "iopl"):
            self.assertEqual(run(self.prog, sandbox.DENIED[name]), EPERM, name)

    def test_tiocsti_and_tioclinux_denied_even_with_high_bits(self):
        for req in (sandbox.TIOCSTI, sandbox.TIOCLINUX):
            for hi in (0, 1 << 32, 0xFFFFFFFF << 32):
                self.assertEqual(run(self.prog, sandbox.IOCTL_NR, (0, hi | req, 0)), EPERM, hex(hi | req))

    def test_other_ioctls_allowed(self):
        for req in (0x541B, 0x5401, 0x5413, 0x5411):           # FIONREAD, TCGETS, TIOCGWINSZ, TIOCOUTQ
            self.assertEqual(run(self.prog, sandbox.IOCTL_NR, (0, req, 0)), ALLOW, hex(req))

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

    def test_too_long_deny_list_fails_loudly(self):
        with self.assertRaises(ValueError):
            sandbox.build_filter(denied={f"x{i}": 1000 + i for i in range(400)})


if __name__ == "__main__":
    unittest.main()
