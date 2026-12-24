#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline tests for the engine worker's privilege drop (sandbox.apply). No root, no QEMU, no real
namespace or id changes: a small fake kernel stands in for os.unshare / setuid / getres*id, /proc and
the rlimit, prctl and seccomp calls, and records the ORDER of the calls.

Covered (the three orders the broker can meet, plus every way the drop must fail closed):
  A  root, unshare(CLONE_NEWNET) works      -> netns first, then setgroups/setgid/setuid, proven
  B  root, NEWNET fails (errno recorded)    -> drop FIRST, then the CLONE_NEWUSER|CLONE_NEWNET fallback
  C  root, setuid() -> EPERM                -> SandboxError with the reason, diagnostics on stderr, no seccomp
  D  not root, no CAP_SETUID                -> require_uid_drop: SandboxError; otherwise no drop, as before
  E  not root but CAP_SETUID                -> the drop is attempted
  F  drop reversible / caps survive / ids differ afterwards -> SandboxError
  T  more than one thread, or no way to count them -> SandboxError before anything else is changed
  G  a real worker process exits 4 and reports the reason in its hello and on stderr
  H  the broker passes --require-uid-drop only when asked (the system service asks)
"""
import contextlib
import errno
import io
import os
import socket
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, PROTO)
import ipc  # noqa: E402
import sandbox  # noqa: E402
import wcos_broker as wb  # noqa: E402

NEWNET, NEWUSER = sandbox.CLONE_NEWNET, sandbox.CLONE_NEWUSER
FULL_CAPS = "000001ffffffffff"
NO_SETUID = "000001ffffffff7f"        # everything but CAP_SETUID (bit 7)


class FakeKernel:
    def __init__(self, uid=0, caps=FULL_CAPS, fail_unshare=None, setuid_errno=None, setgid_errno=None,
                 setuid0_works=False, keep_caps=False, wrong_ids=False):
        self.uid = [uid] * 3
        self.gid = [uid] * 3
        self.caps = caps
        self.fail_unshare = fail_unshare or {}           # flags -> errno
        self.setuid_errno, self.setgid_errno = setuid_errno, setgid_errno
        self.setuid0_works, self.keep_caps, self.wrong_ids = setuid0_works, keep_caps, wrong_ids
        self.threads = 1
        self.calls = []
        self.maps = {}
        self.stderr = io.StringIO()

    # os.*
    def geteuid(self): return self.uid[1]
    def getegid(self): return self.gid[1]
    def getresuid(self): return tuple(self.uid)
    def getresgid(self): return tuple(self.gid)

    def unshare(self, flags):
        self.calls.append(("unshare", flags))
        if flags in self.fail_unshare:
            raise OSError(self.fail_unshare[flags], os.strerror(self.fail_unshare[flags]))

    def setgroups(self, groups):
        self.calls.append(("setgroups", tuple(groups)))

    def setgid(self, g):
        self.calls.append(("setgid", g))
        if self.setgid_errno:
            raise OSError(self.setgid_errno, os.strerror(self.setgid_errno))
        self.gid = [g + (1 if self.wrong_ids else 0)] * 3

    def setuid(self, u):
        self.calls.append(("setuid", u))
        if u == 0 and self.uid[1] != 0 and not self.setuid0_works:
            raise PermissionError(errno.EPERM, "Operation not permitted")
        if self.setuid_errno and u != 0:
            raise OSError(self.setuid_errno, os.strerror(self.setuid_errno))
        self.uid = [u] * 3
        if u != 0 and not self.keep_caps:
            self.caps = "0" * 16

    def proc_status(self):
        return {"Uid": "x", "PPid": "77", "CapInh": "0" * 16, "CapEff": self.caps, "CapPrm": self.caps, "CapBnd": FULL_CAPS,
                "CapAmb": "0" * 16, "NoNewPrivs": "0", "Seccomp": "0"}

    def read_file(self, path, limit=4096):
        return {"/proc/self/cgroup": "0::/system.slice/wcos-security-broker.service\n",
                "/proc/self/uid_map": "         0          0 4294967295\n",
                "/sys/kernel/security/lsm": "capability,landlock,safesetid,bpf\n"}.get(path, "")

    def write_proc(self, path, text):
        self.calls.append(("write", path, text))

    def thread_count(self):
        if isinstance(self.threads, OSError):
            raise self.threads
        return self.threads

    def names(self): return [c[0] for c in self.calls]


@contextlib.contextmanager
def kernel(k, machine="x86_64"):
    libc = mock.Mock()
    libc.prctl.return_value = 0
    libc.syscall.return_value = 0
    seccomp = mock.Mock()
    with contextlib.ExitStack() as es:
        for name in ("geteuid", "getegid", "getresuid", "getresgid", "unshare", "setgroups", "setgid", "setuid"):
            es.enter_context(mock.patch.object(sandbox.os, name, getattr(k, name)))
        es.enter_context(mock.patch.object(sandbox.os.path, "isdir", return_value=False))
        es.enter_context(mock.patch.object(sandbox, "proc_status", k.proc_status))
        es.enter_context(mock.patch.object(sandbox, "thread_count", k.thread_count))
        es.enter_context(mock.patch.object(sandbox, "_read_file", k.read_file))
        es.enter_context(mock.patch.object(sandbox, "_write_proc", k.write_proc))
        es.enter_context(mock.patch.object(sandbox.resource, "setrlimit"))     # never limit the test runner
        es.enter_context(mock.patch.object(sandbox, "_libc", return_value=libc))
        es.enter_context(mock.patch.object(sandbox, "install_seccomp", seccomp))
        es.enter_context(mock.patch.object(sandbox.platform, "machine", return_value=machine))
        es.enter_context(mock.patch.object(sys, "stderr", k.stderr))
        k.libc, k.seccomp = libc, seccomp
        yield k


class OrderTests(unittest.TestCase):
    def test_a_root_netns_works_then_the_drop_works(self):
        with kernel(FakeKernel()) as k:
            st = sandbox.apply()
        self.assertEqual(k.names()[:5], ["unshare", "setgroups", "setgid", "setuid", "setuid"])   # last = proof setuid(0) is refused
        self.assertEqual(k.calls[0], ("unshare", NEWNET))
        self.assertEqual([c for c in k.calls if c[0] == "unshare"], [("unshare", NEWNET)])     # no userns needed
        self.assertTrue(st["net_ns"] and st["uid_dropped"] and st["seccomp"] and st["no_new_privs"])
        self.assertEqual(k.getresuid(), (65534,) * 3)
        self.assertEqual(st["diag"]["unshare"], "netns")
        self.assertNotIn("write", k.names())
        self.assertIn("sandbox: ok", k.stderr.getvalue())

    def test_b_netns_fails_drop_first_then_userns_fallback(self):
        with kernel(FakeKernel(fail_unshare={NEWNET: errno.EPERM})) as k:
            st = sandbox.apply()
        n = k.names()
        self.assertLess(n.index("setuid"), n.index("unshare", 1), "the id drop must come before the user-namespace unshare")
        unshares = [c[1] for c in k.calls if c[0] == "unshare"]
        self.assertEqual(unshares, [NEWNET, NEWUSER | NEWNET])
        self.assertTrue(st["net_ns"] and st["uid_dropped"])
        d = st["diag"]
        self.assertEqual(d["unshare_first"], "NEWNET EPERM")
        self.assertEqual(d["unshare"], "userns+netns")
        # maps are written for the new namespace: setgroups=deny BEFORE gid_map, ids as seen from the parent
        writes = [c for c in k.calls if c[0] == "write"]
        self.assertEqual([w[1] for w in writes], ["/proc/self/setgroups", "/proc/self/gid_map", "/proc/self/uid_map"])
        self.assertEqual(writes[0][2], "deny")
        self.assertEqual(writes[2][2], "65534 65534 1")
        self.assertEqual(d["userns_caps"], "cleared")
        self.assertEqual(k.libc.syscall.call_args[0][0], 126)         # capset

    def test_b2_both_unshares_fail_still_drops_and_reports(self):
        with kernel(FakeKernel(fail_unshare={NEWNET: errno.EPERM, NEWUSER | NEWNET: errno.EPERM})) as k:
            st = sandbox.apply()
        self.assertTrue(st["uid_dropped"])
        self.assertFalse(st["net_ns"])
        self.assertEqual(st["diag"]["unshare_second"], "NEWUSER|NEWNET EPERM")
        self.assertEqual(st["diag"]["unshare"], "none")

    def test_c_setuid_eperm_fails_closed_with_a_reason(self):
        with kernel(FakeKernel(setuid_errno=errno.EPERM, caps=NO_SETUID)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        msg = str(cm.exception)
        for want in ("cannot drop privileges to 65534", "setuid() failed with EPERM", "euid=0", "CapEff=" + NO_SETUID, "CapPrm=" + NO_SETUID, "CAP_SETUID=no"):
            self.assertIn(want, msg)
        k.seccomp.assert_not_called()                      # never reaches seccomp, never returns a status
        err = k.stderr.getvalue()
        for want in ("sandbox: before=ru/eu/su=0/0/0 rg/eg/sg=0/0/0", "CapInh=" + "0" * 16, "CapPrm=" + NO_SETUID, "CapEff=" + NO_SETUID, "CapBnd=" + FULL_CAPS, "CapAmb=" + "0" * 16, "ppid=77",
                     "cgroup=0::/system.slice/wcos-security-broker.service", "uid_map=0 0 4294967295", "drop=setuid EPERM",
                     "unshare=netns", "error=SandboxError"):
            self.assertIn(want, err)
        self.assertTrue(all(len(line) < 300 for line in err.splitlines()))

    def test_c2_setgid_failure_is_also_fatal(self):
        with kernel(FakeKernel(setgid_errno=errno.EPERM)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        self.assertIn("setgid() failed with EPERM", str(cm.exception))
        self.assertNotIn("setuid", k.names())

    def test_d_not_root_without_cap_setuid_fails_closed_when_required(self):
        with kernel(FakeKernel(uid=1000, caps="0" * 16)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply(require_uid_drop=True)
        self.assertIn("started as euid=1000 without CAP_SETUID", str(cm.exception))
        self.assertIn("drop=impossible", k.stderr.getvalue())
        self.assertNotIn("setuid", k.names())
        k.seccomp.assert_not_called()

    def test_d2_not_root_without_cap_setuid_unchanged_when_not_required(self):
        with kernel(FakeKernel(uid=1000, caps="0" * 16, fail_unshare={NEWNET: errno.EPERM})) as k:
            st = sandbox.apply()
        self.assertFalse(st["uid_dropped"])
        self.assertTrue(st["seccomp"] and st["net_ns"])                 # the old behaviour: sandboxed, already unprivileged
        self.assertNotIn("setuid", k.names())
        self.assertIn("userns+netns", st["diag"]["unshare"])
        self.assertEqual([c[2] for c in k.calls if c[0] == "write"][-1], "1000 1000 1")

    def test_e_not_root_with_cap_setuid_attempts_the_drop(self):
        with kernel(FakeKernel(uid=1000, caps=FULL_CAPS)) as k:
            st = sandbox.apply(require_uid_drop=True)
        self.assertTrue(st["uid_dropped"])
        self.assertIn("setuid", k.names())

    def test_e2_already_the_target_user(self):
        with kernel(FakeKernel(uid=65534, caps="0" * 16)) as k:
            st = sandbox.apply(require_uid_drop=True)
        self.assertTrue(st["uid_dropped"])
        self.assertNotIn("setuid", k.names())

    def test_f_reversible_drop_is_refused(self):
        with kernel(FakeKernel(setuid0_works=True)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        self.assertIn("reversible", str(cm.exception))
        k.seccomp.assert_not_called()

    def test_f2_capabilities_surviving_the_drop_are_refused(self):
        with kernel(FakeKernel(keep_caps=True)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        self.assertIn("capabilities survived", str(cm.exception))

    def test_f3_ids_that_did_not_take_are_refused(self):
        with kernel(FakeKernel(wrong_ids=True)) as k:
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        self.assertIn("did not take", str(cm.exception))

    def test_want_net_ns_false_skips_unshare(self):
        with kernel(FakeKernel()) as k:
            st = sandbox.apply(want_net_ns=False)
        self.assertNotIn("unshare", k.names())
        self.assertFalse(st["net_ns"])


class SingleThreadTests(unittest.TestCase):
    def refused(self, threads):
        with kernel(FakeKernel()) as k:
            k.threads = threads
            with self.assertRaises(sandbox.SandboxError) as cm:
                sandbox.apply()
        self.assertEqual(k.calls, [], "nothing may change before the thread check")
        k.libc.prctl.assert_not_called()
        k.seccomp.assert_not_called()
        return str(cm.exception)

    def test_t_second_thread_is_refused_before_any_step(self):
        self.assertIn("found 2 threads", self.refused(2))

    def test_t2_unknown_thread_count_is_refused(self):
        self.assertIn("cannot count threads: ENOENT", self.refused(FileNotFoundError(errno.ENOENT, "no /proc")))

    def test_t3_real_worker_with_a_second_thread_never_says_it_is_ready(self):
        script = ("import sys, threading, time\nsys.path.insert(0, %r)\nimport engine_worker as ew\n"
                  "threading.Thread(target=time.sleep, args=(60,), daemon=True).start()\n"
                  "sys.exit(ew.main(['--fd', sys.argv[1]]))\n") % PROTO
        parent, child = socket.socketpair()
        self.addCleanup(parent.close)
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", script, str(child.fileno())],
                             pass_fds=(child.fileno(),), stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        child.close()
        parent.settimeout(60)
        hello, _ = ipc.recv_msg(parent, expect_fds=0)
        self.assertEqual(p.wait(timeout=30), 4)
        self.assertFalse(hello["ok"])
        self.assertIn("single-threaded, found 2 threads", hello["error"])


class WorkerProcessTests(unittest.TestCase):
    SCRIPT = (
        "import os, sys\n"
        "sys.path.insert(0, %r)\n"
        "import sandbox, engine_worker as ew\n"
        "os.geteuid = lambda: 0\n"
        "os.getegid = lambda: 0\n"
        "os.setgroups = lambda g: None\n"
        "os.setgid = lambda g: None\n"
        "def deny(u):\n    raise PermissionError(1, 'Operation not permitted')\n"
        "os.setuid = deny\n"
        "sys.exit(ew.main(['--fd', sys.argv[1], '--max-file-mb', '1']))\n")

    def test_g_worker_exits_4_and_says_why(self):
        parent, child = socket.socketpair()
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", self.SCRIPT % PROTO, str(child.fileno())],
                             pass_fds=(child.fileno(),), stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"})
        child.close()
        parent.settimeout(60)
        hello, _ = ipc.recv_msg(parent, expect_fds=0)
        err = p.stderr.read().decode()
        p.stderr.close()
        self.assertEqual(p.wait(timeout=30), 4)
        self.assertFalse(hello["ok"])
        self.assertIn("worker setup failed: SandboxError: cannot drop privileges to 65534: setuid() failed with EPERM", hello["error"])
        self.assertIn("sandbox: before=ru/eu/su=", err)
        self.assertIn("drop=setuid EPERM", err)
        self.assertIn("CapEff=", err)
        self.assertNotIn("uid_dropped", err)
        parent.close()


class BrokerFlagTests(unittest.TestCase):
    def cmd_for(self, **kw):
        seen = {}

        def fake_popen(cmd, **k):
            seen["cmd"] = cmd
            raise RuntimeError("stop")
        with mock.patch.object(wb.subprocess, "Popen", fake_popen):
            with self.assertRaises(RuntimeError):
                wb.Engine(**kw).start()
        return seen["cmd"]

    def test_h_flag_only_when_asked(self):
        self.assertNotIn("--require-uid-drop", self.cmd_for())
        self.assertIn("--require-uid-drop", self.cmd_for(require_uid_drop=True))
        self.assertNotIn("--require-uid-drop", self.cmd_for(require_uid_drop=True, no_sandbox=True))

    def test_h2_system_service_requires_the_drop(self):
        with open(os.path.join(PROTO, "wcos_dbus.py")) as f:
            src = f.read()
        i = src.index("async def _serve(")
        self.assertIn("require_uid_drop=system and not allow_unsandboxed", src[i:i + 900])


if __name__ == "__main__":
    unittest.main(verbosity=1)
