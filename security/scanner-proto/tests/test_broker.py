#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the privilege-separated engine + broker skeleton (S2). EICAR and archives are generated here."""
import ctypes
import os
import shutil
import socket
import stat
import struct
import sys
import tempfile
import textwrap
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import archive_fixtures as fx  # noqa: E402
import ipc  # noqa: E402
import wcos_broker as wb  # noqa: E402

EICAR = fx.eicar()
os.environ["PINTEREST_API_TOKEN"] = "must-not-reach-the-engine"   # proves the engine env is scrubbed


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-broker-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.engines = []

    def engine(self, **kw):
        e = wb.Engine(**kw)
        self.engines.append(e)
        self.addCleanup(e.close)
        return e

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p


class Shared(Base):
    """One sandboxed worker for the read-only scan tests (start-up costs ~0.3 s)."""
    eng = None

    @classmethod
    def setUpClass(cls):
        cls.eng = wb.Engine(test_probes=True)
        cls.eng.start()

    @classmethod
    def tearDownClass(cls):
        cls.eng.close()

    def broker(self):
        return wb.Broker(self.eng, os.path.join(self.tmp, "store"))


class ScanThroughSandbox(Shared):
    def test_sandbox_layers_reported_and_required(self):
        sb = self.eng.status["sandbox"]
        for k in wb.REQUIRED_SANDBOX:
            self.assertTrue(sb[k], k)

    def test_detects_eicar_plain_and_in_archives(self):
        b = self.broker()
        for name, data in (("e.com", EICAR), ("e.zip", fx.make_zip([("d/e.com", EICAR)])),
                           ("e.7z", fx.make_7z([("e.com", EICAR)], "lzma2", encode_header=True)),
                           ("e.cab", fx.make_cab([("e.com", EICAR)]))):
            r = b.scan_path(self.write(name, data))
            self.assertEqual(r["verdict"], "malicious", name)
            self.assertTrue(r["detections"], name)

    def test_detects_the_synthetic_marker_plain_and_in_archives(self):
        b = self.broker()
        for name, data in (("m.bin", fx.marker()), ("m.zip", fx.make_zip([("m.bin", fx.marker())])),
                           ("m.7z", fx.real_tool("7z-lzma2")), ("m.cab", fx.real_tool("cab-mszip"))):
            r = b.scan_path(self.write(name, data))
            self.assertEqual(r["verdict"], "malicious", name)
            self.assertIn("WCOS_Synthetic_Test_Marker", str(r["detections"]), name)

    def test_archive_with_a_hidden_entry_is_never_clean(self):
        r = self.broker().scan_path(self.write("h.zip", fx.make_zip([("e.com", EICAR)]) + fx.make_zip([("ok", b"hi")])))
        self.assertEqual((r["verdict"], r["reason_code"]), ("unscannable", "corrupt"))

    def test_clean_and_unscannable_archive(self):
        b = self.broker()
        self.assertEqual(b.scan_path(self.write("c.txt", b"hello"))["verdict"], "clean")
        r = b.scan_path(self.write("x.7z", fx.make_7z([("a", b"b" * 500)], "ppmd")))
        self.assertEqual((r["verdict"], r["reason_code"]), ("unscannable", "unsupported"))

    def test_result_path_is_the_brokers_label(self):
        p = self.write("c.txt", b"hello")
        self.assertEqual(self.broker().scan_path(p)["path"], p)

    def test_nonregular_and_symlink_inputs(self):
        b = self.broker()
        real = self.write("real.txt", b"x")
        os.symlink(real, os.path.join(self.tmp, "link"))
        self.assertEqual(b.scan_path(os.path.join(self.tmp, "link"))["verdict"], "error")   # O_NOFOLLOW
        self.assertEqual(b.scan_path(self.tmp)["verdict"], "skipped")
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        self.assertEqual(b.scan_path(fifo)["verdict"], "skipped")                        # never blocks
        self.assertEqual(b.scan_path(os.path.join(self.tmp, "missing"))["verdict"], "error")

    def test_quarantine_is_done_by_the_broker(self):
        p = self.write("e.com", EICAR)
        r = self.broker().scan_path(p, quarantine=True)
        self.assertIn("quarantined_as", r)
        self.assertFalse(os.path.exists(p))

    def test_file_replaced_during_scan_is_not_quarantined(self):
        p = self.write("e.com", EICAR)
        b = self.broker()
        real_scan = self.eng.scan_fd

        def scan_then_swap(fd, label):
            res = real_scan(fd, label)
            os.replace(self.write("other", b"innocent user data"), p)      # new inode under the same name
            return res
        self.eng.scan_fd = scan_then_swap
        try:
            r = b.scan_path(p, quarantine=True)
        finally:
            del self.eng.scan_fd
        self.assertEqual(r["verdict"], "malicious")
        self.assertIn("changed", r["quarantine_error"])
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"innocent user data")


class SandboxEnforcement(Shared):
    def probe(self, name):
        return self.eng.request("probe", name=name)["result"]

    def test_engine_cannot_open_create_connect_exec_fork_or_modify(self):
        for name in ("open_read", "open_write", "socket", "exec", "fork", "unlink", "mkdir"):
            self.assertEqual(self.probe(name)["r"], "Operation_not_permitted", name)
        self.assertFalse(os.path.exists("/tmp/wcos-engine-probe"))

    def test_engine_cannot_inject_terminal_input_signal_others_or_open_pidfds(self):
        # On the live kernel: EPERM from seccomp, not ENOTTY from the tty layer.
        for name in ("tiocsti", "tcsets", "kill_parent", "pidfd_open"):
            self.assertEqual(self.probe(name)["r"], "Operation_not_permitted", name)
        self.assertEqual(self.probe("kill_self")["r"], "allowed")

    def test_engine_cannot_stat_readlink_or_access_paths(self):
        # Allow-list closes metadata-only path syscalls too (os.access returns bool unless EPERM? No, access() -> -1/EPERM -> False in Python,
        # so test stat and readlink which raise PermissionError on EPERM).
        for name in ("stat", "readlink"):
            self.assertEqual(self.probe(name)["r"], "Operation_not_permitted", name)

    def test_engine_cannot_use_io_uring(self):
        for name in ("io_uring_setup", "io_uring_enter", "io_uring_register"):
            self.assertEqual(self.probe(name)["r"], "Operation_not_permitted", name)

    def test_engine_runs_one_thread_and_inherits_only_its_own_fds(self):
        # An inheritable broker fd (a ring would be the worst case) must not reach the worker.
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        os.set_inheritable(r, True)
        e = self.engine()
        e.start()
        self.assertEqual(os.listdir(f"/proc/{e.proc.pid}/task"), [str(e.proc.pid)])
        fds = {int(n): os.readlink(f"/proc/{e.proc.pid}/fd/{n}") for n in os.listdir(f"/proc/{e.proc.pid}/fd")}
        self.assertEqual((fds.pop(0), fds.pop(1)), ("/dev/null", "/dev/null"))
        self.assertTrue(fds.pop(2).startswith("pipe:"))
        self.assertEqual([v.split(":")[0] for v in fds.values()], ["socket"], fds)

    def test_io_uring_ring_is_never_accepted_as_a_scan_fd(self):
        import engine_worker
        import wcos_dbus as wd
        params = ctypes.create_string_buffer(120)          # struct io_uring_params, zeroed
        ring = ctypes.CDLL(None, use_errno=True).syscall(425, 4, params)
        if ring < 0:
            self.skipTest(f"no io_uring here: {os.strerror(ctypes.get_errno())}")
        self.addCleanup(os.close, ring)
        self.assertEqual(engine_worker.read_fd(ring, 1 << 20), (None, "not a regular file"))
        with self.assertRaises(wd.ScanError) as cm:
            wd.copy_fd(ring, 1 << 20)
        self.assertEqual(cm.exception.name, wd.ERR + "BadFd")
        self.assertNotEqual(self.engine().scan_fd(ring, "ring")["verdict"], "clean")

    def test_engine_memory_is_capped(self):
        self.assertEqual(self.probe("memory")["r"], "MemoryError")

    def test_engine_environment_is_scrubbed(self):
        env = set(self.probe("env")["env"])
        self.assertFalse([k for k in env if "TOKEN" in k or "SECRET" in k or "KEY" in k], env)
        self.assertLessEqual(env, {"PATH", "LANG", "PYTHONDONTWRITEBYTECODE", "LC_CTYPE"})

    def test_probes_refused_unless_enabled_by_broker(self):
        e = self.engine()
        e.start()
        rep = e.request("probe", name="open_read")
        self.assertFalse(rep["ok"])

    def test_filter_is_an_arch_checked_allowlist(self):
        import sandbox
        prog = sandbox.build_filter()
        self.assertEqual(len(prog) % 8, 0)
        code, jt, jf, k = struct.unpack_from("<HBBI", prog, 8)
        self.assertEqual(k, sandbox.AUDIT_ARCH_X86_64)


class FailClosed(Base):
    def test_crash_then_recovery(self):
        class Crasher(wb.Engine):
            def request(self, op, fd=None, **kw):
                return super().request("probe", name="crash")
        e = Crasher(test_probes=True)
        self.addCleanup(e.close)
        r = e.scan_fd(os.open(self.write("a", b"a"), os.O_RDONLY), "a")
        self.assertEqual((r["verdict"], r["reason_code"]), ("unscannable", "engine_crash"))
        self.assertIn("signal", r["reason"])
        e.__class__ = wb.Engine                     # next request is a normal scan on a fresh worker
        fd = os.open(self.write("b", EICAR), os.O_RDONLY)
        self.assertEqual(e.scan_fd(fd, "b")["verdict"], "malicious")
        self.assertEqual(e.restarts, 0)             # start-after-kill is a start, not a poll-restart
        os.close(fd)

    def test_hang_is_killed_and_reported(self):
        class Hanger(wb.Engine):
            def request(self, op, fd=None, **kw):
                return super().request("probe", name="hang")
        e = Hanger(test_probes=True, timeout=1.0)
        self.addCleanup(e.close)
        fd = os.open(self.write("a", b"a"), os.O_RDONLY)
        r = e.scan_fd(fd, "a")
        os.close(fd)
        self.assertEqual(r["reason_code"], "engine_timeout")
        self.assertIsNone(e.proc)

    def fake_worker(self, body: str):
        path = os.path.join(self.tmp, "fake_worker.py")
        head = textwrap.dedent('''
            import json, os, socket, struct, sys
            fd = int(sys.argv[sys.argv.index("--fd") + 1])
            s = socket.socket(fileno=fd)
            def send(o):
                b = json.dumps(o).encode(); s.sendall(struct.pack(">I", len(b)) + b)
            def recv():
                h = s.recv(4); n = struct.unpack(">I", h)[0]
                data, fds, _f, _a = socket.recv_fds(s, 65536, 2)
                return json.loads(data)
            HELLO = {"v": 1, "op": "hello", "ok": True, "pid": 1, "engines": ["yara"],
                     "sandbox": {"rlimits": True, "no_new_privs": True, "seccomp": True}}
        ''')
        with open(path, "w") as f:
            f.write(head + textwrap.dedent(body))
        return path

    def scan_with_fake(self, body, **kw):
        e = self.engine(worker=self.fake_worker(body), **kw)
        fd = os.open(self.write("a", b"a"), os.O_RDONLY)
        try:
            return e.scan_fd(fd, "a")
        finally:
            os.close(fd)

    def test_garbage_replies_are_never_clean(self):
        bodies = {
            "bad json": 'send(HELLO)\nrecv()\ns.sendall(struct.pack(">I", 5) + b"{nope")\n',
            "huge length": 'send(HELLO)\nrecv()\ns.sendall(struct.pack(">I", 0xFFFFFFF0))\n',
            "wrong id": 'send(HELLO)\nr = recv()\nsend({"v": 1, "id": r["id"] + 7, "ok": True, "result": {"verdict": "clean"}})\n',
            "unknown verdict": 'send(HELLO)\nr = recv()\nsend({"v": 1, "id": r["id"], "ok": True, "result": {"verdict": "fine"}})\n',
            "malicious without detections": 'send(HELLO)\nr = recv()\nsend({"v": 1, "id": r["id"], "ok": True, "result": {"verdict": "malicious"}})\n',
            "clean with detections": 'send(HELLO)\nr = recv()\nsend({"v": 1, "id": r["id"], "ok": True, "result": {"verdict": "clean", "detections": [{"engine": "yara", "name": "x"}]}})\n',
            "non-object": 'send(HELLO)\nrecv()\nb = b"[1,2]"\ns.sendall(struct.pack(">I", len(b)) + b)\n',
        }
        for label, body in bodies.items():
            r = self.scan_with_fake(body)
            self.assertEqual(r["verdict"], "unscannable", label)
            self.assertIn(r["reason_code"], ("engine_protocol", "engine_crash"), label)

    def test_oversized_fields_are_truncated_not_trusted(self):
        r = self.scan_with_fake('send(HELLO)\nr = recv()\nsend({"v": 1, "id": r["id"], "ok": True, "result": {"verdict": "malicious", '
                                '"detections": [{"engine": "yara", "name": "N" * 5000, "evil": 1}], "extra": "x", "sha256": None}})\n')
        self.assertEqual(r["verdict"], "malicious")
        self.assertEqual(len(r["detections"][0]["name"]), 256)
        self.assertNotIn("extra", r)
        self.assertNotIn("evil", r["detections"][0])

    def test_incomplete_sandbox_refused_in_strict_mode(self):
        body = 'send({"v": 1, "op": "hello", "ok": True, "pid": 1, "sandbox": {"rlimits": True, "no_new_privs": True, "seccomp": False}})\nrecv()\n'
        e = self.engine(worker=self.fake_worker(body))
        with self.assertRaises(wb.BrokerError) as cm:
            e.start()
        self.assertIn("seccomp", str(cm.exception))

    def start_logged(self, body, **kw):
        """Start a fake worker and return (BrokerError text, what the broker logged on stderr)."""
        import contextlib, io
        err = io.StringIO()
        e = self.engine(worker=self.fake_worker(body), **kw)
        with contextlib.redirect_stderr(err):
            with self.assertRaises(wb.BrokerError) as cm:
                e.start()
        return str(cm.exception), err.getvalue()

    def test_failed_start_reports_exit_status_and_stderr(self):
        msg, log = self.start_logged('sys.stderr.write("boom: cannot do it\\n")\nsys.exit(3)\n')
        self.assertIn("exit status 3", msg)
        self.assertIn("wcos-broker: engine[", log)
        self.assertIn("stderr: boom: cannot do it", log)
        self.assertIn("wcos-broker: engine start failed: engine failed to start", log)
        self.assertIn("worker exit status 3; stderr: boom: cannot do it", log)

    def test_failed_start_by_signal_and_without_stderr(self):
        msg, log = self.start_logged("import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
        self.assertIn("killed by signal 9", msg)
        self.assertIn("stderr: no stderr output", log)

    def test_worker_stderr_is_sanitized_and_bounded(self):
        body = ('sys.stderr.write("fake\\x1b[31m line\\x00\\n" + "x" * 2000 + "\\n")\n'
                'for i in range(120):\n    sys.stderr.write("spam %d\\n" % i)\nsys.exit(1)\n')
        _msg, log = self.start_logged(body)
        self.assertNotIn("\x1b", log)
        self.assertNotIn("\x00", log)
        self.assertIn("stderr: fake?[31m line?", log)
        self.assertLessEqual(max(len(x) for x in log.splitlines() if "engine[" in x), 400)
        self.assertEqual(log.count("engine[") - log.count("further lines suppressed"), wb.STDERR_LINES_LOGGED)
        self.assertIn("further lines suppressed", log)

    def test_incomplete_sandbox_message_names_the_reason(self):
        body = ('send({"v": 1, "op": "hello", "ok": True, "pid": 1, "sandbox": {"rlimits": True, "no_new_privs": True, '
                '"seccomp": False, "seccomp_error": "seccomp filter install failed: Invalid argument"}})\nrecv()\n')
        msg, log = self.start_logged(body)
        self.assertIn("missing seccomp (seccomp_error: seccomp filter install failed: Invalid argument)", msg)
        self.assertIn("worker still running", log)

    def test_real_worker_setup_failure_is_reported_not_just_a_dead_socket(self):
        body = ('sys.path.insert(0, %r)\nimport engine_worker as ew, sandbox\n'
                'def boom(**kw):\n    raise ValueError("limit boom")\n'
                'sandbox.apply = boom\nsys.exit(ew.main(sys.argv[1:]))\n') % os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        msg, log = self.start_logged(body)
        self.assertIn("engine refused to start: worker setup failed: ValueError: limit boom", msg)
        self.assertIn("exit status 4", msg)
        self.assertIn("Traceback", log)

    def test_worker_that_never_starts(self):
        e = self.engine(worker=self.fake_worker("sys.exit(5)\n"), startup_timeout=5)
        with self.assertRaises(wb.BrokerError):
            e.start()

    def test_bad_rules_stop_the_engine_instead_of_running_weak(self):
        bad = self.write("bad.yar", b"rule {{{ nope")
        e = self.engine(rules=[bad], hashes=None)
        with self.assertRaises(wb.BrokerError):
            e.start()

    def test_recycling_after_max_requests(self):
        e = self.engine(max_requests=2)
        fd = os.open(self.write("a", b"a"), os.O_RDONLY)
        pids = set()
        for _ in range(5):
            self.assertEqual(e.scan_fd(fd, "a")["verdict"], "clean")
            pids.add(e.proc.pid)
        os.close(fd)
        self.assertGreaterEqual(len(pids), 3)


class IpcUnit(unittest.TestCase):
    def pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(5)
        b.settimeout(5)
        return a, b

    def test_roundtrip_with_fd(self):
        a, b = self.pair()
        r, w = os.pipe()
        ipc.send_msg(a, {"v": 1, "op": "x"}, [r])
        obj, fds = ipc.recv_msg(b, expect_fds=(0, 1))
        self.assertEqual((obj["op"], len(fds)), ("x", 1))
        os.write(w, b"hi")
        self.assertEqual(os.read(fds[0], 2), b"hi")
        for fd in (r, w, fds[0]):
            os.close(fd)

    def test_unexpected_fds_are_closed(self):
        a, b = self.pair()
        r, w = os.pipe()
        before = len(os.listdir("/proc/self/fd"))
        ipc.send_msg(a, {"v": 1}, [r])
        with self.assertRaises(ipc.IpcError):
            ipc.recv_msg(b, expect_fds=0)
        os.close(r)
        os.close(w)
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), before)

    def test_bad_frames(self):
        for raw in (struct.pack(">I", 0), struct.pack(">I", ipc.MAX_MSG + 1), struct.pack(">I", 3) + b"[1]",
                    struct.pack(">I", 4) + b"\xff\xfe\xfd\xfc", struct.pack(">I", 10) + b"{"):
            a, b = self.pair()
            a.sendall(raw)
            a.shutdown(socket.SHUT_WR)
            with self.assertRaises(ipc.IpcError):
                ipc.recv_msg(b)

    def test_deeply_nested_json_is_an_error_not_a_crash(self):
        a, b = self.pair()
        body = b"[" * 100000 + b"]" * 100000
        a.sendall(struct.pack(">I", len(body)) + body)
        with self.assertRaises(ipc.IpcError):
            ipc.recv_msg(b)

    def test_oversize_send_refused(self):
        a, _b = self.pair()
        with self.assertRaises(ipc.IpcError):
            ipc.send_msg(a, {"x": "y" * ipc.MAX_MSG})


class LocalService(Base):
    def start(self, allowed=None):
        self.eng = self.engine()
        self.eng.start()
        self.sock_path = os.path.join(self.tmp, "run", "broker.sock")
        broker = wb.Broker(self.eng, os.path.join(self.tmp, "store"))
        self.stop = threading.Event()
        allowed = {os.geteuid()} if allowed is None else allowed
        t = threading.Thread(target=wb.serve, args=(broker, self.sock_path, allowed, self.stop, 0.05), daemon=True)
        t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(self.stop.set)
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            threading.Event().wait(0.05)

    def test_ping_scan_fd_and_scan_path(self):
        self.start()
        self.assertTrue(wb.client_request(self.sock_path, "ping")["pong"])
        fd = os.open(self.write("e.com", EICAR), os.O_RDONLY)
        rep = wb.client_request(self.sock_path, "scan", fd=fd, name="from-client")
        os.close(fd)
        self.assertEqual((rep["ok"], rep["result"]["verdict"], rep["result"]["path"]), (True, "malicious", "from-client"))
        rep = wb.client_request(self.sock_path, "scan_path", path=self.write("c.txt", b"x"))
        self.assertEqual(rep["result"]["verdict"], "clean")

    def test_socket_is_private(self):
        self.start()
        self.assertEqual(stat.S_IMODE(os.stat(self.sock_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.sock_path)).st_mode), 0o700)

    def test_uid_not_on_allow_list_is_dropped_silently(self):
        self.start(allowed={os.geteuid() + 1})
        with self.assertRaises(ipc.IpcError):
            wb.client_request(self.sock_path, "ping")

    def test_send_to_closed_peer_raises_ipc_closed(self):
        # Deterministic form of the 22:44 flake: the peer is already gone when we send.
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        b.close()
        try:
            with self.assertRaises(ipc.IpcClosed):
                for _ in range(3):  # first send may succeed into the buffer on some kernels
                    ipc.send_msg(a, {"op": "ping"})
        finally:
            a.close()

    def test_bad_requests_get_errors_and_do_not_kill_the_service(self):
        self.start()
        for kw in ({"op": "scan"}, {"op": "nope"}, {"op": "ping", "fd": os.open("/dev/null", os.O_RDONLY)}):
            rep = wb.client_request(self.sock_path, **kw)
            self.assertFalse(rep["ok"], kw)
        # raw junk, oversize length, partial frame, then a good request
        for raw in (b"\x00\x00\x00\x00", struct.pack(">I", 1 << 30), b"\x00\x00", os.urandom(300)):
            s = socket.socket(socket.AF_UNIX)
            s.connect(self.sock_path)
            s.sendall(raw)
            s.close()
        self.assertTrue(wb.client_request(self.sock_path, "ping")["pong"])

    def test_directory_as_fd_is_skipped(self):
        self.start()
        fd = os.open(self.tmp, os.O_RDONLY)
        try:
            with self.assertRaises(ipc.IpcError) as ctx:
                wb.client_request(self.sock_path, "scan", fd=fd)
            self.assertIn("directory", str(ctx.exception).lower())
        finally:
            os.close(fd)


class Cli(Base):
    def test_cli_scan_exit_codes(self):
        import subprocess
        d = os.path.join(self.tmp, "d")
        os.mkdir(d)
        with open(os.path.join(d, "c.txt"), "wb") as f:
            f.write(b"clean")
        cmd = [sys.executable, os.path.join(os.path.dirname(HERE), "wcos_broker.py"), "scan", d, "--store", os.path.join(self.tmp, "q")]
        self.assertEqual(subprocess.run(cmd, capture_output=True, timeout=120).returncode, 0)
        with open(os.path.join(d, "e.com"), "wb") as f:
            f.write(EICAR)
        cp = subprocess.run(cmd + ["--quarantine"], capture_output=True, text=True, timeout=120)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("quarantined as", cp.stdout)
        self.assertFalse(os.path.exists(os.path.join(d, "e.com")))


if __name__ == "__main__":
    unittest.main(verbosity=1)
