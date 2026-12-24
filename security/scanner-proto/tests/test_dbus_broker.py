#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the org.wcos.Security1 D-Bus front (wcos_dbus.py) on a private dbus-daemon.

Skips cleanly when dbus-daemon or python3-dbus-next is missing. EICAR is generated at test time.
The engine is the real sandboxed engine_worker.py unless a test needs a stub (Busy, Timeout).
"""
import grp
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import private_bus  # noqa: E402

OK, WHY = private_bus.available()
if OK:
    import archive_fixtures as fx  # noqa: E402
    import dbus_helpers as dh  # noqa: E402
    import hook_client  # noqa: E402
    import wcos_broker as wb  # noqa: E402
    import wcos_dbus as wd  # noqa: E402
    from dbus_next import MessageType, Variant  # noqa: E402

BUS = None
ME, MYGID = os.getuid(), os.getgid()
OTHER_UID = 65534 if ME != 65534 else 65533


def setUpModule():
    global BUS
    if not OK:
        print(f"dbus_broker SKIP: {WHY}")
        raise unittest.SkipTest(WHY)
    BUS = private_bus.PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS is not None:
        BUS.stop()


class Host:
    """A SecurityService on its own loop thread, owning org.wcos.Security1 on the private bus."""

    def __init__(self, cfg, engine=None, address=None):
        self.lt = dh.LoopThread()
        self.svc = wd.SecurityService(cfg, engine)
        try:
            self.lt.run(self.svc.start(address=address or BUS.address))
        except BaseException:
            self.lt.close()
            raise

    def close(self):
        try:
            self.lt.run(self.svc.stop())
        finally:
            self.lt.close()


class SlowEngine:
    """Stub engine for the queue tests: answers clean after a delay."""
    status = {"engines": ["stub"]}

    def __init__(self, delay):
        self.delay = delay

    def start(self):
        pass

    def close(self):
        pass

    def scan_fd(self, fd, label):
        time.sleep(self.delay)
        return {"path": label, "verdict": "clean", "detections": [], "sha256": None}


class CrashOnScan(wb.Engine):
    """Real sandboxed worker whose scan request is replaced by the crash or hang probe."""

    def __init__(self, probe, **kw):
        super().__init__(test_probes=True, **kw)
        self.probe = probe

    def request(self, op, fd=None, **fields):
        if op == "scan":
            return super().request("probe", name=self.probe)
        return super().request(op, fd, **fields)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-dbus-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def fd(self, path, flags=os.O_RDONLY):
        fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.addCleanup(os.close, fd)
        return fd

    def client(self):
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        return c

    def assertError(self, rep, short):
        self.assertEqual(rep.message_type, MessageType.ERROR, rep.body)
        self.assertEqual(rep.error_name, short if "." in short else dh.ERR + short)


class RealEngine(Base):
    """One service with the real sandboxed engine for the read-only scan tests."""
    host = None

    @classmethod
    def setUpClass(cls):
        cls.host = Host(wd.Config(max_file_size=64 << 10), engine=wb.Engine(test_probes=True, timeout=20))

    @classmethod
    def tearDownClass(cls):
        cls.host.close()

    def test_eicar_is_malicious_with_required_keys(self):
        c = self.client()
        v = dh.verdict(c.scan(self.fd(self.write("e.com", fx.eicar())), {"purpose": "wine-preexec"}))
        for k, sig in wd.REQUIRED_KEYS.items():
            self.assertIn(k, v)
        self.assertEqual(v["verdict"], "malicious")
        self.assertTrue(any("WCOS_EICAR_Test_File" in d or "EICAR" in d for d in v["detections"]), v)
        self.assertEqual(len(v["sha256"]), 64)
        self.assertEqual(v["defs_version"], self.host.svc.defs_version)
        self.assertTrue(v["defs_version"].startswith("local-"))

    def test_clean_file(self):
        c = self.client()
        v = dh.verdict(c.scan(self.fd(self.write("c.txt", b"hello, clean world\n"))))
        self.assertEqual((v["verdict"], v["detections"], v["reason_code"]), ("clean", [], ""))

    def test_reply_types_match_the_agreed_signatures(self):
        c = self.client()
        rep = c.scan(self.fd(self.write("t.txt", b"types")))
        self.assertEqual(rep.signature, "a{sv}")
        for k, sig in wd.REQUIRED_KEYS.items():
            self.assertEqual(rep.body[0][k].signature, sig, k)

    def test_hook_client_allows_clean_and_blocks_eicar(self):
        c = self.client()
        r = c.lt.run(hook_client.check_fd(self.fd(self.write("ok.exe", b"MZ" + bytes(64))), BUS.address,
                                          {"purpose": "wine-preexec"}, timeout=10))
        self.assertTrue(r.allowed, r)
        r = c.lt.run(hook_client.check_fd(self.fd(self.write("bad.exe", fx.eicar())), BUS.address,
                                          {"purpose": "wine-preexec"}, timeout=10))
        self.assertFalse(r.allowed)
        self.assertTrue(r.reason.startswith("detected ("), r.reason)

    def test_non_regular_fds_are_bad_fd(self):
        c = self.client()
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        self.assertError(c.scan(r), "BadFd")
        self.assertError(c.scan(self.fd(self.tmp, os.O_RDONLY | os.O_DIRECTORY)), "BadFd")
        self.assertError(c.scan(self.fd(self.write("w.txt", b"x"), os.O_WRONLY)), "BadFd")
        self.assertError(c.scan(self.fd(self.write("p.txt", b"x"), os.O_PATH)), "BadFd")

    def test_missing_fd_and_wrong_signature(self):
        c = self.client()
        self.assertError(c.call("Scan", "sa{sv}", ["/etc/passwd", {}]), "org.freedesktop.DBus.Error.InvalidArgs")
        self.assertError(c.call("Nope"), "org.freedesktop.DBus.Error.UnknownMethod")

    def test_oversize_is_too_large(self):
        c = self.client()
        self.assertError(c.scan(self.fd(self.write("big.bin", b"A" * (70 << 10)))), "TooLarge")

    def test_callers_file_offset_is_untouched(self):
        c = self.client()
        fd = self.fd(self.write("off.txt", b"0123456789" * 10))
        os.lseek(fd, 7, os.SEEK_SET)
        self.assertEqual(dh.verdict(c.scan(fd))["verdict"], "clean")
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 7)

    def test_context_allow_list(self):
        c = self.client()
        ctx = {"app_id": "notepad", "exe_path": "/does/not/exist.exe", "purpose": "wine-preexec",
               "evil": "x", "path": "/etc/shadow", "quarantine": Variant("b", True)}
        v = dh.verdict(c.scan(self.fd(self.write("ctx.txt", b"ctx")), ctx))
        self.assertEqual(v["verdict"], "clean")      # exe_path is a label; it was never opened
        self.assertEqual(self.host.svc.last_context,
                         {"app_id": "notepad", "exe_path": "/does/not/exist.exe", "purpose": "wine-preexec"})
        c.scan(self.fd(self.write("ctx2.txt", b"ctx2")), {"app_id": Variant("u", 5), "purpose": "p" * 500})
        self.assertEqual(self.host.svc.last_context, {"purpose": "p" * 64})

    def test_properties(self):
        c = self.client()
        self.assertEqual(c.get("Version").body[0].value, 1)
        self.assertEqual(c.get("State").body[0].value, "ok")
        caps = c.get("Capabilities").body[0].value
        self.assertIn("scan-fd", caps)
        self.assertIn("engine:yara", caps)
        rep = c.call("GetAll", "s", [dh.IFACE], iface="org.freedesktop.DBus.Properties")
        self.assertEqual(set(rep.body[0]), {"Version", "Capabilities", "State"})
        self.assertError(c.call("Set", "ssv", [dh.IFACE, "State", Variant("s", "ok")],
                                iface="org.freedesktop.DBus.Properties"),
                         "org.freedesktop.DBus.Error.PropertyReadOnly")
        xml = c.call("Introspect", iface="org.freedesktop.DBus.Introspectable").body[0]
        self.assertIn('name="Scan"', xml)

    def test_scan_path_for_the_broker_uid(self):
        c = self.client()
        self.assertEqual(dh.verdict(c.scan_path(self.write("sp.com", fx.eicar())))["verdict"], "malicious")
        link = os.path.join(self.tmp, "link")
        os.symlink(self.write("t.txt", b"x"), link)
        self.assertEqual(dh.verdict(c.scan_path(link))["verdict"], "error")     # O_NOFOLLOW
        self.assertEqual(dh.verdict(c.scan_path(self.tmp))["verdict"], "skipped")

    def test_cache_hit_and_invalidation_on_definitions_changed(self):
        svc = self.host.svc
        c = self.client()
        p = self.write("cache.txt", b"cache me")
        v1 = dh.verdict(c.scan(self.fd(p)))
        n = svc.stats["engine_scans"]
        v2 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v1["cached"], v2["cached"]), (False, True))
        self.assertEqual(svc.stats["engine_scans"], n)
        self.assertEqual(v1["sha256"], v2["sha256"])
        start = len(c.signals)
        version = self.host.lt.run(svc.reload_definitions())
        sig = c.wait_signal("DefinitionsChanged", start=start)
        self.assertEqual(sig, (dh.IFACE, "DefinitionsChanged", [version]))
        self.assertEqual(len(svc.cache), 0)
        v3 = dh.verdict(c.scan(self.fd(p)))
        self.assertFalse(v3["cached"])
        self.assertEqual(svc.stats["engine_scans"], n + 1)
        with open(p, "ab") as f:                  # changed file: new key
            f.write(b" more")
        self.assertFalse(dh.verdict(c.scan(self.fd(p)))["cached"])

    def test_no_fd_leaks(self):
        c = self.client()
        p = self.write("leak.txt", b"leak check")
        dh.verdict(c.scan(self.fd(p)))
        before = dh.open_fds()
        r, w = os.pipe()
        for _ in range(10):
            fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
            c.scan(fd)
            os.close(fd)
            c.scan(r)                                # BadFd path
        fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
        c.call("Scan", "ha{sv}", [0, {}], [fd, fd, fd])   # extra fds must be closed too
        c.get("State")
        os.close(fd)
        os.close(r)
        os.close(w)
        time.sleep(0.1)
        self.assertEqual(dh.open_fds(), before)


class PeerCredentials(Base):
    def test_denied_when_not_on_the_allow_list(self):
        h = Host(wd.Config(broker_uid=OTHER_UID))
        self.addCleanup(h.close)
        c = self.client()
        self.assertError(c.scan(self.fd(self.write("a.txt", b"a"))), "AccessDenied")
        self.assertError(c.get("State"), "AccessDenied")
        self.assertError(c.scan_path(self.write("b.txt", b"b")), "AccessDenied")
        self.assertGreaterEqual(h.svc.stats["denied"], 3)

    def test_scan_allowed_but_scan_path_denied_for_another_uid(self):
        h = Host(wd.Config(broker_uid=OTHER_UID, allow_uids=[ME]))
        self.addCleanup(h.close)
        c = self.client()
        self.assertEqual(dh.verdict(c.scan(self.fd(self.write("a.txt", b"a"))))["verdict"], "clean")
        self.assertEqual(c.get("State").body[0].value, "ok")
        self.assertError(c.scan_path(self.write("b.txt", b"b")), "AccessDenied")

    def test_allowed_by_group(self):
        h = Host(wd.Config(broker_uid=OTHER_UID, allow_gids=[MYGID]))
        self.addCleanup(h.close)
        c = self.client()
        rep = c.scan(self.fd(self.write("a.txt", b"a")))
        if rep.message_type == MessageType.ERROR:
            self.skipTest("this dbus-daemon does not report UnixGroupIDs")
        self.assertEqual(dh.verdict(rep)["verdict"], "clean")

    def test_config_rejects_typos_and_bad_types(self):
        for bad in ({"allow_uid": [1]}, {"allow_uids": "1000"}, {"allow_uids": [True]}, {"max_file_size": -1},
                    {"broker_uid": "0"}):
            with self.assertRaises(ValueError, msg=bad):
                wd.Config(**bad)
        p = self.write("cfg.json", json.dumps({"allow_gids": [MYGID], "queue_timeout": 3}).encode())
        cfg = wd.Config.load(p)
        self.assertEqual((cfg.allow_gids, cfg.queue_timeout), ({MYGID}, 3.0))


class FailClosed(Base):
    def test_engine_crash_is_unscannable_and_not_cached(self):
        h = Host(wd.Config(), engine=CrashOnScan("crash"))
        self.addCleanup(h.close)
        c = self.client()
        fd = self.fd(self.write("c.txt", b"crash me"))
        for _ in range(2):
            v = dh.verdict(c.scan(fd))
            self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "engine_crash", False))
        self.assertEqual(c.lt.run(hook_client.check_fd(fd, BUS.address, {}, timeout=10)).reason, "not fully scanned")

    def test_engine_hang_is_unscannable(self):
        h = Host(wd.Config(), engine=CrashOnScan("hang", timeout=1.0))
        self.addCleanup(h.close)
        c = self.client()
        fd = self.fd(self.write("h.txt", b"hang"))
        v = dh.verdict(c.scan(fd))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "engine_timeout", False))
        r = c.lt.run(hook_client.check_fd(fd, BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))

    def test_engine_protocol_error_bad_frame_is_unscannable_and_blocks(self):
        bad_worker = self.write("bad_proto_worker.py", (
            "import os, socket, sys\n"
            f"sys.path.insert(0, {os.path.dirname(wb.__file__)!r})\n"
            "import ipc\n"
            "fd = int(sys.argv[sys.argv.index('--fd') + 1])\n"
            "sock = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "ipc.send_msg(sock, {'op': 'hello', 'v': ipc.PROTO, 'ok': True, 'sandbox': {'seccomp': True, 'rlimits': True, 'no_new_privs': True}, 'engines': ['sha256']})\n"
            "req, fds = ipc.recv_msg(sock, expect_fds=1)\n"
            "for rfd in fds: os.close(rfd)\n"
            "sock.sendall(bytes([0, 0, 0, 9]) + b'not-json!')\n"
            "os._exit(0)\n"
        ).encode())
        eng = wb.Engine(worker=bad_worker, timeout=10)
        h = Host(wd.Config(), engine=eng)
        self.addCleanup(h.close)
        c = self.client()
        p = self.write("proto.txt", b"bad protocol reply")
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "engine_protocol", False))
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))
        # Swapping back to the healthy worker recovers cleanly (no poisoned cache).
        eng.worker = wb.WORKER
        eng.kill()
        v2 = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v2["verdict"], v2["cached"]), ("clean", False))

    def test_engine_protocol_error_bad_verdict_schema_is_unscannable_and_blocks(self):
        bad_schema_worker = self.write("bad_schema_worker.py", (
            "import os, socket, sys\n"
            f"sys.path.insert(0, {os.path.dirname(wb.__file__)!r})\n"
            "import ipc\n"
            "fd = int(sys.argv[sys.argv.index('--fd') + 1])\n"
            "sock = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "ipc.send_msg(sock, {'op': 'hello', 'v': ipc.PROTO, 'ok': True, 'sandbox': {'seccomp': True, 'rlimits': True, 'no_new_privs': True}, 'engines': ['sha256']})\n"
            "while True:\n"
            "    req, fds = ipc.recv_msg(sock, expect_fds=1)\n"
            "    for rfd in fds: os.close(rfd)\n"
            "    ipc.send_msg(sock, {'op': 'result', 'v': ipc.PROTO, 'id': req['id'], 'ok': True, 'verdict': 'clean', 'detections': [], 'sha256': 'not-a-valid-sha256'})\n"
        ).encode())
        eng = wb.Engine(worker=bad_schema_worker, timeout=10)
        h = Host(wd.Config(), engine=eng)
        self.addCleanup(h.close)
        c = self.client()
        p = self.write("bad_schema.txt", b"invalid sha256 reply")
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "engine_protocol", False))
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "not fully scanned"))

    def test_engine_crash_escalating_to_unavailable_degrades_and_blocks(self):
        flag = os.path.join(self.tmp, "crashed_once")
        crash_then_die = self.write("crash_then_die.py", (
            "import os, socket, sys\n"
            f"sys.path.insert(0, {os.path.dirname(wb.__file__)!r})\n"
            "import ipc\n"
            f"flag = {flag!r}\n"
            "if os.path.exists(flag):\n"
            "    sys.exit(9)\n"
            "open(flag, 'w').close()\n"
            "fd = int(sys.argv[sys.argv.index('--fd') + 1])\n"
            "sock = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "ipc.send_msg(sock, {'op': 'hello', 'v': ipc.PROTO, 'ok': True, 'sandbox': {'seccomp': True, 'rlimits': True, 'no_new_privs': True}, 'engines': ['sha256']})\n"
            "req, fds = ipc.recv_msg(sock, expect_fds=1)\n"
            "for rfd in fds: os.close(rfd)\n"
            "os._exit(139)\n"
        ).encode())
        eng = wb.Engine(worker=crash_then_die, timeout=10)
        h = Host(wd.Config(), engine=eng)
        self.addCleanup(h.close)
        c = self.client()
        p = self.write("escalate.txt", b"crash then fail restart")
        # First scan: worker dies mid-scan -> unscannable / engine_crash.
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["reason_code"], v["cached"]), ("unscannable", "engine_crash", False))
        # Second scan: restart fails -> EngineUnavailable, State=degraded, Degraded signal, hook blocks.
        start = len(c.signals)
        self.assertError(c.scan(self.fd(p)), "EngineUnavailable")
        self.assertEqual(c.get("State").body[0].value, "degraded")
        self.assertIsNotNone(c.wait_signal("Degraded", start=start))
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "scanner degraded"))

    def test_engine_unavailable_degrades_signals_and_recovers(self):
        eng = wb.Engine(timeout=20)
        h = Host(wd.Config(), engine=eng)
        self.addCleanup(h.close)
        c = self.client()
        p = self.write("d.txt", b"degrade")
        self.assertEqual(dh.verdict(c.scan(self.fd(p)))["verdict"], "clean")
        self.assertEqual(len(h.svc.cache), 1)
        eng.worker = self.write("broken_worker.py", b"import sys\nsys.exit(5)\n")
        eng.kill()                                   # next scan must restart the worker, which fails
        start = len(c.signals)
        self.assertError(c.scan(self.fd(self.write("d2.txt", b"other"))), "EngineUnavailable")
        self.assertEqual(c.get("State").body[0].value, "degraded")
        sig = c.wait_signal("Degraded", start=start)
        self.assertIsNotNone(sig)
        self.assertIn("engine", sig[2][0])
        self.assertIsNotNone(c.wait_signal("PropertiesChanged", start=start))
        self.assertEqual(len(h.svc.cache), 0)       # dropped on degraded
        r = c.lt.run(hook_client.check_fd(self.fd(p), BUS.address, {}, timeout=10))
        self.assertEqual((r.allowed, r.reason), (False, "scanner degraded"))
        eng.worker = wb.WORKER
        v = dh.verdict(c.scan(self.fd(p)))
        self.assertEqual((v["verdict"], v["cached"]), ("clean", False))
        self.assertEqual(c.get("State").body[0].value, "ok")

    def test_engine_missing_at_start_starts_degraded(self):
        eng = wb.Engine(worker=self.write("broken.py", b"import sys\nsys.exit(5)\n"))
        h = Host(wd.Config(), engine=eng)
        self.addCleanup(h.close)
        c = self.client()
        self.assertEqual(c.get("State").body[0].value, "degraded")
        self.assertError(c.scan(self.fd(self.write("x.txt", b"x"))), "EngineUnavailable")

    def test_busy_when_queue_is_full(self):
        h = Host(wd.Config(max_pending=1), engine=SlowEngine(0.6))
        self.addCleanup(h.close)
        c = self.client()
        f1, f2 = self.fd(self.write("1.txt", b"1")), self.fd(self.write("2.txt", b"2"))

        async def both():
            import asyncio
            return await asyncio.gather(c.acall("Scan", "ha{sv}", [0, {}], [f1]),
                                        c.acall("Scan", "ha{sv}", [0, {}], [f2]))
        reps = c.lt.run(both())
        self.assertEqual(sorted(r.error_name or "" for r in reps), ["", dh.ERR + "Busy"])

    def test_timeout_when_queued_too_long(self):
        h = Host(wd.Config(max_pending=4, queue_timeout=0.2), engine=SlowEngine(0.6))
        self.addCleanup(h.close)
        c = self.client()
        f1, f2 = self.fd(self.write("1.txt", b"1")), self.fd(self.write("2.txt", b"2"))

        async def both():
            import asyncio
            return await asyncio.gather(c.acall("Scan", "ha{sv}", [0, {}], [f1]),
                                        c.acall("Scan", "ha{sv}", [0, {}], [f2]))
        self.assertEqual(sorted(r.error_name or "" for r in c.lt.run(both())), ["", dh.ERR + "Timeout"])


class Cli(Base):
    def test_serve_scan_sighup_sigterm(self):
        cfg = self.write("cfg.json", json.dumps({"allow_uids": [ME]}).encode())
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "wcos_dbus.py"), "serve", "--address",
                              BUS.address, "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, env=env)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        line = p.stdout.readline().decode()
        self.assertTrue(line.startswith("READY state=ok"), line + p.stderr.read().decode() if not line else line)
        c = self.client()
        self.assertEqual(dh.verdict(c.scan(self.fd(self.write("e.com", fx.eicar()))))["verdict"], "malicious")
        start = len(c.signals)
        p.send_signal(signal.SIGHUP)
        self.assertIsNotNone(c.wait_signal("DefinitionsChanged", timeout=10, start=start))
        reload_line = p.stdout.readline().decode().strip()       # one journal line per reload
        self.assertRegex(reload_line, r"^RELOAD signal=HUP defs_version=\S+ state=ok config=reloaded changed=none$")
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        p.stdout.close()
        p.stderr.close()
        rep = c.get("State")
        self.assertEqual(rep.message_type, MessageType.ERROR)    # name released

    def test_engine_that_cannot_start_is_logged_with_its_reason(self):
        # a rules path that does not exist: the engine refuses to start; the journal must say why
        cfg = self.write("cfg-bad.json", json.dumps({"allow_uids": [ME], "rules": ["/nonexistent/wcos.yar"]}).encode())
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "wcos_dbus.py"), "serve", "--address",
                              BUS.address, "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, env=env)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        out = []
        for _ in range(4):                      # STATE degraded ..., READY state=degraded ...
            line = p.stdout.readline().decode().strip()
            out.append(line)
            if line.startswith("READY"):
                break
        self.assertTrue(any(x.startswith("STATE degraded reason=engine refused to start: rule file or directory not found")
                            for x in out), out)
        self.assertTrue(out[-1].startswith("READY state=degraded defs_version="), out)
        self.assertIn("reason=engine refused to start", out[-1])
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        err = p.stderr.read().decode()
        p.stdout.close()
        p.stderr.close()
        self.assertIn("wcos-broker: engine start failed: engine refused to start: rule file or directory not found", err)
        self.assertIn("worker exit status 2", err)


class Policy(Base):
    POLICY = os.path.join(ROOT, "dbus", "org.wcos.Security1.conf")

    def test_policy_structure(self):
        root = ET.parse(self.POLICY).getroot()
        pols = {(p.get("user"), p.get("group"), p.get("context")): p for p in root.findall("policy")}
        default = pols[(None, None, "default")]
        self.assertEqual({(e.tag, tuple(sorted(e.attrib.items()))) for e in default},
                         {("deny", (("own", "org.wcos.Security1"),)),
                          ("deny", (("send_destination", "org.wcos.Security1"),))})
        for key in (("wcos-app", None, None), (None, "wcos-app", None)):
            rules = pols[key]
            self.assertTrue(all(e.tag == "allow" for e in rules))
            self.assertEqual(sorted(e.get("send_member") for e in rules), ["Get", "GetAll", "Scan"])
            self.assertFalse(any(e.get("own") for e in rules))
        owners = [k for k, p in pols.items() if any(e.tag == "allow" and e.get("own") for e in p)]
        self.assertEqual(owners, [("root", None, None)])

    def test_policy_enforced_by_dbus_daemon(self):
        """Run a daemon with the shipped policy, our account standing in for wcos-app."""
        if ME == 0:
            self.skipTest("running as root; the policy deliberately allows root to own the name")
        me, mygroup = pwd.getpwuid(ME).pw_name, grp.getgrgid(MYGID).gr_name
        with open(self.POLICY, encoding="utf-8") as f:
            text = f.read().replace('user="wcos-app"', f'user="{me}"').replace('group="wcos-app"', f'group="{mygroup}"')
        pol = self.write("policy.conf", text.encode())
        strict = private_bus.PrivateBus(f"<include>{pol}</include>")
        strict.start()
        self.addCleanup(strict.stop)
        c = dh.Client(strict.address)
        self.addCleanup(c.close)
        # As wcos-app we must not be able to own the name.
        with self.assertRaises(Exception):
            c.lt.run(c.bus.request_name(dh.NAME))
        # Grant ownership to our account in a second copy, as the broker (root) would have it.
        owner_pol = self.write("owner.conf", (text.replace(
            "<policy context=\"default\">",
            f"<policy user=\"{me}\"><allow own=\"org.wcos.Security1\"/></policy>\n  <policy context=\"default\">")).encode())
        bus2 = private_bus.PrivateBus(f"<include>{owner_pol}</include>")
        bus2.start()
        self.addCleanup(bus2.stop)
        h = Host(wd.Config(broker_uid=OTHER_UID, allow_uids=[ME]), engine=SlowEngine(0), address=bus2.address)
        self.addCleanup(h.close)
        c2 = dh.Client(bus2.address)
        self.addCleanup(c2.close)
        self.assertEqual(dh.verdict(c2.scan(self.fd(self.write("a.txt", b"a"))))["verdict"], "clean")
        self.assertEqual(c2.get("State").body[0].value, "ok")
        self.assertEqual(c2.call("GetAll", "s", [dh.IFACE], iface="org.freedesktop.DBus.Properties").message_type,
                         MessageType.METHOD_RETURN)
        for member, sig, body, iface in (("ScanPath", "sa{sv}", ["/etc/hostname", {}], dh.IFACE),
                                         ("Introspect", "", [], "org.freedesktop.DBus.Introspectable"),
                                         ("Set", "ssv", [dh.IFACE, "State", Variant("s", "ok")],
                                          "org.freedesktop.DBus.Properties")):
            rep = c2.call(member, sig, body, iface=iface)
            self.assertError(rep, "org.freedesktop.DBus.Error.AccessDenied")


if __name__ == "__main__":
    unittest.main(verbosity=1)
