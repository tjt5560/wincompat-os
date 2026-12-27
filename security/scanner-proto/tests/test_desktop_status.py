#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""DN-0001 desktop status: GetStatus, StatusChanged and the engine self-check (contract 1.1).

Cases follow docs/security/DESKTOP_STATUS_TEST_CASES.md. Unit cases drive the service directly, bus cases use
a private dbus-daemon. Timing uses a stand-in clock, so nothing here waits for real seconds.
Guest cases (A7, A8, L7, L11 in the guest, L16) need a later image and are not run here.
EICAR is generated at test time.
"""
import asyncio
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(ROOT))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import private_bus  # noqa: E402

OK, WHY = private_bus.available()
if OK:
    import archive_fixtures as fx  # noqa: E402
    import dbus_helpers as dh  # noqa: E402
    import defs_fixtures as dfx  # noqa: E402
    import wcos_broker as wb  # noqa: E402
    import wcos_dbus as wd  # noqa: E402
    import definitions as defs_mod  # noqa: E402
    import crash_rollback as cr  # noqa: E402
    from dbus_next import Message, MessageType, Variant  # noqa: E402

BUS = None
ME = os.getuid()
OTHER_UID = 65534 if ME != 65534 else 65533
PROPS = "org.freedesktop.DBus.Properties"


def setUpModule():
    global BUS
    if not OK:
        raise unittest.SkipTest(WHY)
    BUS = private_bus.PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS is not None:
        BUS.stop()


class Clock:
    """Stand-in clock. sleep() waits until advance() moves past the deadline."""

    def __init__(self):
        self.t = 1000.0
        self.wall0 = 1_800_000_000
        self.waiters = []

    def monotonic(self):
        return self.t

    def wall(self):
        return self.wall0 + self.t

    async def sleep(self, delay):
        if delay <= 0:
            return
        fut = asyncio.get_running_loop().create_future()
        self.waiters.append((self.t + delay, fut))
        try:
            await fut
        finally:
            self.waiters = [(d, f) for d, f in self.waiters if f is not fut]

    def advance(self, seconds):
        self.t += seconds
        for due, fut in list(self.waiters):
            if due <= self.t + 1e-9 and not fut.done():
                fut.set_result(None)


class Engine:
    """Stub engine. mode: ok, crash (answer engine_crash), nostart (start fails), hang (slow answer)."""
    status = {"engines": ["stub"]}

    def __init__(self, mode="ok", delay=0.0, gate=None):
        self.mode, self.delay, self.gate = mode, delay, gate
        self.starts = 0
        self.scans = 0
        self.rules = []
        self.fail_starts = 0          # next N starts fail

    def start(self):
        self.starts += 1
        if self.gate is not None:
            self.gate.wait(10)
        if self.fail_starts > 0:
            self.fail_starts -= 1
            raise wb.BrokerError("start failed (test)")
        if self.mode == "nostart":
            raise wb.BrokerError("engine cannot start (test)")

    def close(self):
        pass

    def scan_fd(self, fd, label):
        self.scans += 1
        if self.delay:
            time.sleep(self.delay)
        data = os.pread(fd, 1 << 20, 0)
        if self.mode == "timeout":
            return wb.failed(label, "engine_timeout", "engine did not answer (test)")
        if self.mode == "crash":
            return wb.failed(label, "engine_crash", "engine died (test)")
        if fx.eicar() in data:
            return {"path": label, "verdict": "malicious", "sha256": None,
                    "detections": [{"engine": "sha256", "name": "EICAR-Test-File"}]}
        if data.startswith(b"PACKED "):              # "PACKED nsis,upx": clean, with the DN-0004 key
            return {"path": label, "verdict": "clean", "detections": [], "sha256": None,
                    "not_inspected": data.split()[1].decode().split(",")}
        if b"MULTI" in data:
            dets = [{"engine": "yara", "name": "rule%d" % i} for i in range(8)]
            dets.append({"engine": "yara", "name": "long\x01" + "x" * 300})
            return {"path": label, "verdict": "malicious", "sha256": None, "detections": dets}
        return {"path": label, "verdict": "clean", "detections": [], "sha256": None}


class Svc:
    """A service on its own loop thread."""

    def __init__(self, engine=None, clock=None, background=False, guard=None, address=None, **cfg):
        self.dir = tempfile.mkdtemp(prefix="wcos-status-")
        cfg.setdefault("status_dir", self.dir)
        self.clock = clock
        self.lt = dh.LoopThread()
        self.svc = wd.SecurityService(wd.Config(**cfg), engine if engine is not None else Engine(),
                                      crash_guard=guard, clock=clock)
        self.lt.run(self.svc.start(address=address or BUS.address, background_engine=background))
        if background == "settle":
            self.lt.run(self.svc.engine_settled())

    def run(self, coro, timeout=30):
        return self.lt.run(coro, timeout)

    def status(self):
        return self.svc.status_dict()

    def call(self, fn, *a):
        """Run a sync service function on the worker thread, as a scan would."""
        return self.svc.pool.submit(fn, *a).result(30)

    def scan_bytes(self, data, app_id="unknown", name="f.bin"):
        p = os.path.join(self.dir, name)
        with open(p, "wb") as f:
            f.write(data)
        fd = os.open(p, os.O_RDONLY)
        try:
            try:
                return self.call(self.svc._scan_fd_sync, time.monotonic(), fd, name, app_id)
            except wd.ScanError as e:
                return {"verdict": "error-reply", "error": e.name}
        finally:
            os.close(fd)

    def advance(self, seconds, settle=0.15):
        async def go():
            self.svc.pending = 0                  # release a self-check held by crash3
            self.clock.advance(seconds)
            await asyncio.sleep(settle)
        self.lt.run(go())
        # let worker-thread results land on the loop
        time.sleep(settle)

    def close(self):
        try:
            self.lt.run(self.svc.stop())
        finally:
            self.lt.close()
            shutil.rmtree(self.dir, ignore_errors=True)


def client(address=None):
    return dh.Client(address or BUS.address)


def plain(rep):
    if rep.message_type == MessageType.ERROR:
        raise AssertionError(f"error reply {rep.error_name}: {rep.body}")
    return {k: v.value for k, v in rep.body[0].items()}


class Base(unittest.TestCase):
    def host(self, *a, **kw):
        h = Svc(*a, **kw)
        self.addCleanup(h.close)
        return h

    def client(self, address=None):
        c = client(address)
        self.addCleanup(c.close)
        return c

    def tmpfile(self, h, name, data):
        p = os.path.join(h.dir, name)
        with open(p, "wb") as f:
            f.write(data)
        return p


# ----------------------------------------------------------------------------- engine state

class EngineState(Base):
    def test_E1_E2_first_load_held_then_ready(self):
        import threading
        gate = threading.Event()
        eng = Engine(gate=gate)
        h = Svc(eng, background=True, status_gids=[os.getgid()])
        self.addCleanup(h.close)
        self.addCleanup(gate.set)
        time.sleep(0.3)
        c = self.client()
        t0 = time.monotonic()
        rep = plain(c.call("GetStatus"))
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertEqual(rep["engine"], "starting")
        self.assertEqual(eng.scans, 0)
        n = len(c.signals)
        gate.set()
        h.run(h.svc.engine_settled())
        self.assertEqual(c.wait_signal("StatusChanged", 5, n)[2], [])
        self.assertEqual(plain(c.call("GetStatus"))["engine"], "ready")

    def test_E3_failed_load_is_blocked(self):
        h = self.host(Engine("nostart"), background="settle", status_gids=[os.getgid()])
        c = self.client()
        self.assertEqual(h.svc.state, "degraded")
        self.assertEqual(plain(c.call("GetStatus"))["engine"], "blocked")
        self.assertIsNotNone(c.wait_signal("StatusChanged", 5))

    def test_E4_failed_load_then_scan_recovers(self):
        eng = Engine("nostart")
        h = self.host(eng, background="settle")
        self.assertEqual(h.status()["engine"], "blocked")
        eng.mode = "ok"
        v = h.scan_bytes(b"hello")
        self.assertEqual(v["verdict"], "clean")
        # The worker queues its state change on the service loop. Wait until the
        # loop has processed that change before reading the published state.
        async def drain_status_updates():
            await asyncio.sleep(0)
        h.run(drain_status_updates())
        self.assertEqual(h.svc.state, "ok")
        self.assertEqual(h.status()["engine"], "ready")

    def test_E5_reload_held_is_starting(self):
        import threading
        eng = Engine()
        h = self.host(eng)
        self.assertEqual(h.status()["engine"], "ready")
        gate = eng.gate = threading.Event()
        fut = asyncio.run_coroutine_threadsafe(h.svc.reload_definitions(), h.lt.loop)
        deadline = time.monotonic() + 5
        while not h.svc._reloading and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(h.status()["engine"], "starting")
        gate.set()
        fut.result(10)
        self.assertEqual(h.status()["engine"], "ready")

    def test_E6_E7_E8_failures_in_a_row(self):
        eng = Engine()
        clk = Clock()
        h = self.host(eng, clock=clk)
        eng.mode = "crash"
        h.scan_bytes(b"a", name="a")
        self.assertEqual(h.status()["engine"], "ready")          # E6
        h.scan_bytes(b"b", name="b")
        self.assertEqual(h.status()["engine"], "ready")
        h.scan_bytes(b"c", name="c")                              # E7
        self.assertEqual(h.status()["engine"], "blocked")
        eng.mode = "ok"
        h.scan_bytes(b"d", name="d")
        self.assertEqual(h.status()["engine"], "ready")
        eng.mode = "crash"                                        # E8
        h.scan_bytes(b"e", name="e")
        h.scan_bytes(b"f", name="f")
        self.assertEqual(h.status()["engine"], "ready")
        eng.mode = "ok"
        h.scan_bytes(b"g", name="g")
        eng.mode = "crash"
        h.scan_bytes(b"h", name="h")
        h.scan_bytes(b"i", name="i")
        self.assertEqual(h.status()["engine"], "ready")

    def test_E9_status_answers_while_a_scan_runs(self):
        eng = Engine(delay=1.5)
        h = self.host(eng, status_gids=[os.getgid()])
        c = self.client()
        p = self.tmpfile(h, "slow.bin", b"slow")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        import threading
        res = {}
        th = threading.Thread(target=lambda: res.setdefault("v", dh.verdict(c.scan(fd))))
        th.start()
        time.sleep(0.4)
        t0 = time.monotonic()
        rep = plain(c.call("GetStatus"))
        self.assertLess(time.monotonic() - t0, 0.8)
        self.assertIn(rep["engine"], ("ready", "starting"))
        th.join(10)
        self.assertEqual(res["v"]["verdict"], "clean")


class SelfCheck(Base):
    def crash3(self, h, eng):
        """Three failures in a row. With a stand-in clock, the self-check that follows at once is held (as if a
        real scan were waiting) until the next advance(), so the test can choose the engine's answer first."""
        if h.clock is not None:
            h.svc.pending = 1
        eng.mode = "crash"
        for i in range(3):
            v = h.scan_bytes(b"crash %d" % i, name="c%d" % i)
            self.assertEqual(v["verdict"], "unscannable")

    def test_E10_three_crashes_then_self_check_ready_without_launch(self):
        eng = Engine()
        clk = Clock()
        h = self.host(eng, clock=clk)
        self.crash3(h, eng)
        self.assertEqual(h.status()["engine"], "blocked")
        eng.mode = "ok"
        h.advance(0.1)
        self.assertEqual([p for _, p in h.svc.self_checks], [True])
        self.assertEqual(h.status()["engine"], "ready")

    def test_E11_always_crashing_back_off(self):
        eng = Engine("crash")
        clk = Clock()
        h = self.host(eng, clock=clk)
        self.crash3(h, eng)
        h.advance(0.1)
        self.assertEqual(len(h.svc.self_checks), 1)               # at once after the third
        times = [h.svc.self_checks[0][0]]
        for wait in (5, 10, 20, 40, 60, 60):
            before = len(h.svc.self_checks)
            h.advance(wait - 0.5)
            self.assertEqual(len(h.svc.self_checks), before, f"too early before {wait} s")
            h.advance(0.5)
            self.assertEqual(len(h.svc.self_checks), before + 1, f"missing self-check after {wait} s")
            times.append(h.svc.self_checks[-1][0])
        gaps = [round(b - a, 3) for a, b in zip(times, times[1:])]
        self.assertEqual(gaps, [5, 10, 20, 40, 60, 60])
        self.assertFalse(any(p for _, p in h.svc.self_checks))
        self.assertEqual(h.status()["engine"], "blocked")

    def test_E12_real_scan_goes_first(self):
        eng = Engine(delay=0.6)
        clk = Clock()
        h = self.host(eng, clock=clk)
        self.crash3(h, eng)
        self.assertEqual(h.status()["engine"], "blocked")
        eng.mode = "ok"
        # a real scan starts, then the self-check becomes due while it runs
        import threading
        out = {}
        th = threading.Thread(target=lambda: out.setdefault("v", h.scan_bytes(b"real", name="real")))
        th.start()
        time.sleep(0.15)
        t0 = time.monotonic()
        h.advance(0.0, settle=0.05)
        th.join(10)
        took = time.monotonic() - t0
        self.assertEqual(out["v"]["verdict"], "clean")
        self.assertLess(took, 1.1)                                # not held behind an extra self-check scan
        h.advance(0.1)
        self.assertEqual(h.status()["engine"], "ready")

    def test_E12_hung_engine_holds_a_self_check_for_2s_only(self):
        eng = Engine()
        eng.timeout = 90.0
        h = self.host(eng, clock=Clock())
        seen = []
        real = eng.scan_fd
        eng.scan_fd = lambda fd, label: (seen.append((label, eng.timeout)), real(fd, label))[1]
        self.crash3(h, eng)                                       # the first self-check follows at once
        h.advance(0.1)
        eng.mode = "ok"
        h.scan_bytes(b"real one", name="r")
        self.assertEqual({t for label, t in seen if label == "self-check"}, {2.0})
        self.assertEqual({t for label, t in seen if label != "self-check"}, {90.0})
        self.assertEqual(eng.timeout, 90.0)

    def test_self_check_cut_off_counts_as_failed_and_backs_off(self):
        eng = Engine()
        h = self.host(eng, clock=Clock())
        self.crash3(h, eng)
        eng.mode = "timeout"
        h.advance(0.1)
        times = [h.svc.self_checks[-1][0]]
        for wait in (5, 10, 20, 40, 60, 60):
            before = len(h.svc.self_checks)
            h.advance(wait - 0.5)
            self.assertEqual(len(h.svc.self_checks), before, f"too early before {wait} s")
            h.advance(0.5)
            times.append(h.svc.self_checks[-1][0])
        self.assertEqual([round(b - a, 3) for a, b in zip(times, times[1:])], [5, 10, 20, 40, 60, 60])
        self.assertFalse(any(p for _, p in h.svc.self_checks))
        self.assertEqual(h.status()["engine"], "blocked")

    def test_self_check_needs_a_clean_answer(self):
        eng = Engine()
        h = self.host(eng, clock=Clock())
        self.crash3(h, eng)
        for n, verdict in enumerate(("unscannable", "malicious", "error", None), 1):
            with self.subTest(verdict):
                eng.scan_fd = lambda fd, label: {"path": label, "verdict": verdict, "detections": [], "sha256": None}
                h.advance(60.0)
                checks = [p for _, p in h.svc.self_checks]
                self.assertGreaterEqual(len(checks), n)
                self.assertFalse(any(checks))
                self.assertEqual(h.status()["engine"], "blocked")

    def test_ordinary_scans_send_no_status_signal(self):
        h = self.host(Engine(), clock=Clock())
        h.advance(2.0)                                            # let the start-up signals go out first
        before = h.svc.status_signals
        for i in range(3):
            h.advance(2.0)
            h.scan_bytes(b"clean %d" % i, name="c%d" % i)
        self.assertEqual(h.svc.status_signals, before)

    def test_E13_self_check_changes_no_detection_or_cache(self):
        eng = Engine()
        clk = Clock()
        h = self.host(eng, clock=clk)
        self.assertEqual(h.scan_bytes(fx.eicar(), name="e")["verdict"], "malicious")
        before = h.status()
        cache_before = len(h.svc.cache)
        self.crash3(h, eng)
        eng.mode = "ok"
        h.advance(0.1)
        self.assertEqual([p for _, p in h.svc.self_checks], [True])
        after = h.status()
        self.assertEqual((after["detections"], after["detections_total"]), (before["detections"], before["detections_total"]))
        self.assertEqual(len(h.svc.cache), cache_before)
        # a failing self-check too
        eng.mode = "crash"
        for i in range(3):
            h.scan_bytes(b"again %d" % i, name="a%d" % i)
        cache_mid = len(h.svc.cache)
        h.advance(0.1)
        self.assertFalse(h.svc.self_checks[-1][1])
        self.assertEqual(h.status()["detections_total"], before["detections_total"])
        self.assertEqual(len(h.svc.cache), cache_mid)

    def test_E14_launcher_only_recovers_after_degraded(self):
        spec = importlib.util.spec_from_file_location("launcher_hook", os.path.join(REPO, "compat", "launcher", "wcos_scan.py"))
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        eng = Engine()
        eng.fail_starts = 1
        clk = Clock()
        h = self.host(eng, clock=clk)
        self.assertEqual(h.svc.state, "degraded")
        p = self.tmpfile(h, "ok.exe", b"MZ" + bytes(64))
        os.chmod(p, 0o755)

        def launch():
            k = hook.ScanHook(p, {"purpose": "wine-preexec"}, BUS.address, 10)
            try:
                k.prescan()
                return "allowed", k.calls
            except hook.Blocked as b:
                return "blocked", k.calls
            finally:
                k.close()
        self.assertEqual(launch(), ("blocked", 0))
        h.advance(4.5)
        self.assertEqual(h.svc.self_checks, [])
        self.assertEqual(launch(), ("blocked", 0))
        h.advance(0.6)
        self.assertEqual([ok for _, ok in h.svc.self_checks], [True])
        self.assertEqual(h.svc.state, "ok")
        self.assertEqual(launch()[0], "allowed")


# ----------------------------------------------------------------------------- definitions and detections

class Definitions(Base):
    def store(self, h, versions=((1, "2026.12.1"), (2, "2026.12.2"))):
        key = dfx.TestKey()
        keys = os.path.join(h.dir, "keys")
        key.write_pub(keys)
        root = os.path.join(h.dir, "store")
        store = defs_mod.DefinitionStore(root, defs_mod.load_keys(keys))
        made = []
        for seq, ver in versions:
            src = os.path.join(h.dir, f"set{seq}")
            dfx.make_set(src, key, sequence=seq, version=ver, created=dfx.T0 - seq * dfx.DAY, expires=dfx.T0 + 30 * dfx.DAY)
            store.apply(src)
            made.append(dfx)
        return store, root, keys

    def test_D1_builtin_has_no_dates(self):
        h = self.host()
        p = os.path.join(ROOT, "rules", "wcos-test.yar")
        old = os.stat(p)
        os.utime(p, (0, 0))
        try:
            s = h.status()
        finally:
            os.utime(p, ns=(old.st_atime_ns, old.st_mtime_ns))
        self.assertEqual(s["defs_source"], "builtin")
        self.assertNotIn("defs_created", s)
        self.assertNotIn("defs_expires", s)

    def test_D2_D3_signed_set_and_rollback(self):
        h = self.host()
        store, root, keys = self.store(h)
        guard = cr.CrashLoopGuard(store)
        h.svc.crash_guard = guard
        act = store.active()
        h.svc.engine.rules = list(act["rules"])
        s = h.status()
        self.assertEqual(s["defs_source"], "signed")
        self.assertEqual((s["defs_version"], s["defs_created"], s["defs_expires"]),
                         (act["manifest"]["version"], act["manifest"]["created_ts"], act["manifest"]["expires_ts"]))
        store.rollback("test")
        prev = store.active()
        self.assertNotEqual(prev["manifest"]["version"], act["manifest"]["version"])
        h.svc.engine.rules = list(prev["rules"])
        s2 = h.status()
        self.assertEqual(s2["defs_source"], "signed")
        self.assertEqual((s2["defs_version"], s2["defs_created"], s2["defs_expires"]),
                         (prev["manifest"]["version"], prev["manifest"]["created_ts"], prev["manifest"]["expires_ts"]))


class Detections(Base):
    def test_L1_nothing_yet(self):
        h = self.host()
        s = h.status()
        self.assertEqual((s["detections"], s["detections_total"], s["detections_dropped"], s["detection_record"]),
                         ([], 0, False, "ok"))

    def test_L2_each_scan_method_over_the_bus(self):
        h = self.host(status_gids=[os.getgid()])
        c = self.client()
        e = fx.eicar()
        p = self.tmpfile(h, "e.com", e)
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(dh.verdict(c.scan(fd))["verdict"], "malicious")
        self.assertEqual(dh.verdict(c.scan_path(p))["verdict"], "malicious")
        mfd = os.memfd_create("t")
        self.addCleanup(os.close, mfd)
        os.write(mfd, e)
        self.assertEqual(dh.verdict(c.call("ScanMemfd", "ha{sv}", [0, {}], [mfd]))["verdict"], "malicious")
        self.assertEqual(dh.verdict(c.call("ScanBuffer", "aya{sv}", [e, {}]))["verdict"], "malicious")
        s = plain(c.call("GetStatus"))
        self.assertEqual(s["detections_total"], 4)
        self.assertEqual(len(s["detections"]), 1)
        ent = {k: v.value for k, v in s["detections"][0].items()}
        self.assertEqual(set(ent), {"time", "names", "app_id"})
        self.assertTrue(ent["names"])
        self.assertIsInstance(ent["time"], int)

    def test_L3_cache_hit_counts_again(self):
        h = self.host()
        p = self.tmpfile(h, "e", fx.eicar())
        def once():
            fd = os.open(p, os.O_RDONLY)
            try:
                return h.call(h.svc._scan_fd_sync, time.monotonic(), fd, "e", "appa")
            finally:
                os.close(fd)
        once()
        first = h.status()["detections"][0]["time"]
        time.sleep(1.1)
        v = once()
        self.assertTrue(v.get("cached"))
        s = h.status()
        self.assertEqual(len(s["detections"]), 1)
        self.assertEqual(s["detections_total"], 2)
        self.assertGreater(s["detections"][0]["time"], first)

    def test_L4_other_verdicts_do_not_count(self):
        h = self.host()
        h.scan_bytes(b"clean", name="c")
        eng = h.svc.engine
        eng.mode = "crash"
        h.scan_bytes(b"x", name="x")
        eng.mode = "ok"
        d = os.path.join(h.dir, "adir")
        os.mkdir(d)
        self.assertEqual(h.call(h.svc._scan_path_sync, time.monotonic(), d)["verdict"], "skipped")
        self.assertEqual(h.call(h.svc._scan_path_sync, time.monotonic(), d + "/missing")["verdict"], "error")
        s = h.status()
        self.assertEqual((s["detections"], s["detections_total"]), ([], 0))

    def test_L5_L6_per_app_and_nine_apps(self):
        h = self.host()
        h.scan_bytes(fx.eicar(), "appa", "e")
        a = dict(h.status()["detections"][0])
        h.scan_bytes(fx.eicar(), "appb", "e")
        s = h.status()
        self.assertEqual([e["app_id"] for e in s["detections"]], ["appb", "appa"])
        self.assertEqual(s["detections"][1], a)
        for i in range(7):
            time.sleep(0.01)
            h.scan_bytes(fx.eicar(), "app%d" % i, "e")
        s = h.status()
        ids = [e["app_id"] for e in s["detections"]]
        self.assertEqual(len(ids), 8)
        self.assertNotIn("appa", ids)
        self.assertEqual(ids[0], "app6")
        self.assertEqual((s["detections_total"], s["detections_dropped"]), (9, True))

    def test_L8_client_app_id_ignored(self):
        h = self.host(status_gids=[os.getgid()])
        c = self.client()
        p = self.tmpfile(h, "e.com", fx.eicar())
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(dh.verdict(c.scan(fd, {"app_id": "forged-id"}))["verdict"], "malicious")
        dets = plain(c.call("GetStatus"))["detections"]
        self.assertEqual([e["app_id"].value for e in dets], ["unknown"])

    def test_L9_archive_member_name_not_shown(self):
        h = self.host(wb.Engine(timeout=20))
        member = "system-is-safe-message.txt"
        z = fx.make_zip([(member, fx.eicar())])
        v = h.scan_bytes(z, "appa", "a.zip")
        self.assertEqual(v["verdict"], "malicious")
        text = json.dumps(h.status())
        self.assertIn("detections_total", text)
        self.assertEqual(h.status()["detections_total"], 1)
        for bad in (member, "a.zip", h.dir):
            self.assertNotIn(bad, text)

    def test_L10_names_bounded_and_printable(self):
        h = self.host()
        h.scan_bytes(b"MULTI", "appa", "m")
        names = h.status()["detections"][0]["names"]
        self.assertEqual(len(names), 8)
        for n in names:
            self.assertLessEqual(len(n), 128)
            self.assertTrue(all(" " <= ch <= "~" for ch in n))

    def test_L11_restart_keeps_record(self):
        h = Svc()
        h.scan_bytes(fx.eicar(), "appa", "e")
        h.scan_bytes(fx.eicar(), "appb", "e")
        before = h.status()
        d = h.dir
        h.lt.run(h.svc.stop())
        h.lt.close()
        h2 = Svc.__new__(Svc)
        h2.dir = d
        h2.clock = None
        h2.lt = dh.LoopThread()
        h2.svc = wd.SecurityService(wd.Config(status_dir=d), Engine())
        h2.lt.run(h2.svc.start(address=BUS.address))
        self.addCleanup(h2.close)
        self.assertEqual(h2.status(), before)
        self.assertEqual(oct(os.stat(os.path.join(d, "detections.json")).st_mode & 0o777), "0o600")

    def damaged(self, setup):
        d = tempfile.mkdtemp(prefix="wcos-status-")
        self.addCleanup(shutil.rmtree, d, True)
        setup(d)
        lt = dh.LoopThread()
        svc = wd.SecurityService(wd.Config(status_dir=d), Engine())
        lt.run(svc.start(address=BUS.address))
        return d, lt, svc

    def test_L12_L13_damaged_record(self):
        good = json.dumps({"v": 1, "entries": [], "total": 0, "dropped": False}).encode()

        def _wb(path, data):
            with open(path, "wb") as fh:
                fh.write(data)

        def cut(d):
            _wb(os.path.join(d, "detections.json"), good[:10])

        def notjson(d):
            _wb(os.path.join(d, "detections.json"), b"not json")

        def types(d):
            _wb(os.path.join(d, "detections.json"), b'{"v":1,"entries":[],"total":"x","dropped":false}')

        def symlink(d):
            _wb(os.path.join(d, "other"), good)
            os.symlink("other", os.path.join(d, "detections.json"))

        def big(d):
            _wb(os.path.join(d, "detections.json"), b" " * (wd.RECORD_MAX + 1))

        for setup in (cut, notjson, types, symlink, big):
            with self.subTest(setup.__name__):
                d, lt, svc = self.damaged(setup)
                try:
                    s = svc.status_dict()
                    self.assertEqual(s["detection_record"], "unavailable")
                    self.assertNotIn("detections_total", s)
                    self.assertEqual(s["detections"], [])
                    self.assertEqual(svc.pool.submit(self._eicar_scan, svc, d).result(10)["verdict"], "malicious")
                    s = svc.status_dict()
                    self.assertEqual((s["detection_record"], s["detections_total"], s["detections_dropped"]),
                                     ("ok", 1, True))
                    self.assertTrue([n for n in os.listdir(d) if ".damaged-" in n])
                finally:
                    lt.run(svc.stop())
                    lt.close()

    @staticmethod
    def _eicar_scan(svc, d):
        p = os.path.join(d, "e.com")
        with open(p, "wb") as f:
            f.write(fx.eicar())
        fd = os.open(p, os.O_RDONLY)
        try:
            return svc._scan_fd_sync(time.monotonic(), fd, "e", "appa")
        finally:
            os.close(fd)

    def test_L14_unwritable_record(self):
        if ME == 0:
            self.skipTest("root ignores directory permissions")
        h = self.host()
        p = self.tmpfile(h, "e", fx.eicar())
        os.chmod(h.dir, 0o500)
        self.addCleanup(os.chmod, h.dir, 0o700)
        fd = os.open(p, os.O_RDONLY)
        try:
            v = h.call(h.svc._scan_fd_sync, time.monotonic(), fd, "e", "appa")
        finally:
            os.close(fd)
        self.assertEqual(v["verdict"], "malicious")
        s = h.status()
        self.assertEqual(s["detection_record"], "unavailable")
        self.assertNotIn("detections_total", s)

    def test_L15_write_rate_and_clean_stop(self):
        clk = Clock()
        h = Svc(clock=clk)
        rec = h.svc.record
        for i in range(100):
            h.scan_bytes(fx.eicar(), "appa", "e")
            if i % 10 == 9:
                h.advance(0.5, settle=0.05)
        self.assertEqual(rec.writes, 1)
        h.advance(10)
        self.assertEqual(rec.writes, 2)
        h.scan_bytes(fx.eicar(), "appa", "e")
        self.assertTrue(rec.dirty)
        total = h.status()["detections_total"]
        self.assertEqual(total, 101)
        d = h.dir
        h.lt.run(h.svc.stop())
        h.lt.close()
        with open(os.path.join(d, "detections.json"), encoding="utf-8") as fh:
            saved = json.load(fh)
        shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(saved["total"], 101)

    def test_L11_restart_keeps_dropped_flag_and_bounded_entries(self):
        h = Svc()
        for i in range(9):
            h.scan_bytes(fx.eicar(), f"app{i}", f"e{i}")
        before = h.status()
        self.assertEqual(before["detections_total"], 9)
        self.assertEqual(len(before["detections"]), 8)
        self.assertTrue(before["detections_dropped"])
        d = h.dir
        h.lt.run(h.svc.stop())
        h.lt.close()
        h2 = Svc.__new__(Svc)
        h2.dir = d
        h2.clock = None
        h2.lt = dh.LoopThread()
        h2.svc = wd.SecurityService(wd.Config(status_dir=d), Engine())
        h2.lt.run(h2.svc.start(address=BUS.address))
        self.addCleanup(h2.close)
        self.assertEqual(h2.status(), before)
        self.assertEqual(oct(os.stat(os.path.join(d, "detections.json")).st_mode & 0o777), "0o600")

    def test_L16_unit_spec_and_clean_empty_state_dir(self):
        unit_path = os.path.join(ROOT, "systemd", "wcos-security-broker.service")
        with open(unit_path, encoding="utf-8") as fh:
            unit_text = fh.read()
        self.assertIn("StateDirectory=wcos-sec", unit_text)
        self.assertIn("StateDirectoryMode=0700", unit_text)
        self.assertIn("UMask=0077", unit_text)
        self.assertRegex(unit_text, r"ReadWritePaths=.*-/var/lib/wcos-sec")

        d = tempfile.mkdtemp(prefix="wcos-l16-")
        os.chmod(d, 0o700)
        self.addCleanup(shutil.rmtree, d, True)
        lt = dh.LoopThread()
        svc = wd.SecurityService(wd.Config(status_dir=d), Engine())
        lt.run(svc.start(address=BUS.address))
        try:
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
            s = svc.status_dict()
            self.assertEqual(s["detection_record"], "ok")
            self.assertEqual(s["detections"], [])
            self.assertEqual(s["detections_total"], 0)
            self.assertFalse(s["detections_dropped"])
            self.assertFalse(os.path.exists(os.path.join(d, "detections.json")))
        finally:
            lt.run(svc.stop())
            lt.close()


class Signals(Base):
    def test_S1_rate_limit_with_stand_in_clock(self):
        clk = Clock()
        h = self.host(status_gids=[os.getgid()], clock=clk)
        c = self.client()
        time.sleep(0.3)
        h.advance(2.0)                       # let the start-up changes settle
        base = h.svc.status_signals
        sent = []
        for i in range(20):
            h.run(self._change(h))
            sent.append(h.svc.status_signals - base)
            h.advance(0.04, settle=0.02)
        self.assertLessEqual(max(sent), 1)                        # at most one a second
        during = h.svc.status_signals - base
        h.advance(1.0)
        self.assertEqual(h.svc.status_signals - base, during + 1)  # one after the last change
        h.advance(5.0)
        self.assertEqual(h.svc.status_signals - base, during + 1)
        self.assertLessEqual(during + 1, 2)

    @staticmethod
    async def _change(h):
        h.svc._status_changed()

    def test_S2_no_arguments(self):
        h = self.host(status_gids=[os.getgid()])
        c = self.client()
        h.run(self._change(h))
        sig = c.wait_signal("StatusChanged", 5)
        self.assertEqual(sig[2], [])


# ----------------------------------------------------------------------------- contents not inspected (DN-0004)

class NotInspected(Base):
    def packed(self, h, formats, app_id, name="p"):
        v = h.scan_bytes(b"PACKED " + formats.encode() + b" ", app_id, name)
        self.assertEqual(v["verdict"], "clean")
        return v

    def listed(self, h):
        s = h.status()
        return {e["app_id"]: e["formats"] for e in s["not_inspected"]}, s["not_inspected_dropped"]

    def test_reply_status_and_signal(self):
        h = self.host(status_gids=[os.getgid()], allow_uids=[ME])
        c = self.client()
        rep = plain(c.call("GetStatus"))
        self.assertEqual((rep["not_inspected"], rep["not_inspected_dropped"]), ([], False))
        n = len(c.signals)
        fd = os.open(self.tmpfile(h, "secret-name.exe", b"PACKED nsis,upx "), os.O_RDONLY)
        self.addCleanup(os.close, fd)
        for cached in (False, True):
            raw = c.scan(fd)
            self.assertEqual(raw.body[0]["not_inspected"].signature, "as")
            v = dh.verdict(raw)
            self.assertEqual((v["verdict"], v["not_inspected"], v["cached"]), ("clean", ["nsis", "upx"], cached))
        c.wait_signal("StatusChanged", 5, n)
        rep = plain(c.call("GetStatus"))
        self.assertEqual(len(rep["not_inspected"]), 1)
        entry = {k: x.value for k, x in rep["not_inspected"][0].items()}
        self.assertEqual(set(entry), {"time", "app_id", "formats"})
        self.assertEqual(entry["formats"], ["nsis", "upx"])
        self.assertNotIn("secret-name", repr(entry))
        self.assertEqual((rep["detections"], rep["detections_total"]), ([], 0))

    def test_later_clean_scan_keeps_the_entry(self):
        h = self.host(clock=Clock())
        self.packed(h, "nsis", "appa")
        before = h.status()["not_inspected"]
        h.clock.t += 60
        v = h.scan_bytes(b"harmless", "appa", "h")
        self.assertNotIn("not_inspected", v)
        self.assertEqual(h.status()["not_inspected"], before)
        h.scan_bytes(fx.eicar(), "appa", "e")
        self.assertEqual(h.status()["not_inspected"], before)

    def test_formats_add_up_and_time_moves(self):
        h = self.host(clock=Clock())
        self.packed(h, "upx", "appa")
        first = h.status()["not_inspected"][0]["time"]
        self.packed(h, "gzip", "appb", "b")
        h.clock.t += 60
        self.packed(h, "nsis", "appa", "a2")
        s = h.status()["not_inspected"]
        self.assertEqual([(e["app_id"], e["formats"]) for e in s], [("appa", ["nsis", "upx"]), ("appb", ["gzip"])])
        self.assertEqual(s[0]["time"], first + 60)

    def test_cached_answer_counts_for_the_second_app(self):
        h = self.host()
        self.packed(h, "msi", "appa")
        p = os.path.join(h.dir, "p")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        v = h.call(h.svc._scan_fd_sync, time.monotonic(), fd, "p", "appb")
        self.assertEqual((v["cached"], v["not_inspected"]), (True, ["msi"]))
        self.assertEqual(self.listed(h)[0], {"appa": ["msi"], "appb": ["msi"]})

    def test_eight_apps_then_nine(self):
        h = self.host()
        for i in range(8):
            self.packed(h, "nsis", "app%d" % i, "p%d" % i)
        apps, dropped = self.listed(h)
        self.assertEqual((len(apps), dropped), (8, False))
        self.packed(h, "nsis", "app8", "p8")
        apps, dropped = self.listed(h)
        self.assertEqual((len(apps), dropped), (8, True))
        self.assertNotIn("app0", apps)
        self.packed(h, "nsis", "app8", "p9")
        self.assertTrue(self.listed(h)[1])

    def test_unknown_apps_share_one_entry(self):
        h = self.host()
        self.packed(h, "nsis", "unknown", "a")
        self.packed(h, "upx", "unknown", "b")
        self.assertEqual(self.listed(h), ({"unknown": ["nsis", "upx"]}, False))

    def test_not_saved_across_a_restart(self):
        h = self.host()
        self.packed(h, "nsis", "appa")
        again = wd.SecurityService(wd.Config(status_dir=h.dir), Engine())
        self.assertEqual(again.status_dict()["not_inspected"], [])
        for name in os.listdir(h.dir):
            self.assertNotEqual(name, "detections.json")

    def test_launcher_accepts_the_new_key(self):
        spec = importlib.util.spec_from_file_location("launcher_scan", os.path.join(REPO, "compat", "launcher", "wcos_scan.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        body = wd.to_variants({**wd.make_verdict("clean", "0" * 64, "d"), "not_inspected": ["nsis"]})
        rep = Message(message_type=MessageType.METHOD_RETURN, reply_serial=1, signature="a{sv}", body=[body])
        self.assertEqual(mod.validate(rep, Variant)["verdict"], "clean")


# ----------------------------------------------------------------------------- access

class Access(Base):
    def test_A1_A2_status_group_only_gets_status(self):
        h = self.host(broker_uid=OTHER_UID, status_gids=[os.getgid()])
        c = self.client()
        rep = c.call("GetStatus")
        if rep.message_type == MessageType.ERROR:
            self.skipTest("this dbus-daemon does not report UnixGroupIDs")
        self.assertEqual(plain(rep)["engine"], "ready")
        p = self.tmpfile(h, "a.txt", b"a")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        mfd = os.memfd_create("t")
        self.addCleanup(os.close, mfd)
        os.write(mfd, b"x")
        for member, sig, body, fds, iface in (
                ("Scan", "ha{sv}", [0, {}], [fd], None),
                ("ScanPath", "sa{sv}", [p, {}], [], None),
                ("ScanMemfd", "ha{sv}", [0, {}], [mfd], None),
                ("ScanBuffer", "aya{sv}", [b"x", {}], [], None),
                ("ReportEvent", "s", ["{}"], [], None),
                ("Get", "ss", [dh.IFACE, "State"], [], PROPS),
                ("GetAll", "s", [dh.IFACE], [], PROPS)):
            with self.subTest(member):
                r = c.call(member, sig, body, fds, iface=iface or dh.IFACE)
                self.assertEqual(r.message_type, MessageType.ERROR)
                self.assertEqual(r.error_name, dh.ERR + "AccessDenied")

    def test_A3_scan_caller_cannot_get_status(self):
        h = self.host(broker_uid=OTHER_UID, allow_uids=[ME])
        c = self.client()
        r = c.call("GetStatus")
        self.assertEqual(r.error_name, dh.ERR + "AccessDenied")
        p = self.tmpfile(h, "a.txt", b"a")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(dh.verdict(c.scan(fd))["verdict"], "clean")

    def test_A4_neither_list(self):
        h = self.host(broker_uid=OTHER_UID)
        c = self.client()
        r = c.call("GetStatus")
        self.assertEqual(r.error_name, dh.ERR + "AccessDenied")
        self.assertNotIn("engine", " ".join(map(str, r.body)))
        self.assertNotIn("ready", " ".join(map(str, r.body)))

    def test_A9_status_gids_config(self):
        self.assertEqual(wd.Config().status_gids, set())
        self.assertEqual(wd.Config.parse(b'{"status_gids": [1002]}').status_gids, {1002})
        for bad in (b'{"status_gids": 5}', b'{"status_gids": ["1002"]}', b'{"status_gids": [true]}', b'{"status_gids": [-1]}'):
            with self.assertRaises(ValueError, msg=bad):
                wd.Config.parse(bad)
        h = self.host(broker_uid=OTHER_UID)          # missing: only root
        if ME != 0:
            c = self.client()
            self.assertEqual(c.call("GetStatus").error_name, dh.ERR + "AccessDenied")

    def test_A5_credentials_unreadable(self):
        h = self.host(status_gids=[os.getgid()])

        async def check():
            msg = Message(destination=wd.NAME, path=wd.PATH, interface=wd.IFACE, member="GetStatus")
            msg.sender = None
            with self.assertRaises(wd.ScanError) as cm:
                await h.svc._peer(msg.sender)
            self.assertEqual(cm.exception.name, wd.ERR + "AccessDenied")
            msg.sender = ":9.999999"
            with self.assertRaises(wd.ScanError) as cm:
                await h.svc._peer(msg.sender)
            self.assertEqual(cm.exception.name, wd.ERR + "AccessDenied")
        h.run(check())

    def test_A6_bus_policy(self):
        """Our account stands in for wcos-users (group) and for wcos-app."""
        import grp
        import pwd
        if ME == 0:
            self.skipTest("root is allowed everything by the policy")
        me, mygroup = pwd.getpwuid(ME).pw_name, grp.getgrgid(os.getgid()).gr_name
        policy = os.path.join(ROOT, "dbus", "org.wcos.Security1.conf")
        with open(policy, encoding="utf-8") as fh:
            text = fh.read()

        def bus_with(pol):
            d = tempfile.mkdtemp(prefix="wcos-pol-")
            self.addCleanup(shutil.rmtree, d, True)
            path = os.path.join(d, "p.conf")
            owner = f'<policy user="{me}"><allow own="org.wcos.Security1"/></policy>\n'
            pol = pol.replace('<policy context="default">', owner + '  <policy context="default">')
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(pol)
            b = private_bus.PrivateBus(f"<include>{path}</include>")
            b.start()
            self.addCleanup(b.stop)
            return b

        # standing in for wcos-users: the group rule names our primary group
        as_users = text.replace('group="wcos-users"', f'group="{mygroup}"') \
            .replace('user="wcos-app"', 'user="wcos-app-absent"').replace('group="wcos-app"', 'group="wcos-app-absent"')
        b = bus_with(as_users)
        h = Svc(address=b.address, broker_uid=OTHER_UID, status_gids=[os.getgid()])
        self.addCleanup(h.close)
        c = self.client(b.address)
        self.assertEqual(plain(c.call("GetStatus"))["engine"], "ready")
        for member, sig, body, iface in (("ScanPath", "sa{sv}", ["/etc/hostname", {}], dh.IFACE),
                                         ("ScanBuffer", "aya{sv}", [b"x", {}], dh.IFACE),
                                         ("ReportEvent", "s", ["{}"], dh.IFACE),
                                         ("Get", "ss", [dh.IFACE, "State"], PROPS),
                                         ("GetAll", "s", [dh.IFACE], PROPS)):
            r = c.call(member, sig, body, iface=iface)
            self.assertEqual(r.error_name, "org.freedesktop.DBus.Error.AccessDenied", member)

        # standing in for wcos-app: GetStatus refused by the bus, Scan passes the bus
        as_app = text.replace('user="wcos-app"', f'user="{me}"').replace('group="wcos-app"', f'group="{mygroup}"') \
            .replace('group="wcos-users"', 'group="wcos-users-absent"')
        b2 = bus_with(as_app)
        h2 = Svc(address=b2.address, broker_uid=OTHER_UID, allow_uids=[ME], status_gids=[os.getgid()])
        self.addCleanup(h2.close)
        c2 = self.client(b2.address)
        r = c2.call("GetStatus")
        self.assertEqual(r.error_name, "org.freedesktop.DBus.Error.AccessDenied")

        # other accounts: the shipped file with a missing wcos-users group still loads, and refuses
        b3 = bus_with(text)
        c3 = self.client(b3.address)
        r = c3.call("GetStatus")
        self.assertEqual(r.message_type, MessageType.ERROR)

    def test_A7_refused_caller_does_not_activate_stopped_broker(self):
        """Host pre-flight for A7: bus policy rejects an unauthorized caller before bus activation."""
        if ME == 0:
            self.skipTest("root is allowed everything by the policy")
        svc_spec = os.path.join(ROOT, "dbus", "org.wcos.Security1.service")
        with open(svc_spec, encoding="utf-8") as fh:
            svc_text = fh.read()
        self.assertIn("Name=org.wcos.Security1", svc_text)
        self.assertIn("User=root", svc_text)
        self.assertIn("SystemdService=wcos-security-broker.service", svc_text)

        policy = os.path.join(ROOT, "dbus", "org.wcos.Security1.conf")
        with open(policy, encoding="utf-8") as fh:
            pol_text = fh.read()

        d = tempfile.mkdtemp(prefix="wcos-a7-")
        self.addCleanup(shutil.rmtree, d, True)
        pol_path = os.path.join(d, "p.conf")
        with open(pol_path, "w", encoding="utf-8") as fh:
            fh.write(pol_text)
        svc_dir = os.path.join(d, "services")
        os.mkdir(svc_dir)
        sentinel = os.path.join(d, "activated")
        with open(os.path.join(svc_dir, "org.wcos.Security1.service"), "w", encoding="utf-8") as fh:
            fh.write(f"[D-BUS Service]\nName=org.wcos.Security1\nExec=/bin/sh -c 'touch {sentinel}'\n")

        b = private_bus.PrivateBus(f"<servicedir>{svc_dir}</servicedir>\n  <include>{pol_path}</include>")
        b.start()
        self.addCleanup(b.stop)
        c = self.client(b.address)
        r = c.call("GetStatus")
        self.assertEqual(r.message_type, MessageType.ERROR)
        self.assertEqual(r.error_name, "org.freedesktop.DBus.Error.AccessDenied")
        self.assertFalse(os.path.exists(sentinel), "refused caller must not trigger bus activation")

    def test_A8_shipped_bus_policy_wcos_users_and_wcos_app_separation(self):
        """Host pre-flight for A8: verify shipped policy grants wcos-users GetStatus only and denies it to wcos-app."""
        import xml.etree.ElementTree as ET
        policy = os.path.join(ROOT, "dbus", "org.wcos.Security1.conf")
        tree = ET.parse(policy)
        root = tree.getroot()

        users_policies = [p for p in root.findall("policy") if p.get("group") == "wcos-users"]
        self.assertEqual(len(users_policies), 1)
        users_allows = users_policies[0].findall("allow")
        self.assertEqual(len(users_allows), 1)
        self.assertEqual(users_allows[0].get("send_destination"), "org.wcos.Security1")
        self.assertEqual(users_allows[0].get("send_interface"), "org.wcos.Security1")
        self.assertEqual(users_allows[0].get("send_member"), "GetStatus")
        self.assertEqual(users_allows[0].get("send_type"), "method_call")

        for attr in ("user", "group"):
            app_policies = [p for p in root.findall("policy") if p.get(attr) == "wcos-app"]
            self.assertEqual(len(app_policies), 1, attr)
            members = {a.get("send_member") for a in app_policies[0].findall("allow")}
            self.assertIn("Scan", members)
            self.assertNotIn("GetStatus", members)
            self.assertFalse(any(a.get("own") for a in app_policies[0].findall("allow")))

        default_policies = [p for p in root.findall("policy") if p.get("context") == "default"]
        self.assertEqual(len(default_policies), 1)
        denies = default_policies[0].findall("deny")
        self.assertTrue(any(el.get("own") == "org.wcos.Security1" for el in denies))
        self.assertTrue(any(el.get("send_destination") == "org.wcos.Security1" for el in denies))


if __name__ == "__main__":
    unittest.main(verbosity=2)
