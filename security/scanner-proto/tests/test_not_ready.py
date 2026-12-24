#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the "claim the bus name first, load the engine in the background" broker (wcos_dbus.py).

The hard rule under test: a Scan or ScanPath that arrives while the engine is still loading either waits
(at most ready_wait seconds) or gets org.wcos.Security1.Error.NotReady. It never gets a verdict, and a
load that fails gives an error, never "clean". Every NotReady reply leaves a SCAN journal record with
outcome=not_ready. The load is held with a threading.Event in a stub engine, so nothing races a timer.
Skips cleanly when dbus-daemon or python3-dbus-next is missing."""
import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import private_bus  # noqa: E402

OK, WHY = private_bus.available()
if OK:
    import archive_fixtures as fx  # noqa: E402
    import dbus_helpers as dh  # noqa: E402
    import wcos_broker as wb  # noqa: E402
    import wcos_dbus as wd  # noqa: E402
    from dbus_next import MessageType  # noqa: E402

BUS = None
ME = os.getuid()


def setUpModule():
    global BUS
    if not OK:
        print(f"not_ready SKIP: {WHY}")
        raise unittest.SkipTest(WHY)
    BUS = private_bus.PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS is not None:
        BUS.stop()


class GatedEngine:
    """Stub engine whose start() blocks until the test opens the gate. scan_fd answers clean."""
    status = {"engines": ["stub"]}

    def __init__(self, fail_start=False, fail_scan=False, start_exc=None):
        self.gate = threading.Event()
        self.entered = threading.Event()
        self.fail_start, self.fail_scan, self.start_exc = fail_start, fail_scan, start_exc
        self.scans = 0

    def start(self):
        self.entered.set()
        self.gate.wait(30)
        if self.start_exc is not None:
            raise self.start_exc
        if self.fail_start:
            raise wb.BrokerError("engine refused to start: stub")

    def close(self):
        pass

    def scan_fd(self, fd, label):
        self.scans += 1
        if self.fail_scan:
            raise wb.BrokerError("engine refused to start: stub")
        return {"path": label, "verdict": "clean", "detections": [], "sha256": None}


class Host:
    """A SecurityService on its own loop thread; the SCAN log lines (stderr) are captured."""

    def __init__(self, cfg, engine, background=True):
        self.lt = dh.LoopThread()
        self.svc = wd.SecurityService(cfg, engine)
        self.err = io.StringIO()
        self._redir = contextlib.redirect_stderr(self.err)
        self._redir.__enter__()
        try:
            self.lt.run(self.svc.start(address=BUS.address, background_engine=background))
        except BaseException:
            self.close()
            raise

    def log(self):
        return self.err.getvalue()

    def close(self):
        if getattr(self, "closed", False):
            return
        self.closed = True
        try:
            self.lt.run(self.svc.stop())
        except Exception:
            pass
        finally:
            self.lt.close()
            self._redir.__exit__(None, None, None)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-nr-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.file = os.path.join(self.tmp, "f.txt")
        with open(self.file, "w") as f:
            f.write("harmless\n")

    def host(self, engine, background=True, **cfg):
        h = Host(wd.Config(**cfg), engine, background)
        self.addCleanup(h.close)
        self.addCleanup(engine.gate.set)          # runs first (LIFO): never leave the loader blocked
        return h

    def client(self):
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        return c

    def scan(self, c, timeout=15.0):
        fd = os.open(self.file, os.O_RDONLY | os.O_CLOEXEC)
        try:
            return c.scan(fd, {"exe_path": self.file}, timeout=timeout)
        finally:
            os.close(fd)

    def assertNotReady(self, rep):
        self.assertEqual(rep.message_type, MessageType.ERROR, "a scan during loading must not get a verdict")
        self.assertEqual(rep.error_name, dh.ERR + "NotReady")


class NotReady(Base):
    def test_scan_during_load_is_not_ready_and_never_a_verdict(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=0.0)
        self.assertTrue(eng.entered.wait(5))
        self.assertEqual(h.svc.engine_state, "loading")
        c = self.client()
        for _ in range(3):
            self.assertNotReady(self.scan(c))
        self.assertEqual(eng.scans, 0)                      # the engine was never asked
        self.assertEqual(h.svc.stats["not_ready"], 3)
        # every reply left a SCAN record with the new outcome
        lines = [l for l in h.log().splitlines() if "SCAN app_id=" in l]
        self.assertEqual(len(lines), 3, h.log())
        for l in lines:
            self.assertIn(" outcome=not_ready ", l)
            self.assertIn("label=" + self.file, l)
        # once the load is done the same call works
        eng.gate.set()
        self.assertTrue(self.wait_state(h, "ready"))
        self.assertEqual(dh.verdict(self.scan(c))["verdict"], "clean")

    def wait_state(self, h, want, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if h.svc.engine_state == want:
                return True
            time.sleep(0.01)
        return False

    def test_scanpath_during_load_is_not_ready_too(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=0.0)
        c = self.client()
        rep = c.scan_path(self.file)
        self.assertNotReady(rep)
        self.assertEqual(eng.scans, 0)
        self.assertTrue(any(" outcome=not_ready " in l and "label=" + self.file in l for l in h.log().splitlines()), h.log())
        eng.gate.set()
        self.assertTrue(self.wait_state(h, "ready"))
        self.assertEqual(dh.verdict(c.scan_path(self.file))["verdict"], "clean")

    def test_name_is_claimed_while_the_engine_loads(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=0.0)
        self.assertTrue(eng.entered.wait(5))
        c = self.client()
        rep = c.get("State")                                 # the broker answers on the bus while loading
        self.assertEqual(rep.message_type, MessageType.METHOD_RETURN)
        self.assertEqual(h.svc.engine_state, "loading")
        self.assertIsNotNone(h.svc.name_ms)
        self.assertIsNone(h.svc.engine_ms)
        self.assertIn("BUS-NAME owned ms=", h.log())
        self.assertIn("engine=loading", h.log())
        eng.gate.set()
        self.assertTrue(self.wait_state(h, "ready"))
        self.assertIsNotNone(h.svc.engine_ms)
        self.assertIn("ENGINE ready ms=", h.log())

    def test_scan_waits_for_the_engine_and_answers_after_it_is_ready(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=20.0)
        self.assertTrue(eng.entered.wait(5))
        c = self.client()
        released = []

        def release():
            time.sleep(0.4)
            released.append(time.monotonic())
            eng.gate.set()
        t = threading.Thread(target=release)
        t.start()
        rep = self.scan(c)
        done = time.monotonic()
        t.join()
        v = dh.verdict(rep)
        self.assertEqual(v["verdict"], "clean")
        self.assertGreaterEqual(done, released[0])           # the verdict came only after the load finished
        self.assertEqual(h.svc.stats["not_ready"], 0)

    def test_wait_is_bounded_then_not_ready(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=0.5)
        c = self.client()
        t0 = time.monotonic()
        rep = self.scan(c)
        dt = time.monotonic() - t0
        self.assertNotReady(rep)
        self.assertGreaterEqual(dt, 0.45)
        self.assertLess(dt, 5.0)
        self.assertEqual(eng.scans, 0)
        self.assertEqual(h.svc.waiting, 0)

    def test_too_many_waiting_scans_get_busy_not_a_verdict(self):
        eng = GatedEngine()
        h = self.host(eng, ready_wait=3.0, max_pending=1)
        c1, c2 = self.client(), self.client()
        out = []
        t = threading.Thread(target=lambda: out.append(self.scan(c1)))
        t.start()
        end = time.monotonic() + 5
        while h.svc.waiting < 1 and time.monotonic() < end:
            time.sleep(0.01)
        rep = self.scan(c2)
        self.assertEqual(rep.message_type, MessageType.ERROR)
        self.assertEqual(rep.error_name, dh.ERR + "Busy")
        eng.gate.set()
        t.join()
        self.assertEqual(dh.verdict(out[0])["verdict"], "clean")

    def test_classic_start_has_no_gate(self):
        eng = GatedEngine()
        eng.gate.set()
        h = self.host(eng, background=False, ready_wait=0.0)
        self.assertEqual(h.svc.engine_state, "ready")
        self.assertEqual(dh.verdict(self.scan(self.client()))["verdict"], "clean")


class LoadFailure(Base):
    def wait_settled(self, h):
        h.lt.run(h.svc.engine_settled(), 10)

    def test_failed_load_gives_an_error_never_clean(self):
        for kw in ({"fail_start": True, "fail_scan": True}, {"start_exc": OSError("spawn failed"), "fail_scan": True}):
            eng = GatedEngine(**kw)
            h = self.host(eng, ready_wait=5.0)
            eng.gate.set()
            self.wait_settled(h)
            self.assertEqual(h.svc.engine_state, "failed", kw)
            self.assertEqual(h.svc.state, "degraded", kw)
            rep = self.scan(self.client())
            self.assertEqual(rep.message_type, MessageType.ERROR, kw)
            self.assertEqual(rep.error_name, dh.ERR + "EngineUnavailable", kw)
            self.assertTrue(any("SCAN app_id=" in l and " outcome=error:EngineUnavailable " in l for l in h.log().splitlines()), h.log())
            h.close()

    def test_waiting_scan_wakes_up_when_the_load_fails_and_gets_an_error(self):
        eng = GatedEngine(fail_start=True, fail_scan=True)
        h = self.host(eng, ready_wait=20.0)
        c = self.client()
        threading.Timer(0.3, eng.gate.set).start()
        t0 = time.monotonic()
        rep = self.scan(c)
        self.assertLess(time.monotonic() - t0, 10.0)         # not the whole ready_wait
        self.assertEqual(rep.message_type, MessageType.ERROR)
        self.assertEqual(rep.error_name, dh.ERR + "EngineUnavailable")
        self.assertEqual(eng.scans, 1)                       # the normal path retried the start once

    def test_failed_load_that_recovers_on_retry_gives_a_real_verdict_only(self):
        class Flaky(GatedEngine):
            def scan_fd(self, fd, label):
                self.scans += 1
                return {"path": label, "verdict": "malicious", "detections": [{"engine": "stub", "name": "X"}],
                        "sha256": None}
        eng = Flaky(fail_start=True)
        h = self.host(eng, ready_wait=5.0)
        eng.gate.set()
        self.wait_settled(h)
        self.assertEqual(h.svc.engine_state, "failed")
        v = dh.verdict(self.scan(self.client()))
        self.assertEqual(v["verdict"], "malicious")          # whatever the engine says, nothing invented


class TestHook(unittest.TestCase):
    def test_hook_values(self):
        env = os.environ
        for val, want in (("1500", 1500), ("0", 0), ("60000", 60000), ("60001", None), ("-1", None), ("x", None),
                          ("", None), ("1234567", None)):
            env["WCOS_BROKER_TEST_ENGINE_DELAY_MS"] = val
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(wd._test_hook("WCOS_BROKER_TEST_ENGINE_DELAY_MS"), want, val)
            finally:
                del env["WCOS_BROKER_TEST_ENGINE_DELAY_MS"]
        self.assertIsNone(wd._test_hook("WCOS_BROKER_TEST_ENGINE_DELAY_MS"))

    def test_notready_is_a_documented_error_name_and_config_key(self):
        self.assertIn("NotReady", wd.ERRORS)
        self.assertEqual(wd.Config().ready_wait, 20.0)
        self.assertEqual(wd.Config(ready_wait=1).ready_wait, 1.0)
        with self.assertRaises(ValueError):
            wd.Config(ready_wait=-1)


class RealBroker(unittest.TestCase):
    """The real "serve" process (real sandboxed engine), with the test-only hooks that the slot-3 check sets."""

    def spawn(self, extra_env):
        self.tmp = tempfile.mkdtemp(prefix="wcos-nr-cli-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        cfg = os.path.join(self.tmp, "cfg.json")
        with open(cfg, "w") as f:
            json.dump({"allow_uids": [ME]}, f)
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        env.update(extra_env)
        t0 = time.monotonic()
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "wcos_dbus.py"), "serve", "--address", BUS.address,
                              "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        return p, t0

    def finish(self, p):
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(15), 0)
        err = p.stderr.read().decode()
        p.stdout.close()
        p.stderr.close()
        return err

    def test_hooked_broker_answers_not_ready_while_loading_then_clean(self):
        p, t0 = self.spawn({"WCOS_BROKER_TEST_ENGINE_DELAY_MS": "3000", "WCOS_BROKER_TEST_READY_WAIT_MS": "300"})
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        path = os.path.join(tempfile.mkdtemp(prefix="wcos-nr-f-"), "f.txt")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        with open(path, "w") as f:
            f.write("harmless\n")
        # wait for the name (the broker owns it long before the engine is loaded), then scan during the delay
        end = time.monotonic() + 20
        rep = None
        while time.monotonic() < end:
            rep = c.get("State")
            if rep.message_type == MessageType.METHOD_RETURN:
                break
            time.sleep(0.05)
        self.assertEqual(rep.message_type, MessageType.METHOD_RETURN)
        name_after = time.monotonic() - t0
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        first = c.scan(fd, {"exe_path": path})
        self.assertEqual(first.message_type, MessageType.ERROR, "verdict while the engine was loading")
        self.assertEqual(first.error_name, dh.ERR + "NotReady")
        self.assertLess(name_after, 3.0)                    # claimed well before the 3 s engine delay is over
        line = p.stdout.readline().decode()                 # READY only after the engine is loaded
        self.assertTrue(line.startswith("READY state=ok"), line)
        v = dh.verdict(c.scan(fd, {"exe_path": path}))
        self.assertEqual(v["verdict"], "clean")
        err = self.finish(p)
        self.assertIn("wcos-broker: TEST-HOOK engine_delay_ms=3000 ready_wait_ms=300", err)
        self.assertRegex(err, r"wcos-broker: BUS-NAME owned ms=\d+ engine=loading")
        self.assertRegex(err, r"wcos-broker: ENGINE ready ms=\d+")
        self.assertRegex(err, r"wcos-broker: SCAN app_id=\S+ reason=\S+ peer_pid=\d+ uid=\d+ outcome=not_ready label=")
        self.assertRegex(err, r"SCAN app_id=\S+ reason=\S+ peer_pid=\d+ uid=\d+ outcome=clean label=")
        name_ms = int(__import__("re").search(r"BUS-NAME owned ms=(\d+)", err).group(1))
        eng_ms = int(__import__("re").search(r"ENGINE ready ms=(\d+)", err).group(1))
        self.assertGreaterEqual(eng_ms - 0, 3000)           # the delay is part of the load
        self.assertLess(name_ms, eng_ms)

    def test_unhooked_broker_has_no_delay_and_ignores_nothing_silently(self):
        p, _ = self.spawn({"WCOS_BROKER_TEST_ENGINE_DELAY_MS": "999999"})   # over the cap: ignored and logged
        line = p.stdout.readline().decode()
        self.assertTrue(line.startswith("READY state=ok"), line)
        err = self.finish(p)
        self.assertIn("TEST-HOOK ignored WCOS_BROKER_TEST_ENGINE_DELAY_MS", err)
        self.assertNotIn("TEST-HOOK engine_delay_ms", err)


if __name__ == "__main__":
    unittest.main(verbosity=1)
