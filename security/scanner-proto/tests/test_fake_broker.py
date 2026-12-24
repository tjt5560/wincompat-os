#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the fake org.wcos.Security1 broker (tests/fake_broker.py) that Compat's launcher tests use.

Every scripted mode is driven through the reference hook client and must give the block reason from
docs/compat/SCAN_HOOK.md section 6. Skips cleanly when dbus-daemon or python3-dbus-next is missing.
"""
import gc
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import private_bus  # noqa: E402

OK, WHY = private_bus.available()
if OK:
    import archive_fixtures as fx  # noqa: E402
    import dbus_helpers as dh  # noqa: E402
    import fake_broker as fb  # noqa: E402
    import hook_client  # noqa: E402

BUS = None
CTX = {"app_id": "notepad", "exe_path": "C:/apps/notepad.exe", "purpose": "wine-preexec"}

# mode -> (allowed, reason) through the reference client
EXPECT = {
    "clean": (True, ""),
    "malicious": (False, "detected (fake:WCOS_EICAR_Test_File)"),
    "unscannable": (False, "not fully scanned"),
    "skipped": (False, "not fully scanned"),
    "error": (False, "scan failed"),
    "malformed": (False, "scan failed"),
    "wrong-type": (False, "scan failed"),
    "unknown-verdict": (False, "scan failed"),
    "busy": (False, "scanner busy"),
    "timeout": (False, "scan timed out"),
    "engine-unavailable": (False, "scan engine unavailable"),
    "access-denied": (False, "scan failed"),
    "too-large": (False, "scan failed"),
    "bad-fd": (False, "scan failed"),
    "no-reply": (False, "scan timed out"),
    "disconnect": (False, "scan failed"),
}


def setUpModule():
    global BUS
    if not OK:
        print(f"dbus_fake_broker SKIP: {WHY}")
        raise unittest.SkipTest(WHY)
    BUS = private_bus.PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS is not None:
        BUS.stop()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-fake-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lt = dh.LoopThread()
        self.addCleanup(self.lt.close)
        self.log = os.path.join(self.tmp, "calls.jsonl")
        self.fake = fb.FakeBroker(log=self.log)
        self.lt.run(self.fake.start(BUS.address))
        self.addCleanup(lambda: self.lt.run(self.fake.stop()))

    def exe(self, data=b"MZ" + bytes(62)):
        p = os.path.join(self.tmp, "app.exe")
        with open(p, "wb") as f:
            f.write(data)
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        return fd

    def check(self, fd=None, timeout=2.0, address=None):
        return self.lt.run(hook_client.check_fd(self.exe() if fd is None else fd, address or BUS.address, CTX,
                                                timeout=timeout, busy_delay=0.05), 30)


class Modes(Base):
    def test_every_scripted_mode(self):
        self.assertEqual(set(EXPECT), set(fb.MODES) - {"content"})
        for mode, (allowed, reason) in EXPECT.items():
            with self.subTest(mode=mode):
                if mode == "disconnect":             # leaves the bus: needs a fresh fake afterwards
                    continue
                self.fake.set_modes([mode])
                r = self.check(timeout=0.5 if mode == "no-reply" else 2.0)
                self.assertEqual((r.allowed, r.reason), (allowed, reason))
        self.fake.set_modes(["busy"])
        self.assertEqual(self.check().calls, 2)      # busy is retried exactly once

    def test_disconnect_mode(self):
        self.fake.set_modes(["disconnect"])
        r = self.check()
        self.assertEqual((r.allowed, r.reason), EXPECT["disconnect"])

    def test_busy_once_then_clean_is_allowed(self):
        self.fake.set_modes(["busy", "clean"])
        r = self.check()
        self.assertEqual((r.allowed, r.calls), (True, 2))

    def test_content_mode_uses_eicar_generated_at_test_time(self):
        self.fake.set_modes(["content"])
        r = self.check(self.exe(b"padding " + fx.eicar() + b" padding"))
        self.assertEqual((r.allowed, r.reason), (False, "detected (fake:WCOS_EICAR_Test_File)"))
        self.assertTrue(self.check(self.exe(b"MZ harmless")).allowed)

    def test_state_degraded_and_unreadable_block(self):
        self.fake.state = "degraded"
        self.assertEqual(self.check().reason, "scanner degraded")
        self.fake.state = "unreadable"
        self.assertEqual(self.check().reason, "scan unavailable")
        self.assertFalse([c for c in self.fake.calls if c["member"] == "Scan"])   # never scanned

    def test_degraded_signal_and_definitions_changed(self):
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        self.assertTrue(self.check().allowed)
        self.lt.run(self._emit())
        self.assertEqual(c.wait_signal("Degraded"), (dh.IFACE, "Degraded", ["engine crashed"]))
        self.assertEqual(c.wait_signal("DefinitionsChanged"), (dh.IFACE, "DefinitionsChanged", ["fake-2"]))
        self.assertEqual(self.check().reason, "scanner degraded")

    async def _emit(self):
        self.fake.emit_degraded("engine crashed")
        self.fake.emit_definitions_changed("fake-2")

    def test_broker_absent_and_bus_unreachable(self):
        self.lt.run(self.fake.stop())
        self.assertEqual(self.check().reason, "scan unavailable")
        with warnings.catch_warnings():          # dbus-next leaves the failed socket to the GC
            warnings.simplefilter("ignore", ResourceWarning)
            self.assertEqual(self.check(address="unix:path=" + os.path.join(self.tmp, "no-bus")).reason,
                             "scan unavailable")
            gc.collect()

    def test_log_records_context_and_fd(self):
        self.fake.set_modes(["clean"])
        self.check()
        with open(self.log, encoding="utf-8") as f:
            entry = json.loads(f.read().splitlines()[-1])
        self.assertEqual(entry["context"], CTX)
        self.assertEqual((entry["fd_passed"], entry["fd_regular"], entry["fd_readable"]), (True, True, True))

    def test_scan_path_is_denied(self):
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        self.assertEqual(c.scan_path("/etc/hostname").error_name, dh.ERR + "AccessDenied")

    def test_no_fd_leaks(self):
        fd = self.exe()
        self.check(fd)
        time.sleep(0.1)
        before = dh.open_fds()
        for mode in ("clean", "malicious", "busy", "bad-fd", "malformed"):
            self.fake.set_modes([mode])
            self.check(fd)
        time.sleep(0.1)
        self.assertEqual(dh.open_fds(), before)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            fb.parse_modes("clean,mostly-clean")


class Cli(unittest.TestCase):
    """The way Compat's tests use it: a separate process with its own private bus."""

    def test_spawn_bus_script_and_quit(self):
        tmp = tempfile.mkdtemp(prefix="wcos-fake-cli-")
        self.addCleanup(shutil.rmtree, tmp, True)
        log = os.path.join(tmp, "calls.jsonl")
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        p = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_broker.py"), "--spawn-bus",
                              "--mode", "busy,clean", "--log", log], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env, text=True)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        first = p.stdout.readline().strip()
        self.assertTrue(first.startswith("WCOS_SECURITY_BUS_ADDRESS=unix:"), first)
        address = first.split("=", 1)[1]
        self.assertEqual(p.stdout.readline().strip(), "READY")
        lt = dh.LoopThread()
        self.addCleanup(lt.close)
        exe = os.path.join(tmp, "app.exe")
        with open(exe, "wb") as f:
            f.write(b"MZ")
        fd = os.open(exe, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        r = lt.run(hook_client.check_fd(fd, address, CTX, timeout=5, busy_delay=0.05))
        self.assertEqual((r.allowed, r.calls), (True, 2))
        p.stdin.write("degraded test reason\n")
        p.stdin.flush()
        self.assertEqual(p.stdout.readline().strip(), "OK degraded")
        self.assertEqual(lt.run(hook_client.check_fd(fd, address, CTX, timeout=5)).reason, "scanner degraded")
        p.stdin.write("bogus\n")
        p.stdin.flush()
        self.assertTrue(p.stdout.readline().startswith("ERR "))
        p.stdin.write("quit\n")
        p.stdin.flush()
        self.assertEqual(p.wait(10), 0)
        for s in (p.stdin, p.stdout, p.stderr):
            s.close()
        sock = address.split("unix:path=", 1)[1].split(",", 1)[0]
        self.assertFalse(os.path.exists(os.path.dirname(sock)))      # its private bus is gone
        with open(log, encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
