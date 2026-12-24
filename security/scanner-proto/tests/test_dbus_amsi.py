#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""D-Bus integration & fail-closed tests for AMSI ScanMemfd / ScanBuffer on org.wcos.Security1."""
import asyncio
import contextlib
import os
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import amsi_stub as amsi
import wcos_broker as wb
import wcos_dbus as wd
from private_bus import PrivateBus
from test_dbus_broker import Host

if wd.HAVE_DBUS:
    from dbus_next import Message, MessageType, Variant
    from dbus_next.aio import MessageBus

EICAR = b"".join((
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
    b"$EICAR-STANDARD-",
    b"ANTIVIRUS-TEST-FILE!$H+H*",
))
BUS = None


def setUpModule():
    global BUS
    if not wd.HAVE_DBUS:
        raise unittest.SkipTest("python3-dbus-next is not installed")
    BUS = PrivateBus()
    BUS.start()


def tearDownModule():
    if BUS:
        BUS.stop()


async def _call(address, member, sig, body, unix_fds=None, iface=wd.IFACE):
    bus = await MessageBus(bus_address=address, negotiate_unix_fd=True).connect()
    try:
        msg = Message(
            destination=wd.NAME,
            path=wd.PATH,
            interface=iface,
            member=member,
            signature=sig,
            body=body,
            unix_fds=unix_fds or [],
        )
        return await bus.call(msg)
    finally:
        await wd.close_bus(bus)


def _unpack(rep):
    return {k: v.value for k, v in rep.body[0].items()}



@contextlib.contextmanager
def _host(cfg, engine=None):
    h = Host(cfg, engine=engine, address=BUS.address)
    try:
        yield h
    finally:
        h.close()

class TestDbusAmsiLive(unittest.TestCase):
    def test_capabilities_introspect_scan_buffer_and_scan_memfd_clean_and_eicar(self):
        cfg = wd.Config(allow_uids=[os.getuid()], max_file_size=64 * 1024)
        with _host(cfg) as host:
            # Capabilities & Introspect
            caps_rep = asyncio.run(_call(
                BUS.address, "Get", "ss", [wd.IFACE, "Capabilities"], iface=wd.PROPS_IFACE,
            ))
            caps = caps_rep.body[0].value
            self.assertIn("amsi-scan-memfd", caps)
            self.assertIn("amsi-scan-buffer", caps)

            intro_rep = asyncio.run(_call(
                BUS.address, "Introspect", "", [], iface=wd.INTROSPECT_IFACE,
            ))
            xml = intro_rep.body[0]
            self.assertIn('name="ScanMemfd"', xml)
            self.assertIn('name="ScanBuffer"', xml)

            # 1) ScanBuffer clean & empty
            rep_clean = asyncio.run(_call(
                BUS.address, "ScanBuffer", "aya{sv}",
                [b"Write-Host 'hello'\n", {"content_name": Variant("s", "hello.ps1")}],
            ))
            self.assertEqual(rep_clean.message_type, MessageType.METHOD_RETURN)
            v = _unpack(rep_clean)
            self.assertEqual(v["verdict"], "clean")
            self.assertEqual(v["amsi_result"], amsi.AMSI_RESULT_CLEAN)
            self.assertTrue(v["allowed"])

            rep_empty = asyncio.run(_call(
                BUS.address, "ScanBuffer", "aya{sv}", [b"", {}],
            ))
            self.assertEqual(_unpack(rep_empty)["amsi_result"], amsi.AMSI_RESULT_CLEAN)

            # 2) ScanBuffer EICAR -> AMSI_RESULT_DETECTED
            rep_bad = asyncio.run(_call(
                BUS.address, "ScanBuffer", "aya{sv}",
                [EICAR, {"content_name": Variant("s", "bad.ps1")}],
            ))
            self.assertEqual(rep_bad.message_type, MessageType.METHOD_RETURN)
            vb = _unpack(rep_bad)
            self.assertEqual(vb["verdict"], "malicious")
            self.assertEqual(vb["amsi_result"], amsi.AMSI_RESULT_DETECTED)
            self.assertFalse(vb["allowed"])
            self.assertGreaterEqual(len(vb["detections"]), 1)

            # 3) ScanMemfd clean & EICAR via UNIX_FD
            mfd_clean, _ = amsi._create_sealed_memfd(b"safe script")
            try:
                r_mc = asyncio.run(_call(
                    BUS.address, "ScanMemfd", "ha{sv}",
                    [0, {"content_name": Variant("s", "m.ps1")}], unix_fds=[mfd_clean],
                ))
                vmc = _unpack(r_mc)
                self.assertEqual(vmc["amsi_result"], amsi.AMSI_RESULT_CLEAN)
                self.assertTrue(vmc["allowed"])
            finally:
                os.close(mfd_clean)

            mfd_bad, _ = amsi._create_sealed_memfd(EICAR)
            try:
                r_mb = asyncio.run(_call(
                    BUS.address, "ScanMemfd", "ha{sv}",
                    [0, {"content_name": Variant("s", "m_bad.ps1")}], unix_fds=[mfd_bad],
                ))
                vmb = _unpack(r_mb)
                self.assertEqual(vmb["amsi_result"], amsi.AMSI_RESULT_DETECTED)
                self.assertFalse(vmb["allowed"])
            finally:
                os.close(mfd_bad)

    def test_broker_derived_app_id_ignores_spoofed_client_app_id(self):
        with tempfile.TemporaryDirectory() as proc_root:
            pid = os.getpid()
            pdir = os.path.join(proc_root, str(pid))
            os.makedirs(pdir)
            with open(os.path.join(pdir, "cgroup"), "w", encoding="utf-8") as fh:
                fh.write("0::/wcos.slice/app-wine_notepad.scope\n")
            cfg = wd.Config(allow_uids=[os.getuid()], max_file_size=64 * 1024)
            with _host(cfg) as host:
                host.svc.proc_root = proc_root
                rep = asyncio.run(_call(
                    BUS.address, "ScanBuffer", "aya{sv}",
                    [b"ok", {"app_id": Variant("s", "spoofed-trusted-app")}],
                ))
                v = _unpack(rep)
                self.assertEqual(v["app_id"], "wine_notepad")
                self.assertEqual(host.svc.stats["app_id_mismatch"], 1)

    def test_size_bounds_and_pipe_fd_rejected(self):
        cfg = wd.Config(allow_uids=[os.getuid()], max_file_size=1024)
        with _host(cfg):
            # ScanBuffer > 1024 -> TooLarge
            r_big = asyncio.run(_call(
                BUS.address, "ScanBuffer", "aya{sv}", [b"A" * 1025, {}],
            ))
            self.assertEqual(r_big.message_type, MessageType.ERROR)
            self.assertEqual(r_big.error_name, wd.ERR + "TooLarge")

            # ScanMemfd > 1024 -> TooLarge
            mfd_big, _ = amsi._create_sealed_memfd(b"B" * 1025)
            try:
                r_mbig = asyncio.run(_call(
                    BUS.address, "ScanMemfd", "ha{sv}", [0, {}], unix_fds=[mfd_big],
                ))
                self.assertEqual(r_mbig.message_type, MessageType.ERROR)
                self.assertEqual(r_mbig.error_name, wd.ERR + "TooLarge")
            finally:
                os.close(mfd_big)

            # ScanMemfd with a pipe fd -> BadFd
            r_fd, w_fd = os.pipe()
            try:
                r_pipe = asyncio.run(_call(
                    BUS.address, "ScanMemfd", "ha{sv}", [0, {}], unix_fds=[r_fd],
                ))
                self.assertEqual(r_pipe.message_type, MessageType.ERROR)
                self.assertEqual(r_pipe.error_name, wd.ERR + "BadFd")
            finally:
                os.close(r_fd)
                os.close(w_fd)

    def test_fail_closed_parity_on_engine_unavailable_protocol_and_timeout(self):
        class _BadShaEngine:
            status = {"engines": ["fake"]}
            def start(self): pass
            def close(self): pass
            def scan_fd(self, fd, label):
                return {"verdict": "clean", "detections": [], "sha256": "0" * 64}

        class _CrashEngine:
            status = {"engines": ["fake"]}
            def start(self): pass
            def close(self): pass
            def scan_fd(self, fd, label):
                raise wb.BrokerError("engine crashed")

        class _TimeoutEngine:
            status = {"engines": ["fake"]}
            def start(self): pass
            def close(self): pass
            def scan_fd(self, fd, label):
                return wb.failed(label, "engine_timeout", "timed out")

        cfg = wd.Config(allow_uids=[os.getuid()], max_file_size=64 * 1024)

        with _host(cfg, engine=_BadShaEngine()):
            r = asyncio.run(_call(BUS.address, "ScanBuffer", "aya{sv}", [b"hello", {}]))
            v = _unpack(r)
            self.assertEqual(v["verdict"], "unscannable")
            self.assertEqual(v["reason_code"], "engine_protocol")
            self.assertEqual(v["amsi_result"], amsi.AMSI_RESULT_BLOCKED_BY_ADMIN_START)
            self.assertFalse(v["allowed"])

        with _host(cfg, engine=_TimeoutEngine()):
            r = asyncio.run(_call(BUS.address, "ScanBuffer", "aya{sv}", [b"hello", {}]))
            v = _unpack(r)
            self.assertEqual(v["verdict"], "unscannable")
            self.assertEqual(v["reason_code"], "engine_timeout")
            self.assertEqual(v["amsi_result"], amsi.AMSI_RESULT_BLOCKED_BY_ADMIN_START)
            self.assertFalse(v["allowed"])

        with _host(cfg, engine=_CrashEngine()) as host:
            r = asyncio.run(_call(BUS.address, "ScanBuffer", "aya{sv}", [b"hello", {}]))
            self.assertEqual(r.message_type, MessageType.ERROR)
            self.assertEqual(r.error_name, wd.ERR + "EngineUnavailable")
            self.assertEqual(host.svc.state, "degraded")


if __name__ == "__main__":
    unittest.main()
