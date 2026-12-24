#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Checks for the broker's systemd unit and system-bus activation file. No root, no QEMU.

  systemd/wcos-security-broker.service   the unit
  dbus/org.wcos.Security1.service        the activation file
  dbus/org.wcos.Security1.conf           the system-bus policy

Static checks always run. systemd-analyze verify runs when systemd-analyze is installed (inside a
throwaway user+mount namespace with a tmpfs on /run, which it needs to write). The activation test
runs a private session-style dbus-daemon whose servicedir holds a copy of the activation file with
Exec pointing at the real broker, and checks that a Scan call starts it. Both skip cleanly when the
tools are missing.
"""
from __future__ import annotations

import ast
import configparser
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import private_bus  # noqa: E402

UNIT = os.path.join(PROTO, "systemd", "wcos-security-broker.service")
ACTIVATION = os.path.join(PROTO, "dbus", "org.wcos.Security1.service")
POLICY = os.path.join(PROTO, "dbus", "org.wcos.Security1.conf")
BROKER = os.path.join(PROTO, "wcos_dbus.py")
PREFIX = "/usr/lib/wcos/security/"
NAME = "org.wcos.Security1"


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def systemd_seconds(v):
    """Seconds in a plain systemd time span such as 500ms, 2s or 30s (no compound spans)."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|min)?", v.strip())
    assert m, v
    n = float(m.group(1))
    return n / 1000 if m.group(2) == "ms" else n * 60 if m.group(2) == "min" else n


def unit_parser(text):
    cp = configparser.ConfigParser(strict=True, interpolation=None, delimiters=("=",), comment_prefixes=("#", ";"))
    cp.optionxform = str
    cp.read_string(text)
    return cp


def broker_options():
    """Option strings of 'wcos_dbus.py serve', read from the argparse calls (no import, no dbus-next needed)."""
    tree = ast.parse(read(BROKER))
    opts = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument":
            for a in node.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("-"):
                    opts.add(a.value)
    return opts


class StaticChecks(unittest.TestCase):
    def setUp(self):
        self.unit = unit_parser(read(UNIT))
        self.act = configparser.ConfigParser(strict=True, interpolation=None)
        self.act.optionxform = str
        self.act.read_string(read(ACTIVATION))

    def test_unit_type_and_reload(self):
        s = self.unit["Service"]
        self.assertEqual(s["Type"], "dbus")
        self.assertEqual(s["BusName"], NAME)
        self.assertEqual(s["ExecReload"], "/bin/kill -HUP $MAINPID")
        self.assertEqual(s["Restart"], "on-failure")
        self.assertEqual(s.get("User", "root"), "root")
        self.assertEqual(s.get("KillSignal", "SIGTERM"), "SIGTERM")

    def test_restart_supervision(self):
        """Phase 1 criterion 13: a killed broker is back within 2000 ms (the slot 3 'broker-restart' check).
        RestartSec=500ms leaves 1500 ms for the start itself. The start limit keeps a crash loop from hammering:
        5 starts in 30 s, then the unit stays down (fail closed) until the interval has passed."""
        s = self.unit["Service"]
        self.assertEqual(s["Restart"], "on-failure")
        self.assertEqual(s["RestartSec"], "500ms")
        self.assertLess(systemd_seconds(s["RestartSec"]), 2.0)
        u = self.unit["Unit"]
        self.assertEqual(u["StartLimitIntervalSec"], "30s")
        self.assertEqual(u["StartLimitBurst"], "5")
        # the limit must be reachable by a crash loop yet leave room for the guest check's own starts
        # (activation, re-activation, one restart after SIGKILL)
        self.assertGreaterEqual(int(u["StartLimitBurst"]), 4)
        self.assertLessEqual(int(u["StartLimitBurst"]) * systemd_seconds(s["RestartSec"]),
                             systemd_seconds(u["StartLimitIntervalSec"]), "the limit could never be hit")
        self.assertNotIn("StartLimitAction", u, "no reboot/poweroff action: a stuck broker fails closed, it does not kill the machine")
        self.assertNotIn("User", s, "User= makes systemd 257 drop CAP_SETUID (see the unit-without-User= change)")
        self.assertNotIn("RestartForceExitStatus", s)

    def test_unit_not_in_app_slices(self):
        s = self.unit["Service"]
        self.assertEqual(s.get("Slice", "system.slice"), "system.slice")
        for k in ("Slice",):
            self.assertFalse(s.get(k, "").startswith("wcos"))

    def test_hardening(self):
        s = self.unit["Service"]
        for k, v in {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "read-only",
                     "PrivateTmp": "disconnected", "LockPersonality": "yes", "RestrictRealtime": "yes",
                     "SystemCallArchitectures": "native", "MemoryDenyWriteExecute": "yes"}.items():
            self.assertEqual(s.get(k), v, k)
        fams = s["RestrictAddressFamilies"].split()
        self.assertIn("AF_UNIX", fams)
        self.assertEqual(set(fams), {"AF_UNIX"})
        rw = s["ReadWritePaths"].split()
        self.assertTrue(rw and all(p.startswith("-/") for p in rw), rw)
        # the engine copies into a memfd and the worker unshares namespaces: nothing may block that
        self.assertNotIn("SystemCallFilter", s)
        ns = s.get("RestrictNamespaces", "net user").split()
        self.assertTrue({"net", "user"} <= set(ns) or s.get("RestrictNamespaces") in (None, "no"), ns)
        self.assertNotEqual(s.get("PrivateUsers", "no"), "yes")

    def test_execstart_flags_exist(self):
        argv = shlex.split(self.unit["Service"]["ExecStart"])
        self.assertEqual(argv[0], "/usr/bin/python3")
        scripts = [a for a in argv if a.endswith(".py")]
        self.assertEqual(scripts, [PREFIX + "wcos_dbus.py"])
        self.assertIn("serve", argv)
        opts = broker_options()
        self.assertIn("--system", opts)
        for a in argv:
            if a.startswith("-") and a not in ("-B", "-I", "-u"):
                self.assertIn(a.split("=", 1)[0], opts, a)
        self.assertIn("--system", argv)
        i = argv.index("--config")
        self.assertTrue(argv[i + 1].startswith("/etc/wcos/"), argv[i + 1])

    def test_activation_hands_over_to_systemd_and_runs_as_root(self):
        """dbus-daemon must not exec the broker itself: started that way it would run as the bus user
        without CAP_SETUID and the engine's uid drop could never work. SystemdService= makes dbus-daemon
        ask systemd to start the unit instead, and the unit runs as root (the default for a system service). (The Dec 15 guest journal shows
        exactly that: "Activating via systemd: ... unit='wcos-security-broker.service'".)"""
        a = self.act["D-BUS Service"]
        self.assertEqual(a.get("SystemdService"), "wcos-security-broker.service")
        self.assertEqual(a.get("User"), "root")
        self.assertEqual(a.get("Exec"), "/bin/false", "the only start path must be the systemd unit")
        # The unit itself must NOT set User=: systemd 257 drops CAP_SETUID from a unit with User= (even root) plus
        # seccomp-based hardening (see tests/test_broker_caps.py), and the engine's setuid then fails with EPERM.
        self.assertNotIn("User", self.unit["Service"])
        self.assertNotIn("CapabilityBoundingSet", self.unit["Service"], "a bounding set must keep CAP_SETUID/CAP_SETGID/CAP_SYS_ADMIN for the engine")
        self.assertNotIn("PrivateUsers", self.unit["Service"], "a private user namespace would break setuid in the engine")

    def test_activation_matches_unit_and_policy(self):
        a = self.act["D-BUS Service"]
        self.assertEqual(a["Name"], NAME)
        self.assertEqual(a["Exec"], "/bin/false")
        self.assertEqual(a["User"], "root")
        svc = a["SystemdService"]
        self.assertEqual(svc, os.path.basename(UNIT))
        self.assertEqual(self.unit["Service"]["BusName"], a["Name"])
        self.assertIn("dbus-" + NAME + ".service", self.unit["Install"]["Alias"].split())
        root = ET.parse(POLICY).getroot()
        owners = {p.get("user") for p in root.findall("policy")
                  for c in p.findall("allow") if c.get("own") == NAME}
        self.assertEqual(owners, {"root"})
        self.assertEqual(a["User"], "root")
        denied = [c for p in root.findall("policy") if p.get("context") == "default"
                  for c in p.findall("deny") if c.get("own") == NAME]
        self.assertTrue(denied, "policy must deny owning the name by default")
        self.assertEqual(os.path.basename(ACTIVATION), NAME + ".service")
        self.assertEqual(os.path.basename(POLICY), NAME + ".conf")


def _userns_ok():
    if not shutil.which("unshare"):
        return False
    return subprocess.run(["unshare", "-Urm", "true"], capture_output=True).returncode == 0


class SystemdVerify(unittest.TestCase):
    def test_systemd_analyze_verify(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze not installed")
        with tempfile.TemporaryDirectory(prefix="wcos-unit-") as d:
            text = read(UNIT)
            argv = shlex.split(unit_parser(text)["Service"]["ExecStart"])
            # stub install paths that do not exist on the build box
            stub = {argv[0]: sys.executable, PREFIX.rstrip("/"): PROTO}
            for src, dst in stub.items():
                if not os.path.exists(src):
                    text = text.replace(src, dst)
            copy = os.path.join(d, os.path.basename(UNIT))
            with open(copy, "w") as f:
                f.write(text)
            cmd = ["systemd-analyze", "verify", "--generators=no", copy]
            if not os.access("/run", os.W_OK):
                if not _userns_ok():
                    self.skipTest("/run not writable and no user namespaces for systemd-analyze")
                cmd = ["unshare", "-Urm", "sh", "-c", 'mount -t tmpfs tmpfs /run && exec "$@"', "sh"] + cmd
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            out = r.stdout + r.stderr
            self.assertEqual(r.returncode, 0, out)
            self.assertNotIn("Unknown key", out)
            # any diagnostic that names the unit is a problem, even when verify exits 0
            for line in out.splitlines():
                self.assertNotIn(os.path.basename(UNIT), line, out)


class Activation(unittest.TestCase):
    def setUp(self):
        ok, why = private_bus.available()
        if not ok:
            self.skipTest(why)

    def test_scan_autostarts_broker(self):
        import dbus_helpers as H
        from dbus_next import Message, MessageType
        tmp = tempfile.mkdtemp(prefix="wcos-act-")
        bus = None
        client = None
        broker_pids = []
        try:
            svcdir = os.path.join(tmp, "services")
            os.mkdir(svcdir)
            pidfile = os.path.join(tmp, "broker.pid")
            cfg = os.path.join(tmp, "broker.json")
            shutil.copy(os.path.join(PROTO, "dbus", "broker.example.json"), cfg)
            wrapper = os.path.join(tmp, "start-broker.sh")
            # dbus-daemon gives an activated session service its address in DBUS_SESSION_BUS_ADDRESS.
            with open(wrapper, "w") as f:
                # The daemon starts activated services with its own environment (PATH only here),
                # so the paths are written into the wrapper.
                f.write("#!/bin/sh\necho $$ > " + shlex.quote(pidfile) + "\n"
                        + "exec " + " ".join(shlex.quote(x) for x in (sys.executable, "-B", BROKER))
                        + ' serve --address "$DBUS_SESSION_BUS_ADDRESS" --config ' + shlex.quote(cfg) + "\n")
            os.chmod(wrapper, 0o755)
            text = read(ACTIVATION)
            text = re.sub(r"(?m)^Exec=.*$", "Exec=" + wrapper, text)
            text = re.sub(r"(?m)^SystemdService=.*\n", "", text)   # no systemd on a private bus
            text = re.sub(r"(?m)^User=.*\n", "", text)             # cannot change user without root
            with open(os.path.join(svcdir, NAME + ".service"), "w") as f:
                f.write(text)
            bus = private_bus.PrivateBus(extra_config=f"  <servicedir>{svcdir}</servicedir>\n")
            bus.start()
            client = H.Client(bus.address)

            def owner():
                rep = client.lt.run(client.bus.call(Message(
                    destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus", member="GetNameOwner", signature="s", body=[NAME])))
                return rep.body[0] if rep.message_type == MessageType.METHOD_RETURN else None

            self.assertIsNone(owner(), "broker must not be running before the first call")
            self.assertFalse(os.path.exists(pidfile))
            fd = os.open(os.path.join(PROTO, "README.md"), os.O_RDONLY)
            try:
                v = H.verdict(client.scan(fd, {"purpose": "test"}, timeout=30.0))
            finally:
                os.close(fd)
            self.assertEqual(v["verdict"], "clean", v)
            for k in ("verdict", "sha256", "detections", "defs_version", "reason_code"):
                self.assertIn(k, v)
            self.assertTrue(os.path.exists(pidfile), "activation did not start the broker")
            broker_pids.append(int(read(pidfile).strip()))
            self.assertIsNotNone(owner())
            st = client.get("State")
            self.assertEqual(st.body[0].value, "ok")
            # a second call goes to the same broker, not a new one
            fd = os.open(os.path.join(PROTO, "README.md"), os.O_RDONLY)
            try:
                H.verdict(client.scan(fd, timeout=30.0))
            finally:
                os.close(fd)
            self.assertEqual(int(read(pidfile).strip()), broker_pids[0])
        finally:
            if client:
                client.close()
            for pid in broker_pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            if broker_pids:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        os.kill(broker_pids[0], 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.05)
            if bus:
                bus.stop()
            shutil.rmtree(tmp, True)

    def test_activation_failure_is_an_error(self):
        """The shipped activation file has Exec=/bin/false: without systemd the start fails and the
        call gets an error reply (the launcher blocks), never a verdict."""
        import dbus_helpers as H
        from dbus_next import MessageType
        tmp = tempfile.mkdtemp(prefix="wcos-act-")
        bus = client = None
        try:
            svcdir = os.path.join(tmp, "services")
            os.mkdir(svcdir)
            text = read(ACTIVATION)
            text = re.sub(r"(?m)^SystemdService=.*\n", "", text)
            text = re.sub(r"(?m)^User=.*\n", "", text)
            with open(os.path.join(svcdir, NAME + ".service"), "w") as f:
                f.write(text)
            bus = private_bus.PrivateBus(extra_config=f"  <servicedir>{svcdir}</servicedir>\n")
            bus.start()
            client = H.Client(bus.address)
            fd = os.open(os.path.join(PROTO, "README.md"), os.O_RDONLY)
            try:
                rep = client.scan(fd, timeout=30.0)
            finally:
                os.close(fd)
            self.assertEqual(rep.message_type, MessageType.ERROR, rep.body)
        finally:
            if client:
                client.close()
            if bus:
                bus.stop()
            shutil.rmtree(tmp, True)



class BrokerIpcHardening(unittest.TestCase):
    """Hardening tests for ipc.py, engine_worker.py, and wcos_broker.py."""

    @classmethod
    def setUpClass(cls):
        if PROTO not in sys.path:
            sys.path.insert(0, PROTO)

    def test_ipc_rejects_duplicate_keys_nan_oversized_and_zero_length(self):
        import ipc
        import socket
        import struct

        # encode() rejects NaN/Infinity
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"v": 1, "ms": float("nan")})
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"v": 1, "ms": float("inf")})

        # recv_msg() rejects duplicate JSON keys, NaN constant, zero-length, and >MAX_MSG
        bad_frames = [
            struct.pack(">I", 0),
            struct.pack(">I", ipc.MAX_MSG + 1),
            struct.pack(">I", len(b'{"v":1,"v":2}')) + b'{"v":1,"v":2}',
            struct.pack(">I", len(b'{"v":1,"ms":NaN}')) + b'{"v":1,"ms":NaN}',
            struct.pack(">I", len(b'[1,2,3]')) + b'[1,2,3]',
        ]
        for frame in bad_frames:
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                a.sendall(frame)
                with self.assertRaises(ipc.IpcError):
                    ipc.recv_msg(b, expect_fds=0)
            finally:
                a.close()
                b.close()

    def test_ipc_closes_unexpected_fds_and_rejects_msg_ctrunc(self):
        import ipc
        import socket
        from unittest import mock

        # 1. Peer sends 1 fd when expect_fds=0 -> IpcError and fd is closed (no leak)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        r_fd, w_fd = os.pipe()
        try:
            ipc.send_msg(a, {"v": 1, "op": "ping"}, fds=[r_fd])
            before = set(os.listdir("/proc/self/fd"))
            with self.assertRaises(ipc.IpcError):
                ipc.recv_msg(b, expect_fds=0)
            after = set(os.listdir("/proc/self/fd"))
            self.assertEqual(after, before)
        finally:
            os.close(r_fd)
            os.close(w_fd)
            a.close()
            b.close()

        # 2. MSG_CTRUNC flag from kernel -> IpcError and any received fd is closed
        a2, b2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        r2, w2 = os.pipe()
        try:
            ctrunc = getattr(socket, "MSG_CTRUNC", 0x8)
            with mock.patch.object(socket, "recv_fds", return_value=(b"\x00\x00\x00\x02", [r2], ctrunc, None)):
                with self.assertRaises(ipc.IpcError):
                    ipc.recv_msg(b2, expect_fds=(0, 1))
            with self.assertRaises(OSError):
                os.fstat(r2)  # must have been closed by recv_msg on error
        finally:
            try:
                os.close(r2)
            except OSError:
                pass
            os.close(w2)
            a2.close()
            b2.close()

    def test_serve_refuses_symlinked_dir_and_dangling_symlink_socket(self):
        import wcos_broker as wb

        tmp = tempfile.mkdtemp(prefix="wcos-srv-hard-")
        try:
            real_dir = os.path.join(tmp, "real")
            os.mkdir(real_dir)
            link_dir = os.path.join(tmp, "link_dir")
            os.symlink(real_dir, link_dir)

            # 1. Symlinked parent directory refused
            with self.assertRaises(wb.BrokerError):
                wb.serve(None, os.path.join(link_dir, "broker.sock"), [os.geteuid()])

            # 2. Dangling symlink at sock_path refused (lexists catches it)
            dangling = os.path.join(real_dir, "dangling.sock")
            os.symlink(os.path.join(tmp, "does-not-exist"), dangling)
            with self.assertRaises(wb.BrokerError):
                wb.serve(None, dangling, [os.geteuid()])
            self.assertTrue(os.path.islink(dangling))
        finally:
            shutil.rmtree(tmp, True)

    def test_engine_start_closes_parent_socket_when_popen_fails(self):
        import wcos_broker as wb
        from unittest import mock

        eng = wb.Engine(no_sandbox=True, strict=False)
        before = set(os.listdir("/proc/self/fd"))
        with mock.patch.object(wb.subprocess, "Popen", side_effect=OSError("simulated EMFILE")):
            with self.assertRaises(OSError):
                eng.start()
        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_handle_client_rejects_bool_id_and_validate_result_drops_nonfinite(self):
        import ipc
        import socket
        import wcos_broker as wb

        # validate_result ignores NaN/Inf numeric fields
        clean = wb.validate_result(
            {"verdict": "clean", "detections": [], "size": float("nan"), "ms": float("inf")},
            "sample",
        )
        self.assertNotIn("size", clean)
        self.assertNotIn("ms", clean)

        # handle_client rejects bool id and closes any attached fd cleanly
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            ipc.send_msg(a, {"v": ipc.PROTO, "id": True, "op": "ping"})
            a.shutdown(socket.SHUT_WR)
            wb.handle_client(None, b, os.geteuid())
            rep, fds = ipc.recv_msg(a, expect_fds=0)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["id"], 0)
            self.assertEqual(rep["error"]["code"], "bad_request")
            self.assertEqual(fds, [])
        finally:
            a.close()
            b.close()

    def test_open_for_scan_refuses_fifo_without_blocking(self):
        import wcos_broker as wb

        tmp = tempfile.mkdtemp(prefix="wcos-fifo-scan-")
        try:
            fifo = os.path.join(tmp, "pipe.fifo")
            os.mkfifo(fifo)
            broker = wb.Broker(engine=None)
            before = set(os.listdir("/proc/self/fd"))
            with self.assertRaisesRegex(wb.BrokerError, "not a regular file"):
                broker.open_for_scan(fifo)
            after = set(os.listdir("/proc/self/fd"))
            self.assertEqual(after, before)
        finally:
            shutil.rmtree(tmp, True)

    def test_engine_worker_closes_socket_fd_and_rejects_bool_id(self):
        import engine_worker as ew
        import ipc
        import socket
        import threading

        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        worker_fd = b.detach()
        rc_box = []
        t = threading.Thread(
            target=lambda: rc_box.append(ew.main(["--fd", str(worker_fd), "--no-sandbox"])),
            daemon=True,
        )
        t.start()
        try:
            hello, _ = ipc.recv_msg(a, expect_fds=0)
            self.assertTrue(hello["ok"])
            ipc.send_msg(a, {"v": ipc.PROTO, "id": True, "op": "quit"})
            rep, _ = ipc.recv_msg(a, expect_fds=0)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["id"], 0)
            ipc.send_msg(a, {"v": ipc.PROTO, "id": 2, "op": "quit"})
            rep2, _ = ipc.recv_msg(a, expect_fds=0)
            self.assertTrue(rep2["ok"])
        finally:
            a.close()
            t.join(timeout=10)
        self.assertEqual(rc_box, [0])
        with self.assertRaises(OSError):
            os.fstat(worker_fd)  # closed cleanly by engine_worker.main()

if __name__ == "__main__":
    unittest.main(verbosity=1)
