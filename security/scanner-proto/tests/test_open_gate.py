#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit and integration tests for the DN-0005 scan-on-open gate (wcos_open_gate.py).

Tests every DN-0005 rule without needing root or a VM:
- Switched off by default (config & CLI exit 0 without touching fanotify).
- Event parsing (including FAN_EVENT_INFO_TYPE_PIDFD) and response encoding.
- Rule 1: only opens from wcos.slice (pidfd + /proc/<pid>/cgroup); other slices allowed at once.
- Rule 2: only PE ("MZ") and ELF ("\\x7fELF") by magic bytes; scripts/docs/empty allowed at once.
- Rule 3: root-owned non-writable files on system_dev skipped; writable or other-dev files scanned.
- Clean cache: keyed by (dev, ino, size, mtime_ns, ctime_ns, defs_version), invalidated on
  mtime/ctime/size/defs_version changes; never cached or served on tmpfs/network fs or while a
  writer/writable mmap holds the file (read lease refused).
- Background FAN_CLOSE_WRITE warms the clean cache without blocking opens or writing fanotify
  responses; malicious files on FAN_CLOSE_WRITE are never cached.
- Fail-closed + denial reasons: malicious, deadline_passed, scanner_down all answer FAN_DENY
  and emit structured JSON denial logs with the exact reason.
- Non-blocking: a slow scan does not block fast opens or cached opens.
- Restart pending-fd recovery: leftover pending fds from a crash are denied before new events.
- End-to-end with SecurityService(gate_socket=...) using its dedicated gate_engine and EICAR
  generated at test time.
- Systemd unit hardening checks for wcos-open-gate.service.
"""
from __future__ import annotations

import asyncio
import configparser
import json
import mmap
import os
import pathlib
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
sys.path.insert(0, SP)

import ipc  # noqa: E402
import wcos_dbus as wd  # noqa: E402
import wcos_open_gate as og  # noqa: E402


def _eicar_bytes() -> bytes:
    """Construct the standard EICAR test string at runtime (never committed raw)."""
    parts = [
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-ANTIVIRUS-",
        b"TEST-FILE!$H+H*",
    ]
    return b"".join(parts)


def _pack_event(mask: int, fd: int, pid: int, pidfd: int | None = None) -> bytes:
    meta_len = og.EVENT_STRUCT.size
    info = b""
    if pidfd is not None:
        info = og.PIDFD_STRUCT.pack(og.FAN_EVENT_INFO_TYPE_PIDFD, 0, og.PIDFD_STRUCT.size, pidfd)
    event_len = meta_len + len(info)
    head = og.EVENT_STRUCT.pack(event_len, og.FANOTIFY_METADATA_VERSION, 0, meta_len, mask, fd, pid)
    return head + info


class FakeBrokerServer:
    """Controllable AF_UNIX broker stub speaking the gate's ipc scan_fd protocol."""

    def __init__(self, sock_path: str, handler):
        self.sock_path = sock_path
        self.handler = handler
        self.calls: list[dict] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(32)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn: socket.socket):
        fds = []
        try:
            conn.settimeout(2.0)
            obj, fds = ipc.recv_msg(conn, expect_fds=1)
            data = os.pread(fds[0], 1 << 20, 0)
            self.calls.append({"op": obj.get("op"), "bg": obj.get("bg"), "size": len(data)})
            rep = self.handler(obj, data)
            if rep is not None:
                ipc.send_msg(conn, rep)
        except (OSError, ipc.IpcError):
            pass
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        try:
            os.unlink(self.sock_path)
        except OSError:
            pass


class FakeProc:
    """Minimal fake /proc tree for Rule 1 (wcos.slice + pidfd) tests."""

    def __init__(self, root: str):
        self.root = root
        os.makedirs(os.path.join(root, "self", "fdinfo"), exist_ok=True)
        os.makedirs(os.path.join(root, "self", "fd"), exist_ok=True)

    def add_proc(self, pid: int, cgroup: str, pidfd: int | None = None, fdinfo_pid: int | None = None):
        pdir = os.path.join(self.root, str(pid))
        os.makedirs(pdir, exist_ok=True)
        with open(os.path.join(pdir, "cgroup"), "w", encoding="utf-8") as f:
            f.write(f"0::{cgroup}\n")
        if pidfd is not None:
            reported = pid if fdinfo_pid is None else fdinfo_pid
            with open(os.path.join(self.root, "self", "fdinfo", str(pidfd)), "w", encoding="utf-8") as f:
                f.write(f"pos:\t0\nflags:\t02000000\nPid:\t{reported}\n")


class GateTestBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="wcos-gate-test-")
        self.addCleanup(self._td.cleanup)
        self.d = self._td.name
        self.proc = FakeProc(os.path.join(self.d, "proc"))
        self.proc.add_proc(4242, "/wcos.slice/app-notepad.scope")
        self.proc.add_proc(9001, "/system.slice/wcos-security-broker.service")
        self.sock_path = os.path.join(self.d, "gate.sock")
        self.responses: list[tuple[int, int]] = []
        self.fan_r, self.fan_w = os.pipe()
        os.set_blocking(self.fan_r, False)
        self.addCleanup(lambda: og._close_quiet(self.fan_r))
        self.addCleanup(lambda: og._close_quiet(self.fan_w))

    def _record_resp(self, _fan_fd: int, payload: bytes) -> None:
        fd, resp = og.RESP_STRUCT.unpack(payload)
        self.responses.append((fd, resp))

    def _make_file(self, name: str, data: bytes) -> str:
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def _send_event(self, path: str, mask: int = og.FAN_OPEN_PERM, pid: int = 4242) -> int:
        fd = os.open(path, os.O_RDONLY)
        os.write(self.fan_w, _pack_event(mask, fd, pid))
        return fd

    def _pump(self, gate: og.OpenGate, want_resps: int, timeout: float = 3.0) -> None:
        end = time.monotonic() + timeout
        while len(self.responses) < want_resps and time.monotonic() < end:
            gate.step(timeout=0.02)


class TestConfigAndParsing(unittest.TestCase):
    def test_off_by_default_in_config_and_cli(self):
        cfg = og.GateConfig()
        self.assertFalse(cfg.enabled)
        shipped = og.GateConfig.load(os.path.join(SP, "dbus", "open-gate.json"))
        self.assertFalse(shipped.enabled)
        self.assertEqual(shipped.deadline_s, 20.0)
        rc = og.main(["run", "--config", os.path.join(SP, "dbus", "open-gate.json")])
        self.assertEqual(rc, 0)

    def test_bad_config_rejected(self):
        for bad in (
            b'{"unknown": true}',
            b'{"enabled": "yes"}',
            b'{"deadline_s": 0}',
            b'{"deadline_s": -1}',
            b'{"mark_paths": ["relative/path"]}',
        ):
            with self.assertRaises(ValueError):
                og.GateConfig.parse(bad)

    def test_parse_events_with_and_without_pidfd(self):
        buf = _pack_event(og.FAN_OPEN_PERM, 11, 100) + _pack_event(og.FAN_CLOSE_WRITE, 12, 200, pidfd=7)
        evs = og.parse_events(buf)
        self.assertEqual(len(evs), 2)
        self.assertEqual((evs[0].mask, evs[0].fd, evs[0].pid, evs[0].pidfd), (og.FAN_OPEN_PERM, 11, 100, og.FAN_NOPIDFD))
        self.assertEqual((evs[1].mask, evs[1].fd, evs[1].pid, evs[1].pidfd), (og.FAN_CLOSE_WRITE, 12, 200, 7))

    def test_systemd_unit_hardening(self):
        unit_path = os.path.join(SP, "systemd", "wcos-open-gate.service")
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(unit_path, encoding="utf-8")
        self.assertEqual(cp["Unit"]["StartLimitIntervalSec"], "0")
        s = cp["Service"]
        self.assertEqual(s["Type"], "notify")
        self.assertEqual(s["Slice"], "system.slice")
        self.assertEqual(s["Restart"], "always")
        self.assertEqual(s["PrivateTmp"], "disconnected")
        self.assertGreaterEqual(int(s["FileDescriptorStoreMax"]), 1)
        self.assertEqual(s["NoNewPrivileges"], "yes")
        self.assertEqual(s["RestrictAddressFamilies"], "AF_UNIX")


class TestRules(GateTestBase):
    def test_rule1_pidfd_and_slice(self):
        # Matching pidfd -> True
        r1, w1 = os.pipe()
        self.addCleanup(lambda: (og._close_quiet(r1), og._close_quiet(w1)))
        self.proc.add_proc(5001, "/wcos.slice/app-7z.scope", pidfd=r1, fdinfo_pid=5001)
        self.assertTrue(og.in_app_slice(5001, r1, self.proc.root))
        # Mismatched pidfd (reused PID) -> False
        r2, w2 = os.pipe()
        self.addCleanup(lambda: (og._close_quiet(r2), og._close_quiet(w2)))
        self.proc.add_proc(5002, "/wcos.slice/app-7z.scope", pidfd=r2, fdinfo_pid=9999)
        self.assertFalse(og.in_app_slice(5002, r2, self.proc.root))
        # Outside wcos.slice -> False
        self.assertFalse(og.in_app_slice(9001, og.FAN_NOPIDFD, self.proc.root))

    def test_rule2_executable_headers(self):
        cases = [
            ("pe.exe", b"MZ\x90\x00" + b"\x00" * 60, True),
            ("elf.so", b"\x7fELF\x02\x01\x01\x00", True),
            ("script.exe", b"#!/bin/sh\necho hi\n", False),   # name says .exe, bytes do not
            ("empty.dll", b"", False),
            ("doc.txt", b"hello world", False),
        ]
        for name, data, want in cases:
            p = self._make_file(name, data)
            fd = os.open(p, os.O_RDONLY)
            try:
                self.assertEqual(og.is_executable_header(fd), want, name)
            finally:
                os.close(fd)

    def test_rule3_trusted_system_file(self):
        class FakeStat:
            def __init__(self, dev, uid, mode):
                self.st_dev, self.st_uid, self.st_mode = dev, uid, mode

        self.assertTrue(og.is_trusted_system_file(FakeStat(10, 0, 0o100755), 10))
        self.assertFalse(og.is_trusted_system_file(FakeStat(10, 0, 0o100775), 10))   # group writable
        self.assertFalse(og.is_trusted_system_file(FakeStat(10, 1001, 0o100755), 10))
        self.assertFalse(og.is_trusted_system_file(FakeStat(20, 0, 0o100755), 10))   # other fs (USB/data)
        self.assertFalse(og.is_trusted_system_file(FakeStat(10, 0, 0o100755), None))


class TestGateBehaviour(GateTestBase):
    def _make_gate(self, **kw) -> og.OpenGate:
        cfg = og.GateConfig(
            enabled=True,
            broker_socket=self.sock_path,
            deadline_s=kw.pop("deadline_s", 5.0),
            pending_file=kw.pop("pending_file", ""),
            deny_log=kw.pop("deny_log", ""),
        )
        return og.OpenGate(
            cfg,
            self.fan_r,
            proc_root=self.proc.root,
            fs_type_fn=kw.pop("fs_type_fn", lambda _fd: 0xEF53),   # pretend ext4
            lease_fn=kw.pop("lease_fn", lambda _fd: True),
            write_response_fn=self._record_resp,
            **kw,
        )

    def test_allow_non_exec_and_outside_slice_without_broker(self):
        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": "v1"})
        self.addCleanup(srv.close)
        gate = self._make_gate()
        self.addCleanup(gate.close)

        txt = self._make_file("notes.txt", b"plain text")
        pe = self._make_file("app.exe", b"MZ\x90\x00hello")
        fd1 = self._send_event(txt, pid=4242)   # non-exec in wcos.slice
        fd2 = self._send_event(pe, pid=9001)    # exec outside wcos.slice
        self._pump(gate, 2)
        self.assertEqual(self.responses, [(fd1, og.FAN_ALLOW), (fd2, og.FAN_ALLOW)])
        self.assertEqual(len(srv.calls), 0)

    def test_clean_cache_and_invalidation(self):
        ver = ["v1"]
        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": ver[0]})
        self.addCleanup(srv.close)
        gate = self._make_gate()
        self.addCleanup(gate.close)

        pe = self._make_file("good.dll", b"MZ\x90\x00" + b"A" * 64)
        # First open scans
        fd1 = self._send_event(pe)
        self._pump(gate, 1)
        self.assertEqual(self.responses[-1], (fd1, og.FAN_ALLOW))
        self.assertEqual(len(srv.calls), 1)
        # Second open hits cache
        fd2 = self._send_event(pe)
        self._pump(gate, 2)
        self.assertEqual(self.responses[-1], (fd2, og.FAN_ALLOW))
        self.assertEqual(len(srv.calls), 1)
        self.assertEqual(gate.stats["allow_cached"], 1)

        # Modify content after a coarse-clock tick and set mtime back: ctime still moves, so it MUST rescan
        st_before = os.stat(pe)
        time.sleep(0.02)
        with open(pe, "r+b") as f:
            f.seek(4)
            f.write(b"BBBB")
        os.utime(pe, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        fd3 = self._send_event(pe)
        self._pump(gate, 3)
        self.assertEqual(self.responses[-1], (fd3, og.FAN_ALLOW))
        self.assertEqual(len(srv.calls), 2)

        # Clear cache on SIGHUP / defs_version bump
        gate.clear_cache()
        ver[0] = "v2"
        fd4 = self._send_event(pe)
        self._pump(gate, 4)
        self.assertEqual(len(srv.calls), 3)
        self.assertEqual(gate.defs_version, "v2")

    def test_tmpfs_and_writer_lease_never_cached(self):
        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": "v1"})
        self.addCleanup(srv.close)

        # tmpfs: never cached
        gate_tmp = self._make_gate(fs_type_fn=lambda _fd: og.TMPFS_MAGIC)
        self.addCleanup(gate_tmp.close)
        pe = self._make_file("t.exe", b"MZ\x90\x00" + b"X" * 32)
        self._send_event(pe)
        self._pump(gate_tmp, 1)
        self._send_event(pe)
        self._pump(gate_tmp, 2)
        self.assertEqual(len(srv.calls), 2)
        self.assertEqual(len(gate_tmp.cache), 0)

        # real F_SETLEASE check: open with a writer -> lease refused
        pe2 = self._make_file("w.exe", b"MZ\x90\x00" + b"Y" * 32)
        with open(pe2, "r+b") as writer:
            rfd = os.open(pe2, os.O_RDONLY)
            try:
                self.assertFalse(og.has_no_writers(rfd))
            finally:
                os.close(rfd)
        # real F_SETLEASE check: writable mmap -> lease refused
        with open(pe2, "r+b") as wf:
            mm = mmap.mmap(wf.fileno(), 0, access=mmap.ACCESS_WRITE)
            try:
                rfd = os.open(pe2, os.O_RDONLY)
                try:
                    self.assertFalse(og.has_no_writers(rfd))
                finally:
                    os.close(rfd)
            finally:
                mm.close()

    def test_close_write_background_warms_cache(self):
        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": "v1"})
        self.addCleanup(srv.close)
        gate = self._make_gate()
        self.addCleanup(gate.close)

        pe = self._make_file("written.dll", b"MZ\x90\x00" + b"C" * 64)
        self._send_event(pe, mask=og.FAN_CLOSE_WRITE)
        end = time.monotonic() + 3.0
        while gate.stats["bg_clean"] < 1 and time.monotonic() < end:
            gate.step(timeout=0.02)
        self.assertEqual(gate.stats["bg_clean"], 1)
        self.assertEqual(len(self.responses), 0)      # FAN_CLOSE_WRITE sends no fanotify response
        self.assertEqual(len(srv.calls), 1)

        # Subsequent FAN_OPEN_PERM is served from cache without touching the broker
        fd = self._send_event(pe, mask=og.FAN_OPEN_PERM)
        self._pump(gate, 1)
        self.assertEqual(self.responses, [(fd, og.FAN_ALLOW)])
        self.assertEqual(gate.stats["allow_cached"], 1)
        self.assertEqual(len(srv.calls), 1)

    def test_malicious_deadline_and_scanner_down_reasons(self):
        deny_log = os.path.join(self.d, "deny.jsonl")
        eicar_pe = self._make_file("bad.exe", b"MZ\x90\x00" + _eicar_bytes())
        slow_pe = self._make_file("slow.exe", b"MZ\x90\x00SLOW")
        fast_pe = self._make_file("fast.exe", b"MZ\x90\x00FAST")

        def handler(_obj, data: bytes):
            if b"SLOW" in data:
                time.sleep(0.6)
                return {"v": 1, "verdict": "clean", "defs_version": "v1"}
            if b"EICAR" in data:
                return {"v": 1, "verdict": "malicious", "defs_version": "v1", "detections": [{"name": "EICAR"}]}
            return {"v": 1, "verdict": "clean", "defs_version": "v1"}

        srv = FakeBrokerServer(self.sock_path, handler)
        self.addCleanup(srv.close)
        gate = self._make_gate(deadline_s=0.15, deny_log=deny_log)
        self.addCleanup(gate.close)

        # 1. Malicious -> FAN_DENY, reason=malicious
        fd_bad = self._send_event(eicar_pe)
        self._pump(gate, 1)
        self.assertEqual(self.responses[-1], (fd_bad, og.FAN_DENY))

        # 2. Slow open + fast open concurrently: fast open succeeds before slow open hits deadline
        fd_slow = self._send_event(slow_pe)
        fd_fast = self._send_event(fast_pe)
        self._pump(gate, 3)
        self.assertEqual(self.responses[1], (fd_fast, og.FAN_ALLOW))
        self.assertEqual(self.responses[2], (fd_slow, og.FAN_DENY))

        # 3. Broker down -> FAN_DENY, reason=scanner_down; cached fast_pe still allowed!
        srv.close()
        fd_cached = self._send_event(fast_pe)
        fd_down = self._send_event(eicar_pe)
        self._pump(gate, 5)
        self.assertEqual(self.responses[3], (fd_cached, og.FAN_ALLOW))
        self.assertEqual(self.responses[4], (fd_down, og.FAN_DENY))

        reasons = [r["reason"] for r in gate.denied_events]
        self.assertEqual(reasons, ["malicious", "deadline_passed", "scanner_down"])
        with open(deny_log, "r", encoding="utf-8") as f:
            logged = [json.loads(line)["reason"] for line in f]
        self.assertEqual(logged, ["malicious", "deadline_passed", "scanner_down"])

    def test_restart_denies_leftover_pending_fds(self):
        pfile = os.path.join(self.d, "pending.json")
        with open(pfile, "w", encoding="utf-8") as f:
            json.dump([77, 88], f)
        gate = self._make_gate(pending_file=pfile)
        self.addCleanup(gate.close)
        n = gate.deny_leftover_pending()
        self.assertEqual(n, 2)
        self.assertEqual(self.responses, [(77, og.FAN_DENY), (88, og.FAN_DENY)])
        self.assertEqual(gate.pending_store.load_leftovers(), [])


class TestEndToEndWithBrokerGateSocket(GateTestBase):
    def test_real_broker_gate_engine_clean_and_eicar(self):
        async def run():
            sdir = os.path.join(self.d, "status")
            os.makedirs(sdir, exist_ok=True)
            cfg = wd.Config(status_dir=sdir, gate_socket=self.sock_path)
            svc = wd.SecurityService(cfg)
            await svc.start_gate_socket()
            try:
                gate = og.OpenGate(
                    og.GateConfig(enabled=True, broker_socket=self.sock_path, deadline_s=10.0),
                    self.fan_r,
                    proc_root=self.proc.root,
                    fs_type_fn=lambda _fd: 0xEF53,
                    lease_fn=lambda _fd: True,
                    write_response_fn=self._record_resp,
                )
                try:
                    clean_pe = self._make_file("clean.exe", b"MZ\x90\x00" + b"harmless" * 16)
                    bad_pe = self._make_file("eicar.dll", b"MZ\x90\x00" + _eicar_bytes())
                    fd1 = self._send_event(clean_pe)
                    fd2 = self._send_event(bad_pe)
                    end = time.monotonic() + 10.0
                    while len(self.responses) < 2 and time.monotonic() < end:
                        gate.step(timeout=0.02)
                        await asyncio.sleep(0.01)
                    by_fd = dict(self.responses)
                    self.assertEqual(by_fd[fd1], og.FAN_ALLOW)
                    self.assertEqual(by_fd[fd2], og.FAN_DENY)
                    self.assertEqual(gate.denied_events[-1]["reason"], "malicious")
                    # Second open of clean_pe hits cache
                    fd3 = self._send_event(clean_pe)
                    end = time.monotonic() + 3.0
                    while len(self.responses) < 3 and time.monotonic() < end:
                        gate.step(timeout=0.02)
                        await asyncio.sleep(0.01)
                    self.assertEqual(self.responses[-1], (fd3, og.FAN_ALLOW))
                    self.assertEqual(gate.stats["allow_cached"], 1)
                    # Detection recorded by broker with unknown app_id
                    view = svc.record.view()
                    self.assertGreaterEqual(view["detections_total"], 1)
                finally:
                    gate.close()
            finally:
                await svc.stop()

        asyncio.run(run())


class LateMountMarkTests(unittest.TestCase):
    """DN-0005/DN-0006 late-mount scan-gate marking unit tests."""

    def _make_gate(self, mark_paths, system_dev=100):
        r_fd, w_fd = os.pipe()
        self.addCleanup(os.close, r_fd)
        self.addCleanup(os.close, w_fd)
        cfg = og.GateConfig(enabled=True, mark_paths=tuple(mark_paths))
        gate = og.OpenGate(cfg, r_fd, system_dev=system_dev)
        self.addCleanup(gate.close)
        return gate

    def test_unmounted_mountpoint_on_system_dev_skipped_then_marked_on_late_mount(self):
        gate = self._make_gate(("/var/wcos-data", "/tmp", "/dev/shm", "/run"), system_dev=100)
        # Before /var/wcos-data mounts, it sits on system_dev (100); /tmp, /dev/shm, /run are tmpfs
        devs = {
            "/var/wcos-data": 100,
            "/tmp": 201,
            "/dev/shm": 202,
            "/run": 203,
        }
        marked = []

        def fake_stat(path):
            if path not in devs:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=devs[path])

        def fake_mark(_fd, path):
            marked.append(path)

        first = gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat)
        self.assertEqual(first, ["/tmp", "/dev/shm", "/run"])
        self.assertNotIn("/var/wcos-data", gate.marked_devs)

        # Idempotent when nothing changed
        self.assertEqual(gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat), [])
        self.assertEqual(len(marked), 3)

        # Late mount: /dev/vda3 mounts onto /var/wcos-data with st_dev=305
        devs["/var/wcos-data"] = 305
        late = gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat)
        self.assertEqual(late, ["/var/wcos-data"])
        self.assertEqual(gate.marked_devs["/var/wcos-data"], 305)
        self.assertEqual(gate.stats["marks_added"], 4)

        # Idempotent after late mount
        self.assertEqual(gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat), [])

    def test_unmount_and_remount_re_marks_filesystem(self):
        gate = self._make_gate(("/var/wcos-data",), system_dev=100)
        devs = {"/var/wcos-data": 305}
        marked = []

        def fake_stat(path):
            if path not in devs:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=devs[path])

        def fake_mark(_fd, path):
            marked.append((path, devs[path]))

        self.assertEqual(gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat), ["/var/wcos-data"])
        # Unmount -> reverts to system_dev or disappears
        devs["/var/wcos-data"] = 100
        self.assertEqual(gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat), [])
        self.assertNotIn("/var/wcos-data", gate.marked_devs)

        # Remount -> new device (or even same device id) gets marked again
        devs["/var/wcos-data"] = 306
        self.assertEqual(gate.refresh_marks(mark_fn=fake_mark, stat_fn=fake_stat), ["/var/wcos-data"])
        self.assertEqual(marked, [("/var/wcos-data", 305), ("/var/wcos-data", 306)])

    def test_missing_path_clears_tracking_and_marks_when_created_later(self):
        gate = self._make_gate(("/var/wcos-data",), system_dev=100)
        devs = {}
        marked = []

        def fake_stat(path):
            if path not in devs:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=devs[path])

        self.assertEqual(gate.refresh_marks(mark_fn=lambda _fd, p: marked.append(p), stat_fn=fake_stat), [])
        devs["/var/wcos-data"] = 410
        self.assertEqual(gate.refresh_marks(mark_fn=lambda _fd, p: marked.append(p), stat_fn=fake_stat), ["/var/wcos-data"])
        self.assertEqual(marked, ["/var/wcos-data"])



class OpenGateDeadlockAndDiagnosticsTests(GateTestBase):
    """Audit tests: zero open() after init (self-deadlock fix), churn fail-closed, slow-scan diagnostics."""

    def _make_gate(self, **kw):
        cfg = og.GateConfig(
            enabled=True,
            broker_socket=self.sock_path,
            deadline_s=kw.pop("deadline_s", 2.0),
            slow_warn_s=kw.pop("slow_warn_s", 0.0),
            pending_file=kw.pop("pending_file", ""),
            deny_log=kw.pop("deny_log", ""),
        )
        return og.OpenGate(
            cfg,
            self.fan_r,
            proc_root=self.proc.root,
            fs_type_fn=kw.pop("fs_type_fn", lambda _fd: 0xEF53),
            lease_fn=kw.pop("lease_fn", lambda _fd: True),
            write_response_fn=self._record_resp,
            **kw,
        )

    def test_pending_store_and_deny_log_never_call_open_after_init(self):
        from unittest import mock

        pfile = os.path.join(self.d, "pending.json")
        deny_log = os.path.join(self.d, "deny.jsonl")
        clean_pe = self._make_file("clean.exe", b"MZ\x90\x00CLEAN")
        bad_pe = self._make_file("bad.exe", b"MZ\x90\x00" + _eicar_bytes())
        txt_file = self._make_file("notes.txt", b"hello world")

        def handler(_obj, data: bytes):
            if b"EICAR" in data:
                return {"v": 1, "verdict": "malicious", "defs_version": "v1", "detections": [{"name": "EICAR"}]}
            return {"v": 1, "verdict": "clean", "defs_version": "v1"}

        srv = FakeBrokerServer(self.sock_path, handler)
        self.addCleanup(srv.close)
        gate = self._make_gate(pending_file=pfile, deny_log=deny_log, deadline_s=2.0)
        self.addCleanup(gate.close)

        # Pre-open event fds before blocking os.open / builtins.open on non-/proc paths.
        ev_txt = os.open(txt_file, os.O_RDONLY)
        ev_clean = os.open(clean_pe, os.O_RDONLY)
        ev_bad = os.open(bad_pe, os.O_RDONLY)

        real_open = open
        real_os_open = os.open

        def guarded_open(file, *args, **kwargs):
            if isinstance(file, (str, bytes)):
                s_path = os.fsdecode(file)
                if not s_path.startswith(self.proc.root):
                    raise AssertionError(f"self-deadlock risk: open({s_path!r}) called during event handling")
            return real_open(file, *args, **kwargs)

        def guarded_os_open(path, *args, **kwargs):
            s_path = os.fsdecode(path)
            if not s_path.startswith(self.proc.root):
                raise AssertionError(f"self-deadlock risk: os.open({s_path!r}) called during event handling")
            return real_os_open(path, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=guarded_open), mock.patch("os.open", side_effect=guarded_os_open):
            os.write(self.fan_w, _pack_event(og.FAN_OPEN_PERM, ev_txt, 4242))
            os.write(self.fan_w, _pack_event(og.FAN_OPEN_PERM, ev_clean, 4242))
            os.write(self.fan_w, _pack_event(og.FAN_OPEN_PERM, ev_bad, 4242))
            self._pump(gate, 3)

        by_fd = dict(self.responses)
        self.assertEqual(by_fd[ev_txt], og.FAN_ALLOW)
        self.assertEqual(by_fd[ev_clean], og.FAN_ALLOW)
        self.assertEqual(by_fd[ev_bad], og.FAN_DENY)
        self.assertEqual(gate.pending_store.load_leftovers(), [])
        with open(deny_log, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["reason"], "malicious")
        self.assertIn("elapsed_ms", rows[0])
        self.assertIn("deadline_ms", rows[0])

    def test_fast_path_allows_do_not_flush_pending_store(self):
        pfile = os.path.join(self.d, "pending_fast.json")
        txt_file = self._make_file("fast.txt", b"plain text")
        pe_file = self._make_file("app.exe", b"MZ\x90\x00APP")

        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": "v1"})
        self.addCleanup(srv.close)
        gate = self._make_gate(pending_file=pfile, deadline_s=2.0)
        self.addCleanup(gate.close)

        flush_count = 0
        orig_flush = gate.pending_store._flush

        def counting_flush():
            nonlocal flush_count
            flush_count += 1
            orig_flush()

        gate.pending_store._flush = counting_flush

        # Outside-slice and non-exec fast paths must not flush PendingStore at all.
        self._send_event(pe_file, pid=9999)
        self._send_event(txt_file, pid=4242)
        self._pump(gate, 2)
        self.assertEqual(flush_count, 0)

        # Broker-dispatched PE open flushes on add + remove.
        self._send_event(pe_file, pid=4242)
        self._pump(gate, 3)
        self.assertEqual(flush_count, 2)

    def test_dispatch_socket_emfile_fails_closed_without_crashing(self):
        import errno
        from unittest import mock

        pe_file = self._make_file("churn.exe", b"MZ\x90\x00CHURN")
        gate = self._make_gate(deadline_s=1.0)
        self.addCleanup(gate.close)

        fd = self._send_event(pe_file, pid=4242)
        with mock.patch("wcos_open_gate.socket.socket", side_effect=OSError(errno.EMFILE, "Too many open files")):
            self._pump(gate, 1)

        self.assertEqual(self.responses, [(fd, og.FAN_DENY)])
        self.assertEqual(gate.stats["deny_scanner_down"], 1)
        self.assertEqual(gate.denied_events[-1]["reason"], "scanner_down")
        self.assertIn("elapsed_ms", gate.denied_events[-1])
        self.assertEqual(gate.denied_events[-1]["deadline_ms"], 1000)

    def test_slow_clean_scan_logged_separately_from_denials_and_deny_timing(self):
        deny_log = os.path.join(self.d, "deny_slow.jsonl")
        slow_ok = self._make_file("slow_ok.exe", b"MZ\x90\x00SLOW_OK")
        too_slow = self._make_file("too_slow.exe", b"MZ\x90\x00TOO_SLOW")

        def handler(_obj, data: bytes):
            if b"SLOW_OK" in data:
                time.sleep(0.08)
                return {"v": 1, "verdict": "clean", "defs_version": "v1"}
            time.sleep(0.50)
            return {"v": 1, "verdict": "clean", "defs_version": "v1"}

        srv = FakeBrokerServer(self.sock_path, handler)
        self.addCleanup(srv.close)
        gate = self._make_gate(deadline_s=0.25, slow_warn_s=0.05, deny_log=deny_log)
        self.addCleanup(gate.close)

        fd_ok = self._send_event(slow_ok)
        fd_timeout = self._send_event(too_slow)
        self._pump(gate, 2, timeout=2.0)

        by_fd = dict(self.responses)
        self.assertEqual(by_fd[fd_ok], og.FAN_ALLOW)
        self.assertEqual(by_fd[fd_timeout], og.FAN_DENY)
        # Slow-but-clean scan surfaced in slow_events, never in denied_events or deny_log
        self.assertEqual(gate.stats["slow_scans"], 1)
        self.assertEqual(len(gate.slow_events), 1)
        self.assertEqual(gate.slow_events[0]["action"], "slow_scan")
        self.assertEqual(gate.slow_events[0]["verdict"], "clean")
        self.assertGreaterEqual(gate.slow_events[0]["elapsed_ms"], 50)
        self.assertEqual(gate.slow_events[0]["deadline_ms"], 250)
        # Denial recorded separately with elapsed_ms and deadline_ms
        self.assertEqual(len(gate.denied_events), 1)
        self.assertEqual(gate.denied_events[0]["reason"], "deadline_passed")
        self.assertGreaterEqual(gate.denied_events[0]["elapsed_ms"], 200)
        self.assertEqual(gate.denied_events[0]["deadline_ms"], 250)
        with open(deny_log, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        self.assertEqual([r["reason"] for r in rows], ["deadline_passed"])

    def test_inherited_fds_and_marked_fs_restart_guard(self):
        from unittest import mock

        with mock.patch.dict(
            os.environ,
            {
                "LISTEN_PID": str(os.getpid()),
                "LISTEN_FDS": "3",
                "LISTEN_FDNAMES": "fanotify:pending:deny_log",
            },
            clear=False,
        ):
            fds = og.inherited_fds()
        self.assertEqual(fds, {"fanotify": 3, "pending": 4, "deny_log": 5})

        devs = {"/run": 203, "/run/wcos-sec": 203, "/var/lib/wcos": 100}

        def fake_stat(path):
            if path not in devs:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=devs[path])

        self.assertTrue(
            og._path_on_marked_fs("/run/wcos-sec/gate-pending.json", ("/run",), stat_fn=fake_stat)
        )
        self.assertFalse(
            og._path_on_marked_fs("/var/lib/wcos/gate-pending.json", ("/run",), stat_fn=fake_stat)
        )

    def test_defer_open_restart_guard_skips_disk_open_and_stays_fail_closed(self):
        pfile = os.path.join(self.d, "deferred_pending.json")
        dlog = os.path.join(self.d, "deferred_deny.jsonl")
        bad_pe = self._make_file("defer_bad.exe", b"MZ\x90\x00" + _eicar_bytes())
        srv = FakeBrokerServer(
            self.sock_path,
            lambda _o, _d: {"v": 1, "verdict": "malicious", "defs_version": "v1", "detections": [{"name": "EICAR"}]},
        )
        self.addCleanup(srv.close)
        gate = self._make_gate(
            pending_file=pfile,
            deny_log=dlog,
            defer_pending_open=True,
            defer_deny_log_open=True,
        )
        self.addCleanup(gate.close)

        self.assertFalse(os.path.exists(pfile))
        self.assertFalse(os.path.exists(dlog))
        fd = self._send_event(bad_pe)
        self._pump(gate, 1)
        self.assertEqual(self.responses, [(fd, og.FAN_DENY)])
        self.assertEqual(gate.denied_events[-1]["reason"], "malicious")
        self.assertFalse(os.path.exists(pfile))
        self.assertFalse(os.path.exists(dlog))

    def test_inherited_pending_and_deny_log_fds_survive_gate_close(self):
        pfile = os.path.join(self.d, "inh_pending.json")
        dlog = os.path.join(self.d, "inh_deny.jsonl")
        with open(pfile, "w", encoding="utf-8") as f:
            json.dump([91, 92], f)
        p_fd = os.open(pfile, os.O_RDWR | os.O_CLOEXEC)
        d_fd = os.open(dlog, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)
        self.addCleanup(os.close, p_fd)
        self.addCleanup(os.close, d_fd)

        gate = self._make_gate(pending_fd=p_fd, deny_log_fd=d_fd)
        n = gate.deny_leftover_pending()
        self.assertEqual(n, 2)
        self.assertEqual(self.responses, [(91, og.FAN_DENY), (92, og.FAN_DENY)])
        gate.close()

        # Inherited fds are owned by systemd FDSTORE, so gate.close() must leave them open.
        self.assertEqual(json.loads(os.pread(p_fd, 4096, 0).decode("utf-8")), [])
        with open(dlog, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        self.assertEqual([r["reason"] for r in rows], ["scanner_down", "scanner_down"])

    def test_sel_register_emfile_and_bg_emfile_fail_closed_cleanly(self):
        import errno
        from unittest import mock

        pe_perm = self._make_file("reg_fail.exe", b"MZ\x90\x00REGFAIL")
        pe_bg = self._make_file("bg_fail.exe", b"MZ\x90\x00BGFAIL")
        pfile = os.path.join(self.d, "reg_pending.json")

        srv = FakeBrokerServer(self.sock_path, lambda _o, _d: {"v": 1, "verdict": "clean", "defs_version": "v1"})
        self.addCleanup(srv.close)
        gate = self._make_gate(pending_file=pfile, deadline_s=1.0)
        self.addCleanup(gate.close)

        # 1. sel.register OSError(EMFILE) on FAN_OPEN_PERM -> FAN_DENY, pending cleared, sock & fd closed
        fd_perm = self._send_event(pe_perm, pid=4242)
        with mock.patch.object(gate.sel, "register", side_effect=OSError(errno.EMFILE, "Too many open files")):
            self._pump(gate, 1)
        self.assertEqual(self.responses, [(fd_perm, og.FAN_DENY)])
        self.assertEqual(gate.stats["deny_scanner_down"], 1)
        self.assertEqual(gate.pending_store.load_leftovers(), [])
        self.assertEqual(len(gate.in_flight), 0)

        # 2. socket.socket OSError(EMFILE) on background FAN_CLOSE_WRITE -> bg_error, no FAN_DENY, no crash
        fd_bg = os.open(pe_bg, os.O_RDONLY)
        os.write(self.fan_w, _pack_event(og.FAN_CLOSE_WRITE, fd_bg, 4242))
        with mock.patch("wcos_open_gate.socket.socket", side_effect=OSError(errno.EMFILE, "Too many open files")):
            gate.step(timeout=0.1)
        self.assertEqual(gate.stats["bg_error"], 1)
        self.assertEqual(gate.bg_count, 0)
        self.assertEqual(len(self.responses), 1)

    def test_slow_background_scan_logs_bg_true_without_denial(self):
        deny_log = os.path.join(self.d, "bg_slow_deny.jsonl")
        pe_bg = self._make_file("bg_slow.exe", b"MZ\x90\x00BG_SLOW")

        def handler(_o, _d):
            time.sleep(0.07)
            return {"v": 1, "verdict": "clean", "defs_version": "v1"}

        srv = FakeBrokerServer(self.sock_path, handler)
        self.addCleanup(srv.close)
        gate = self._make_gate(deadline_s=1.0, slow_warn_s=0.04, deny_log=deny_log)
        self.addCleanup(gate.close)

        fd_bg = os.open(pe_bg, os.O_RDONLY)
        os.write(self.fan_w, _pack_event(og.FAN_CLOSE_WRITE, fd_bg, 4242))
        end = time.monotonic() + 2.0
        while gate.stats["bg_clean"] < 1 and time.monotonic() < end:
            gate.step(timeout=0.02)
        self.assertEqual(gate.stats["bg_clean"], 1)
        self.assertEqual(gate.stats["slow_scans"], 1)
        self.assertTrue(gate.slow_events[0]["bg"])
        self.assertEqual(gate.slow_events[0]["action"], "slow_scan")
        self.assertEqual(gate.denied_events, [])
        with open(deny_log, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "")

    def test_gate_config_slow_warn_s_validation(self):
        c0 = og.GateConfig.parse(b'{"slow_warn_s": 0}')
        self.assertEqual(c0.slow_warn_s, 0.0)
        c1 = og.GateConfig.parse(b'{"slow_warn_s": 1.25}')
        self.assertEqual(c1.slow_warn_s, 1.25)
        for bad in (b'{"slow_warn_s": -0.1}', b'{"slow_warn_s": true}', b'{"slow_warn_s": "1"}'):
            with self.assertRaises(ValueError):
                og.GateConfig.parse(bad)


class TestGateSocketWiringAndHardening(GateTestBase):
    def test_shipped_guest_config_and_units_wire_gate_socket_disabled_by_default(self):
        broker_cfg = json.loads((pathlib.Path(__file__).resolve().parent.parent / "dbus" / "broker.guest.json").read_text(encoding="utf-8"))
        gate_cfg = json.loads((pathlib.Path(__file__).resolve().parent.parent / "dbus" / "open-gate.json").read_text(encoding="utf-8"))
        self.assertEqual(broker_cfg.get("gate_socket"), "/run/wcos-sec/gate.sock")
        self.assertEqual(gate_cfg.get("broker_socket"), "/run/wcos-sec/gate.sock")
        self.assertIs(gate_cfg.get("enabled"), False)
        for unit in ("wcos-security-broker.service", "wcos-open-gate.service"):
            utxt = (pathlib.Path(__file__).resolve().parent.parent / "systemd" / unit).read_text(encoding="utf-8")
            self.assertIn("RuntimeDirectory=wcos-sec", utxt, unit)
            self.assertIn("RuntimeDirectoryMode=0700", utxt, unit)
            self.assertIn("RuntimeDirectoryPreserve=yes", utxt, unit)

    def test_gate_socket_lazy_engine_startup_and_peercred_uid_rejection(self):
        async def run():
            sdir = os.path.join(self.d, "status-lazy")
            os.makedirs(sdir, exist_ok=True)
            cfg = wd.Config(status_dir=sdir, gate_socket=self.sock_path)
            svc = wd.SecurityService(cfg)
            await svc.start_gate_socket()
            try:
                # Socket is bound 0600, but gate_engine is NOT spawned until first scan_fd
                st = os.lstat(self.sock_path)
                self.assertTrue(stat.S_ISSOCK(st.st_mode))
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
                self.assertIsNone(svc.gate_engine.proc)

                # Unauthorized peer UID is closed without starting gate_engine
                s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    other_uid = 65534 if os.geteuid() != 65534 else 65533
                    orig_getsockopt = s1.getsockopt
                    class _FakeSock:
                        def __init__(self, inner):
                            self._inner = inner
                        def getsockopt(self, level, optname, buflen=0):
                            if level == socket.SOL_SOCKET and optname == socket.SO_PEERCRED:
                                return struct.pack("3i", os.getpid(), other_uid, other_uid)
                            return orig_getsockopt(level, optname, buflen)
                        def close(self):
                            self._inner.close()
                    await svc._handle_gate_conn(_FakeSock(s1))
                    self.assertEqual(s2.recv(16), b"")
                    self.assertIsNone(svc.gate_engine.proc)
                finally:
                    s1.close()
                    s2.close()

                # First real scan_fd lazily spawns gate_engine and returns clean verdict
                clean_pe = self._make_file("lazy_clean.exe", b"MZ\x90\x00" + b"ok" * 8)
                fd = os.open(clean_pe, os.O_RDONLY)
                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    cli.connect(self.sock_path)
                    cli.settimeout(10.0)
                    ipc.send_msg(cli, {"v": ipc.PROTO, "op": "scan_fd", "bg": False, "pid": os.getpid()}, fds=[fd])
                    # Yield to event loop so _gate_accept_loop accepts & runs scan in threadpool
                    cli.setblocking(False)
                    loop = asyncio.get_running_loop()
                    def _recv():
                        cli.setblocking(True)
                        return ipc.recv_msg(cli, expect_fds=0)
                    rep, _ = await loop.run_in_executor(None, _recv)
                    self.assertEqual(rep.get("verdict"), "clean")
                    self.assertIsNotNone(svc.gate_engine.proc)
                finally:
                    os.close(fd)
                    cli.close()
            finally:
                await svc.stop()

        asyncio.run(run())

    def test_gate_socket_refuses_symlink_parent_and_non_socket_target(self):
        async def run():
            sdir = os.path.join(self.d, "status-sym")
            os.makedirs(sdir, exist_ok=True)
            real_dir = os.path.join(self.d, "real-dir")
            os.makedirs(real_dir, exist_ok=True)
            sym_dir = os.path.join(self.d, "sym-dir")
            os.symlink(real_dir, sym_dir)

            svc1 = wd.SecurityService(wd.Config(status_dir=sdir, gate_socket=os.path.join(sym_dir, "gate.sock")))
            try:
                with self.assertRaises(OSError):
                    await svc1.start_gate_socket()
            finally:
                await svc1.stop()

            reg_path = os.path.join(real_dir, "not-a-sock")
            with open(reg_path, "wb") as f:
                f.write(b"keep")
            svc2 = wd.SecurityService(wd.Config(status_dir=sdir, gate_socket=reg_path))
            try:
                with self.assertRaises(OSError):
                    await svc2.start_gate_socket()
                self.assertTrue(os.path.isfile(reg_path))
            finally:
                await svc2.stop()

        asyncio.run(run())

if __name__ == "__main__":
    unittest.main()
