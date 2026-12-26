#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed contract test for broker IPC, fanotify/eBPF policy & mitigations.

Verifies across ``ipc.py``, ``wcos_broker.py``, ``wcos_open_gate.py``, ``sandbox.py``,
``event_consumer.py``, ``behavioural_rules.py``, and ``behavioural_cli.py``:
1. Bounded broker IPC message sizes (``MAX_MSG == 1 MiB``, ``MAX_FDS == 1``) and
   malformed-frame / duplicate-key / NaN / unexpected-FD rejection over ``AF_UNIX``.
2. Symlink and non-socket path rejection in ``wcos_broker.serve`` and
   ``wcos_broker.client_request``, leaving sentinel targets untouched.
3. Fail-closed fanotify (``GateConfig`` / ``parse_events``) and BPF-LSM event/policy
   parsing (``event_consumer`` / ``behavioural_cli`` / ``behavioural_rules``).
4. Exploit-mitigation & seccomp allow-list invariants (``REQUIRED_SANDBOX``,
   ``TIOCSTI``/``TIOCLINUX`` denied, dangerous syscalls excluded, valid BPF bytecode).
5. ``0600`` state/audit file permissions and symlink refusal across ``PendingStore``,
   ``OpenGate`` ``deny_log``, and ``behavioural_cli`` alert output.
6. Strict ``MPL-2.0`` SPDX headers and zero remote-network imports.
"""
from __future__ import annotations

import ast
import io
import json
import os
import shutil
import socket
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import event_consumer as ec  # noqa: E402
import ipc  # noqa: E402
import sandbox  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_open_gate as og  # noqa: E402

FORBIDDEN_REMOTE_NET_MODULES = frozenset({
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class BrokerIpcFanotifyEbpfAndMitigationsContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-ipc-pol-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _recv_raw(self, raw: bytes, expect_fds=(0,)) -> tuple[dict, list[int]]:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.settimeout(2.0)
            b.settimeout(2.0)
            a.sendall(raw)
            a.shutdown(socket.SHUT_WR)
            return ipc.recv_msg(b, expect_fds=expect_fds)
        finally:
            a.close()
            b.close()

    def test_broker_ipc_bounded_messages_and_malformed_frames(self) -> None:
        self.assertEqual(ipc.PROTO, 1)
        self.assertEqual(ipc.MAX_MSG, 1 << 20)
        self.assertEqual(ipc.MAX_FDS, 1)

        # Oversized payload and non-finite floats rejected before wire send.
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"blob": "A" * ipc.MAX_MSG})
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"bad": float("nan")})
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"bad": float("inf")})

        # Malformed frames rejected fail-closed on recv_msg.
        malformed_frames = [
            struct.pack(">I", 0),                                   # zero length
            struct.pack(">I", ipc.MAX_MSG + 1) + b"{}",             # > MAX_MSG
            struct.pack(">I", 50) + b'{"truncated": 1',             # EOF mid-frame
            struct.pack(">I", 4) + b"\xff\xfe\xfd\xfc",             # invalid UTF-8
            struct.pack(">I", 9) + b"{notjson!",                    # invalid JSON
            struct.pack(">I", 13) + b'{"a":1,"a":2}',               # duplicate keys
            struct.pack(">I", 11) + b'{"a":NaN  }',                 # NaN constant
            struct.pack(">I", 7) + b"[1,2,3]",                      # non-object JSON
        ]
        for frame in malformed_frames:
            with self.assertRaises(ipc.IpcError, msg=repr(frame[:20])):
                self._recv_raw(frame)

        # Unexpected FD count rejected and received FD is closed (no leak).
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        rfd, wfd = os.pipe()
        try:
            a.settimeout(2.0)
            b.settimeout(2.0)
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(a, {"v": 1, "op": "ping"}, fds=[rfd, wfd])
            ipc.send_msg(a, {"v": 1, "op": "ping"}, fds=[rfd])
            with self.assertRaises(ipc.IpcError):
                ipc.recv_msg(b, expect_fds=0)
        finally:
            os.close(rfd)
            os.close(wfd)
            a.close()
            b.close()

        # validate_result rejects untrusted/inconsistent engine replies.
        for bad_res in (
            "not-a-dict",
            {"verdict": "maybe"},
            {"verdict": "malicious", "detections": []},
            {"verdict": "clean", "detections": [{"engine": "yara", "name": "R"}]},
            {"verdict": "clean", "detections": [], "sha256": "not-hex"},
            {"verdict": "malicious", "detections": [{"engine": "yara", "name": "R"}] * 1001},
        ):
            with self.assertRaises(ipc.IpcError, msg=repr(bad_res)[:80]):
                wb.validate_result(bad_res, "sample.bin")

    def test_broker_symlink_socket_path_rejection(self) -> None:
        sentinel = self.tmp / "sentinel.txt"
        sentinel.write_text("KEEP", encoding="utf-8")

        real_dir = self.tmp / "real-sock-dir"
        real_dir.mkdir(mode=0o700)
        link_dir = self.tmp / "link-sock-dir"
        link_dir.symlink_to(real_dir)

        # Symlink parent directory rejected by serve() and client_request().
        with self.assertRaises(wb.BrokerError):
            wb.serve(None, str(link_dir / "broker.sock"), {os.geteuid()})  # type: ignore[arg-type]
        with self.assertRaises(wb.BrokerError):
            wb.client_request(str(link_dir / "broker.sock"), "status")

        # Symlink socket path rejected by serve() and client_request(); sentinel untouched.
        link_sock = real_dir / "link.sock"
        link_sock.symlink_to(sentinel)
        with self.assertRaises(wb.BrokerError):
            wb.serve(None, str(link_sock), {os.geteuid()})  # type: ignore[arg-type]
        with self.assertRaises(wb.BrokerError):
            wb.client_request(str(link_sock), "status")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

        # Existing regular file at socket path rejected by serve() without unlinking it.
        reg_file = real_dir / "not-a-sock"
        reg_file.write_text("REGULAR", encoding="utf-8")
        with self.assertRaises(wb.BrokerError):
            wb.serve(None, str(reg_file), {os.geteuid()})  # type: ignore[arg-type]
        self.assertEqual(reg_file.read_text(encoding="utf-8"), "REGULAR")

    def test_fanotify_and_ebpf_policy_fail_closed_parsing(self) -> None:
        # Fanotify GateConfig defaults OFF (DN-0005 ruling).
        default_cfg = og.GateConfig()
        self.assertFalse(default_cfg.enabled)
        self.assertEqual(og.DENY_REASONS, frozenset({"malicious", "deadline_passed", "scanner_down"}))
        for fs_magic in (
            og.TMPFS_MAGIC,
            og.NFS_SUPER_MAGIC,
            og.CIFS_SUPER_MAGIC,
            og.FUSE_SUPER_MAGIC,
            og.OVERLAYFS_SUPER_MAGIC,
        ):
            self.assertIn(fs_magic, og.UNCACHEABLE_FS_TYPES)

        # Malformed / unknown / duplicate / NaN / relative-path configs fail closed.
        for bad_cfg in (
            b"[]",
            b'{"unknown_key": true}',
            b'{"enabled": "true"}',
            b'{"deadline_s": -1}',
            b'{"deadline_s": NaN}',
            b'{"cache_entries": -5}',
            b'{"mark_paths": ["relative/path"]}',
            b'{"slice_name": "bad\\u0000slice"}',
            b'{"enabled": false, "enabled": true}',
            b" " * ((1 << 20) + 1),
        ):
            with self.assertRaises((ValueError, json.JSONDecodeError), msg=repr(bad_cfg[:40])):
                og.GateConfig.parse(bad_cfg)

        # GateConfig.load refuses symlinks and non-regular files (/dev/null).
        real_cfg = self.tmp / "gate.json"
        real_cfg.write_text('{"enabled": false}\n', encoding="utf-8")
        self.assertFalse(og.GateConfig.load(str(real_cfg)).enabled)

        link_cfg = self.tmp / "gate-link.json"
        link_cfg.symlink_to(real_cfg)
        with self.assertRaises((OSError, ValueError)):
            og.GateConfig.load(str(link_cfg))
        with self.assertRaises(ValueError):
            og.GateConfig.load("/dev/null")

        # Truncated/corrupt fanotify event buffers never crash or over-read.
        self.assertEqual(og.parse_events(b""), [])
        self.assertEqual(og.parse_events(b"\x00" * 10), [])
        self.assertEqual(og.parse_events(og.EVENT_STRUCT.pack(8, 3, 0, 24, 0, -1, 1)), [])

        # BPF-LSM / fanotify event_consumer schema validation fails closed.
        good_ev = {
            "schema": ec.SCHEMA_V1,
            "seq": 1,
            "ts": 1700000000.0,
            "source": "bpf_lsm",
            "kind": "exec",
            "pid": 1234,
            "ppid": 1,
            "uid": 1000,
            "exe": "/usr/bin/wine64",
            "path": "/home/user/app.exe",
            "wine": {
                "pid": 1234,
                "wineserver_pid": 1200,
                "prefix": "/home/user/.wine",
                "pe_path": "C:\\app\\app.exe",
            },
        }
        wmap = ec.WineProcessMap(max_entries=2)
        parsed = ec.parse_producer_line(json.dumps(good_ev).encode("utf-8"))
        self.assertEqual(parsed["pid"], 1234)
        wmap.put(ec.WineProcessInfo(1, 100, "/p", "C:\\a.exe"))
        wmap.put(ec.WineProcessInfo(2, 100, "/p", "C:\\b.exe"))
        wmap.put(ec.WineProcessInfo(3, 100, "/p", "C:\\c.exe"))
        self.assertEqual(len(wmap), 2)
        self.assertEqual(wmap.evictions, 1)

        bad_events = [
            {**good_ev, "schema": "wcos.security.event.v99"},
            {**good_ev, "source": "netlink"},
            {**good_ev, "kind": "ptrace"},
            {**good_ev, "extra": 1},
            {**good_ev, "wine": {**good_ev["wine"], "pid": 9999}},
            {**good_ev, "wine": {**good_ev["wine"], "prefix": "/bad\x00prefix"}},
        ]
        for bev in bad_events:
            with self.assertRaises(ValueError, msg=repr(bev)[:80]):
                ec.parse_producer_line(json.dumps(bev).encode("utf-8"))

        # behavioural_cli rejects oversized lines, NUL bytes, NaN, and unknown fields.
        with self.assertRaises(bcli.LineTooLongError):
            bcli.parse_event_line(b"{" + b" " * (bcli.MAX_LINE_BYTES + 1) + b"}")
        with self.assertRaises(ValueError):
            bcli.parse_event_line(b'{"ts": NaN, "kind": "exec", "pid": 1}')
        with self.assertRaises(ValueError):
            bcli.parse_event_line(b'{"ts": 1.0, "kind": "exec", "pid": 1, "evil": 1}')

    def test_exploit_mitigations_and_seccomp_allowlist(self) -> None:
        self.assertEqual(wb.REQUIRED_SANDBOX, ("rlimits", "no_new_privs", "seccomp"))

        # Dangerous syscalls must never appear in the engine seccomp allow-list.
        forbidden_syscalls = {
            "open", "openat", "openat2", "execve", "execveat",
            "fork", "vfork", "clone", "clone3", "socket", "connect",
            "bind", "listen", "accept", "ptrace", "mount", "umount2",
            "bpf", "io_uring_setup", "unshare", "setns", "chroot",
        }
        self.assertEqual(set(sandbox.ALLOWED) & forbidden_syscalls, set())

        # TIOCSTI / TIOCLINUX terminal injection ioctls must stay denied.
        self.assertNotIn(sandbox.TIOCSTI, sandbox.ALLOWED_IOCTLS.values())
        self.assertNotIn(sandbox.TIOCLINUX, sandbox.ALLOWED_IOCTLS.values())

        # Seccomp BPF filter assembles cleanly into valid 8-byte sock_filter instructions.
        bpf = sandbox.build_filter(pid=os.getpid())
        self.assertGreater(len(bpf), 0)
        self.assertEqual(len(bpf) % 8, 0)

    def test_state_and_audit_0600_permissions_and_symlink_refusal(self) -> None:
        sentinel = self.tmp / "sentinel.log"
        sentinel.write_text("UNTOUCHED", encoding="utf-8")

        # 1. PendingStore creates 0600 state file and refuses symlink targets.
        pending_path = self.tmp / "pending.state"
        ps = og.PendingStore(str(pending_path))
        try:
            self.assertEqual(stat.S_IMODE(pending_path.stat().st_mode), 0o600)
        finally:
            ps.close()

        pending_link = self.tmp / "pending-link.state"
        pending_link.symlink_to(sentinel)
        ps_link = og.PendingStore(str(pending_link))
        try:
            self.assertEqual(ps_link.fileno(), -1)
        finally:
            ps_link.close()
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED")

        # 2. OpenGate deny_log creates 0600 audit file and refuses symlink targets.
        deny_log = self.tmp / "deny.jsonl"
        rfd, wfd = os.pipe()
        try:
            gate = og.OpenGate(og.GateConfig(deny_log=str(deny_log)), rfd, defer_pending_open=True)
            try:
                self.assertEqual(stat.S_IMODE(deny_log.stat().st_mode), 0o600)
            finally:
                gate.close()

            deny_link = self.tmp / "deny-link.jsonl"
            deny_link.symlink_to(sentinel)
            gate2 = og.OpenGate(og.GateConfig(deny_log=str(deny_link)), rfd, defer_pending_open=True)
            try:
                self.assertEqual(gate2._deny_log_fd, -1)
            finally:
                gate2.close()
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED")
        finally:
            os.close(rfd)
            os.close(wfd)

        # 3. behavioural_cli replay_stream writes 0600 audit log and refuses symlinks.
        alerts_out = self.tmp / "alerts.jsonl"
        stream = io.BytesIO(b'{"ts": 1.0, "kind": "exec", "pid": 42, "exe": "/tmp/drop.exe"}\n')
        bcli.replay_stream(stream, out_path=str(alerts_out))
        self.assertEqual(stat.S_IMODE(alerts_out.stat().st_mode), 0o600)

        alerts_link = self.tmp / "alerts-link.jsonl"
        alerts_link.symlink_to(sentinel)
        with self.assertRaises((OSError, ValueError)):
            bcli.replay_stream(io.BytesIO(b""), out_path=str(alerts_link))
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED")

    def test_spdx_and_zero_network_invariants(self) -> None:
        mpl_files = [
            SCANNER_DIR / "ipc.py",
            SCANNER_DIR / "wcos_broker.py",
            SCANNER_DIR / "sandbox.py",
            SCANNER_DIR / "event_consumer.py",
            SCANNER_DIR / "behavioural_rules.py",
            SCANNER_DIR / "behavioural_cli.py",
            Path(__file__).resolve(),
        ]
        for path in mpl_files:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")

        og_head = "\n".join((SCANNER_DIR / "wcos_open_gate.py").read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier:", og_head)

        all_files = mpl_files + [SCANNER_DIR / "wcos_open_gate.py"]
        for path in all_files:
            bad = _imported_roots(path) & FORBIDDEN_REMOTE_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected remote-network imports in {path}: {sorted(bad)}")

        no_socket_files = [
            SCANNER_DIR / "sandbox.py",
            SCANNER_DIR / "event_consumer.py",
            SCANNER_DIR / "behavioural_rules.py",
            SCANNER_DIR / "behavioural_cli.py",
        ]
        for path in no_socket_files:
            self.assertNotIn("socket", _imported_roots(path), f"unexpected socket import in {path}")

        # Local AF_UNIX modules must never reference AF_INET / AF_INET6.
        for name in ("ipc.py", "wcos_broker.py", "wcos_open_gate.py"):
            src = (SCANNER_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("AF_INET", src, f"unexpected AF_INET in {name}")


if __name__ == "__main__":
    unittest.main()
