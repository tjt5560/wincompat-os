#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Local PE scan service for runtime DLL loads (``LoadLibrary``), plus its tiny client.

The service listens only on an AF_UNIX stream socket inside a ``0700`` runtime directory owned
by the caller's uid; it never opens a network socket. A client passes an already opened file
descriptor (SCM_RIGHTS, framed by ``ipc.py``), so the path cannot be swapped between the check
and the load. The service reads the bytes from that descriptor, runs the same gate logic as
``pe_prerun_gate.py`` (``check_bytes``: SHA-256 + YARA, overlays) and answers with the same
JSON verdict plus a boolean ``cache_hit``.

Verdicts are cached by (device, inode) with size, mtime, ctime and SHA-256 as the validity key;
any change drops the entry and the file is scanned again. Transient scanner failures are never
cached. The client fails closed: no service, a timeout, a peer with another uid or any reply
that is not a well-formed verdict all become ``block``.
"""
from __future__ import annotations

import argparse
import collections
import errno
import json
import os
import signal
import socket
import stat
import struct
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ipc  # noqa: E402
import pe_prerun_gate as gate  # noqa: E402

PROTO = 1
SOCKET_NAME = "pe-scan.sock"
REQUEST_TIMEOUT_S = 5
CLIENT_TIMEOUT_S = 30
CACHE_MAX = 4096
TRANSIENT = frozenset({"scanner_timeout", "scanner_error", "scanner_missing", "scanner_mismatch",
                       "scanner_degraded", "file_changed", "unreadable"})
INT_FIELDS = ("size", "overlay_members_scanned", "dlls_scanned", "dlls_blocked", "dlls_not_found")
_PEERCRED = struct.Struct("3i")


def _peer_uid(sock: socket.socket) -> int:
    _pid, uid, _gid = _PEERCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))
    return uid


def _prepare_runtime_dir(path: str) -> str:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("runtime dir is not a directory (or is a symlink)")
    if st.st_uid != os.geteuid():
        raise ValueError("runtime dir is owned by another user")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError("runtime dir must be mode 0700")
    return os.path.join(path, SOCKET_NAME)


def _read_fd(fd: int) -> tuple[os.stat_result, bytes]:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("not_regular_file")
    if st.st_size > gate.MAX_PE_BYTES:
        raise ValueError("too_large")
    chunks, off = [], 0
    while True:
        b = os.pread(fd, 1 << 20, off)
        if not b:
            break
        off += len(b)
        if off > gate.MAX_PE_BYTES:
            raise ValueError("too_large")
        chunks.append(b)
    after = os.fstat(fd)
    if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns) \
            or off != st.st_size:
        raise ValueError("file_changed")
    return st, b"".join(chunks)


class ScanService:
    def __init__(self, *, rules: list[str] | None = None, hashes: str | None = None,
                 definitions: str | None = None, keys: str | None = None) -> None:
        self.opts = {"rules": rules, "hashes": hashes, "definitions": definitions, "keys": keys}
        self.cache: collections.OrderedDict[tuple[int, int], tuple[tuple, dict[str, Any]]] = collections.OrderedDict()

    def check_fd(self, fd: int) -> dict[str, Any]:
        try:
            st, data = _read_fd(fd)
        except ValueError as exc:
            return dict(gate._verdict("block", str(exc)), cache_hit=False)
        except OSError as exc:
            return dict(gate._verdict("block", "unreadable", detail=os.strerror(exc.errno or errno.EIO)), cache_hit=False)
        sha = gate.hashlib.sha256(data).hexdigest()
        key = (st.st_dev, st.st_ino)
        meta = (st.st_size, st.st_mtime_ns, st.st_ctime_ns, sha)
        hit = self.cache.get(key)
        if hit is not None and hit[0] == meta:
            self.cache.move_to_end(key)
            return dict(hit[1], cache_hit=True)
        self.cache.pop(key, None)
        verdict = gate.check_bytes(data, **self.opts)
        if verdict["reason"] not in TRANSIENT:
            self.cache[key] = (meta, verdict)
            while len(self.cache) > CACHE_MAX:
                self.cache.popitem(last=False)
        return dict(verdict, cache_hit=False)

    def handle(self, conn: socket.socket) -> None:
        conn.settimeout(REQUEST_TIMEOUT_S)
        if _peer_uid(conn) != os.geteuid():
            return
        try:
            req, fds = ipc.recv_msg(conn, expect_fds=(0, 1))
        except (ipc.IpcError, OSError):
            return
        try:
            if req.get("proto") != PROTO or req.get("op") != "check" or len(fds) != 1 or set(req) != {"proto", "op"}:
                reply = dict(gate._verdict("block", "bad_request"), cache_hit=False)
            else:
                reply = self.check_fd(fds[0])
        finally:
            for fd in fds:
                os.close(fd)
        try:
            ipc.send_msg(conn, reply)
        except (ipc.IpcError, OSError):
            pass


def _stop(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


def serve(runtime_dir: str, service: ScanService, *, max_requests: int | None = None) -> int:
    try:
        path = _prepare_runtime_dir(runtime_dir)
    except (OSError, ValueError) as exc:
        print(f"pe-scan-service: {gate._scrub(exc)}", file=sys.stderr)
        return 2
    if os.path.lexists(path):
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            print("pe-scan-service: refusing to replace a non-socket file", file=sys.stderr)
            return 2
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(path)
            print("pe-scan-service: another service is already listening", file=sys.stderr)
            return 2
        except OSError:
            os.unlink(path)
        finally:
            probe.close()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(path)
    finally:
        os.umask(old_umask)
    srv.listen(16)
    signal.signal(signal.SIGTERM, _stop)
    print(json.dumps({"ready": True, "socket": SOCKET_NAME, "network_io": False}), flush=True)
    served = 0
    try:
        while max_requests is None or served < max_requests:
            conn, _ = srv.accept()
            with conn:
                try:
                    service.handle(conn)
                except OSError:
                    pass
            served += 1
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        try:
            os.unlink(path)
        except OSError:
            pass
    return 0


# ---------------------------------------------------------------- client

def _block(reason: str, detail: str | None = None) -> dict[str, Any]:
    return dict(gate._verdict("block", reason, detail=detail), cache_hit=False)


def _has_float(value: Any) -> bool:
    if isinstance(value, float):
        return True
    if isinstance(value, dict):
        return any(_has_float(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_float(v) for v in value)
    return False


def validate_reply(obj: Any) -> dict[str, Any]:
    """Return the verdict if it is well formed, else a fail-closed ``bad_reply`` block."""
    ok = (isinstance(obj, dict) and obj.get("schema") == gate.SCHEMA
          and obj.get("decision") in ("allow", "block") and isinstance(obj.get("reason"), str)
          and obj.get("network_io") is False and obj.get("telemetry_enabled") is False
          and isinstance(obj.get("cache_hit"), bool) and not _has_float(obj)
          and isinstance(obj.get("detections"), list) and all(isinstance(d, str) for d in obj["detections"])
          and all(type(obj.get(k)) is int and obj[k] >= 0 for k in INT_FIELDS if k != "size")
          and (obj.get("size") is None or (type(obj.get("size")) is int and obj["size"] >= 0)))
    sha = obj.get("sha256") if isinstance(obj, dict) else None
    if ok and obj["decision"] == "allow":
        ok = (obj["reason"] == "clean" and not obj["detections"] and isinstance(sha, str) and len(sha) == 64
              and all(c in "0123456789abcdef" for c in sha))
    if ok and obj["decision"] == "block" and obj["reason"] == "clean":
        ok = False
    return obj if ok else _block("bad_reply")


def check_fd(fd: int, socket_path: str, *, timeout: float = CLIENT_TIMEOUT_S) -> dict[str, Any]:
    """Ask the service about an open file. Never raises; every failure is a block."""
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError:
        return _block("service_unavailable")
    with sock:
        sock.settimeout(timeout)
        try:
            sock.connect(socket_path)
        except (TimeoutError, socket.timeout):
            return _block("service_timeout")
        except OSError:
            return _block("service_unavailable")
        try:
            if _peer_uid(sock) not in (os.geteuid(), 0):
                return _block("service_untrusted")
            ipc.send_msg(sock, {"proto": PROTO, "op": "check"}, [fd])
            obj, _fds = ipc.recv_msg(sock, expect_fds=0)
        except (TimeoutError, socket.timeout):
            return _block("service_timeout")
        except (ipc.IpcError, OSError):
            return _block("bad_reply")
    return validate_reply(obj)


def check_path(path: str, socket_path: str, *, timeout: float = CLIENT_TIMEOUT_S) -> dict[str, Any]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    except OSError as exc:
        return _block("symlink" if exc.errno == errno.ELOOP else "unreadable")
    try:
        return check_fd(fd, socket_path, timeout=timeout)
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Local PE scan service (AF_UNIX only, fd passing, fail closed)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the service")
    s.add_argument("--runtime-dir", required=True, help="0700 directory for the socket")
    s.add_argument("--rules", action="append")
    s.add_argument("--hashes")
    s.add_argument("--definitions", metavar="STORE")
    s.add_argument("--keys")
    c = sub.add_parser("check", help="client: ask the service about one file")
    c.add_argument("--socket", required=True)
    c.add_argument("--timeout", type=int, default=CLIENT_TIMEOUT_S)
    c.add_argument("file")
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        os.umask(0o077)
        return serve(args.runtime_dir, ScanService(rules=args.rules, hashes=args.hashes,
                                                   definitions=args.definitions, keys=args.keys))
    doc = check_path(args.file, args.socket, timeout=args.timeout)
    print(json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return gate.exit_code(doc)


if __name__ == "__main__":
    sys.exit(main())
