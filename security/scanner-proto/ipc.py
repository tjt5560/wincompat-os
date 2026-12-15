"""Minimal broker <-> engine IPC (protocol version 1). Documented in docs/security/ENGINE_BROKER_IPC.md.

Transport: an AF_UNIX SOCK_STREAM socket (a socketpair between broker and engine, or a named socket
between UI clients and the broker). Each message is

    4 bytes   big-endian length N of the JSON body (1 <= N <= MAX_MSG)
    N bytes   UTF-8 JSON object

Open file descriptors travel as SCM_RIGHTS ancillary data attached to the first bytes of the
message that needs them (so the engine receives the file to scan as an fd and never opens paths).
The receiver states how many fds it expects; any other number is a protocol error and every
received fd is closed. All limits are enforced before allocating.
"""
from __future__ import annotations

import json
import os
import socket
import struct

PROTO = 1
MAX_MSG = 1 << 20       # 1 MiB per message
MAX_FDS = 1


class IpcError(Exception):
    """Malformed, oversized or unexpected message. The connection must be dropped."""


class IpcClosed(IpcError, ConnectionError):
    """Peer closed the connection. Also a ConnectionError (OSError), so callers that already
    treat a dropped socket as OSError (broker close, engine round-trip) keep failing the same way."""


def encode(obj: dict) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if not 0 < len(body) <= MAX_MSG:
        raise IpcError(f"message of {len(body)} bytes not allowed")
    return struct.pack(">I", len(body)) + body


def send_msg(sock: socket.socket, obj: dict, fds=()) -> None:
    buf = encode(obj)
    fds = list(fds)
    if len(fds) > MAX_FDS:
        raise IpcError("too many fds")
    try:
        sent = socket.send_fds(sock, [buf], fds) if fds else sock.send(buf)
        if sent < len(buf):
            sock.sendall(buf[sent:])
    except (ConnectionResetError, BrokenPipeError):
        # The peer may drop us at any time (e.g. the broker silently refusing a uid that is not
        # allow-listed). Report it the same way recv_msg does, never as a raw OSError.
        raise IpcClosed("connection reset") from None


def _close_all(fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


def recv_msg(sock: socket.socket, expect_fds=(0,)):
    """Return (object, [fds]). expect_fds: allowed fd counts (int or tuple). The caller must still
    check that the count matches the op. Raises IpcClosed / IpcError / TimeoutError."""
    allowed = (expect_fds,) if isinstance(expect_fds, int) else tuple(expect_fds)
    fds: list = []
    try:
        head = b""
        while len(head) < 4:
            data, got, _flags, _addr = socket.recv_fds(sock, 4 - len(head), MAX_FDS + 1)
            fds += got
            if not data:
                raise IpcClosed("peer closed")
            head += data
        (n,) = struct.unpack(">I", head)
        if not 0 < n <= MAX_MSG:
            raise IpcError(f"bad message length {n}")
        body = bytearray()
        while len(body) < n:
            data, got, _flags, _addr = socket.recv_fds(sock, min(65536, n - len(body)), MAX_FDS + 1)
            fds += got
            if not data:
                raise IpcClosed("peer closed mid-message")
            body += data
        if len(fds) not in allowed:
            raise IpcError(f"expected {'/'.join(map(str, allowed))} fd(s), got {len(fds)}")
        try:
            obj = json.loads(bytes(body).decode("utf-8"))
        except (ValueError, RecursionError):
            raise IpcError("body is not valid UTF-8 JSON") from None
        if not isinstance(obj, dict):
            raise IpcError("body is not a JSON object")
        return obj, fds
    except (ConnectionResetError, BrokenPipeError):
        _close_all(fds)
        raise IpcClosed("connection reset") from None
    except BaseException:
        _close_all(fds)
        raise
