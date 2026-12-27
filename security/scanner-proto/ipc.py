# SPDX-License-Identifier: MPL-2.0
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
import re
import socket
import stat
import struct

PROTO = 1
MAX_MSG = 1 << 20       # 1 MiB per message
MAX_FDS = 1


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


class IpcError(Exception):
    """Malformed, oversized or unexpected message. The connection must be dropped."""


class IpcClosed(IpcError, ConnectionError):
    """Peer closed the connection. Also a ConnectionError (OSError), so callers that already
    treat a dropped socket as OSError (broker close, engine round-trip) keep failing the same way."""


def _no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str):
    raise ValueError(f"non-finite JSON constant not allowed: {val}")


def encode(obj: dict) -> bytes:
    if not isinstance(obj, dict):
        raise IpcError("message must be a JSON object")
    try:
        body = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as e:
        raise IpcError(f"cannot encode message: {_scrub_user_path(e)}") from None
    if not 0 < len(body) <= MAX_MSG:
        raise IpcError(f"message of {len(body)} bytes not allowed")
    return struct.pack(">I", len(body)) + body


def send_msg(sock: socket.socket, obj: dict, fds=()) -> None:
    if sock is None:
        raise IpcError("socket must not be None")
    buf = encode(obj)
    if isinstance(fds, (str, bytes, bytearray)):
        raise IpcError("fds must be a sequence of integer file descriptors")
    try:
        fds = list(fds)
    except TypeError:
        raise IpcError("fds must be a sequence of integer file descriptors") from None
    if len(fds) > MAX_FDS:
        raise IpcError("too many fds")
    for fd in fds:
        if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0 or fd > 1_048_576:
            raise IpcError(f"invalid fd: {fd!r}")
        try:
            st = os.fstat(fd)
        except OSError:
            raise IpcError(f"invalid or closed fd: {fd!r}") from None
        if stat.S_ISDIR(st.st_mode):
            raise IpcError("directory fds are not allowed over IPC")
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
    if sock is None:
        raise IpcError("socket must not be None")
    if isinstance(expect_fds, (bool, str, bytes, bytearray)):
        raise IpcError("invalid expect_fds")
    try:
        allowed = (expect_fds,) if isinstance(expect_fds, int) else tuple(expect_fds)
    except TypeError:
        raise IpcError("invalid expect_fds") from None
    if not allowed or any(isinstance(x, bool) or not isinstance(x, int) or x < 0 or x > MAX_FDS for x in allowed):
        raise IpcError(f"invalid expect_fds: {expect_fds!r}")
    max_allowed = max(allowed)
    ctrunc = getattr(socket, "MSG_CTRUNC", 0)
    fds: list = []
    try:
        head = b""
        while len(head) < 4:
            data, got, flags, _addr = socket.recv_fds(sock, 4 - len(head), MAX_FDS + 1)
            fds += got
            if ctrunc and (flags & ctrunc):
                raise IpcError("ancillary data truncated")
            if len(fds) > max_allowed:
                raise IpcError(f"too many fds: got {len(fds)}, max {max_allowed}")
            if not data:
                raise IpcClosed("peer closed")
            head += data
        (n,) = struct.unpack(">I", head)
        if not 0 < n <= MAX_MSG:
            raise IpcError(f"bad message length {n}")
        body = bytearray()
        while len(body) < n:
            data, got, flags, _addr = socket.recv_fds(sock, min(65536, n - len(body)), MAX_FDS + 1)
            fds += got
            if ctrunc and (flags & ctrunc):
                raise IpcError("ancillary data truncated")
            if len(fds) > max_allowed:
                raise IpcError(f"too many fds: got {len(fds)}, max {max_allowed}")
            if not data:
                raise IpcClosed("peer closed mid-message")
            body += data
        if len(fds) not in allowed:
            raise IpcError(f"expected {'/'.join(map(str, allowed))} fd(s), got {len(fds)}")
        try:
            obj = json.loads(
                bytes(body).decode("utf-8"),
                object_pairs_hook=_no_dups,
                parse_constant=_reject_constant,
            )
        except (ValueError, RecursionError):
            raise IpcError("body is not valid UTF-8 JSON") from None
        if not isinstance(obj, dict):
            raise IpcError("body is not a JSON object")
        for fd in fds:
            try:
                os.set_inheritable(fd, False)
            except OSError:
                raise IpcError("cannot mark received fd close-on-exec") from None
        return obj, fds
    except (ConnectionResetError, BrokenPipeError):
        _close_all(fds)
        raise IpcClosed("connection reset") from None
    except BaseException:
        _close_all(fds)
        raise
