#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fuzz target: broker IPC. Three layers, all fed mutated bytes:

  1. ipc.recv_msg on a raw byte stream           -> returns a dict, or raises IpcError; never anything else
  2. wcos_broker.validate_result on arbitrary JSON -> returns a sanitised verdict or raises IpcError
  3. wcos_broker.handle_client (the service loop) -> returns; never raises, never leaks fds, never hangs
"""
import json
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_common as fc  # noqa: E402
import ipc  # noqa: E402
import wcos_broker as wb  # noqa: E402


def frame(obj) -> bytes:
    b = json.dumps(obj).encode()
    return struct.pack(">I", len(b)) + b


VALID = [
    {"v": 1, "id": 1, "op": "ping"},
    {"v": 1, "id": 2, "op": "scan", "name": "x"},
    {"v": 1, "id": 3, "op": "scan_path", "path": "/nonexistent", "quarantine": True},
    {"v": 1, "id": 4, "op": "quarantine_list"},
]
RESULTS = [
    {"verdict": "clean", "detections": [], "sha256": "a" * 64, "size": 3, "ms": 1.5},
    {"verdict": "malicious", "detections": [{"engine": "yara", "name": "R", "member": "a!b"}], "sha256": "b" * 64,
     "archive": {"format": "zip", "members": 2, "expanded_bytes": 9, "max_depth": 1,
                 "problems": [{"code": "corrupt", "reason": "r", "member": "m"}]}, "pe": {"machine": "x86-64", "sections": 3}},
    {"verdict": "unscannable", "detections": [], "reason_code": "limit_ratio", "reason": "x"},
]
SEEDS = [frame(m) for m in VALID] + [frame(m) + frame(m) for m in VALID[:2]] + [b"\x00\x00\x00\x00", b"\xff" * 12] \
    + [json.dumps(r).encode() for r in RESULTS]


class StubEngine:
    status = {"sandbox": {"seccomp": True}}
    restarts = 0


class StubBroker:
    engine = StubEngine()
    store = "/nonexistent-store"

    def scan_client_fd(self, fd, label):
        return {"path": label, "verdict": "clean", "detections": [], "sha256": None}

    def scan_path(self, path, quarantine=False):
        return {"path": path, "verdict": "error", "detections": [], "sha256": None, "reason": "stub"}


def open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def layer1(data: bytes) -> None:
    a, b = socket.socketpair()
    try:
        b.settimeout(2)
        a.sendall(data)
        a.shutdown(socket.SHUT_WR)
        try:
            obj, fds = ipc.recv_msg(b, expect_fds=(0, 1))
            assert isinstance(obj, dict)
        except ipc.IpcError:
            pass
    finally:
        a.close()
        b.close()


def layer2(data: bytes) -> None:
    try:
        obj = json.loads(data.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return
    try:
        out = wb.validate_result(obj, "label")
    except ipc.IpcError:
        return
    assert out["verdict"] in wb.VERDICTS and out["path"] == "label"
    assert len(out["detections"]) <= 1000 and all(len(d["name"]) <= 256 for d in out["detections"])
    assert (out["verdict"] == "malicious") == bool(out["detections"])


def layer3(data: bytes) -> None:
    a, b = socket.socketpair()
    try:
        b.settimeout(2)
        a.sendall(data)
        a.shutdown(socket.SHUT_WR)
        wb.handle_client(StubBroker(), b, os.geteuid())
    finally:
        a.close()
        b.close()


def fuzz_one(data: bytes) -> None:
    before = open_fds()
    layer1(data)
    layer2(data[4:] if data[:1] == b"\x00" else data)
    layer3(data)
    assert open_fds() <= before, "file descriptor leak"


if __name__ == "__main__":
    sys.exit(fc.run("fuzz_ipc", fuzz_one, SEEDS, __doc__.strip().splitlines()[0]))
