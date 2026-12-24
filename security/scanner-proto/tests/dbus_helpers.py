#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Shared helpers for the D-Bus tests: a loop in a thread, a test client that records signals."""
from __future__ import annotations

import asyncio
import os
import threading
import time

from dbus_next import Message, MessageType, Variant
from dbus_next.aio import MessageBus

import hook_client

NAME = IFACE = "org.wcos.Security1"
PATH = "/org/wcos/Security1"
ERR = IFACE + ".Error."


def open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


class LoopThread:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def run(self, coro, timeout: float = 30.0):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def close(self) -> None:
        async def drain():
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        try:
            self.run(drain(), 5)
        except Exception:
            pass
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()


class Client:
    """One bus connection on its own loop thread. Records every signal from PATH."""

    def __init__(self, address: str):
        self.lt = LoopThread()
        self.address = address
        self.signals: list = []
        self.bus = self.lt.run(self._connect(address))   # MessageBus binds the loop it is created on
        self.bus.add_message_handler(self._on_message)
        self.lt.run(self.bus.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
                                          interface="org.freedesktop.DBus", member="AddMatch", signature="s",
                                          body=[f"type='signal',path='{PATH}'"])))

    @staticmethod
    async def _connect(address):
        return await MessageBus(bus_address=address, negotiate_unix_fd=True).connect()

    def _on_message(self, msg):
        if msg.message_type == MessageType.SIGNAL and msg.path == PATH:
            self.signals.append((msg.interface, msg.member, list(msg.body)))
        return False

    def close(self) -> None:
        try:
            self.lt.run(hook_client.close_bus(self.bus), 10)
        finally:
            self.lt.close()

    async def acall(self, member, signature="", body=(), fds=(), iface=IFACE, timeout=10.0):
        msg = Message(destination=NAME, path=PATH, interface=iface, member=member, signature=signature,
                      body=list(body), unix_fds=list(fds))
        return await asyncio.wait_for(self.bus.call(msg), timeout)

    def call(self, member, signature="", body=(), fds=(), iface=IFACE, timeout=10.0):
        return self.lt.run(self.acall(member, signature, body, fds, iface, timeout), timeout + 5)

    def scan(self, fd: int, ctx: dict | None = None, timeout=10.0):
        ctx = {k: v if isinstance(v, Variant) else Variant("s", v) for k, v in (ctx or {}).items()}
        return self.call("Scan", "ha{sv}", [0, ctx], [fd], timeout=timeout)

    def scan_path(self, path: str):
        return self.call("ScanPath", "sa{sv}", [path, {}])

    def get(self, prop: str):
        return self.call("Get", "ss", [IFACE, prop], iface="org.freedesktop.DBus.Properties")

    def wait_signal(self, member: str, timeout: float = 5.0, start: int = 0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for s in self.signals[start:]:
                if s[1] == member:
                    return s
            time.sleep(0.02)
        return None


def verdict(rep) -> dict:
    """Reply -> plain dict; raises AssertionError with the error name for error replies."""
    if rep.message_type == MessageType.ERROR:
        raise AssertionError(f"error reply {rep.error_name}: {rep.body}")
    return {k: v.value for k, v in rep.body[0].items()}
