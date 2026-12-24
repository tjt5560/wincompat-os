#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fake org.wcos.Security1 broker on a private bus, for the launcher's scan-hook tests (no QEMU).

It speaks the agreed interface (Scan, State/Version/Capabilities, the error names, the signals) but
scans nothing unless asked: each Scan call takes the next scripted mode.

  fake_broker.py --spawn-bus --mode clean               # starts its own private dbus-daemon
  fake_broker.py --address "$ADDR" --mode busy,clean    # Busy once, then clean (last mode repeats)
  fake_broker.py --spawn-bus --state degraded --log calls.jsonl

stdout: "WCOS_SECURITY_BUS_ADDRESS=<address>" then "READY" once the name is owned.
stdin (one command per line, optional): "mode M[,M...]", "state ok|degraded|unreadable",
"degraded REASON" (State becomes degraded and the Degraded signal is sent),
"defs VERSION" (DefinitionsChanged), "quit". SIGTERM also stops it.

Modes: clean malicious unscannable error skipped content malformed wrong-type unknown-verdict
busy timeout engine-unavailable access-denied too-large bad-fd no-reply disconnect.
"content" really looks at the fd: malicious if it contains the EICAR test string, else clean.
--log writes one JSON line per call (member, mode, context keys, fd type, whether the fd was
readable), so a test can check what the launcher sent. The fake closes every fd it receives.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import signal
import stat
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import hook_client  # noqa: E402
from dbus_next import Message, MessageType, Variant  # noqa: E402
from dbus_next.aio import MessageBus  # noqa: E402
from dbus_next.constants import NameFlag, RequestNameReply  # noqa: E402

NAME = IFACE = "org.wcos.Security1"
PATH = "/org/wcos/Security1"
ERR = IFACE + ".Error."
MODES = ("clean", "malicious", "unscannable", "error", "skipped", "content", "malformed", "wrong-type",
         "unknown-verdict", "busy", "timeout", "engine-unavailable", "access-denied", "too-large", "bad-fd",
         "no-reply", "disconnect")
STATES = ("ok", "degraded", "unreadable")
ERROR_MODES = {"busy": "Busy", "timeout": "Timeout", "engine-unavailable": "EngineUnavailable",
               "access-denied": "AccessDenied", "too-large": "TooLarge", "bad-fd": "BadFd"}
_EICAR = None


def eicar() -> bytes:
    """The EICAR test string, built at run time by the shared fixture (never stored as one piece)."""
    global _EICAR
    if _EICAR is None:
        import archive_fixtures
        _EICAR = archive_fixtures.eicar()
    return _EICAR


def parse_modes(text: str) -> list:
    modes = [m.strip() for m in text.split(",") if m.strip()]
    bad = [m for m in modes if m not in MODES]
    if not modes or bad:
        raise ValueError(f"unknown mode(s) {bad or text!r}; known: {', '.join(MODES)}")
    return modes


class FakeBroker:
    def __init__(self, modes=("clean",), state: str = "ok", log: str | None = None, defs_version: str = "fake-1"):
        self.modes = list(modes)
        self.state = state
        self.log = log
        self.defs_version = defs_version
        self.calls: list = []
        self.bus = None
        self.held: list = []           # messages deliberately left unanswered (no-reply)

    async def start(self, address: str) -> None:
        self.bus = await MessageBus(bus_address=address, negotiate_unix_fd=True).connect()
        self.bus.add_message_handler(self._on_message)
        reply = await self.bus.request_name(NAME, NameFlag.DO_NOT_QUEUE)
        if reply != RequestNameReply.PRIMARY_OWNER:
            raise RuntimeError(f"could not own {NAME}")

    async def stop(self) -> None:
        bus, self.bus = self.bus, None
        self.held.clear()
        if bus is not None:
            await hook_client.close_bus(bus)

    # -- scripting
    def set_modes(self, modes) -> None:
        self.modes = list(modes)

    def next_mode(self) -> str:
        return self.modes.pop(0) if len(self.modes) > 1 else self.modes[0]

    def emit_degraded(self, reason: str) -> None:
        self.state = "degraded"
        self.bus.send(Message.new_signal(PATH, IFACE, "Degraded", "s", [reason]))
        self.bus.send(Message.new_signal(PATH, "org.freedesktop.DBus.Properties", "PropertiesChanged", "sa{sv}as",
                                         [IFACE, {"State": Variant("s", "degraded")}, []]))

    def emit_definitions_changed(self, version: str) -> None:
        self.defs_version = version
        self.bus.send(Message.new_signal(PATH, IFACE, "DefinitionsChanged", "s", [version]))

    # -- dispatch
    @staticmethod
    def _close(fds) -> None:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def _record(self, entry: dict) -> None:
        self.calls.append(entry)
        if self.log:
            with open(self.log, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")

    def _on_message(self, msg):
        fds, msg.unix_fds = list(msg.unix_fds or []), []
        try:
            if msg.message_type != MessageType.METHOD_CALL or msg.path != PATH:
                return False
            if msg.interface == "org.freedesktop.DBus.Properties":
                return self._props(msg)
            if msg.interface == IFACE and msg.member == "Scan":
                return self._scan(msg, fds)
            if msg.interface == IFACE and msg.member == "ScanPath":
                self._record({"member": "ScanPath"})
                return Message.new_error(msg, ERR + "AccessDenied", "fake broker: ScanPath is denied")
            return False
        finally:
            self._close(fds)

    def _props(self, msg):
        if self.state == "unreadable":
            self._record({"member": msg.member, "state": "unreadable"})
            return Message.new_error(msg, "org.freedesktop.DBus.Error.AccessDenied", "fake broker: State unreadable")
        props = {"Version": Variant("u", 1), "Capabilities": Variant("as", ["scan-fd", "fake"]),
                 "State": Variant("s", self.state)}
        if msg.member == "Get" and msg.signature == "ss" and msg.body[0] == IFACE and msg.body[1] in props:
            return Message.new_method_return(msg, "v", [props[msg.body[1]]])
        if msg.member == "GetAll" and msg.signature == "s":
            return Message.new_method_return(msg, "a{sv}", [props if msg.body[0] == IFACE else {}])
        return Message.new_error(msg, "org.freedesktop.DBus.Error.InvalidArgs", "unknown property")

    def _scan(self, msg, fds):
        mode = self.next_mode()
        entry = {"member": "Scan", "mode": mode, "signature": msg.signature}
        data = None
        if msg.signature == "ha{sv}":
            idx, ctx = msg.body
            entry["context"] = {k: v.value for k, v in ctx.items() if isinstance(v.value, str)}
            fd = fds[idx] if isinstance(idx, int) and 0 <= idx < len(fds) else None
            entry["fd_passed"] = fd is not None
            if fd is not None:
                try:
                    st = os.fstat(fd)
                    entry["fd_regular"] = stat.S_ISREG(st.st_mode)
                    data = os.pread(fd, 1 << 20, 0) if entry["fd_regular"] else None
                    entry["fd_readable"] = data is not None
                except OSError:
                    entry["fd_readable"] = False
        self._record(entry)
        if mode in ERROR_MODES:
            return Message.new_error(msg, ERR + ERROR_MODES[mode], f"fake broker: {mode}")
        if mode == "no-reply":
            self.held.append(msg)              # keep it; the client must time out
            return True
        if mode == "disconnect":
            asyncio.get_running_loop().call_soon(self._crash)
            return True
        sha = hashlib.sha256(data).hexdigest() if data is not None else ""
        verdict, dets = mode, []
        if mode == "content":
            verdict = "malicious" if data is not None and eicar() in data else "clean"
        if verdict == "malicious":
            dets = ["fake:WCOS_EICAR_Test_File"]
        body = {"verdict": Variant("s", verdict), "sha256": Variant("s", sha), "detections": Variant("as", dets),
                "defs_version": Variant("s", self.defs_version),
                "reason_code": Variant("s", "unsupported" if verdict == "unscannable" else "")}
        if mode == "malformed":
            body["verdict"] = Variant("s", "clean")
            del body["defs_version"]
        elif mode == "wrong-type":
            body["verdict"] = Variant("s", "clean")
            body["detections"] = Variant("s", "")
        elif mode == "unknown-verdict":
            body["verdict"] = Variant("s", "probably-fine")
        return Message.new_method_return(msg, "a{sv}", [body])

    def _crash(self) -> None:
        """Mode "disconnect": drop off the bus without replying (the daemon answers NoReply)."""
        if os.environ.get("WCOS_FAKE_BROKER_PROCESS") == "1":
            os._exit(3)
        asyncio.ensure_future(self.stop())


def _stdin_thread(loop, fake: FakeBroker, stop: asyncio.Event) -> None:
    """Daemon thread: a blocked readline must never keep the process alive after SIGTERM."""
    for line in sys.stdin:
        loop.call_soon_threadsafe(_command, fake, stop, line)
    # EOF: keep serving until SIGTERM or "quit"


def _command(fake: FakeBroker, stop: asyncio.Event, line: str) -> None:
    cmd, _, arg = line.strip().partition(" ")
    try:
        if cmd == "mode":
            fake.set_modes(parse_modes(arg))
        elif cmd == "state" and arg in STATES:
            fake.state = arg
        elif cmd == "degraded":
            fake.emit_degraded(arg or "fake degraded")
        elif cmd == "defs" and arg:
            fake.emit_definitions_changed(arg)
        elif cmd == "quit":
            stop.set()
            return
        elif not cmd:
            return
        else:
            raise ValueError(f"unknown command {line.strip()[:60]!r}")
        print("OK " + cmd, flush=True)
    except ValueError as e:
        print(f"ERR {e}", flush=True)


async def _main(a) -> int:
    bus = None
    address = a.address
    if a.spawn_bus:
        import private_bus
        bus = private_bus.PrivateBus()
        address = bus.start()
    os.environ["WCOS_FAKE_BROKER_PROCESS"] = "1"
    fake = FakeBroker(parse_modes(a.mode), a.state, a.log, a.defs_version)
    try:
        await fake.start(address)
        print(f"WCOS_SECURITY_BUS_ADDRESS={address}", flush=True)
        print("READY", flush=True)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for s in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(s, stop.set)
        threading.Thread(target=_stdin_thread, args=(loop, fake, stop), daemon=True).start()
        await stop.wait()
        return 0
    finally:
        await fake.stop()
        if bus is not None:
            bus.stop()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fake_broker", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--address", help="existing private bus address")
    g.add_argument("--spawn-bus", action="store_true", help="start a private dbus-daemon and print its address")
    ap.add_argument("--mode", default="clean", help="comma-separated modes, one per Scan call; the last repeats")
    ap.add_argument("--state", default="ok", choices=STATES)
    ap.add_argument("--log", help="append one JSON line per call")
    ap.add_argument("--defs-version", default="fake-1")
    a = ap.parse_args(argv)
    try:
        parse_modes(a.mode)
    except ValueError as e:
        ap.error(str(e))
    try:
        return asyncio.run(_main(a))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
