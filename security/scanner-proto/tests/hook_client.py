#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Reference client for the scan hook (docs/compat/SCAN_HOOK.md sections 6 and 10.2, steps 2-4).

Used by the tests to drive the real service and the fake broker. It is a reference for the
launcher's own client, not the launcher itself (that is Compat's code):

  r = asyncio.run(check_fd(fd, address, {"app_id": ..., "exe_path": ..., "purpose": "wine-preexec"}))
  r.allowed, r.reason       # reason is one of the SCAN_HOOK section 6 texts, "" when allowed

Fail-closed: only a well-formed "clean" verdict with State "ok" allows. address None = system bus.
"""
from __future__ import annotations

import asyncio
import dataclasses

from dbus_next import BusType, Message, MessageType, Variant
from dbus_next.aio import MessageBus

NAME = IFACE = "org.wcos.Security1"
PATH = "/org/wcos/Security1"
ERR = IFACE + ".Error."
REQUIRED = {"verdict": "s", "sha256": "s", "detections": "as", "defs_version": "s", "reason_code": "s"}
VERDICTS = {"clean", "malicious", "unscannable", "skipped", "error"}


@dataclasses.dataclass
class Result:
    allowed: bool
    reason: str = ""
    verdict: str = ""
    defs_version: str = ""
    calls: int = 0


def validate(rep) -> dict | None:
    """-> plain dict or None when malformed (missing key, wrong type, unknown verdict)."""
    if rep.signature != "a{sv}" or len(rep.body) != 1 or not isinstance(rep.body[0], dict):
        return None
    d = rep.body[0]
    out = {}
    for k, sig in REQUIRED.items():
        v = d.get(k)
        if not isinstance(v, Variant) or v.signature != sig:
            return None
        out[k] = v.value
    if out["verdict"] not in VERDICTS or not all(isinstance(x, str) for x in out["detections"]):
        return None
    return out


def _props_get(prop: str) -> Message:
    return Message(destination=NAME, path=PATH, interface="org.freedesktop.DBus.Properties", member="Get",
                   signature="ss", body=[IFACE, prop])


async def check_fd(fd: int, address: str | None, context: dict, timeout: float = 30.0,
                   busy_delay: float = 0.5) -> Result:
    bus = None
    try:
        bus = MessageBus(bus_address=address, bus_type=BusType.SYSTEM, negotiate_unix_fd=True)
        await asyncio.wait_for(bus.connect(), timeout)
    except Exception:
        if bus is not None:
            await close_bus(bus)
        return Result(False, "scan unavailable")
    try:
        try:
            rep = await asyncio.wait_for(bus.call(_props_get("State")), timeout)
        except Exception:
            return Result(False, "scan unavailable")
        if rep is None or rep.message_type != MessageType.METHOD_RETURN or rep.signature != "v" \
                or rep.body[0].signature != "s":
            return Result(False, "scan unavailable")
        state = rep.body[0].value
        if state == "degraded":
            return Result(False, "scanner degraded")
        if state != "ok":
            return Result(False, "scan unavailable")
        ctx = {k: Variant("s", v) for k, v in context.items() if isinstance(v, str)}
        calls = 0
        for attempt in (1, 2):
            calls += 1
            msg = Message(destination=NAME, path=PATH, interface=IFACE, member="Scan", signature="ha{sv}",
                          body=[0, ctx], unix_fds=[fd])   # 'h' carries the index into unix_fds
            try:
                rep = await asyncio.wait_for(bus.call(msg), timeout)
            except asyncio.TimeoutError:
                return Result(False, "scan timed out", calls=calls)
            except Exception:
                return Result(False, "scan failed", calls=calls)
            if rep is None:
                return Result(False, "scan failed", calls=calls)
            if rep.message_type == MessageType.ERROR:
                if rep.error_name == ERR + "Busy" and attempt == 1:
                    await asyncio.sleep(busy_delay)
                    continue
                reason = {ERR + "Busy": "scanner busy", ERR + "EngineUnavailable": "scan engine unavailable",
                          ERR + "Timeout": "scan timed out"}.get(rep.error_name, "scan failed")
                return Result(False, reason, calls=calls)
            break
        v = validate(rep)
        if v is None:
            return Result(False, "scan failed", calls=calls)
        r = Result(False, "", v["verdict"], v["defs_version"], calls)
        if v["verdict"] == "clean":
            r.allowed = True
        elif v["verdict"] == "malicious":
            r.reason = f"detected ({v['detections'][0] if v['detections'] else 'unknown'})"
        elif v["verdict"] in ("unscannable", "skipped"):
            r.reason = "not fully scanned"
        else:
            r.reason = "scan failed"
        return r
    finally:
        await close_bus(bus)


async def close_bus(bus) -> None:
    """dbus-next 0.2.3 never closes the socket after disconnect(); do it here."""
    try:
        bus.disconnect()
        await asyncio.wait_for(asyncio.shield(bus.wait_for_disconnect()), 5)
    except (Exception, asyncio.CancelledError):
        pass
    for attr in ("_stream", "_sock"):
        try:
            getattr(bus, attr).close()
        except (AttributeError, OSError):
            pass
