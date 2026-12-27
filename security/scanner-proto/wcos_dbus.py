#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-broker D-Bus front: the org.wcos.Security1 service (agreed scan-hook interface, 2026-12-15).

  wcos_dbus.py serve [--system | --address ADDR] [--config FILE] [--allow-unsandboxed]

Interface (docs/security/ENGINE_BROKER_IPC.md, "Agreed scan-hook interface" and "D-Bus front"):

  bus name, interface   org.wcos.Security1        object path  /org/wcos/Security1
  Scan(h fd, a{sv} context) -> a{sv}              callers on the allow-list (uid or gid)
  ScanPath(s path, a{sv} options) -> a{sv}        the broker's own uid only
  properties  Version (u), Capabilities (as), State (s: "ok" | "degraded")
  signals     Degraded(s reason), DefinitionsChanged(s defs_version)
  errors      org.wcos.Security1.Error.{AccessDenied,BadFd,TooLarge,EngineUnavailable,Timeout,Busy}

The D-Bus front is additive: the scan engine is the same sandboxed engine_worker.py child that
wcos_broker.py uses, reached over a private socketpair that never appears on any bus. The front
copies the caller's file into a sealed memfd while hashing it, so the engine sees exactly the bytes
that were hashed and never touches the caller's fd or its file offset. Every failure is fail-closed:
an engine crash, hang or protocol error gives "unscannable", never "clean".

SIGHUP re-reads the --config file (broker.json) and reloads the definitions (new engine, cache dropped,
DefinitionsChanged emitted). A config that is missing, unreadable or invalid is rejected and the previous
config stays in force; one line "RELOAD signal=HUP ... config=reloaded|rejected|unchanged ..." is printed.
Library: python3-dbus-next (Debian package), asyncio API.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import concurrent.futures
import contextvars
import fcntl
import hashlib
import importlib
import importlib.util
import re
import errno
import json
import math
import os
import signal
import socket
import stat
import struct
import sys
import threading
import time

T0 = time.monotonic()      # process clock for the NAME/ENGINE timing log lines

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcos_broker as wb  # noqa: E402
import wcos_scan as ws  # noqa: E402
import amsi_stub as amsi  # noqa: E402
import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import crash_rollback as cr  # noqa: E402
import definitions as defs_mod  # noqa: E402
import ipc  # noqa: E402

try:
    from dbus_next import BusType, Message, MessageType, Variant
    from dbus_next.constants import MessageFlag, NameFlag, RequestNameReply
    from dbus_next.aio import MessageBus
    HAVE_DBUS = True
except ImportError:          # the JSON prototype keeps working without it
    HAVE_DBUS = False

NAME = IFACE = "org.wcos.Security1"
PATH = "/org/wcos/Security1"
ERR = IFACE + ".Error."
ERRORS = ("AccessDenied", "BadFd", "TooLarge", "EngineUnavailable", "Timeout", "Busy", "NotReady")
PROPS_IFACE = "org.freedesktop.DBus.Properties"
INTROSPECT_IFACE = "org.freedesktop.DBus.Introspectable"
DBUS_ERR = "org.freedesktop.DBus.Error."
VERSION = 1
BASE_CAPS = ["scan-fd", "scan-path", "verdict-cache", "amsi-scan-memfd", "amsi-scan-buffer", "behavioural-rules-v1"]
MAX_DBUS_AMSI_BUFFER = 1 << 20   # 1 MiB cap for inline D-Bus ay ScanBuffer; use ScanMemfd up to 4 MiB
AMSI_CONTEXT_LIMITS = {**{"app_id": 256, "exe_path": 4096, "purpose": 64}, "content_name": 256, "session_id": 128}
CONTEXT_LIMITS = {"app_id": 256, "exe_path": 4096, "purpose": 64}   # allow-list; anything else is ignored
REQUIRED_KEYS = {"verdict": "s", "sha256": "s", "detections": "as", "defs_version": "s", "reason_code": "s"}
CHUNK = 1 << 20

INTROSPECTION = """<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
  <interface name="org.wcos.Security1">
    <method name="Scan"><arg name="fd" type="h" direction="in"/><arg name="context" type="a{sv}" direction="in"/><arg name="verdict" type="a{sv}" direction="out"/></method>
    <method name="ScanPath"><arg name="path" type="s" direction="in"/><arg name="options" type="a{sv}" direction="in"/><arg name="verdict" type="a{sv}" direction="out"/></method>
    <method name="ScanMemfd"><arg name="fd" type="h" direction="in"/><arg name="context" type="a{sv}" direction="in"/><arg name="verdict" type="a{sv}" direction="out"/></method>
    <method name="ScanBuffer"><arg name="data" type="ay" direction="in"/><arg name="context" type="a{sv}" direction="in"/><arg name="verdict" type="a{sv}" direction="out"/></method>
    <method name="ReportEvent"><arg name="event_json" type="s" direction="in"/><arg name="alerts_json" type="s" direction="out"/></method>
    <property name="Version" type="u" access="read"/>
    <property name="Capabilities" type="as" access="read"/>
    <property name="State" type="s" access="read"/>
    <signal name="Degraded"><arg name="reason" type="s"/></signal>
    <signal name="DefinitionsChanged"><arg name="defs_version" type="s"/></signal>
    <signal name="BehaviouralAlert"><arg name="alert_json" type="s"/></signal>
    <method name="GetStatus"><arg name="status" type="a{sv}" direction="out"/></method>
    <signal name="StatusChanged"/>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
    <method name="GetAll"><arg type="s" direction="in"/><arg type="a{sv}" direction="out"/></method>
    <signal name="PropertiesChanged"><arg type="s"/><arg type="a{sv}"/><arg type="as"/></signal>
  </interface>
  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect"><arg type="s" direction="out"/></method>
  </interface>
</node>
"""


class ScanError(Exception):
    """Becomes a D-Bus error reply. name is a short name from ERRORS or a full error name."""

    def __init__(self, name: str, text: str):
        super().__init__(text)
        self.name = name if "." in name else ERR + name
        self.text = text


async def close_bus(bus, timeout: float = 5.0) -> None:
    """Disconnect and really close the socket. dbus-next 0.2.3 shuts the socket down on disconnect()
    but never closes it, which leaks one fd per connection in a long-lived process."""
    if bus is None:
        return
    try:
        bus.disconnect()
        await asyncio.wait_for(asyncio.shield(bus.wait_for_disconnect()), timeout)
    except (Exception, asyncio.CancelledError):
        pass
    for attr in ("_stream", "_sock"):
        obj = getattr(bus, attr, None)
        try:
            if obj is not None:
                obj.close()
        except OSError:
            pass


# ----------------------------------------------------------------------------- config

class Config:
    """Broker config (JSON). Unknown keys and wrong types are errors: a typo must not open access."""

    FIELDS = {
        "allow_uids": list,        # callers allowed to Scan and read properties, by uid
        "allow_gids": list,        # ... or by any of their groups (wcos-app)
        "broker_uid": int,         # the uid allowed to call ScanPath; default: the broker's own euid
        "max_file_size": int,      # bytes; larger fds get TooLarge
        "max_pending": int,        # scans running or queued; more get Busy
        "queue_timeout": float,    # seconds a scan may wait for the engine before it gets Timeout
        "ready_wait": float,       # seconds a scan may wait while the engine is still loading before it gets NotReady
        "engine_timeout": float,   # seconds per engine request before the worker is killed
        "cache_entries": int,
        "rules": list,             # YARA rule files; default: the bundled test rules
        "hashes": str,             # SHA-256 list; default: the bundled list
        "defs_version": str,       # override; default: derived from the rule and hash files
        "exclusions": dict,        # admin-configured bounded exclusions: {paths, extensions, app_ids}
        "defs_store_dir": str,     # optional A/B DefinitionStore root for CrashLoopGuard auto-rollback
        "defs_keys_dir": str,      # optional Ed25519 keys dir paired with defs_store_dir
        "compiled_pack_dir": str,  # optional signed precompiled YARA pack dir paired with defs_store_dir
        "crash_probation_seconds": float,  # post-activation probation window (default 300.0s)
        "crash_threshold": int,    # engine crashes during probation before rollback (default 3, >= 1)
        "alerts_log_path": str,    # optional local JSONL path for M2 behavioural alerts
        "status_gids": list,       # groups that may call GetStatus (DN-0001); absent: only root
        "status_dir": str,         # folder of the saved detection record; default /var/lib/wcos-sec
        "gate_socket": str,        # optional private AF_UNIX socket for wcos_open_gate (DN-0005); "" = off
        "receipts_store": str,     # optional absolute path for redacted scan receipts; "" = off
    }

    def __init__(self, **kw):
        self.allow_uids: set = set()
        self.allow_gids: set = set()
        self.broker_uid = os.geteuid()
        self.max_file_size = 256 << 20
        self.max_pending = 8
        self.queue_timeout = 5.0
        self.ready_wait = 20.0          # below the client's 30 s; 0 = answer NotReady at once
        self.engine_timeout = 20.0      # below the client's 30 s, so a hung engine still gets an answer out
        self.cache_entries = 4096
        self.rules: list = []
        self.hashes = None
        self.defs_version = None
        self.exclusions: dict = {"paths": [], "extensions": [], "app_ids": []}
        self.defs_store_dir: str | None = None
        self.defs_keys_dir: str | None = None
        self.compiled_pack_dir: str | None = None
        self.crash_probation_seconds: float = cr.DEFAULT_PROBATION_SECONDS
        self.crash_threshold: int = cr.DEFAULT_CRASH_THRESHOLD
        self.alerts_log_path: str | None = None
        self.status_gids: set = set()
        self.status_dir: str = STATUS_DIR
        self.gate_socket: str = ""
        self.receipts_store: str = ""
        for k, v in kw.items():
            self._set(k, v)

    def _set(self, k, v):
        want = self.FIELDS.get(k)
        if want is None:
            raise ValueError(f"unknown config key {k!r}")
        if isinstance(v, bool) or not (isinstance(v, want) or (want is float and isinstance(v, int))):
            raise ValueError(f"config key {k!r} must be {want.__name__}")
        if k in ("allow_uids", "allow_gids", "status_gids"):
            if not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2**32 for x in v):
                raise ValueError(f"config key {k!r} must be a list of ids")
            v = set(v)
        elif k == "broker_uid":
            if not (0 <= v < 2**32):
                raise ValueError("config key 'broker_uid' must be a valid uid")
        elif k == "rules":
            if not all(isinstance(x, str) and "\x00" not in x for x in v):
                raise ValueError("config key 'rules' must be a list of paths")
            for x in v:
                _check_safe_path(x, "rules", check_final_symlink=True)
        elif k == "hashes":
            if v:
                _check_safe_path(v, "hashes", check_final_symlink=True)
        elif k == "exclusions":
            v = normalize_exclusions(v)
        elif k == "status_dir":
            if not v.startswith("/") or "\x00" in v:
                raise ValueError("config key 'status_dir' must be an absolute path")
            _check_safe_path(v, "status_dir")
        elif k == "gate_socket":
            if v:
                if not v.startswith("/") or "\x00" in v:
                    raise ValueError("config key 'gate_socket' must be empty or an absolute path")
                _check_safe_path(v, "gate_socket", check_symlinks=False)
        elif k == "receipts_store":
            if v:
                if not v.startswith("/") or "\x00" in v:
                    raise ValueError("config key 'receipts_store' must be empty or an absolute path")
                _check_safe_path(v, "receipts_store")
        elif k == "compiled_pack_dir":
            if v:
                if not v.startswith("/") or "\x00" in v:
                    raise ValueError("config key 'compiled_pack_dir' must be empty or an absolute path")
                _check_safe_path(v, "compiled_pack_dir")
        elif k in ("defs_store_dir", "defs_keys_dir", "alerts_log_path"):
            if v:
                _check_safe_path(v, k)
        elif want is str:
            if "\x00" in v:
                raise ValueError(f"config key {k!r} must not contain NUL bytes")
        elif want is float:
            try:
                v = float(v)
            except OverflowError as e:
                raise ValueError(f"config key {k!r} is out of range") from e
            if not math.isfinite(v) or v < 0:
                raise ValueError(f"config key {k!r} must be a finite non-negative number")
        elif k == "crash_threshold" and v < 1:
            raise ValueError("config key 'crash_threshold' must be >= 1")
        elif want is int and v < 0:
            raise ValueError(f"config key {k!r} must not be negative")
        setattr(self, k, v)

    @classmethod
    def parse(cls, data: bytes) -> "Config":
        try:
            doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_dup_keys,
                             parse_constant=_reject_constant)
        except RecursionError as e:
            raise ValueError("config JSON is too deeply nested") from e
        if not isinstance(doc, dict):
            raise ValueError("config must be a JSON object")
        return cls(**doc)

    @classmethod
    def load(cls, path: str) -> "Config":
        return read_config(path)


CONFIG_MAX = 64 << 10
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_DEFS_HASH_FILE_CAP = 32 << 20


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s\'\"`:;,)]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)]+)",
    re.IGNORECASE,
)
_CHMOD_IGNORES = frozenset({errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL})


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


def _is_readonly_dir(path: str) -> bool:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if os.path.lexists(cur):
            try:
                st = os.lstat(cur)
            except OSError:
                return True
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return True
            if (st.st_mode & 0o222) == 0:
                return True
            is_ro = False
            try:
                st_vfs = os.statvfs(cur)
                flag = getattr(st_vfs, "f_flag", None)
                if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
                    is_ro = True
            except OSError:
                pass
            if is_ro:
                return True
            return not os.access(cur, os.W_OK | os.X_OK)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as e:
        if e.errno not in _CHMOD_IGNORES:
            raise


def _best_effort_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as e:
        if e.errno not in _CHMOD_IGNORES:
            raise


def _check_safe_path(
    path: str, label: str = "path", *, check_final_symlink: bool = False, check_symlinks: bool = True
) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    slash_norm = re.sub(r"^/+", "/", path) if path.startswith("/") else path
    absp = os.path.abspath(path)
    for cand in (slash_norm, os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
    if not check_symlinks:
        return absp
    parts = [p for p in absp.split(os.sep) if p]
    check_parts = parts if check_final_symlink else parts[:-1]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(check_parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


def _reject_constant(token: str):
    raise ValueError(f"non-finite JSON constant {token!r} is not allowed")


def _no_dup_keys(pairs):
    doc = {}
    for k, v in pairs:
        if k in doc:
            raise ValueError(f"duplicate config key {k!r}")
        doc[k] = v
    return doc


def read_config(path: str) -> "Config":
    """Read and validate a broker config for a SIGHUP reload (Dec 16, 2026). Stricter than a plain open:
    regular file only (a FIFO or device is refused, never waited on), at most CONFIG_MAX bytes, UTF-8,
    no duplicate keys. Any problem raises; the caller then keeps the running config."""
    safe = _check_safe_path(path, "config", check_final_symlink=True)
    fd = os.open(safe, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("config is not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise ValueError("config is not readable")
        data = b""
        while len(data) <= CONFIG_MAX:
            b = os.read(fd, CONFIG_MAX + 1 - len(data))
            if not b:
                break
            data += b
    finally:
        os.close(fd)
    if len(data) > CONFIG_MAX:
        raise ValueError(f"config is larger than {CONFIG_MAX} bytes")
    return Config.parse(data)


def compute_defs_version(rules, hashes) -> str:
    """Stable id of the loaded definitions: a digest over the rule and hash files."""
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK | os.O_CLOEXEC
    for p in list(rules or [ws.DEFAULT_RULES]) + [hashes or ws.DEFAULT_HASHES]:
        try:
            safe = _check_safe_path(str(p), "defs_file", check_final_symlink=True)
            fd = os.open(safe, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or st.st_size > _DEFS_HASH_FILE_CAP:
                    h.update(b"missing\0")
                    continue
                with os.fdopen(fd, "rb") as f:
                    fd = -1
                    h.update(os.path.basename(safe).encode() + b"\0" + f.read(_DEFS_HASH_FILE_CAP) + b"\0")
            finally:
                if fd >= 0:
                    os.close(fd)
        except (OSError, ValueError):
            h.update(b"missing\0")
    return "local-" + h.hexdigest()[:16]


# ----------------------------------------------------------------------------- DN-0001 status (contract 1.1)

STATUS_DIR = "/var/lib/wcos-sec"
RECORD_NAME = "detections.json"
RECORD_MAX = 64 << 10
MAX_STATUS_APPS = 8
MAX_STATUS_NAMES = 8
MAX_STATUS_NAME_LEN = 128
RECORD_WRITE_INTERVAL = 10.0
STATUS_SIGNAL_INTERVAL = 1.0
SELF_CHECK_AFTER = 3                 # engine failures in a row before the status says blocked
SELF_CHECK_BACKOFF = (5.0, 10.0, 20.0, 40.0, 60.0)
SELF_CHECK_TIMEOUT = 2.0             # seconds; caps how long a hung engine can hold up a real scan
SELF_CHECK_SAMPLE = b"WCOS broker self-check: harmless sample\n"


class RealClock:
    monotonic = staticmethod(time.monotonic)
    wall = staticmethod(time.time)


def status_names(dets) -> list:
    """Engine and detection name only, never an archive member name."""
    out = []
    for d in dets if isinstance(dets, list) else []:
        if isinstance(d, dict) and isinstance(d.get("engine"), str) and isinstance(d.get("name"), str):
            out.append(wb.printable(f"{d['engine']}:{d['name']}", MAX_STATUS_NAME_LEN))
        if len(out) == MAX_STATUS_NAMES:
            break
    return out


def _valid_app_id(a) -> bool:
    return isinstance(a, str) and (a == UNKNOWN or APP_ID_RE.fullmatch(a) is not None)


class DetectionRecord:
    """Saved detections for GetStatus: newest entry per app ID (at most 8, newest first), the total and the
    dropped flag, in <dir>/detections.json. Written at once, then at most every 10 s while detections continue,
    and on a clean stop. A damaged file is moved aside and the record is 'unavailable' until the next detection."""

    def __init__(self, directory: str, clock=None):
        self.dir = directory
        self.path = os.path.join(directory, RECORD_NAME)
        self.clock = clock or RealClock()
        self.lock = threading.Lock()
        self.entries: list = []
        self.total = 0
        self.dropped = False
        self.ok = True
        self.restart_dropped = False       # next detection starts a new record with dropped set
        self.dirty = False
        self.last_write: float | None = None
        self.writes = 0                    # for tests
        self.on_change = None              # called (from any thread) when the saved view changes
        self._load()

    def _load(self) -> None:
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            if not self._dir_writable():
                self.ok = False
            return
        except OSError:
            self.ok = False
            return
        try:
            if not stat.S_ISREG(st.st_mode) or st.st_size > RECORD_MAX:
                raise ValueError("not a regular file, or too large")
            fd = os.open(
                self.path,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0),
            )
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > RECORD_MAX:
                    raise ValueError("not a regular file, or too large")
                data = os.read(fd, RECORD_MAX + 1)
                if len(data) > RECORD_MAX:
                    raise ValueError("record exceeds maximum size")
            finally:
                os.close(fd)
            doc = json.loads(data.decode("utf-8"))
            self._check(doc)
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError):
            self._set_aside()
            self.ok = False
            self.restart_dropped = True
            return
        self.entries = [{"time": e["time"], "names": list(e["names"]), "app_id": e["app_id"]} for e in doc["entries"]]
        self.total, self.dropped = doc["total"], doc["dropped"]

    @staticmethod
    def _check(doc) -> None:
        def is_int(x):
            return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < 2**64
        if not isinstance(doc, dict) or doc.get("v") != 1:
            raise ValueError("bad record")
        entries = doc.get("entries")
        if not isinstance(entries, list) or len(entries) > MAX_STATUS_APPS:
            raise ValueError("bad entries")
        if not is_int(doc.get("total")) or not isinstance(doc.get("dropped"), bool):
            raise ValueError("bad total or dropped")
        seen = set()
        for e in entries:
            if not isinstance(e, dict) or not is_int(e.get("time")) or not _valid_app_id(e.get("app_id")):
                raise ValueError("bad entry")
            names = e.get("names")
            if (not isinstance(names, list) or len(names) > MAX_STATUS_NAMES
                    or not all(isinstance(n, str) and len(n) <= MAX_STATUS_NAME_LEN for n in names)):
                raise ValueError("bad names")
            if e["app_id"] in seen:
                raise ValueError("repeated app id")
            seen.add(e["app_id"])
        if doc["total"] < len(entries):
            raise ValueError("total below the entries")

    def _dir_writable(self) -> bool:
        try:
            st = os.stat(self.dir)
        except FileNotFoundError:
            return False
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and os.access(self.dir, os.W_OK | os.X_OK)

    def _set_aside(self) -> None:
        try:
            os.replace(self.path, f"{self.path}.damaged-{int(self.clock.wall())}")
        except OSError:
            pass

    def add(self, app_id: str, names: list) -> None:
        now = self.clock.monotonic()
        with self.lock:
            if not _valid_app_id(app_id):
                app_id = UNKNOWN
            if self.restart_dropped:
                self.entries, self.total, self.dropped = [], 0, True
                self.restart_dropped = False
                self.ok = True
            t = int(self.clock.wall())
            self.entries = [e for e in self.entries if e["app_id"] != app_id]
            self.entries.insert(0, {"time": max(0, t), "names": list(names)[:MAX_STATUS_NAMES], "app_id": app_id})
            if len(self.entries) > MAX_STATUS_APPS:
                del self.entries[MAX_STATUS_APPS:]
                self.dropped = True
            self.total = min(self.total + 1, 2**64 - 1)
            self.dirty = True
            if self.last_write is None or now - self.last_write >= RECORD_WRITE_INTERVAL:
                self._write_locked(now)
            due = None if not self.dirty else max(0.0, RECORD_WRITE_INTERVAL - (now - self.last_write))
        self._changed()
        return due

    def flush_if_due(self) -> None:
        with self.lock:
            if self.dirty:
                self._write_locked(self.clock.monotonic())

    def flush(self) -> None:
        self.flush_if_due()

    def _write_locked(self, now: float) -> None:
        self.last_write = now
        doc = {"v": 1, "entries": self.entries, "total": self.total, "dropped": self.dropped}
        data = json.dumps(doc, separators=(",", ":")).encode()
        tmp = os.path.join(self.dir, f".{RECORD_NAME}.{os.getpid()}.tmp")
        ok = False
        if not os.path.isdir(self.dir) or _is_readonly_dir(self.dir):
            wb.log("STATUS record not saved: read-only or unavailable status directory")
            if self.ok:
                self.ok = False
            return
        try:
            fd = os.open(
                tmp,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0),
                0o600,
            )
            try:
                _best_effort_fchmod(fd, 0o600)
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
            ok = True
        except OSError as e:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            wb.log(f"STATUS record not saved: {type(e).__name__}")
        self.writes += ok
        if ok:
            self.dirty = False
        if ok != self.ok:
            self.ok = ok

    def _changed(self) -> None:
        if self.on_change is not None:
            try:
                self.on_change()
            except Exception:
                pass

    def view(self) -> dict:
        with self.lock:
            if not self.ok:
                return {"detection_record": "unavailable", "detections": [], "detections_dropped": True}
            return {"detection_record": "ok",
                    "detections": [{"time": e["time"], "names": list(e["names"]), "app_id": e["app_id"]}
                                   for e in self.entries],
                    "detections_total": self.total, "detections_dropped": self.dropped}


class NotInspectedList:
    """Apps whose files had packed contents we couldn't open (DN-0004, contract 1.2). A history kept in memory only:
    one entry per app ID, newest first, at most 8. A later scan adds formats and never removes any, so an app can't
    clear its own entry by scanning a harmless file. Apps with the ID 'unknown' share one entry."""

    def __init__(self, clock=None):
        self.clock = clock or RealClock()
        self.lock = threading.Lock()
        self.entries: list = []
        self.dropped = False

    def add(self, app_id: str, formats) -> None:
        if not _valid_app_id(app_id):
            app_id = UNKNOWN
        with self.lock:
            seen = set(formats)
            for e in self.entries:
                if e["app_id"] == app_id:
                    seen |= set(e["formats"])
            self.entries = [e for e in self.entries if e["app_id"] != app_id]
            self.entries.insert(0, {"time": max(0, int(self.clock.wall())), "app_id": app_id,
                                    "formats": [f for f in wb.NOT_INSPECTED if f in seen]})
            if len(self.entries) > MAX_STATUS_APPS:
                del self.entries[MAX_STATUS_APPS:]
                self.dropped = True

    def view(self) -> dict:
        with self.lock:
            return {"not_inspected": [{**e, "formats": list(e["formats"])} for e in self.entries],
                    "not_inspected_dropped": self.dropped}


# ----------------------------------------------------------------------------- cache

class VerdictCache:
    """LRU keyed by (dev, ino, mtime_ns, size, sha256, defs_version). Only definitive verdicts."""

    def __init__(self, entries: int):
        self.entries = entries
        self._d: collections.OrderedDict = collections.OrderedDict()
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            v = self._d.get(key)
            if v is not None:
                self._d.move_to_end(key)
            return v

    def put(self, key, verdict: dict) -> None:
        if self.entries <= 0:
            return
        with self._lock:
            self._d[key] = verdict
            self._d.move_to_end(key)
            while len(self._d) > self.entries:
                self._d.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._d.clear()

    def __len__(self):
        with self._lock:
            return len(self._d)


# ----------------------------------------------------------------------------- exclusions

MAX_EXCLUSION_PATHS = 64
MAX_EXCLUSION_EXTS = 64
MAX_EXCLUSION_APPS = 64
MAX_EXCLUSION_LEN = 512
_EXCLUSION_KEYS = frozenset({"paths", "extensions", "app_ids"})
_EXCL_EXT_RE = re.compile(r"^\.[a-z0-9]{1,16}$")
_EXCL_APP_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")


def normalize_exclusions(raw: dict) -> dict:
    """Validate and bound admin-configured exclusions. Rejects unknown keys, root ('/'),
    relative or traversal paths, overly broad globs, unknown app_id, and excess counts."""
    if not isinstance(raw, dict):
        raise ValueError("config key 'exclusions' must be a JSON object")
    unknown = set(raw) - _EXCLUSION_KEYS
    if unknown:
        raise ValueError(f"unknown exclusions key {sorted(unknown)[0]!r}")

    def _dedup_list(key: str, limit: int) -> list:
        val = raw.get(key, [])
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError(f"exclusions.{key} must be a list of strings")
        if len(val) > limit:
            raise ValueError(f"exclusions.{key} exceeds maximum of {limit} entries")
        return val

    paths, seen_p = [], set()
    for p in _dedup_list("paths", MAX_EXCLUSION_PATHS):
        if not p or len(p) > MAX_EXCLUSION_LEN or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in p) or not p.startswith("/"):
            raise ValueError(f"invalid exclusion path {_scrub_user_path(p)!r}: must be a bounded absolute path")
        if ".." in p.replace("\\", "/").split("/"):
            raise ValueError(f"invalid exclusion path {_scrub_user_path(p)!r}: '..' traversal is not allowed")
        norm = os.path.normpath(p)
        if norm == "/":
            raise ValueError("invalid exclusion path '/': excluding the filesystem root is not allowed")
        if norm not in seen_p:
            seen_p.add(norm)
            paths.append(norm)

    exts, seen_e = [], set()
    for e in _dedup_list("extensions", MAX_EXCLUSION_EXTS):
        el = e.lower()
        if not _EXCL_EXT_RE.fullmatch(el):
            raise ValueError(f"invalid exclusion extension {e!r}: expected '.ext' (alphanumeric, 1-16 chars)")
        if el not in seen_e:
            seen_e.add(el)
            exts.append(el)

    apps, seen_a = [], set()
    for a in _dedup_list("app_ids", MAX_EXCLUSION_APPS):
        if a == UNKNOWN or not _EXCL_APP_RE.fullmatch(a):
            raise ValueError(f"invalid exclusion app_id {a!r}")
        if a not in seen_a:
            seen_a.add(a)
            apps.append(a)

    return {"paths": paths, "extensions": exts, "app_ids": apps}


class ExclusionPolicy:
    """Bounded, read-only matcher for admin-configured exclusions. Every hit is logged by the broker."""

    def __init__(self, spec: dict | None = None):
        norm = normalize_exclusions(spec or {})
        self.paths: tuple = tuple(norm["paths"])
        self.extensions: tuple = tuple(norm["extensions"])
        self.app_ids: frozenset = frozenset(norm["app_ids"])

    def is_empty(self) -> bool:
        return not (self.paths or self.extensions or self.app_ids)

    def match(self, real_path: str | None = None, app_id: str | None = None):
        """Return (kind, rule) on match, or None. Never matches client-claimed values."""
        if app_id and app_id != UNKNOWN and app_id in self.app_ids:
            return ("app_id", app_id)
        if real_path and real_path.startswith("/") and "\x00" not in real_path:
            norm = os.path.normpath(real_path)
            for prefix in self.paths:
                if norm == prefix or norm.startswith(prefix + "/"):
                    return ("path", prefix)
            base = os.path.basename(norm).lower()
            for ext in self.extensions:
                if len(base) > len(ext) and base.endswith(ext):
                    return ("extension", ext)
        return None


def resolve_fd_path(fd: int) -> str | None:
    """Resolve the kernel's real path for an open fd via /proc/self/fd, ignoring deleted/synthetic targets."""
    try:
        target = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None
    if not target.startswith("/") or "\x00" in target or target.endswith(" (deleted)"):
        return None
    return target


# ----------------------------------------------------------------------------- fd handling

def copy_fd(fd: int, max_size: int):
    """Hash the caller's fd into a sealed memfd. -> (memfd, sha256, stat, changed). Never uses a path.

    Raises ScanError BadFd (not a readable regular file) or TooLarge. pread keeps the caller's
    file offset untouched.
    """
    try:
        st = os.fstat(fd)
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
    except OSError:
        raise ScanError("BadFd", "fd cannot be inspected") from None
    if not stat.S_ISREG(st.st_mode):
        raise ScanError("BadFd", "fd is not a regular file")
    if (fl & os.O_ACCMODE) == os.O_WRONLY or fl & getattr(os, "O_PATH", 0):
        raise ScanError("BadFd", "fd is not open for reading")
    if st.st_size > max_size:
        raise ScanError("TooLarge", f"file is larger than the {max_size}-byte limit")
    mfd = os.memfd_create("wcos-scan", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        h, off = hashlib.sha256(), 0
        while True:
            try:
                b = os.pread(fd, CHUNK, off)
            except OSError:
                raise ScanError("BadFd", "fd cannot be read") from None
            if not b:
                break
            off += len(b)
            if off > max_size:
                raise ScanError("TooLarge", f"file is larger than the {max_size}-byte limit")
            h.update(b)
            view = memoryview(b)
            while view:
                view = view[os.write(mfd, view):]
        try:
            st2 = os.fstat(fd)
        except OSError:
            raise ScanError("BadFd", "fd cannot be inspected") from None
        changed = off != st.st_size or (st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns) != \
            (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        fcntl.fcntl(mfd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL)
        os.lseek(mfd, 0, os.SEEK_SET)
        return mfd, h.hexdigest(), st, changed
    except BaseException:
        os.close(mfd)
        raise


# --- broker-side app_id lookup (begin) ---
"""Broker-side app_id lookup for org.wcos.Security1 Scan calls.

The broker never trusts an app_id sent by a client. For every Scan it derives the app_id from the
D-Bus caller's own cgroup:

  1. the caller's pid comes from the bus daemon (ProcessID in GetConnectionCredentials, the same
     SO_PEERCRED data the allow-list check already uses);
  2. read <proc_root>/<pid>/cgroup, which on cgroup v2 has a line "0::<path>";
  3. app_id = <id> only if <path> is exactly /wcos.slice/app-<id>.scope and <id> matches the
     launcher's app-id charset [a-z0-9][a-z0-9_-]{0,47} (compat/launcher/wcos-run-helper,
     security/firewall fw_policy: <name>-<16 hex>, at most 48 characters);
  4. anything else is "unknown": no pid, pid gone, unreadable or malformed cgroup file, the caller
     not in an app scope, a nested path, another slice, or an id outside the charset.

The lookup only labels a scan. It never changes a verdict, never turns a failure into "allow", and
never blocks or fails a scan: every error ends as "unknown".

PID reuse: SO_PEERCRED records the peer pid when the caller connects to the bus. While that process
is alive its pid cannot be reused. If the caller exits while its Scan call is still being handled
(or the connection was handed to another process), the pid can be given to a new process, and
/proc/<pid> then describes that new process, possibly in another app scope. Mitigation: the lookup
runs as soon as the Scan call arrives, before the scan is queued, and the start time (field 22 of
/proc/<pid>/stat) is read before and after the cgroup read. If the start time changes, or
/proc/<pid> disappears, during the read, the result is "unknown" (reason "pid_reused" or
"pid_gone"). A reuse that completed before the lookup began cannot be seen this way: the start time
is not part of SO_PEERCRED, so there is nothing to compare it with. The remaining risk is a wrong
label in the scan log; the derived app_id is not used for any verdict or access decision.

This lives in wcos_dbus.py, not in a module of its own: kernel/boot/install-security.sh copies a fixed
list of modules into the guest, so a new module would be missing there and the broker would not start.
"""
UNKNOWN = "unknown"
PROC_ROOT = "/proc"
APP_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")          # fullmatch; ASCII only
SCOPE_RE = re.compile(r"/wcos\.slice/app-([a-z0-9][a-z0-9_-]{0,47})\.scope")
MAX_PID = 2**31 - 1
CGROUP_MAX = 65536
STAT_MAX = 4096


def _ms_since_start() -> int:
    return int((time.monotonic() - T0) * 1000)


def _read(path: str, limit: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOCTTY)
    except (OSError, ValueError):
        return None
    try:
        data = b""
        while len(data) <= limit:
            b = os.read(fd, limit + 1 - len(data))
            if not b:
                break
            data += b
        return data if len(data) <= limit else None
    except OSError:
        return None
    finally:
        os.close(fd)


def parse_starttime(stat_bytes: bytes | None):
    """Field 22 (starttime) of /proc/<pid>/stat, or None. The comm field may contain spaces and
    parentheses, so fields are counted after the last ')'."""
    if not stat_bytes:
        return None
    end = stat_bytes.rfind(b")")
    if end < 0:
        return None
    fields = stat_bytes[end + 1:].split()
    # after comm: field 3 (state) is fields[0], so field 22 is fields[19]
    if len(fields) < 20 or not fields[19].isdigit():
        return None
    return int(fields[19])


def parse_cgroup(cgroup_bytes: bytes | None):
    """The cgroup v2 path from a /proc/<pid>/cgroup file, or None if there is no single '0::' line."""
    if cgroup_bytes is None:
        return None
    try:
        text = cgroup_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None
    paths = [line[3:] for line in text.split("\n") if line.startswith("0::")]
    if len(paths) != 1:
        return None
    return paths[0]


def app_id_from_cgroup_path(path) -> str:
    """<id> if path is exactly /wcos.slice/app-<id>.scope with a valid id, else "unknown"."""
    if not isinstance(path, str):
        return UNKNOWN
    m = SCOPE_RE.fullmatch(path)
    return m.group(1) if m else UNKNOWN


def valid_pid(pid) -> bool:
    return isinstance(pid, int) and not isinstance(pid, bool) and 0 < pid <= MAX_PID


def lookup_app_id(pid, proc_root: str = PROC_ROOT):
    """Derive the app_id of process pid from <proc_root>/<pid>/. -> (app_id, reason).

    Pure with respect to the broker: reads only proc_root, keeps no state, never raises.
    reason is one of: scope, no_pid, pid_gone, unreadable, no_cgroup_v2, not_app_scope, pid_reused,
    error.
    """
    try:
        if not valid_pid(pid):
            return UNKNOWN, "no_pid"
        base = os.path.join(proc_root, str(pid))
        try:
            os.stat(base)
        except FileNotFoundError:
            return UNKNOWN, "pid_gone"
        except OSError:
            return UNKNOWN, "unreadable"
        before = parse_starttime(_read(os.path.join(base, "stat"), STAT_MAX))
        raw = _read(os.path.join(base, "cgroup"), CGROUP_MAX)
        after = parse_starttime(_read(os.path.join(base, "stat"), STAT_MAX))
        if before is not None and after is not None and before != after:
            return UNKNOWN, "pid_reused"
        if raw is None:
            try:
                os.stat(base)
            except FileNotFoundError:
                return UNKNOWN, "pid_gone"
            except OSError:
                pass
            return UNKNOWN, "unreadable"
        if (before is None) != (after is None):
            # stat readable once and not the other time: the process changed under us
            return UNKNOWN, "pid_reused"
        path = parse_cgroup(raw)
        if path is None:
            return UNKNOWN, "no_cgroup_v2"
        app = app_id_from_cgroup_path(path)
        return (app, "scope") if app != UNKNOWN else (UNKNOWN, "not_app_scope")
    except Exception:           # labelling must never break a scan
        return UNKNOWN, "error"

# --- broker-side app_id lookup (end) ---


def sanitize_context(ctx) -> dict:
    """Keep only allow-listed string keys, bounded in length. Never opened, only used as labels."""
    out = {}
    if not isinstance(ctx, dict):
        return out
    for k, limit in CONTEXT_LIMITS.items():
        v = ctx.get(k)
        v = getattr(v, "value", v)
        if isinstance(v, str):
            out[k] = v[:limit]
    return out


def make_verdict(verdict: str, sha256: str, defs_version: str, detections=(), reason_code: str = "",
                 reason: str = "", size=None) -> dict:
    v = {"verdict": verdict, "sha256": sha256 or "", "detections": list(detections),
         "defs_version": defs_version, "reason_code": reason_code or ""}
    if reason:
        v["reason"] = reason[:512]
    if size is not None:
        v["size"] = int(size)
    return v


def from_engine(res: dict, sha256: str, defs_version: str, size: int) -> dict:
    """Map a validated VERDICT_FORMAT v1 result onto the D-Bus verdict dict."""
    dets = []
    for d in res.get("detections", []):
        s = f"{d['engine']}:{d['name']}"
        if d.get("member"):
            s += f" in {d['member']}"
        dets.append(s[:2400])
    v = make_verdict(res["verdict"], sha256, defs_version, dets, res.get("reason_code", ""),
                     res.get("reason", ""), size)
    if res["verdict"] == "clean" and res.get("not_inspected"):
        v["not_inspected"] = list(res["not_inspected"])
    return v


def to_variants(v: dict) -> dict:
    sig = {**REQUIRED_KEYS, "reason": "s", "size": "t", "cached": "b", "not_inspected": "as",
           "amsi_result": "u", "allowed": "b", "app_id": "s"}
    return {k: Variant(sig[k], val) for k, val in v.items() if k in sig}


def sanitize_amsi_context(raw: dict) -> dict:
    out = {}
    if not isinstance(raw, dict):
        return out
    for k, limit in AMSI_CONTEXT_LIMITS.items():
        if k not in raw:
            continue
        v = raw[k]
        val = v.value if hasattr(v, "value") else v
        if isinstance(val, str):
            out[k] = wb.printable(val, limit)
    return out


def amsi_enrich_verdict(v: dict, app_id: str) -> dict:
    verdict = v.get("verdict", "error")
    if verdict == "clean":
        res_code = amsi.AMSI_RESULT_CLEAN
        allowed = True
    elif verdict in ("malicious", "suspicious"):
        res_code = amsi.AMSI_RESULT_DETECTED
        allowed = False
    else:
        res_code = amsi.AMSI_RESULT_BLOCKED_BY_ADMIN_START
        allowed = False
    return {**v, "amsi_result": res_code, "allowed": allowed, "app_id": app_id}


_SCAN_RECEIPT = contextvars.ContextVar("wcos_scan_receipt", default=None)
_BROKER_RECEIPT_LOCK = threading.Lock()


def _load_broker_app_receipts():
    path = os.path.join(HERE, "app_receipts.py")
    spec = importlib.util.spec_from_file_location("_wcos_broker_app_receipts", path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    # Compile from source so enabling receipts does not write bytecode beside the broker.
    with open(path, "rb") as f:
        source = f.read()
    exec(compile(source, path, "exec"), mod.__dict__)
    return mod


def _remember_receipt_app(app_id: str) -> None:
    ctx = _SCAN_RECEIPT.get()
    if ctx is not None:
        ctx["app_id"] = app_id
        ctx["derived"] = True


def _receipt_outcome(v) -> tuple:
    """Map a broker verdict to a receipt outcome and a fixed summary without caller data."""
    if not isinstance(v, dict):
        return "denied", "Scan failed or could not be completed"
    verdict = v.get("verdict")
    if verdict == "malicious" or verdict == "suspicious":
        return "denied", "Scan detected a threat"
    if verdict == "clean":
        if v.get("detections") or v.get("allowed") is False:
            return "denied", "Scan failed or could not be completed"
        reason = v.get("reason_code", "")
        if reason == "excluded":
            return "info", "Scan skipped because of an administrator exclusion"
        if reason:
            return "denied", "Scan failed or could not be completed"
        if v.get("not_inspected"):
            return "info", "Scan completed with some contents not inspected"
        return "clean", "Scan found no threats"
    return "denied", "Scan failed or could not be completed"


# ----------------------------------------------------------------------------- service

class SecurityService:
    """org.wcos.Security1 on one bus connection. All scans run on one worker thread (one engine)."""

    def __init__(self, cfg: Config, engine=None, crash_guard=None,
                 behavioural_evaluator=None, alerts_log_path: str | None = None, clock=None):
        self.cfg = cfg
        self.clock = clock or RealClock()
        self.engine = engine if engine is not None else wb.Engine(
            rules=cfg.rules, hashes=cfg.hashes, timeout=cfg.engine_timeout,
            max_file_mb=max(1, (cfg.max_file_size + (1 << 20) - 1) >> 20))
        self.defs_version = cfg.defs_version or compute_defs_version(cfg.rules, cfg.hashes)
        self.cache = VerdictCache(cfg.cache_entries)
        self.exclusions = ExclusionPolicy(cfg.exclusions)
        self.last_exclusion: dict | None = None
        self.crash_guard = crash_guard              # optional M2 CrashLoopGuard for A/B auto-rollback
        self.last_rollback: dict | None = None      # last automatic rollback audit dict
        self.behavioural_evaluator = behavioural_evaluator
        self.alerts_log_path = alerts_log_path
        self.last_behavioural_alerts: list[dict] = []  # bounded recent alerts for tests/inspection
        self.state, self.state_reason = "ok", ""
        self.pool = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="wcos-engine")
        self.pending = 0
        self.bus = self.loop = None
        self.last_context: dict | None = None      # for tests: the context after the allow-list
        self.proc_root = PROC_ROOT                 # tests point this at a fake /proc tree
        self._receipts_module = None
        self.receipt_write_failures = 0
        self.last_scan: dict | None = None         # for tests: the last Scan record (derived app_id, ...)
        # Engine load state. 'ready' for the classic start() (engine loaded before the name is claimed);
        # start(background_engine=True) claims the name first and loads the engine on the worker thread:
        # 'loading' -> 'ready' | 'failed'. Scan and ScanPath never get a verdict while it is 'loading'.
        self.engine_state = "ready"
        self._ready_evt: asyncio.Event | None = None
        self._load_task = None
        self.waiting = 0                           # scans waiting for the engine to load
        self.test_engine_delay_ms = 0              # test-only (see _serve): sleep before the engine load
        self.name_ms = self.engine_ms = None       # ms since the process clock, for the timing log lines
        self.stats: collections.Counter = collections.Counter()
        self.config_path: str | None = None         # --config FILE, re-read on SIGHUP (None: built-in defaults)
        self.ready_wait_override = None             # test hook (WCOS_BROKER_TEST_READY_WAIT_MS), kept across reloads
        # DN-0001 status
        self._starts = 0                            # engine starts/restarts in progress (engine.start wrapped)
        self._reloading = False
        self._fail_streak = 0
        self._defs_seen = None                      # (loaded set, its status keys)
        self._streak_blocked = False                # 3 failures in a row, until a proper answer
        self._orig_start = getattr(self.engine, "start", None)
        if self._orig_start is not None:
            self.engine.start = self._tracked_start
        self.record = DetectionRecord(cfg.status_dir, self.clock)
        self.record.on_change = self._status_changed_threadsafe
        self.unopened = NotInspectedList(self.clock)
        self._sc_task = None                        # asyncio task waiting for the next self-check
        self._sc_due = None                         # monotonic time of the next self-check
        self._sc_backoff = 0                        # index into SELF_CHECK_BACKOFF for the wait after a failure
        self._sc_running = False
        self.self_checks: list = []                 # for tests: (monotonic time, passed)
        self._sig_last = None                       # monotonic time of the last StatusChanged
        self._sig_task = None
        self._sig_pending = False
        self.status_signals = 0
        self._last_engine_view = None
        self._flush_task = None
        self._stopping = False
        # DN-0005 dedicated scan-on-open engine + private AF_UNIX socket (off unless cfg.gate_socket is set)
        self.gate_engine = wb.Engine(
            rules=cfg.rules, hashes=cfg.hashes, timeout=cfg.engine_timeout,
            max_file_mb=max(1, (cfg.max_file_size + (1 << 20) - 1) >> 20)) if cfg.gate_socket else None
        self.gate_pool = concurrent.futures.ThreadPoolExecutor(
            1, thread_name_prefix="wcos-gate-engine") if cfg.gate_socket else None
        self._gate_server: socket.socket | None = None
        self._gate_task = None
        self._gate_sock_path = ""

    # -- lifecycle
    async def start(self, address: str | None = None, system: bool = False, background_engine: bool = False) -> None:
        """Connect and claim the bus name. background_engine=False loads the engine first (the classic order).
        background_engine=True starts loading the engine on the worker thread FIRST (so it runs in parallel with the
        bus setup), claims the name as early as possible and returns without waiting: until the engine is loaded
        every Scan/ScanPath waits (at most ready_wait seconds) or gets NotReady, never a verdict."""
        if not HAVE_DBUS:
            raise RuntimeError("python3-dbus-next is not installed")
        self.loop = asyncio.get_running_loop()
        if background_engine:
            self.engine_state = "loading"
            self._ready_evt = asyncio.Event()
            self._load_task = self.loop.run_in_executor(self.pool, self._load_engine_bg)
        else:
            await self._in_pool(self._start_engine)
        bus = MessageBus(bus_address=address, bus_type=BusType.SYSTEM if system else BusType.SESSION,
                         negotiate_unix_fd=True)
        try:
            if self.cfg.gate_socket:
                await self.start_gate_socket()
            await bus.connect()
            self.bus = bus
            bus.add_message_handler(self._on_message)
            reply = await bus.request_name(NAME, NameFlag.DO_NOT_QUEUE)
            if reply != RequestNameReply.PRIMARY_OWNER:
                raise RuntimeError(f"could not own {NAME}: {reply.name}")
        except BaseException:
            self.bus = None
            await close_bus(bus)
            await self._close_gate_socket()
            if self._load_task is not None:
                try:
                    await self._load_task
                except Exception:
                    pass
            raise
        self.name_ms = _ms_since_start()
        if background_engine:
            wb.log(f"BUS-NAME owned ms={self.name_ms} engine={self.engine_state}")

    def _tracked_start(self, *a, **kw):
        self._starts += 1
        self._status_changed_threadsafe()
        try:
            return self._orig_start(*a, **kw)
        finally:
            self._starts -= 1
            self._status_changed_threadsafe()

    def _load_engine_bg(self) -> None:
        """Worker thread: load the engine, then publish the result on the loop. Any failure is a failed load."""
        ok = False
        try:
            if self.test_engine_delay_ms > 0:
                time.sleep(self.test_engine_delay_ms / 1000.0)
            self.engine.start()
            ok = True
        except wb.BrokerError as e:
            self._degrade(str(e))
        except Exception as e:                      # e.g. the worker could not even be spawned
            self._degrade(f"engine load failed: {type(e).__name__}")
        if not ok:
            self._engine_failed()
        self._on_loop(self._engine_loaded, ok)

    def _engine_loaded(self, ok: bool) -> None:
        self.engine_ms = _ms_since_start()
        self.engine_state = "ready" if ok else "failed"
        if ok:
            wb.log(f"ENGINE ready ms={self.engine_ms}")
        else:
            wb.log(f"ENGINE load failed ms={self.engine_ms} state={self.state}")
        if self._ready_evt is not None:
            self._ready_evt.set()

    async def engine_settled(self) -> None:
        """Returns once the background engine load has finished, whether it worked or not."""
        if self._ready_evt is not None:
            await self._ready_evt.wait()

    async def _await_ready(self) -> None:
        """Gate for Scan and ScanPath. While the engine loads, wait for it (at most ready_wait seconds) and then
        raise NotReady; a verdict is never produced from here. A failed load goes on to the normal path, which
        retries the engine start and answers EngineUnavailable if it still cannot start."""
        if self.engine_state != "loading":
            return
        if self.waiting >= self.cfg.max_pending:
            self.stats["busy"] += 1
            raise ScanError("Busy", "too many scans waiting for the engine; retry later")
        self.waiting += 1
        try:
            if self.cfg.ready_wait > 0:
                try:
                    await asyncio.wait_for(self._ready_evt.wait(), self.cfg.ready_wait)
                except asyncio.TimeoutError:
                    pass
        finally:
            self.waiting -= 1
        if self.engine_state == "loading":
            self.stats["not_ready"] += 1
            raise ScanError("NotReady", "the scan engine is still loading; retry shortly")

    async def start_gate_socket(self) -> None:
        """Bind the private AF_UNIX scan socket for wcos_open_gate (DN-0005).

        The dedicated gate_engine worker starts lazily on the first scan_fd request so that
        broker startup stays fast and uses no extra worker memory while DN-0005 is disabled.
        """
        if not self.cfg.gate_socket:
            return
        if self.gate_engine is None:
            self.gate_engine = wb.Engine(
                rules=self.cfg.rules, hashes=self.cfg.hashes, timeout=self.cfg.engine_timeout,
                max_file_mb=max(1, (self.cfg.max_file_size + (1 << 20) - 1) >> 20))
        if self.gate_pool is None:
            self.gate_pool = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="wcos-gate-engine")
        path = self.cfg.gate_socket
        parent = os.path.dirname(path) or "/"
        # Refuse symlinked parent directory (fail closed, matching wcos_broker.serve).
        pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        os.close(pfd)
        if _is_readonly_dir(parent):
            raise OSError(errno.EROFS, f"gate_socket parent directory is read-only: {parent}")
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        if st is not None:
            if not stat.S_ISSOCK(st.st_mode):
                raise OSError(f"gate_socket path exists and is not a socket: {path}")
            os.unlink(path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(path)
            _best_effort_chmod(path, 0o600)
            srv.listen(64)
            srv.setblocking(False)
        except BaseException:
            srv.close()
            try:
                if os.path.lexists(path) and stat.S_ISSOCK(os.lstat(path).st_mode):
                    os.unlink(path)
            except OSError:
                pass
            raise
        loop = asyncio.get_running_loop()
        self._gate_server = srv
        self._gate_sock_path = path
        self._gate_task = loop.create_task(self._gate_accept_loop(srv))
        wb.log(f"GATE-SOCKET listening path={wb.printable(path, 160)}")

    async def _close_gate_socket(self) -> None:
        if self._gate_task is not None:
            self._gate_task.cancel()
            try:
                await self._gate_task
            except (asyncio.CancelledError, Exception):
                pass
            self._gate_task = None
        if self._gate_server is not None:
            try:
                self._gate_server.close()
            except OSError:
                pass
            self._gate_server = None
        if self._gate_sock_path:
            try:
                os.unlink(self._gate_sock_path)
            except OSError:
                pass
            self._gate_sock_path = ""

    def _start_gate_engine(self) -> None:
        if self.gate_engine is None:
            return
        try:
            self.gate_engine.start()
        except wb.BrokerError as e:
            wb.log(f"GATE-ENGINE start_failed={wb.printable(e, 160)}")

    async def _gate_accept_loop(self, srv: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        while not self._stopping:
            try:
                conn, _ = await loop.sock_accept(srv)
            except (OSError, asyncio.CancelledError):
                break
            loop.create_task(self._handle_gate_conn(conn))

    async def _handle_gate_conn(self, conn: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        try:
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", cred)
            if uid not in (0, self.cfg.broker_uid):
                conn.close()
                return
            if getattr(self.cfg, "receipts_store", ""):
                await loop.run_in_executor(self.gate_pool, self._serve_gate_request_sync, conn, pid, True)
            else:
                await loop.run_in_executor(self.gate_pool, self._serve_gate_request_sync, conn)
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def _serve_gate_request_sync(self, conn: socket.socket, peer_pid=None, record_receipt: bool = False) -> None:
        fds = []
        try:
            conn.setblocking(True)
            conn.settimeout(min(5.0, max(1.0, self.cfg.engine_timeout)))
            obj, fds = ipc.recv_msg(conn, expect_fds=1)
            if obj.get("op") != "scan_fd":
                ipc.send_msg(conn, {"v": ipc.PROTO, "verdict": "error", "defs_version": self.defs_version})
                return
            fd = fds[0]
            is_bg = bool(obj.get("bg"))
            if record_receipt:
                try:
                    app_id, _reason = lookup_app_id(peer_pid, self.proc_root)
                except Exception:
                    app_id = UNKNOWN
                ctx = {"method": "gate-scan", "app_id": app_id, "derived": True, "pid": peer_pid}
                try:
                    res = self._gate_scan_fd_sync(fd, is_bg)
                except Exception:
                    self._write_scan_receipt(ctx, None)
                    raise
                self._write_scan_receipt(ctx, res)
            else:
                res = self._gate_scan_fd_sync(fd, is_bg)
            ipc.send_msg(conn, res)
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

    def _gate_scan_fd_sync(self, fd: int, is_bg: bool) -> dict:
        if self.gate_engine is None:
            return {"v": ipc.PROTO, "verdict": "error", "defs_version": self.defs_version}
        try:
            mfd, _sha, _st, changed = copy_fd(fd, self.cfg.max_file_size)
        except (OSError, ScanError):
            return {"v": ipc.PROTO, "verdict": "error", "defs_version": self.defs_version}
        try:
            if changed:
                return {"v": ipc.PROTO, "verdict": "error", "defs_version": self.defs_version}
            try:
                if self.gate_engine.proc is None:
                    self.gate_engine.start()
                eng = self.gate_engine.scan_fd(mfd, "gate-open")
            except wb.BrokerError:
                try:
                    self.gate_engine.close()
                    self.gate_engine.start()
                    eng = self.gate_engine.scan_fd(mfd, "gate-open")
                except wb.BrokerError:
                    return {"v": ipc.PROTO, "verdict": "error", "defs_version": self.defs_version}
            verdict = str(eng.get("verdict", "error"))
            dets = eng.get("detections") or []
            if verdict == "malicious" and not is_bg:
                names = status_names(dets)
                self.record.add(UNKNOWN, names)
            return {"v": ipc.PROTO, "verdict": verdict, "defs_version": self.defs_version, "detections": dets}
        finally:
            try:
                os.close(mfd)
            except OSError:
                pass

    async def stop(self) -> None:
        self._stopping = True
        self._cancel_self_check()
        try:
            await self._in_pool(self.record.flush)
        except Exception:
            pass
        bus, self.bus = self.bus, None
        await close_bus(bus)
        if self._gate_task is not None:
            self._gate_task.cancel()
            try:
                await self._gate_task
            except (asyncio.CancelledError, Exception):
                pass
            self._gate_task = None
        if self._gate_server is not None:
            try:
                self._gate_server.close()
            except OSError:
                pass
            self._gate_server = None
        if self._gate_sock_path:
            try:
                os.unlink(self._gate_sock_path)
            except OSError:
                pass
            self._gate_sock_path = ""
        if self.gate_engine is not None and self.gate_pool is not None:
            await asyncio.get_running_loop().run_in_executor(self.gate_pool, self.gate_engine.close)
            self.gate_pool.shutdown(wait=True)
        await self._in_pool(self.engine.close)
        self.pool.shutdown(wait=True)

    def _start_engine(self) -> None:
        try:
            self.engine.start()
        except wb.BrokerError as e:
            self._degrade(str(e))

    async def _in_pool(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self.pool, fn, *args)

    # -- state and signals (called from the worker thread or the loop)
    def _degrade(self, reason: str) -> None:
        self.cache.clear()
        self._on_loop(self._set_state, "degraded", reason[:300])

    def _recover(self) -> None:
        if self.state != "ok":
            self._on_loop(self._set_state, "ok", "")

    def _on_loop(self, fn, *args):
        """Run fn on the service loop. From the worker thread this is queued before the scan's own
        result, so a client that reads State right after an EngineUnavailable reply sees "degraded"."""
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if self.loop is None or running is self.loop:
            fn(*args)
        else:
            self.loop.call_soon_threadsafe(fn, *args)

    def _set_state(self, state: str, reason: str) -> None:
        if state == self.state and reason == self.state_reason:
            return
        changed = state != self.state
        self.state, self.state_reason = state, reason
        if changed:
            print(f"STATE {state}" + (f" reason={wb.printable(reason)}" if reason else ""), flush=True)
        if state == "degraded":
            self.cache.clear()
            self._signal("Degraded", "s", [reason or "degraded"])
        if changed:
            self._emit(Message.new_signal(PATH, PROPS_IFACE, "PropertiesChanged", "sa{sv}as",
                                          [IFACE, {"State": Variant("s", state)}, []]) if HAVE_DBUS else None)
        if changed and state == "degraded" and not self._streak_blocked:
            self._arm_self_check(SELF_CHECK_BACKOFF[0], True)     # first self-check after 5 s
        if changed:
            self._status_changed()

    def _signal(self, member: str, sig: str, body: list) -> None:
        if HAVE_DBUS:
            self._emit(Message.new_signal(PATH, IFACE, member, sig, body))

    def _emit(self, msg) -> None:
        if self.bus is not None and msg is not None:
            self.bus.send(msg)

    def _select_definitions(self) -> bool:
        """Point the engine at the installed signed set, or at the image's own rules if there is none that
        verifies. True if a signed set was chosen. The engine still has to be started."""
        rules, hashes, version = list(self.cfg.rules), self.cfg.hashes, None
        store, found = getattr(self.crash_guard, "store", None), None
        if store is not None:
            try:
                found = store.loadable()
                if found is None and store.load_state()["active"]:
                    wb.log("DEFS no installed set verifies; using the image's own rules")
            except (defs_mod.DefinitionsError, OSError) as e:
                wb.log(f"DEFS store unusable, using the image's own rules: {wb.printable(e, 160)}")
        if found:
            rules, hashes, version = found["rules"], found["hashes"], found["manifest"]["version"]
        pack_provider = self._build_compiled_pack_provider(found, store) if found else None
        if hasattr(self.engine, "rules"):
            self.engine.rules = rules
        if hasattr(self.engine, "hashes"):
            self.engine.hashes = hashes
        if hasattr(self.engine, "compiled_pack_provider"):
            self.engine.compiled_pack_provider = pack_provider
        if self.gate_engine is not None:
            self.gate_engine.rules = rules
            self.gate_engine.hashes = hashes
            if hasattr(self.gate_engine, "compiled_pack_provider"):
                self.gate_engine.compiled_pack_provider = pack_provider
        self.defs_version = version or self.cfg.defs_version or compute_defs_version(rules, hashes)
        return found is not None

    def _build_compiled_pack_provider(self, found: dict, store):
        """Return a fail-closed () -> (sealed_memfd, rule_count, on_result) | None provider for the active slot."""
        pack_dir = self.cfg.compiled_pack_dir
        if not pack_dir or store is None:
            return None
        slot = found.get("slot")
        defs_dir = store.slot_path(slot) if slot else None
        if not defs_dir:
            return None
        skip_path = os.path.join(self.cfg.status_dir, "compiled-pack-skip.json")

        def open_pack():
            try:
                pr = importlib.import_module("precompiled_rules")
            except ImportError:
                wb.log("COMPILED-PACK module unavailable; falling back to source rules")
                return None
            try:
                dfd = os.open(defs_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
                try:
                    mfd_in = os.open("manifest.json",
                                     os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC | os.O_NONBLOCK,
                                     dir_fd=dfd)
                finally:
                    os.close(dfd)
                st = os.fstat(mfd_in)
                if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
                    os.close(mfd_in)
                    wb.log("COMPILED-PACK manifest not a regular file; falling back to source rules")
                    return None
                with os.fdopen(mfd_in, "rb") as fh:
                    defs_sha = hashlib.sha256(fh.read()).hexdigest()
                meta = pr.verify_pack_metadata(pack_dir, store.keys, defs_sha)
                guard = pr.BadPackGuard(skip_path)
                if guard.is_skipped(meta["sha256"], defs_sha, meta["yara_build"]):
                    wb.log("COMPILED-PACK skipped by persistent bad-pack record; falling back to source rules")
                    return None
                try:
                    guard.mark_trying(meta["sha256"], defs_sha, meta["yara_build"])
                except Exception as e:
                    wb.log(f"COMPILED-PACK cannot write skip record ({wb.printable(e, 120)}); falling back to source rules")
                    return None
                mfd = pr.copy_rules_to_sealed_memfd(pack_dir, meta)
            except Exception as e:
                wb.log(f"COMPILED-PACK unavailable ({wb.printable(e, 160)}); falling back to source rules")
                return None

            def on_result(ok: bool) -> None:
                if ok:
                    try:
                        guard.clear()
                    except Exception:
                        pass

            return mfd, meta["rule_count"], on_result

        return open_pack

    def _apply_rollback_sync(self, rb: dict) -> None:
        """Switch the broker onto the rolled-back A/B slot, clear cache, and restart engine."""
        self.last_rollback = rb
        self.stats["auto_rollback"] += 1
        to_slot = rb.get("to_slot")
        self._select_definitions()
        self.cache.clear()
        wb.log(
            f"ROLLBACK auto=true from_slot={rb.get('from_slot')} to_slot={to_slot} "
            f"to_version={wb.printable(self.defs_version, 64)} reason={wb.printable(rb.get('reason', ''), 120)}"
        )
        try:
            self.engine.close()
            self.engine.start()
            self._recover()
        except wb.BrokerError as e:
            self._degrade(str(e))
        self._on_loop(self._signal, "DefinitionsChanged", "s", [self.defs_version])

    def _record_engine_failure_sync(self, reason: str) -> dict | None:
        if self.crash_guard is None:
            return None
        try:
            rb = self.crash_guard.record_engine_crash(reason=reason)
        except Exception as e:
            wb.log(f"ROLLBACK guard_error={type(e).__name__}: {wb.printable(e, 160)}")
            return None
        if isinstance(rb, dict) and rb.get("rolled_back") is True:
            self._apply_rollback_sync(rb)
        return rb

    async def reload_definitions(self) -> str:
        """New engine, new defs_version, cache dropped, DefinitionsChanged emitted."""
        def work():
            self._reloading = True
            self._status_changed_threadsafe()
            try:
                return reload_work()
            finally:
                self._reloading = False
                self._status_changed_threadsafe()

        def reload_work():
            self.engine.close()
            signed = self._select_definitions()
            self.cache.clear()
            # A signed set the engine can't start on is undone now, not after further blocked launches:
            # try as often as the crash guard needs to roll back.
            for _ in range(self.crash_guard.crash_threshold if signed else 1):
                try:
                    self.engine.start()
                    self._recover()
                    break
                except wb.BrokerError as e:
                    self._degrade(str(e))
                    rb = self._record_engine_failure_sync(f"reload_start:{type(e).__name__}")
                    if rb and rb.get("rolled_back"):
                        break                       # the rollback has started the engine on the older set
            return self.defs_version
        v = await self._in_pool(work)
        if self.gate_engine is not None and self.gate_pool is not None and self.gate_engine.proc is not None:
            def _reload_gate():
                self.gate_engine.close()
                self._start_gate_engine()
            await asyncio.get_running_loop().run_in_executor(self.gate_pool, _reload_gate)
        self.cache.clear()
        self._signal("DefinitionsChanged", "s", [v])
        return v

    def reload_config(self) -> tuple:
        """-> (status, detail). "unchanged" without --config; "reloaded" with the changed key names;
        "rejected" when the file cannot be read or is invalid, in which case the running config stays
        exactly as it was (fail closed: a broken file never opens access or loosens a limit)."""
        if not self.config_path:
            return "unchanged", ""
        try:
            new = read_config(self.config_path)
        except (OSError, ValueError, RecursionError) as e:     # ValueError covers JSON and UTF-8 errors
            why = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
            return "rejected", f"{type(e).__name__}: {why}"[:200]
        if self.ready_wait_override is not None:
            new.ready_wait = self.ready_wait_override
        old = self.cfg
        changed = sorted(k for k in Config.FIELDS if getattr(old, k) != getattr(new, k))
        self.cfg = new
        eng = self.engine
        if hasattr(eng, "rules"):
            eng.rules = list(new.rules)
        if hasattr(eng, "hashes"):
            eng.hashes = new.hashes
        if hasattr(eng, "timeout"):
            eng.timeout = new.engine_timeout
        if hasattr(eng, "max_file_mb"):
            eng.max_file_mb = max(1, (new.max_file_size + (1 << 20) - 1) >> 20)
        if new.cache_entries != old.cache_entries:
            self.cache = VerdictCache(new.cache_entries)
        self.exclusions = ExclusionPolicy(new.exclusions)
        if new.exclusions != old.exclusions:
            self.cache.clear()
        return "reloaded", ",".join(changed) or "none"

    async def reload_on_signal(self, name: str = "HUP") -> None:
        """SIGHUP handler body: reload the definitions and log one line, so the journal shows the
        reload was received and what it ended as (the new defs_version, and the state afterwards)."""
        try:
            status, detail = self.reload_config()
            v = await self.reload_definitions()
            cfg = f" config={status}" + (f" changed={detail}" if status == "reloaded" else "") \
                + (f" kept=previous reason={wb.printable(detail, 160)}" if status == "rejected" else "")
            print(f"RELOAD signal={name} defs_version={v} state={self.state}{cfg}", flush=True)
        except Exception as e:                      # never let a failed reload take the broker down
            print(f"RELOAD signal={name} failed: {type(e).__name__}: {wb.printable(e)}", flush=True)

    # -- DN-0001 status
    def engine_status(self) -> str:
        if self._starts > 0 or self._reloading or self.engine_state == "loading":
            return "starting"
        if self.state == "degraded" or self._streak_blocked:
            return "blocked"
        return "ready"

    def _defs_status(self) -> dict:
        """Answers from memory: the slot is verified once for each loaded set, not on every call."""
        key = (self.defs_version, tuple(getattr(self.engine, "rules", None) or ()))
        if self._defs_seen is None or self._defs_seen[0] != key:
            self._defs_seen = (key, self._read_defs_status())
        return dict(self._defs_seen[1])

    def _read_defs_status(self) -> dict:
        """builtin, or signed with the dates of the verified manifest of the slot whose rules are loaded."""
        out = {"defs_version": self.defs_version, "defs_source": "builtin"}
        store = getattr(self.crash_guard, "store", None)
        rules = getattr(self.engine, "rules", None)
        if store is None or not rules:
            return out
        try:
            loaded = sorted(os.path.realpath(r) for r in rules)
            state = store.load_state()
            for slot in (state.get("active"), state.get("previous")):
                if slot not in ("A", "B"):
                    continue
                m = store._try_slot(slot)          # verifies signature and files; writes nothing
                if m is None:
                    continue
                d = store.slot_path(slot)
                slot_rules = sorted(os.path.realpath(os.path.join(d, f["path"])) for f in m["files"]
                                    if f["path"].startswith("rules/"))
                if slot_rules and slot_rules == loaded:
                    return {"defs_version": m["version"], "defs_source": "signed",
                            "defs_created": int(m["created_ts"]), "defs_expires": int(m["expires_ts"])}
        except Exception:
            pass
        return out

    def status_dict(self) -> dict:
        out = {"engine": self.engine_status()}
        out.update(self._defs_status())
        out.update(self.record.view())
        out.update(self.unopened.view())
        return out

    @staticmethod
    def status_variants(d: dict) -> dict:
        sig = {"engine": "s", "defs_version": "s", "defs_source": "s", "defs_created": "t", "defs_expires": "t",
               "detection_record": "s", "detections_total": "t", "detections_dropped": "b",
               "not_inspected_dropped": "b"}
        out = {k: Variant(sig[k], v) for k, v in d.items() if k in sig}
        out["detections"] = Variant("aa{sv}", [
            {"time": Variant("t", e["time"]), "names": Variant("as", list(e["names"])), "app_id": Variant("s", e["app_id"])}
            for e in d["detections"]])
        out["not_inspected"] = Variant("aa{sv}", [
            {"time": Variant("t", e["time"]), "app_id": Variant("s", e["app_id"]), "formats": Variant("as", list(e["formats"]))}
            for e in d["not_inspected"]])
        return out

    def _status_changed_threadsafe(self) -> None:
        self._on_loop(self._status_changed)

    def _status_changed(self) -> None:
        """Coalesce: at most one StatusChanged per second, and one after the last change."""
        if self.loop is None or self._stopping:
            return
        now = self.clock.monotonic()
        if self._sig_last is None or now - self._sig_last >= STATUS_SIGNAL_INTERVAL:
            self._send_status_changed()
        elif self._sig_task is None:
            self._sig_pending = True
            self._sig_task = self.loop.create_task(self._sig_later(self._sig_last + STATUS_SIGNAL_INTERVAL - now))

    def _send_status_changed(self) -> None:
        self._sig_last = self.clock.monotonic()
        self._sig_pending = False
        self.status_signals += 1
        self._signal("StatusChanged", "", [])

    async def _sleep(self, delay: float) -> None:
        if delay <= 0:
            return
        sleeper = getattr(self.clock, "sleep", None)
        if sleeper is not None:
            await sleeper(delay)
        else:
            await asyncio.sleep(delay)

    async def _sig_later(self, delay: float) -> None:
        try:
            await self._sleep(delay)
        except asyncio.CancelledError:
            return
        self._sig_task = None
        if self._sig_pending and not self._stopping:
            self._send_status_changed()

    # engine results, called on the worker thread
    def _engine_failed(self) -> None:
        self._fail_streak += 1
        if self._fail_streak >= SELF_CHECK_AFTER and not self._streak_blocked:
            self._streak_blocked = True
            self._on_loop(self._arm_self_check, 0.0, True)
        self._status_changed_threadsafe()

    def _engine_answered(self) -> None:
        was = self._streak_blocked or self._fail_streak
        self._fail_streak = 0
        self._streak_blocked = False
        if was:
            self._on_loop(self._disarm_if_ok)
            self._status_changed_threadsafe()       # an ordinary scan changes nothing, so it sends nothing

    def _disarm_if_ok(self) -> None:
        if self.state != "degraded" and not self._streak_blocked:
            self._cancel_self_check()

    def _note_detection(self, v: dict, app_id: str) -> None:
        if v.get("verdict") == "clean" and v.get("not_inspected"):
            try:
                self.unopened.add(app_id, v["not_inspected"])
                self._status_changed_threadsafe()
            except Exception as e:                  # the list never changes a verdict
                wb.log(f"STATUS not_inspected error: {type(e).__name__}")
        if v.get("verdict") != "malicious":
            return
        try:
            names = v.get("_status_names")
            if names is None:
                names = []                          # never fall back to the verdict strings: they can hold member names
            due = self.record.add(app_id, names)
            if due is not None:
                self._on_loop(self._schedule_flush, due)
        except Exception as e:                      # recording never changes a verdict
            wb.log(f"STATUS record error: {type(e).__name__}")

    def _schedule_flush(self, due: float) -> None:
        if self._flush_task is None and self.loop is not None:
            self._flush_task = self.loop.create_task(self._flush_later(due))

    async def _flush_later(self, due: float) -> None:
        try:
            await self._sleep(due)
            await self._in_pool(self.record.flush_if_due)
        except asyncio.CancelledError:
            return
        finally:
            self._flush_task = None

    # self-check
    def _arm_self_check(self, delay: float, reset: bool) -> None:
        if self.loop is None or self._stopping:
            return
        due = self.clock.monotonic() + delay
        if reset:
            self._sc_backoff = 0
        if self._sc_due is not None and self._sc_due <= due and not reset:
            return
        if self._sc_task is not None:
            self._sc_task.cancel()
        self._sc_due = due
        self._sc_task = self.loop.create_task(self._self_check_wait(due))

    def _cancel_self_check(self) -> None:
        if self._sc_task is not None:
            self._sc_task.cancel()
            self._sc_task = None
        self._sc_due = None

    async def _self_check_wait(self, due: float) -> None:
        try:
            await self._sleep(max(0.0, due - self.clock.monotonic()))
            while self.pending > 0 or self.engine_state == "loading":
                await asyncio.sleep(0.05)           # real scans go first
            self._sc_task = None
            self._sc_due = None
            if self._stopping or not (self.state == "degraded" or self._streak_blocked):
                return
            self._sc_running = True
            try:
                passed = await self._in_pool(self._self_check_sync)
            finally:
                self._sc_running = False
            if passed is not None:
                self.self_checks.append((self.clock.monotonic(), passed))
            if passed is None:
                self._arm_self_check(0.2, False)
            elif passed:
                self._fail_streak = 0
                self._streak_blocked = False
                self._sc_backoff = 0
                self._status_changed()
                if self.state == "degraded" or self._streak_blocked:
                    self._arm_self_check(SELF_CHECK_BACKOFF[0], False)
            else:
                delay = SELF_CHECK_BACKOFF[min(self._sc_backoff, len(SELF_CHECK_BACKOFF) - 1)]
                self._sc_backoff += 1
                self._arm_self_check(delay, False)
        except asyncio.CancelledError:
            return
        except Exception as e:
            print(f"wcos-dbus: self-check error: {type(e).__name__}", file=sys.stderr)

    def _self_check_sync(self) -> bool:
        """Worker thread. Scans a small harmless sample through the normal engine path. Never touches the
        cache, the detection record or the crash guard, and gives up if a real scan is waiting."""
        if self.pending > 0:
            return None                             # a real scan is waiting: try again shortly, no backoff
        mfd = os.memfd_create("wcos-self-check", os.MFD_CLOEXEC)
        try:
            os.write(mfd, SELF_CHECK_SAMPLE)
            normal = getattr(self.engine, "timeout", None)
            try:
                if normal is not None:
                    self.engine.timeout = min(normal, SELF_CHECK_TIMEOUT)
                res = self.engine.scan_fd(mfd, "self-check")
            except Exception:
                return False
            finally:
                if normal is not None:
                    self.engine.timeout = normal
        finally:
            os.close(mfd)
        if not isinstance(res, dict) or res.get("verdict") != "clean" or res.get("reason_code"):
            return False                            # the sample is harmless, so only "clean" is a proper answer
        self._recover()
        return True

    # -- properties
    def capabilities(self) -> list:
        engines = self.engine.status.get("engines", []) if isinstance(getattr(self.engine, "status", None), dict) else []
        return BASE_CAPS + [f"engine:{e}" for e in engines if isinstance(e, str)]

    def properties(self) -> dict:
        return {"Version": Variant("u", VERSION), "Capabilities": Variant("as", self.capabilities()),
                "State": Variant("s", self.state)}

    # -- dispatch
    def _on_message(self, msg):
        if msg.message_type != MessageType.METHOD_CALL or msg.path != PATH:
            self._close_fds(msg)
            return False
        iface, member = msg.interface, msg.member
        if iface is None and member in ("Scan", "ScanPath", "ScanMemfd", "ScanBuffer", "ReportEvent", "GetStatus"):
            iface = IFACE
        handler = {(IFACE, "Scan"): self._scan, (IFACE, "ScanPath"): self._scan_path,
                   (IFACE, "ScanMemfd"): self._scan_memfd, (IFACE, "ScanBuffer"): self._scan_buffer,
                   (IFACE, "ReportEvent"): self._report_event,
                   (IFACE, "GetStatus"): self._get_status,
                   (PROPS_IFACE, "Get"): self._get, (PROPS_IFACE, "GetAll"): self._get_all,
                   (PROPS_IFACE, "Set"): self._set, (INTROSPECT_IFACE, "Introspect"): self._introspect}.get((iface, member))
        if handler is None:
            if iface == IFACE:
                self._close_fds(msg)
                return Message.new_error(msg, DBUS_ERR + "UnknownMethod", f"no method {str(member)[:64]}")
            self._close_fds(msg)
            return False
        asyncio.ensure_future(self._dispatch(msg, handler))
        return True

    @staticmethod
    def _close_fds(msg) -> None:
        for fd in msg.unix_fds or []:
            try:
                os.close(fd)
            except OSError:
                pass
        msg.unix_fds = []

    def _begin_scan_receipt(self, handler):
        store = getattr(self.cfg, "receipts_store", "")
        if not store:
            return None
        for name, h in (("Scan", self._scan), ("ScanPath", self._scan_path),
                        ("ScanMemfd", self._scan_memfd), ("ScanBuffer", self._scan_buffer)):
            if handler == h:
                return {"method": name, "app_id": UNKNOWN, "derived": False, "pid": None}
        return None

    def _write_scan_receipt(self, ctx: dict, verdict=None) -> None:
        """Append one receipt. Never changes the scan result or the broker status."""
        try:
            store = getattr(self.cfg, "receipts_store", "")
            if not store:
                return
            with _BROKER_RECEIPT_LOCK:
                if self._receipts_module is None:
                    self._receipts_module = _load_broker_app_receipts()
                ar = self._receipts_module
                app_id = ctx["app_id"]
                if not ctx["derived"]:
                    try:
                        app_id, _reason = lookup_app_id(ctx["pid"], self.proc_root)
                    except Exception:
                        app_id = UNKNOWN
                if not isinstance(app_id, str) or ar.scrub_text(app_id, max_len=ar.MAX_LABEL_LEN) != app_id:
                    app_id = UNKNOWN
                try:
                    aid = ar.normalize_app_id(app_id)
                except ValueError:
                    aid = UNKNOWN

                target = os.path.realpath(store)
                protected = [self.config_path, self.cfg.hashes, self.cfg.alerts_log_path,
                             self.alerts_log_path, self.record.path, self.cfg.gate_socket, *self.cfg.rules]
                for other in protected:
                    if not other:
                        continue
                    if target == os.path.realpath(other):
                        raise ValueError("receipts store overlaps another broker file")
                    if os.path.exists(store) and os.path.exists(other) and os.path.samefile(store, other):
                        raise ValueError("receipts store overlaps another broker file")

                path = ar.Path(store)
                # Preserve a damaged store so the Security Center continues to report it as degraded.
                for line in ar._read_lines_no_follow(path, max_bytes=ar.DEFAULT_MAX_BYTES):
                    if ar.validate_receipt(ar._strict_json_loads(line.decode("utf-8"))):
                        raise ValueError("receipts store is invalid")

                outcome, summary = _receipt_outcome(verdict)
                receipt = ar.build_receipt(
                    app_id=aid,
                    app_name=aid,
                    event_type="scan_verdict",
                    resource=ctx["method"],
                    outcome=outcome,
                    summary=summary,
                )
                ar.append_receipt(path, receipt)
        except Exception:
            self.receipt_write_failures = getattr(self, "receipt_write_failures", 0) + 1
            try:
                wb.log("RECEIPT write failed")
            except Exception:
                pass

    def _finish_scan_receipt(self, ctx: dict, reply) -> None:
        try:
            verdict = None
            if reply is not None and reply.message_type == MessageType.METHOD_RETURN:
                verdict = {k: v.value for k, v in reply.body[0].items()}
            self._write_scan_receipt(ctx, verdict)
        except Exception:
            pass

    async def _dispatch(self, msg, handler) -> None:
        receipt_ctx = None
        receipt_token = None
        try:
            try:
                if getattr(self.cfg, "receipts_store", ""):
                    try:
                        receipt_ctx = self._begin_scan_receipt(handler)
                        if receipt_ctx is not None:
                            receipt_token = _SCAN_RECEIPT.set(receipt_ctx)
                    except Exception:
                        receipt_ctx = None
                if handler == self._get_status:
                    uid, gids, pid = await self._peer(msg.sender)
                    if not (uid == 0 or gids & self.cfg.status_gids):
                        self.stats["denied"] += 1
                        raise ScanError("AccessDenied", "caller may not read the status")
                elif handler is not self._introspect:
                    uid, gids, pid = await self._peer(msg.sender)
                    if receipt_ctx is not None:
                        receipt_ctx["pid"] = pid
                    if not (uid == self.cfg.broker_uid or uid in self.cfg.allow_uids or gids & self.cfg.allow_gids):
                        self.stats["denied"] += 1
                        raise ScanError("AccessDenied", "caller is not on the allow-list")
                else:
                    uid = None
                if handler in (self._scan, self._scan_memfd, self._scan_buffer, self._report_event):
                    reply = await handler(msg, uid, pid)
                else:
                    reply = await handler(msg, uid)
            except ScanError as e:
                reply = Message.new_error(msg, e.name, e.text)
            except Exception as e:      # never leak a traceback to the caller
                print(f"wcos-dbus: internal error: {type(e).__name__}: {e}"[:300], file=sys.stderr)
                reply = Message.new_error(msg, DBUS_ERR + "Failed", "internal error")
            except asyncio.CancelledError:
                if receipt_ctx is not None:
                    self._finish_scan_receipt(receipt_ctx, None)
                raise
            if receipt_ctx is not None:
                self._finish_scan_receipt(receipt_ctx, reply)
            if self.bus is not None and not (msg.flags & MessageFlag.NO_REPLY_EXPECTED):
                self.bus.send(reply)
        finally:
            if receipt_token is not None:
                _SCAN_RECEIPT.reset(receipt_token)
            self._close_fds(msg)

    async def _peer(self, sender: str):
        """Per-call peer credentials from the bus daemon (SO_PEERCRED of the caller's connection)."""
        if not sender:
            raise ScanError("AccessDenied", "no sender")
        rep = await self.bus.call(Message(destination="org.freedesktop.DBus", path="/org/freedesktop/DBus",
                                          interface="org.freedesktop.DBus", member="GetConnectionCredentials",
                                          signature="s", body=[sender]))
        if rep is None or rep.message_type != MessageType.METHOD_RETURN or rep.signature != "a{sv}":
            raise ScanError("AccessDenied", "caller credentials unavailable")
        creds = rep.body[0]
        uid = creds.get("UnixUserID")
        if uid is None or uid.signature != "u":
            raise ScanError("AccessDenied", "caller credentials unavailable")
        gids = creds.get("UnixGroupIDs")
        pid = creds.get("ProcessID")          # same SO_PEERCRED data; used only to label the scan
        pid = pid.value if pid is not None and pid.signature == "u" else None
        return uid.value, set(gids.value) if gids is not None and gids.signature == "au" else set(), pid

    async def _get_status(self, msg, uid):
        if msg.signature:
            raise ScanError(DBUS_ERR + "InvalidArgs", "GetStatus takes no arguments")
        return Message.new_method_return(msg, "a{sv}", [self.status_variants(self.status_dict())])

    async def _introspect(self, msg, uid):
        return Message.new_method_return(msg, "s", [INTROSPECTION])

    async def _get(self, msg, uid):
        if msg.signature != "ss":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (ss)")
        iface, prop = msg.body
        props = self.properties()
        if iface != IFACE or prop not in props:
            raise ScanError(DBUS_ERR + "InvalidArgs", "unknown property")
        return Message.new_method_return(msg, "v", [props[prop]])

    async def _get_all(self, msg, uid):
        if msg.signature != "s":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (s)")
        return Message.new_method_return(msg, "a{sv}", [self.properties() if msg.body[0] == IFACE else {}])

    async def _set(self, msg, uid):
        raise ScanError(DBUS_ERR + "PropertyReadOnly", "all properties are read-only")

    async def _scan(self, msg, uid, pid=None):
        if msg.signature != "ha{sv}":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (h a{sv})")
        idx, ctx = msg.body
        fds = msg.unix_fds or []
        if not isinstance(idx, int) or not 0 <= idx < len(fds):
            raise ScanError("BadFd", "no file descriptor was passed")
        # Derive the app_id now, before queueing, to keep the PID-reuse window small. Any failure
        # gives "unknown"; it never changes the verdict and never fails the scan.
        try:
            app_id, app_reason = lookup_app_id(pid, self.proc_root)
        except Exception:
            app_id, app_reason = UNKNOWN, "error"
        _remember_receipt_app(app_id)
        ctx = sanitize_context(ctx)
        self.last_context = ctx
        label = ctx.get("exe_path") or "fd"
        outcome = "error"
        try:
            await self._await_ready()           # NotReady (or a wait) while the engine loads; never a verdict
            v = await self._queue(self._scan_fd_sync, fds[idx], label, app_id, None)
            outcome = v.get("verdict", "error")
        except ScanError as e:
            short = e.name.rsplit(".", 1)[-1]
            outcome = "not_ready" if short == "NotReady" else "error:" + short
            raise
        finally:
            self._record_scan(app_id, app_reason, pid, uid, ctx, label, outcome)
        return Message.new_method_return(msg, "a{sv}", [to_variants(v)])

    def _record_scan(self, app_id, app_reason, pid, uid, ctx, label, outcome) -> None:
        """One SCAN line per Scan call in the broker log (the journal), with the derived app_id.
        A client-supplied app_id is never used; if it differs from the derived one, the line says so."""
        try:
            rec = {"app_id": app_id, "app_id_reason": app_reason, "peer_pid": pid if valid_pid(pid) else None,
                   "uid": uid, "purpose": ctx.get("purpose", ""), "outcome": outcome}
            line = (f"SCAN app_id={app_id} reason={app_reason} peer_pid={rec['peer_pid'] if rec['peer_pid'] else '-'} "
                    f"uid={uid} outcome={wb.printable(outcome, 40)} label={wb.printable(label, 200)}")
            if "app_id" in ctx:
                claimed = ctx["app_id"]
                rec["client_app_id"] = claimed
                if claimed != app_id:
                    self.stats["app_id_mismatch"] += 1
                    line += f" client_app_id={wb.printable(claimed, 64)} client_app_id_ignored=mismatch"
                else:
                    line += " client_app_id_ignored=same"
            self.last_scan = rec
            self.stats["scan_app_" + ("unknown" if app_id == UNKNOWN else "known")] += 1
            wb.log(line)
        except Exception:
            pass                      # logging must never change the reply

    async def _scan_path(self, msg, uid):
        if uid != self.cfg.broker_uid:
            self.stats["denied"] += 1
            raise ScanError("AccessDenied", "ScanPath is limited to the broker's own uid; pass an fd to Scan")
        if msg.signature != "sa{sv}":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (s a{sv})")
        path = str(msg.body[0])[:4096]
        try:
            await self._await_ready()
        except ScanError as e:
            if e.name == ERR + "NotReady":
                self._record_scan(UNKNOWN, "scanpath", None, uid, {}, path, "not_ready")
            raise
        v = await self._queue(self._scan_path_sync, path)
        return Message.new_method_return(msg, "a{sv}", [to_variants(v)])

    async def _scan_memfd(self, msg, uid, pid=None):
        if msg.signature != "ha{sv}":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (h a{sv})")
        idx, raw_ctx = msg.body
        fds = msg.unix_fds or []
        if not isinstance(idx, int) or not 0 <= idx < len(fds):
            raise ScanError("BadFd", "no file descriptor was passed")
        try:
            app_id, app_reason = lookup_app_id(pid, self.proc_root)
        except Exception:
            app_id, app_reason = UNKNOWN, "error"
        _remember_receipt_app(app_id)
        ctx = sanitize_amsi_context(raw_ctx)
        self.last_context = ctx
        label = f"amsi:{ctx.get('content_name') or ctx.get('exe_path') or 'memfd'}"[:256]
        max_bytes = min(self.cfg.max_file_size, amsi.MAX_AMSI_BUFFER_BYTES)
        outcome = "error"
        try:
            await self._await_ready()
            v = await self._queue(self._scan_amsi_fd_sync, fds[idx], label, app_id, max_bytes)
            outcome = v.get("verdict", "error")
        except ScanError as e:
            short = e.name.rsplit(".", 1)[-1]
            outcome = "not_ready" if short == "NotReady" else "error:" + short
            raise
        finally:
            self._record_scan(app_id, app_reason, pid, uid, ctx, label, outcome)
        return Message.new_method_return(msg, "a{sv}", [to_variants(v)])

    async def _scan_buffer(self, msg, uid, pid=None):
        if msg.signature != "aya{sv}":
            raise ScanError(DBUS_ERR + "InvalidArgs", "expected (ay a{sv})")
        data, raw_ctx = msg.body
        if not isinstance(data, (bytes, bytearray)):
            raise ScanError(DBUS_ERR + "InvalidArgs", "buffer must be bytes")
        max_bytes = min(MAX_DBUS_AMSI_BUFFER, self.cfg.max_file_size, amsi.MAX_AMSI_BUFFER_BYTES)
        try:
            app_id, app_reason = lookup_app_id(pid, self.proc_root)
        except Exception:
            app_id, app_reason = UNKNOWN, "error"
        _remember_receipt_app(app_id)
        ctx = sanitize_amsi_context(raw_ctx)
        self.last_context = ctx
        label = f"amsi:{ctx.get('content_name') or ctx.get('exe_path') or 'buffer'}"[:256]
        if len(data) > max_bytes:
            self._record_scan(app_id, app_reason, pid, uid, ctx, label, "error:TooLarge")
            raise ScanError("TooLarge", f"AMSI buffer exceeds {max_bytes} bytes")
        outcome = "error"
        mfd, _sealed = amsi._create_sealed_memfd(bytes(data))
        try:
            await self._await_ready()
            v = await self._queue(self._scan_amsi_fd_sync, mfd, label, app_id, max_bytes)
            outcome = v.get("verdict", "error")
        except ScanError as e:
            short = e.name.rsplit(".", 1)[-1]
            outcome = "not_ready" if short == "NotReady" else "error:" + short
            raise
        finally:
            os.close(mfd)
            self._record_scan(app_id, app_reason, pid, uid, ctx, label, outcome)
        return Message.new_method_return(msg, "a{sv}", [to_variants(v)])

    def submit_behavioural_event_sync(self, ev: br.ProcessEvent) -> list[dict]:
        """Evaluate one ProcessEvent through M2 behavioural rules v1, persist local JSONL alerts, and signal."""
        if self.behavioural_evaluator is None:
            return []
        alerts = self.behavioural_evaluator.process(ev)
        out: list[dict] = []
        for a in alerts:
            d = a.to_dict()
            out.append(d)
            self.stats["behavioural_alerts"] += 1
            self.last_behavioural_alerts.append(d)
            if len(self.last_behavioural_alerts) > 64:
                del self.last_behavioural_alerts[:-64]
            wb.log(
                f"BEHAVIOURAL rule={d['rule_id']} severity={d['severity']} "
                f"app_id={wb.printable(d['app_id'], 64)} pid={d['pid']} "
                f"reason={wb.printable(d['reason'], 160)}"
            )
            line = json.dumps(d, separators=(",", ":"), sort_keys=True)
            if self.alerts_log_path:
                try:
                    parent = os.path.dirname(os.path.abspath(self.alerts_log_path))
                    if parent:
                        if _is_readonly_dir(parent):
                            raise OSError(errno.EROFS, f"read-only alerts log directory: {_scrub_user_path(parent)}")
                        os.makedirs(parent, mode=0o750, exist_ok=True)
                    flags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_APPEND
                        | os.O_NOFOLLOW
                        | getattr(os, "O_NONBLOCK", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                        | getattr(os, "O_NOCTTY", 0)
                    )
                    afd = os.open(self.alerts_log_path, flags, 0o640)
                    try:
                        if not stat.S_ISREG(os.fstat(afd).st_mode):
                            raise OSError(errno.EINVAL, "alerts_log_path is not a regular file")
                        os.write(afd, (line + "\n").encode("utf-8"))
                    finally:
                        os.close(afd)
                except OSError as e:
                    self.stats["behavioural_log_error"] += 1
                    wb.log(f"BEHAVIOURAL log_error={type(e).__name__}: {wb.printable(_scrub_user_path(e), 160)}")
            self._on_loop(self._signal, "BehaviouralAlert", "s", [line])
        return out

    def report_event_json_sync(self, raw_json: str) -> list[dict]:
        """Strictly validate one ProcessEvent JSON line and evaluate it (used by ReportEvent D-Bus method)."""
        if not isinstance(raw_json, str):
            raise ScanError(DBUS_ERR + "InvalidArgs", "event_json must be a string")
        try:
            ev = bcli.parse_event_line(raw_json.encode("utf-8"))
        except (ValueError, bcli.LineTooLongError) as e:
            raise ScanError(DBUS_ERR + "InvalidArgs", f"invalid behavioural event: {str(e)[:160]}") from None
        if self.behavioural_evaluator is None:
            self.behavioural_evaluator = br.BehaviouralEvaluator()
        return self.submit_behavioural_event_sync(ev)

    async def _report_event(self, msg, uid, pid=None):
        if msg.signature != "s" or len(msg.body) != 1 or not isinstance(msg.body[0], str):
            raise ScanError(DBUS_ERR + "InvalidArgs", "ReportEvent takes (s)")
        alerts = await self._in_pool(self.report_event_json_sync, msg.body[0])
        return Message.new_method_return(msg, "s", [json.dumps(alerts, separators=(",", ":"), sort_keys=True)])

    def _scan_amsi_fd_sync(self, queued: float, fd: int, label: str, app_id: str, max_bytes: int) -> dict:
        if time.monotonic() - queued > self.cfg.queue_timeout:
            self.stats["timeout"] += 1
            raise ScanError("Timeout", "the scan waited too long for the engine")
        mfd, sha, st, changed = copy_fd(fd, max_bytes)
        try:
            defs = self.defs_version
            if changed:
                v = make_verdict("unscannable", sha, defs, reason_code="file_changed",
                                 reason="buffer changed while it was read", size=st.st_size)
                return amsi_enrich_verdict({**v, "cached": False}, app_id)
            try:
                res = self.engine.scan_fd(mfd, label)
            except wb.BrokerError as e:
                self.stats["engine_unavailable"] += 1
                self._degrade(str(e))
                self._record_engine_failure_sync(f"amsi_engine_unavailable:{type(e).__name__}")
                self._engine_failed()
                raise ScanError("EngineUnavailable", "the scan engine could not be started") from None
            self.stats["engine_scans"] += 1
            if res.get("sha256") not in (None, sha):
                res = wb.failed(label, "engine_protocol", "engine reported a different sha256")
            v = from_engine(res, sha, defs, st.st_size)
            rc_code = res.get("reason_code", "")
            if rc_code.startswith("engine_"):
                self._record_engine_failure_sync(f"amsi:{rc_code}")
                self._engine_failed()
            else:
                self._recover()
                self._engine_answered()
                self._note_detection({**v, "_status_names": status_names(res.get("detections"))}, app_id)
                if self.crash_guard is not None:
                    try:
                        self.crash_guard.record_healthy_scan()
                    except Exception:
                        pass
            return amsi_enrich_verdict({**v, "cached": False}, app_id)
        finally:
            os.close(mfd)

    async def _queue(self, fn, *args):
        if self.pending >= self.cfg.max_pending:
            self.stats["busy"] += 1
            raise ScanError("Busy", "too many scans in progress; retry later")
        self.pending += 1
        try:
            return await self._in_pool(fn, time.monotonic(), *args)
        finally:
            self.pending -= 1

    # -- worker thread
    def _scan_path_sync(self, queued: float, path: str) -> dict:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
        except OSError as e:
            return make_verdict("error", "", self.defs_version, reason=os.strerror(e.errno) if e.errno else str(e))
        try:
            trusted = os.path.normpath(path) if path.startswith("/") else os.path.abspath(path)
            return self._scan_fd_sync(queued, fd, path, UNKNOWN, trusted)
        except ScanError as e:
            if e.name == ERR + "BadFd":
                return make_verdict("skipped", "", self.defs_version, reason=e.text)
            raise
        finally:
            os.close(fd)

    def _scan_fd_sync(self, queued: float, fd: int, label: str, app_id: str = UNKNOWN,
                      trusted_path: str | None = None, event_kind: str | None = None,
                      caller_pid: int = 0, caller_uid: int = 0, event_ts: float | None = None) -> dict:
        if time.monotonic() - queued > self.cfg.queue_timeout:
            self.stats["timeout"] += 1
            raise ScanError("Timeout", "the scan waited too long for the engine")
        if self.behavioural_evaluator is not None and event_kind in br.VALID_KINDS:
            ev_path = trusted_path if trusted_path is not None else (label if label.startswith("/") else "")
            if ev_path:
                try:
                    self.submit_behavioural_event_sync(br.ProcessEvent(
                        ts=event_ts if event_ts is not None else time.time(),
                        kind=event_kind,
                        pid=caller_pid,
                        uid=caller_uid,
                        app_id=app_id,
                        path=ev_path,
                    ))
                except Exception as e:
                    wb.log(f"BEHAVIOURAL eval_error={type(e).__name__}: {wb.printable(e, 160)}")
        mfd, sha, st, changed = copy_fd(fd, self.cfg.max_file_size)
        try:
            defs = self.defs_version
            if changed:
                return make_verdict("unscannable", sha, defs, reason_code="file_changed",
                                    reason="file changed while it was read", size=st.st_size)
            if not self.exclusions.is_empty() and self.state == "ok":
                real_path = trusted_path if trusted_path is not None else resolve_fd_path(fd)
                try:
                    excl = self.exclusions.match(real_path=real_path, app_id=app_id)
                except Exception as e:
                    self.stats["exclusion_error"] += 1
                    wb.log(f"EXCLUSION error={type(e).__name__}: {wb.printable(e, 160)}")
                    return {**make_verdict("unscannable", sha, defs, reason_code="exclusion_error",
                                           reason="exclusion evaluation failed", size=st.st_size), "cached": False}
                if excl is not None:
                    kind, rule = excl
                    self.stats["excluded"] += 1
                    self.last_exclusion = {"kind": kind, "rule": rule, "app_id": app_id,
                                           "path": real_path, "label": label, "sha256": sha}
                    wb.log(f"EXCLUSION kind={kind} rule={wb.printable(rule, 160)} app_id={app_id} "
                           f"label={wb.printable(label, 200)} sha256={sha[:16]}")
                    return {**make_verdict("clean", sha, defs, reason_code="excluded",
                                           reason=f"excluded by {kind}: {rule}", size=st.st_size), "cached": False}
            key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, sha, defs)
            try:
                hit = self.cache.get(key)
            except Exception as e:
                self.stats["cache_error"] += 1
                wb.log(f"CACHE error=get {type(e).__name__}: {wb.printable(e, 160)}")
                return {**make_verdict("unscannable", sha, defs, reason_code="cache_error",
                                       reason="verdict cache fault", size=st.st_size), "cached": False}
            if hit is not None:
                if (not isinstance(hit, dict) or hit.get("verdict") not in ("clean", "malicious")
                        or hit.get("defs_version") != defs or hit.get("sha256") != sha):
                    self.stats["cache_error"] += 1
                    wb.log("CACHE error=corrupt_entry")
                    return {**make_verdict("unscannable", sha, defs, reason_code="cache_error",
                                           reason="verdict cache entry corrupt", size=st.st_size), "cached": False}
                self.stats["cache_hit"] += 1
                self._note_detection(hit, app_id)
                return {**hit, "cached": True}
            self.stats["cache_miss"] += 1
            try:
                res = self.engine.scan_fd(mfd, label)
            except wb.BrokerError as e:
                self.stats["engine_unavailable"] += 1
                self._degrade(str(e))
                self._record_engine_failure_sync(f"engine_unavailable:{type(e).__name__}")
                self._engine_failed()
                raise ScanError("EngineUnavailable", "the scan engine could not be started") from None
            self.stats["engine_scans"] += 1
            if res.get("sha256") not in (None, sha):
                res = wb.failed(label, "engine_protocol", "engine reported a different sha256")
            v = from_engine(res, sha, defs, st.st_size)
            rc_code = res.get("reason_code", "")
            v["_status_names"] = status_names(res.get("detections"))
            if rc_code.startswith("engine_"):
                self._record_engine_failure_sync(rc_code)
                self._engine_failed()
            else:
                self._recover()             # the engine answered properly again
                self._engine_answered()
                if self.crash_guard is not None:
                    try:
                        self.crash_guard.record_healthy_scan()
                    except Exception:
                        pass
            if v["verdict"] in ("clean", "malicious") and defs == self.defs_version:
                try:
                    self.cache.put(key, v)
                except Exception as e:
                    self.stats["cache_error"] += 1
                    wb.log(f"CACHE error=put {type(e).__name__}: {wb.printable(e, 160)}")
                    return {**make_verdict("unscannable", sha, defs, reason_code="cache_error",
                                           reason="verdict cache write fault", size=st.st_size), "cached": False}
            self._note_detection(v, app_id)
            return {**v, "cached": False}
        finally:
            os.close(mfd)


# ----------------------------------------------------------------------------- CLI

def _test_hook(name: str, cap_ms: int = 60000):
    """A test-only millisecond value from the environment, or None. Bad values are ignored and logged."""
    raw = os.environ.get(name)
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]{1,6}", raw) or int(raw) > cap_ms:
        wb.log(f"TEST-HOOK ignored {name}: not a number of ms in 0..{cap_ms}")
        return None
    return int(raw)


def build_crash_guard(cfg: Config) -> cr.CrashLoopGuard | None:
    """Construct a CrashLoopGuard from Config when defs_store_dir and defs_keys_dir are configured."""
    has_store = bool(cfg.defs_store_dir)
    has_keys = bool(cfg.defs_keys_dir)
    if not has_store and not has_keys:
        return None
    if has_store != has_keys:
        raise ValueError("defs_store_dir and defs_keys_dir must both be set to enable CrashLoopGuard")
    try:
        keys = defs_mod.load_keys(cfg.defs_keys_dir)
    except defs_mod.DefinitionsError as e:
        # No usable key means no signed set can be trusted; the image's own rules still can.
        wb.log(f"DEFS signed definitions are off: {wb.printable(e, 160)}")
        return None
    store = defs_mod.DefinitionStore(cfg.defs_store_dir, keys, builtin_fallback=True)
    return cr.CrashLoopGuard(
        store,
        probation_seconds=cfg.crash_probation_seconds,
        crash_threshold=cfg.crash_threshold,
    )


def apply_serve_cli_overrides(cfg: Config, args: argparse.Namespace) -> Config:
    """Apply optional CLI overrides onto a parsed Config with full Config._set validation."""
    for attr, key in (
        ("defs_store_dir", "defs_store_dir"),
        ("defs_keys_dir", "defs_keys_dir"),
        ("compiled_pack_dir", "compiled_pack_dir"),
        ("crash_probation_seconds", "crash_probation_seconds"),
        ("crash_threshold", "crash_threshold"),
        ("alerts_log", "alerts_log_path"),
    ):
        val = getattr(args, attr, None)
        if val is not None:
            cfg._set(key, val)
    return cfg


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="wcos-dbus", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--system", action="store_true", help="system bus (default)")
    g.add_argument("--address", help="bus address, e.g. a private test bus")
    p.add_argument("--config", help="JSON config (see dbus/broker.example.json)")
    p.add_argument("--allow-unsandboxed", action="store_true", help="development only")
    p.add_argument("--defs-store-dir", help="A/B DefinitionStore root to enable CrashLoopGuard auto-rollback")
    p.add_argument("--defs-keys-dir", help="Trusted Ed25519 keys dir paired with --defs-store-dir")
    p.add_argument("--compiled-pack-dir", help="Optional signed precompiled YARA pack dir paired with --defs-store-dir")
    p.add_argument("--crash-probation-seconds", type=float, help="Post-activation probation window in seconds")
    p.add_argument("--crash-threshold", type=int, help="Engine crashes during probation before rollback (>= 1)")
    p.add_argument("--alerts-log", help="Local JSONL path for M2 behavioural alerts")
    return ap


async def _serve(cfg: Config, address, system: bool, allow_unsandboxed: bool, config_path: str | None = None) -> int:
    eng = wb.Engine(rules=cfg.rules, hashes=cfg.hashes, timeout=cfg.engine_timeout, strict=not allow_unsandboxed,
                    max_file_mb=max(1, (cfg.max_file_size + (1 << 20) - 1) >> 20),
                    require_uid_drop=system and not allow_unsandboxed)   # system service: the engine must drop its uid
    wb.log_startup_caps()            # CAPS line: shows in the journal what the unit really left this process
    guard = build_crash_guard(cfg)
    if guard is not None:
        wb.log(
            f"CRASH-GUARD enabled store={wb.printable(cfg.defs_store_dir, 160)} "
            f"probation_s={cfg.crash_probation_seconds} threshold={cfg.crash_threshold}"
        )
    beh_eval = br.BehaviouralEvaluator() if cfg.alerts_log_path else None
    svc = SecurityService(
        cfg,
        engine=eng,
        crash_guard=guard,
        behavioural_evaluator=beh_eval,
        alerts_log_path=cfg.alerts_log_path,
    )
    svc.config_path = config_path
    svc._select_definitions()
    # Test-only knobs, read from the environment of a transient systemd drop-in written by the slot-3 check
    # (guest/sec3-units); nothing sets them in the installed unit. They make the "scan while the engine is
    # loading" case deterministic. Capped, and always announced in the journal.
    delay_ms, wait_ms = _test_hook("WCOS_BROKER_TEST_ENGINE_DELAY_MS"), _test_hook("WCOS_BROKER_TEST_READY_WAIT_MS")
    if delay_ms is not None or wait_ms is not None:
        svc.test_engine_delay_ms = delay_ms or 0
        if wait_ms is not None:
            cfg.ready_wait = svc.ready_wait_override = wait_ms / 1000.0
        wb.log(f"TEST-HOOK engine_delay_ms={svc.test_engine_delay_ms} ready_wait_ms={int(cfg.ready_wait * 1000)}")
    await svc.start(address=address, system=system, background_engine=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    loop.add_signal_handler(signal.SIGINT, stop.set)
    loop.add_signal_handler(signal.SIGHUP, lambda: asyncio.ensure_future(svc.reload_on_signal("HUP")))
    await svc.engine_settled()       # READY keeps meaning "name owned and the engine load has finished"
    print(f"READY state={svc.state} defs_version={svc.defs_version}"
          + (f" reason={wb.printable(svc.state_reason)}" if svc.state != "ok" and svc.state_reason else ""), flush=True)
    disc = asyncio.ensure_future(svc.bus.wait_for_disconnect())
    halt = asyncio.ensure_future(stop.wait())
    await asyncio.wait([disc, halt], return_when=asyncio.FIRST_COMPLETED)
    lost = disc.done() and not halt.done()
    halt.cancel()                    # never cancel disc: that would cancel the bus's own future
    await svc.stop()
    return 1 if lost else 0


def main(argv=None) -> int:
    os.umask(0o077)
    ap = build_arg_parser()
    a = ap.parse_args(argv)
    if not HAVE_DBUS:
        print("wcos-dbus: python3-dbus-next is not installed", file=sys.stderr)
        return 2
    if a.address is not None and (not a.address.strip() or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in a.address)):
        print("wcos-dbus: bad config: invalid --address", file=sys.stderr)
        return 2
    try:
        cfg = Config.load(_check_safe_path(a.config, "--config", check_final_symlink=True)) if a.config is not None else Config()
        apply_serve_cli_overrides(cfg, a)
    except (OSError, ValueError, RecursionError) as e:
        print(f"wcos-dbus: bad config: {_scrub_user_path(e)}", file=sys.stderr)
        return 2
    try:
        return asyncio.run(_serve(cfg, a.address, not a.address, a.allow_unsandboxed, a.config))
    except (RuntimeError, OSError, ValueError, RecursionError, defs_mod.DefinitionsError) as e:
        print(f"wcos-dbus: {_scrub_user_path(e)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
