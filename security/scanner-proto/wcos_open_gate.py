#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DN-0005 scan-on-open gate (fanotify FAN_OPEN_PERM + background FAN_CLOSE_WRITE).

  wcos_open_gate.py run [--config FILE] [--enable] [--deadline SEC] [--events-out PATH]

Switched OFF by default (`enabled: false`) until the separate app-data partition (DN-0006)
exists and all DN-0005 guest tests pass.

Design (docs/design-notes/DN-0005-scan-on-open.md):
- Separate process outside wcos.slice. Opens nothing on marked filesystems after startup.
- Rule 1: only opens from wcos.slice (verified via pidfd + /proc/<pid>/cgroup); all others
  are allowed at once.
- Rule 2: only PE ("MZ") and ELF ("\\x7fELF") files, recognised by their first bytes, never
  by file name; everything else is allowed at once.
- Rule 3: on the system filesystem only, root-owned files that nobody else can write are
  skipped. Never applies to the app-data partition, removable media, tmpfs or network drives.
- Rule 4: marks filesystems with FAN_MARK_FILESYSTEM (never FAN_MARK_MOUNT, never ignore marks).
- Clean cache: keyed by (dev, ino, size, mtime_ns, ctime_ns, defs_version), used and stored
  only when a read lease (F_SETLEASE/F_RDLCK) succeeds and the filesystem is not tmpfs/network.
- Background scan on FAN_CLOSE_WRITE populates the clean cache before the file is opened.
- Fail-closed: malicious, deadline_passed, or scanner_down all answer FAN_DENY and log the
  reason. Supports systemd FDSTORE=1 / LISTEN_FDS and pending-fd denial on restart.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import dataclasses
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import selectors
import signal
import socket
import stat
import struct
import sys
import threading
import time
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import ipc  # noqa: E402

# ----------------------------------------------------------------------------- fanotify constants
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_CONTENT = 0x00000004
FAN_REPORT_PIDFD = 0x00000080

FAN_CLOSE_WRITE = 0x00000008
FAN_OPEN_PERM = 0x00010000

FAN_MARK_ADD = 0x00000001
FAN_MARK_FILESYSTEM = 0x00000100

FAN_ALLOW = 0x01
FAN_DENY = 0x02

FAN_NOFD = -1
FAN_NOPIDFD = -1
FAN_EPIDFD = -2

FANOTIFY_METADATA_VERSION = 3
FAN_EVENT_INFO_TYPE_PIDFD = 4

AT_FDCWD = -100

EVENT_STRUCT = struct.Struct("=IBBHQii")   # 24 bytes: fanotify_event_metadata
INFO_HDR_STRUCT = struct.Struct("=BBH")     # 4 bytes: fanotify_event_info_header
PIDFD_STRUCT = struct.Struct("=BBHi")       # 8 bytes: fanotify_event_info_pidfd
RESP_STRUCT = struct.Struct("=iI")          # 8 bytes: fanotify_response

# Filesystems where clean results are NEVER cached (DN-0005: tmpfs, ramfs, network, fuse/overlay)
TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
NFS_SUPER_MAGIC = 0x6969
SMB_SUPER_MAGIC = 0x517B
SMB2_SUPER_MAGIC = 0xFE534D42
CIFS_SUPER_MAGIC = 0xFF534D42
FUSE_SUPER_MAGIC = 0x65735546
OVERLAYFS_SUPER_MAGIC = 0x794C7630

UNCACHEABLE_FS_TYPES = frozenset({
    TMPFS_MAGIC,
    RAMFS_MAGIC,
    NFS_SUPER_MAGIC,
    SMB_SUPER_MAGIC,
    SMB2_SUPER_MAGIC,
    CIFS_SUPER_MAGIC,
    FUSE_SUPER_MAGIC,
    OVERLAYFS_SUPER_MAGIC,
})

DEFAULT_DEADLINE_S = 20.0
DEFAULT_CACHE_ENTRIES = 4096
DEFAULT_MAX_BG_SCANS = 4
DEFAULT_MARK_PATHS = ("/var/wcos-data", "/tmp", "/dev/shm", "/run")
DEFAULT_BROKER_SOCKET = "/run/wcos-sec/gate.sock"
DEFAULT_SLICE = "wcos.slice"
SD_LISTEN_FDS_START = 3

DENY_REASONS = frozenset({"malicious", "deadline_passed", "scanner_down"})

_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
        _LIBC.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        _LIBC.fanotify_init.restype = ctypes.c_int
        _LIBC.fanotify_mark.argtypes = [
            ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p,
        ]
        _LIBC.fanotify_mark.restype = ctypes.c_int
        _LIBC.fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
        _LIBC.fstatfs.restype = ctypes.c_int
    return _LIBC


# ----------------------------------------------------------------------------- config
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_USER_PATH_RE = re.compile(r"(?:/(?:home|Users|run/media|media|mnt)/[^/\\\s\'\"\):,]+|/root(?:[/\\][^/\\\s\'\"\):,]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"\):,]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _WIN_USER_PATH_RE.sub("<user-dir>", _USER_PATH_RE.sub("/<user-dir>", str(text)))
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


def _is_readonly_ancestor(path: str) -> bool:
    cur = os.path.dirname(os.path.abspath(path)) or "/"
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return True
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return True
        if (st.st_mode & 0o222) == 0:
            return True
        try:
            if os.statvfs(cur).f_flag & getattr(os, "ST_RDONLY", 1):
                return True
        except OSError:
            pass
        return not os.access(cur, os.W_OK | os.X_OK)


def _check_safe_path(path: str, label: str = "path", *, check_final_symlink: bool = False) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {path}")
    absp = os.path.abspath(path)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {cand}")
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
            raise ValueError(f"refusing symlink component in {label}: {cur}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {cur}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {cur}")
    return absp
@dataclasses.dataclass
class GateConfig:
    enabled: bool = False                  # OFF by default (DN-0005 ruling)
    mark_paths: tuple[str, ...] = DEFAULT_MARK_PATHS
    broker_socket: str = DEFAULT_BROKER_SOCKET
    slice_name: str = DEFAULT_SLICE
    deadline_s: float = DEFAULT_DEADLINE_S
    cache_entries: int = DEFAULT_CACHE_ENTRIES
    max_bg_scans: int = DEFAULT_MAX_BG_SCANS
    system_root: str = "/"
    pending_file: str = ""
    deny_log: str = ""
    slow_warn_s: float = 0.0
    events_out: str = ""                   # optional event output, OFF by default
    events_queue_size: int = 256
    events_process_identity: bool = False
    events_health: str = ""                # optional monitoring health record, OFF by default
    events_rotation: bool = False          # optional bounded rotation, OFF by default
    events_segments: int = 4

    FIELDS = {
        "enabled": bool,
        "mark_paths": list,
        "broker_socket": str,
        "slice_name": str,
        "deadline_s": float,
        "cache_entries": int,
        "max_bg_scans": int,
        "system_root": str,
        "pending_file": str,
        "deny_log": str,
        "slow_warn_s": float,
        "events_out": str,
        "events_queue_size": int,
        "events_process_identity": bool,
        "events_health": str,
        "events_rotation": bool,
        "events_segments": int,
    }

    @classmethod
    def _no_dups(cls, pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate gate config key {k!r}")
            out[k] = v
        return out

    @classmethod
    def _reject_constant(cls, token: str):
        raise ValueError(f"non-finite JSON constant not allowed: {token!r}")

    @classmethod
    def parse(cls, data: bytes) -> "GateConfig":
        if len(data) > (1 << 20):
            raise ValueError("gate config exceeds 1 MiB limit")
        doc = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=cls._no_dups,
            parse_constant=cls._reject_constant,
        )
        if not isinstance(doc, dict):
            raise ValueError("gate config must be a JSON object")
        kw = {}
        for k, v in doc.items():
            want = cls.FIELDS.get(k)
            if want is None:
                raise ValueError(f"unknown gate config key {k!r}")
            if want is bool:
                if not isinstance(v, bool):
                    raise ValueError(f"gate config key {k!r} must be bool")
            elif want is float:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ValueError(f"gate config key {k!r} must be float")
                v = float(v)
                if not math.isfinite(v) or (v < 0 if k == "slow_warn_s" else v <= 0):
                    raise ValueError(f"gate config key {k!r} must be {'>= 0' if k == 'slow_warn_s' else '> 0'}")
            elif want is int:
                if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                    raise ValueError(f"gate config key {k!r} must be non-negative int")
            elif want is list:
                if not isinstance(v, list) or not all(isinstance(x, str) and x.startswith("/") and "\x00" not in x for x in v):
                    raise ValueError(f"gate config key {k!r} must be a list of absolute paths")
                for x in v:
                    if ".." in x.replace("\\", "/").split("/"):
                        raise ValueError(f"gate config key {k!r} refuses '..' traversal: {x}")
                    for root in ("/proc", "/sys"):
                        if x == root or x.startswith(root + "/"):
                            raise ValueError(f"gate config key {k!r} refuses virtual fs path: {x}")
                v = tuple(v)
            elif want is str:
                if not isinstance(v, str) or "\x00" in v:
                    raise ValueError(f"gate config key {k!r} must be a string without NUL")
                if k in ("broker_socket", "pending_file", "deny_log", "events_out") and v:
                    _check_safe_path(v, k)
            kw[k] = v
        cfg = cls(**kw)
        if not 2 <= cfg.events_segments <= 16:
            raise ValueError("gate config key 'events_segments' must be between 2 and 16")
        if not 1 <= cfg.events_queue_size <= 4096:
            raise ValueError("gate config key 'events_queue_size' must be between 1 and 4096")
        if cfg.events_out:
            _check_event_output_path(cfg)
        return cfg

    @classmethod
    def load(cls, path: str) -> "GateConfig":
        safe = _check_safe_path(path, "gate_config", check_final_symlink=True)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        fd = os.open(safe, flags)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"gate config must be a regular file: {_scrub_user_path(path)}")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError(errno.EACCES, f"gate config is unreadable: {_scrub_user_path(path)}")
            raw = f.read((1 << 20) + 1)
        if len(raw) > (1 << 20):
            raise ValueError(f"gate config exceeds 1 MiB limit: {path}")
        return cls.parse(raw)


# ----------------------------------------------------------------------------- fanotify helpers
@dataclasses.dataclass
class FanEvent:
    mask: int
    fd: int
    pid: int
    pidfd: int = FAN_NOPIDFD


def parse_events(buf: bytes) -> list[FanEvent]:
    """Parse one or more fanotify_event_metadata records (with optional PIDFD info)."""
    events: list[FanEvent] = []
    off = 0
    n = len(buf)
    while off + EVENT_STRUCT.size <= n:
        event_len, vers, _res, meta_len, mask, fd, pid = EVENT_STRUCT.unpack_from(buf, off)
        if event_len < meta_len or meta_len < EVENT_STRUCT.size or off + event_len > n:
            break
        if vers != FANOTIFY_METADATA_VERSION:
            off += event_len
            continue
        pidfd = FAN_NOPIDFD
        info_off = off + meta_len
        end = off + event_len
        while info_off + INFO_HDR_STRUCT.size <= end:
            itype, _pad, ilen = INFO_HDR_STRUCT.unpack_from(buf, info_off)
            if ilen < INFO_HDR_STRUCT.size or info_off + ilen > end:
                break
            if itype == FAN_EVENT_INFO_TYPE_PIDFD and ilen >= PIDFD_STRUCT.size:
                _, _, _, pidfd = PIDFD_STRUCT.unpack_from(buf, info_off)
            info_off += ilen
        events.append(FanEvent(mask=mask, fd=fd, pid=pid, pidfd=pidfd))
        off += event_len
    return events


def encode_response(fd: int, allow: bool) -> bytes:
    return RESP_STRUCT.pack(fd, FAN_ALLOW if allow else FAN_DENY)


def fanotify_init(report_pidfd: bool = True) -> int:
    flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK
    if report_pidfd:
        flags |= FAN_REPORT_PIDFD
    ev_flags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC
    fd = _libc().fanotify_init(flags, ev_flags)
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return fd


def fanotify_mark_filesystem(fan_fd: int, path: str,
                             mask: int = FAN_OPEN_PERM | FAN_CLOSE_WRITE) -> None:
    """Mark *path*'s entire filesystem. Never uses FAN_MARK_IGNORED_MASK."""
    rc = _libc().fanotify_mark(
        fan_fd,
        FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
        mask,
        AT_FDCWD,
        os.fsencode(path),
    )
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"fanotify_mark({path}): {os.strerror(err)}")


def fstatfs_type(fd: int) -> int | None:
    """Return statfs.f_type for *fd*, or None on failure."""
    buf = ctypes.create_string_buffer(128)
    if _libc().fstatfs(fd, buf) != 0:
        return None
    # On Linux (x86_64/arm64), f_type is the first C long in struct statfs.
    return ctypes.c_long.from_buffer_copy(buf.raw[:ctypes.sizeof(ctypes.c_long)]).value & 0xFFFFFFFFFFFFFFFF


def has_no_writers(fd: int) -> bool:
    """Ask the kernel for a read lease and release it at once.
    Refused (EAGAIN/EACCES) while any writer or writable memory mapping exists."""
    try:
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
    except OSError:
        return False
    try:
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    except OSError:
        pass
    return True


def _close_quiet(fd: int) -> None:
    if fd is not None and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def fd_path_best_effort(fd: int, proc_root: str = "/proc") -> str:
    try:
        return os.readlink(os.path.join(proc_root, "self", "fd", str(fd)))
    except OSError:
        return ""


# ----------------------------------------------------------------------------- DN-0005 rules
def _pid_from_pidfd(pidfd: int, proc_root: str = "/proc") -> int | None:
    try:
        with open(os.path.join(proc_root, "self", "fdinfo", str(pidfd)), "rb") as f:
            data = f.read(4096)
    except OSError:
        return None
    for line in data.splitlines():
        if line.startswith(b"Pid:"):
            parts = line.split(None, 1)
            if len(parts) == 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


def in_app_slice(pid: int, pidfd: int = FAN_NOPIDFD,
                 proc_root: str = "/proc", slice_name: str = DEFAULT_SLICE) -> bool:
    """Rule 1: only opens from wcos.slice. Uses pidfd when supplied so PID reuse can't fool us."""
    if pid <= 0 or pid == os.getpid():
        return False
    if pidfd >= 0:
        real_pid = _pid_from_pidfd(pidfd, proc_root)
        if real_pid is None or real_pid <= 0 or real_pid != pid:
            return False
    try:
        with open(os.path.join(proc_root, str(pid), "cgroup"), "rb") as f:
            cg = f.read(8192)
    except OSError:
        return False
    needle = f"/{slice_name}".encode("ascii")
    for line in cg.splitlines():
        parts = line.split(b":", 2)
        if len(parts) != 3:
            continue
        path = parts[2]
        if path.endswith(needle) or (needle + b"/") in path:
            return True
    return False


def is_executable_header(fd: int) -> bool:
    """Rule 2: PE ('MZ') or ELF ('\\x7fELF') by first bytes, never by file name."""
    try:
        head = os.pread(fd, 4, 0)
    except OSError:
        return False
    return head.startswith(b"MZ") or head.startswith(b"\x7fELF")


def is_trusted_system_file(st: os.stat_result, system_dev: int | None) -> bool:
    """Rule 3: on the system filesystem only, root-owned and not group/world writable."""
    if system_dev is None or st.st_dev != system_dev:
        return False
    return st.st_uid == 0 and (st.st_mode & 0o022) == 0


def stat_key_base(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


# ----------------------------------------------------------------------------- clean cache
class CleanCache:
    """Bounded LRU mapping (dev, ino, size, mtime_ns, ctime_ns, defs_version) -> True."""

    def __init__(self, max_entries: int = DEFAULT_CACHE_ENTRIES):
        self.max_entries = max(0, int(max_entries))
        self._items: collections.OrderedDict[tuple, bool] = collections.OrderedDict()

    def contains(self, base_key: tuple, defs_version: str) -> bool:
        if self.max_entries <= 0 or not defs_version:
            return False
        k = base_key + (defs_version,)
        if k in self._items:
            self._items.move_to_end(k)
            return True
        return False

    def put(self, base_key: tuple, defs_version: str) -> None:
        if self.max_entries <= 0 or not defs_version:
            return
        k = base_key + (defs_version,)
        self._items[k] = True
        self._items.move_to_end(k)
        while len(self._items) > self.max_entries:
            self._items.popitem(last=False)

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)


# ----------------------------------------------------------------------------- pending fd store & sd_notify
class PendingStore:
    """Tracks in-flight FAN_OPEN_PERM event fds across a gate crash + systemd fdstore restart.

    Opens the backing file ONCE before fanotify marks are set (or uses an inherited fd from
    systemd FDSTORE=1) and updates it solely via ftruncate/pwrite/pread so the gate NEVER
    calls open()/openat() on a marked filesystem like /run after marks are active (which
    would self-deadlock on FAN_OPEN_PERM).
    """

    def __init__(self, path: str = "", *, fd: int | None = None, defer_open: bool = False):
        self.path = path
        self._fds: set[int] = set()
        self._fd: int = -1
        self._owns_fd: bool = False
        if fd is not None and fd >= 0:
            self._fd = fd
            self._owns_fd = False
        elif path and not defer_open:
            try:
                _check_safe_path(path, "pending_file", check_final_symlink=True)
                if _is_readonly_ancestor(path):
                    raise PermissionError(errno.EACCES, "pending_file directory is read-only")
                pfd = os.open(
                    path,
                    os.O_RDWR
                    | os.O_CREAT
                    | os.O_CLOEXEC
                    | os.O_NOFOLLOW
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_NOCTTY", 0),
                    0o600,
                )
                try:
                    if not stat.S_ISREG(os.fstat(pfd).st_mode):
                        os.close(pfd)
                        pfd = -1
                except OSError:
                    os.close(pfd)
                    pfd = -1
                self._fd = pfd
                self._owns_fd = pfd >= 0
            except (OSError, ValueError):
                self._fd = -1

    def fileno(self) -> int:
        return self._fd

    def load_leftovers(self) -> list[int]:
        if self._fd < 0:
            return []
        try:
            data = os.pread(self._fd, 1 << 20, 0)
            if not data:
                return []
            raw = json.loads(data.decode("utf-8"))
            if isinstance(raw, list):
                return [int(x) for x in raw if isinstance(x, int) and x >= 0]
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            pass
        return []

    def add(self, fd: int) -> None:
        self._fds.add(fd)
        self._flush()

    def remove(self, fd: int) -> None:
        if fd in self._fds:
            self._fds.discard(fd)
            self._flush()

    def clear(self) -> None:
        self._fds.clear()
        self._flush()

    def _flush(self) -> None:
        if self._fd < 0:
            return
        payload = json.dumps(sorted(self._fds), allow_nan=False).encode("utf-8")
        try:
            os.ftruncate(self._fd, 0)
            os.pwrite(self._fd, payload, 0)
        except OSError:
            pass

    def close(self) -> None:
        if self._owns_fd and self._fd >= 0:
            _close_quiet(self._fd)
        self._fd = -1
        self._owns_fd = False


def sd_notify(state: str, fds: list[int] | None = None) -> bool:
    addr = os.environ.get("NOTIFY_SOCKET", "")
    if not addr:
        return False
    if addr.startswith("@"):
        addr = "\x00" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            payload = state.encode("utf-8")
            if fds:
                socket.send_fds(s, [payload], fds, 0, addr)
            else:
                s.sendto(payload, addr)
        return True
    except OSError:
        return False


def inherited_fds() -> dict[str, int]:
    """Return systemd LISTEN_FDS mapped by LISTEN_FDNAMES (defaulting fd 3 to 'fanotify')."""
    try:
        pid = int(os.environ.get("LISTEN_PID", "0"))
        nfds = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return {}
    if pid != os.getpid() or nfds < 1:
        return {}
    raw_names = os.environ.get("LISTEN_FDNAMES", "")
    names = raw_names.split(":") if raw_names else []
    out: dict[str, int] = {}
    for i in range(nfds):
        name = names[i] if i < len(names) and names[i] else ("fanotify" if i == 0 else f"fd{i}")
        out[name] = SD_LISTEN_FDS_START + i
    return out


def inherited_fanotify_fd() -> int | None:
    fds = inherited_fds()
    return fds.get("fanotify")


def _path_on_marked_fs(
    path: str,
    mark_paths: tuple[str, ...],
    *,
    stat_fn: Callable[[str], os.stat_result] = os.stat,
) -> bool:
    """Return True if *path* (or its parent dir) sits on the same st_dev as any mark_path.

    Uses only stat() (never open()), so it is safe to call even when fanotify marks are active.
    """
    if not path:
        return False
    target_dev = None
    for probe in (path, os.path.dirname(path) or "/"):
        try:
            target_dev = stat_fn(probe).st_dev
            break
        except OSError:
            continue
    if target_dev is None:
        return False
    for mp in mark_paths:
        try:
            if stat_fn(mp).st_dev == target_dev:
                return True
        except OSError:
            continue
    return False


# ----------------------------------------------------------------------------- optional event output
FAN_Q_OVERFLOW = 0x00004000
EVENT_MAX_LINE = 16 * 1024
EVENT_MAX_FILE = 64 * 1024 * 1024


def _event_text(value: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError("event text contains control characters")
    value.encode("utf-8")
    return value


def _check_event_output_path(cfg: "GateConfig", config_path: str = "") -> str:
    path = cfg.events_out
    if not isinstance(path, str) or not path.startswith("/") or path.endswith("/"):
        raise ValueError("events_out must be an absolute file path")
    path = _check_safe_path(path, "events_out", check_final_symlink=True)
    for other in (cfg.pending_file, cfg.deny_log, cfg.broker_socket, config_path):
        if not other:
            continue
        if os.path.realpath(path) == os.path.realpath(other):
            raise ValueError("events_out overlaps another gate file")
        try:
            if os.path.samefile(path, other):
                raise ValueError("events_out overlaps another gate file")
        except FileNotFoundError:
            pass
    return path


MONITORING_HEALTH_SCHEMA = "wcos.security.monitoring-health.v1"
MONITORING_HEALTH_SLOT = 1024
MONITORING_HEALTH_MAX = (1 << 63) - 1
MONITORING_FAILURES = ("", "output_unavailable", "output_full", "write_failed", "shutdown_timeout")


def _check_monitoring_health_path(cfg: "GateConfig", config_path: str = "") -> str:
    path = cfg.events_health
    if not isinstance(path, str) or not path.startswith("/") or path.endswith("/"):
        raise ValueError("events_health must be an absolute file path")
    path = _check_safe_path(path, "events_health", check_final_symlink=True)
    rotation_files = []
    if cfg.events_out and (cfg.events_rotation or os.path.lexists(cfg.events_out + ".rotation")):
        rotation_files = _rotation_paths(cfg.events_out)[1:]
        rotation_files += [
            cfg.events_out + ".consumer-pending",
            os.path.join(os.path.dirname(cfg.events_out),
                         "." + os.path.basename(cfg.events_out) + ".consumer-pending.tmp"),
        ]
    for other in (cfg.events_out, cfg.pending_file, cfg.deny_log, cfg.broker_socket, config_path,
                  *rotation_files):
        if not other:
            continue
        if os.path.realpath(path) == os.path.realpath(other):
            raise ValueError("events_health overlaps another gate file")
        try:
            if os.path.samefile(path, other):
                raise ValueError("events_health overlaps another gate file")
        except FileNotFoundError:
            pass
    return path


def _encode_monitoring_health(doc: dict) -> bytes:
    body = dict(doc)
    body.pop("checksum", None)
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    body["checksum"] = hashlib.sha256(canonical).hexdigest()
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(data) >= MONITORING_HEALTH_SLOT:
        raise ValueError("monitoring health record too large")
    return data + b" " * (MONITORING_HEALTH_SLOT - len(data) - 1) + b"\n"


def _decode_monitoring_health(raw: bytes) -> tuple[int, dict]:
    if len(raw) != 2 * MONITORING_HEALTH_SLOT:
        raise ValueError("invalid monitoring health record")
    valid = []
    keys = {"schema", "generation", "dropped_events", "output_failures",
            "last_output_failure", "pending_events", "state", "checksum"}
    for index in range(2):
        slot = raw[index * MONITORING_HEALTH_SLOT:(index + 1) * MONITORING_HEALTH_SLOT]
        try:
            doc = json.loads(slot.decode("ascii"))
            if (not isinstance(doc, dict) or set(doc) not in (keys, keys | ROTATION_HEALTH_KEYS)
                    or doc["schema"] != MONITORING_HEALTH_SCHEMA):
                continue
            if ROTATION_HEALTH_KEYS <= set(doc):
                if any(type(doc[k]) is not int or not 0 <= doc[k] <= MONITORING_HEALTH_MAX
                       for k in ROTATION_HEALTH_KEYS - {"rotation_stream"}):
                    continue
                if not isinstance(doc["rotation_stream"], str) or not re.fullmatch("[0-9a-f]{32}", doc["rotation_stream"]):
                    continue
            if any(type(doc[k]) is not int or not 0 <= doc[k] <= MONITORING_HEALTH_MAX
                   for k in ("generation", "dropped_events", "output_failures", "pending_events")):
                continue
            if doc["last_output_failure"] not in MONITORING_FAILURES or doc["state"] not in ("running", "stopped"):
                continue
            if _encode_monitoring_health(doc) != slot:
                continue
            valid.append((index, doc))
        except (ValueError, UnicodeError, TypeError, RecursionError):
            continue
    if not valid:
        raise ValueError("invalid monitoring health record")
    return max(valid, key=lambda item: item[1]["generation"])


class GateMonitoringHealth:
    """Fixed-size private health record, opened before the gate marks filesystems."""

    def __init__(self, output: "GateEventOutput", cfg: "GateConfig"):
        self.output = output
        self._wake = threading.Event()
        self._stop = False
        self._failed = False
        self._fd = -1
        self._thread: threading.Thread | None = None
        path = _check_monitoring_health_path(cfg)
        parts = [part for part in path.split(os.sep) if part]
        directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        created = False
        fd = -1
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=directory)
                os.close(directory)
                directory = nxt
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
                raise ValueError("events_health requires a private directory owned by the gate")
            flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
            try:
                fd = os.open(parts[-1], flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
                created = True
            except FileExistsError:
                fd = os.open(parts[-1], flags, dir_fd=directory)
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
                raise ValueError("events_health must be a private regular file owned by the gate")
            self.identity = (st.st_dev, st.st_ino)
            if (self.identity == output._identity
                    or (output._rotation is not None and self.identity in output._rotation.identities)):
                raise ValueError("events_health overlaps event output")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fd = fd
            if created:
                try:
                    os.posix_fallocate(fd, 0, 2 * MONITORING_HEALTH_SLOT)
                except OSError as exc:
                    if exc.errno not in (errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS, errno.ENODEV):
                        raise
                self._active = 1
                previous = {"generation": 0, "dropped_events": 0, "output_failures": 0,
                            "last_output_failure": ""}
            else:
                self._active, previous = _decode_monitoring_health(
                    os.pread(fd, 2 * MONITORING_HEALTH_SLOT + 1, 0))
            self._previous = dict(previous)
            self._generation = previous["generation"]
            self._last = None
            self._publish(final=False, force=True)
            if created:
                # Initialize the second slot too, so either copy remains usable.
                self._publish(final=False, force=True)
            self._thread = threading.Thread(target=self._run, name="wcos-gate-health", daemon=True)
            self._thread.start()
        except BaseException:
            if created and fd >= 0:
                try:
                    current = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
                    own = os.fstat(fd)
                    if (current.st_dev, current.st_ino) == (own.st_dev, own.st_ino):
                        os.unlink(parts[-1], dir_fd=directory)
                except OSError:
                    pass
            _close_quiet(fd)
            self._fd = -1
            raise
        finally:
            os.close(directory)

    def notify(self) -> None:
        self._wake.set()

    def _publish(self, *, final: bool, force: bool = False) -> None:
        out = self.output
        with out._cond:
            dropped = min(MONITORING_HEALTH_MAX, self._previous["dropped_events"] + out.dropped)
            failures = min(MONITORING_HEALTH_MAX, self._previous["output_failures"] + out.output_failures)
            last = out.last_output_failure or self._previous["last_output_failure"]
            pending = len(out._queue) if final and out.last_output_failure == "shutdown_timeout" else 0
            rotation_losses = out._rotation_losses
        rotation_health = {k: self._previous[k] for k in ROTATION_HEALTH_KEYS if k in self._previous}
        if rotation_losses is not None:
            stream, lost_segments, lost_events = rotation_losses
            if lost_segments or rotation_health:
                same = rotation_health.get("rotation_stream") == stream
                total_segments = rotation_health.get("rotation_lost_segments", 0)
                total_events = rotation_health.get("rotation_lost_events", 0)
                total_segments += max(0, lost_segments - (rotation_health.get("rotation_stream_segments", 0) if same else 0))
                total_events += max(0, lost_events - (rotation_health.get("rotation_stream_events", 0) if same else 0))
                rotation_health = {
                    "rotation_lost_segments": min(MONITORING_HEALTH_MAX, total_segments),
                    "rotation_lost_events": min(MONITORING_HEALTH_MAX, total_events),
                    "rotation_stream": stream,
                    "rotation_stream_segments": min(MONITORING_HEALTH_MAX, lost_segments),
                    "rotation_stream_events": min(MONITORING_HEALTH_MAX, lost_events),
                }
        content = {
            "schema": MONITORING_HEALTH_SCHEMA,
            "dropped_events": dropped,
            "output_failures": failures,
            "last_output_failure": last,
            "pending_events": pending,
            "state": "stopped" if final else "running",
        }
        content.update(rotation_health)
        if not force and not self._failed and content == self._last:
            return
        st = os.fstat(self._fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1
                or (not force and st.st_size != 2 * MONITORING_HEALTH_SLOT)):
            raise ValueError("monitoring health file changed")
        generation = self._generation + 1
        if generation > MONITORING_HEALTH_MAX:
            raise ValueError("monitoring health generation exhausted")
        doc = dict(content, generation=generation)
        data = _encode_monitoring_health(doc)
        target = 1 - self._active
        offset = 0
        while offset < len(data):
            n = os.pwrite(self._fd, data[offset:], target * MONITORING_HEALTH_SLOT + offset)
            if n <= 0:
                raise OSError(errno.EIO, "short monitoring health write")
            offset += n
        self._active = target
        self._generation = generation
        os.fsync(self._fd)
        self._last = content
        self._failed = False

    def _run(self) -> None:
        warned = False
        try:
            while True:
                self._wake.wait(1.0 if self._failed else None)
                self._wake.clear()
                stopping = self._stop
                try:
                    self._publish(final=stopping)
                except Exception:
                    self._failed = True
                    if not warned:
                        print("WCOS-GATE warning: monitoring health update failed; gate continues", file=sys.stderr)
                        warned = True
                if stopping:
                    break
        finally:
            _close_quiet(self._fd)
            self._fd = -1

    def close(self) -> None:
        self._stop = True
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            if self._thread.is_alive():
                print("WCOS-GATE warning: monitoring health shutdown timed out", file=sys.stderr)


ROTATION_SLOT = 4096
ROTATION_MAX_SEGMENTS = 16
ROTATION_HEALTH_KEYS = {
    "rotation_lost_segments", "rotation_lost_events", "rotation_stream",
    "rotation_stream_segments", "rotation_stream_events",
}


def _rotation_paths(base: str, count: int = ROTATION_MAX_SEGMENTS) -> list[str]:
    return [base] + [f"{base}.{i}" for i in range(1, count)] + [base + ".rotation", base + ".cursor"]


def _rotation_encode(doc: dict) -> bytes:
    body = dict(doc)
    body.pop("checksum", None)
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    body["checksum"] = hashlib.sha256(canonical).hexdigest()
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(data) >= ROTATION_SLOT:
        raise ValueError("rotation metadata too large")
    return data + b" " * (ROTATION_SLOT - len(data) - 1) + b"\n"


def _rotation_read(fd: int) -> tuple[int, dict]:
    raw = os.pread(fd, 2 * ROTATION_SLOT + 1, 0)
    if len(raw) != 2 * ROTATION_SLOT:
        raise ValueError("invalid rotation metadata")
    valid = []
    for i in range(2):
        slot = raw[i * ROTATION_SLOT:(i + 1) * ROTATION_SLOT]
        try:
            doc = json.loads(slot.decode("ascii"))
            if (isinstance(doc, dict) and type(doc.get("generation")) is int
                    and doc["generation"] >= 0 and _rotation_encode(doc) == slot):
                valid.append((i, doc))
        except (ValueError, UnicodeError, TypeError, RecursionError):
            continue
    if not valid:
        raise ValueError("invalid rotation metadata")
    return max(valid, key=lambda item: item[1]["generation"])


def _rotation_save(fd: int, doc: dict, *, initial: bool = False) -> None:
    if initial:
        active = 1
        generation = 0
    else:
        active, previous = _rotation_read(fd)
        generation = previous["generation"] + 1
    data = _rotation_encode(dict(doc, generation=generation))
    targets = [0, 1] if initial else [1 - active]
    for target in targets:
        offset = 0
        while offset < len(data):
            n = os.pwrite(fd, data[offset:], target * ROTATION_SLOT + offset)
            if n <= 0:
                raise OSError(errno.EIO, "short rotation metadata write")
            offset += n
    os.fsync(fd)
    doc["generation"] = generation


def _rotation_private(fd: int) -> os.stat_result:
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise ValueError("rotation files must be private regular files owned by the gate")
    return st


def _rotation_count_lines(fd: int) -> int:
    size = os.fstat(fd).st_size
    if size > EVENT_MAX_FILE:
        raise ValueError("event segment exceeds size limit")
    offset = 0
    count = 0
    last = b"\n"
    while offset < size:
        chunk = os.pread(fd, min(65536, size - offset), offset)
        if not chunk:
            raise OSError(errno.EIO, "short event segment read")
        count += chunk.count(b"\n")
        last = chunk[-1:]
        offset += len(chunk)
    if last != b"\n":
        raise ValueError("event segment ends with an incomplete record")
    return count


def _rotation_validate(meta: dict, count: int) -> None:
    keys = {"schema", "generation", "stream", "count", "segments",
            "lost_segments", "lost_events", "clearing", "checksum"}
    if set(meta) != keys or meta["schema"] != "wcos.security.event-rotation.v1":
        raise ValueError("invalid rotation metadata")
    if meta["count"] != count or not isinstance(meta["stream"], str) or not re.fullmatch("[0-9a-f]{32}", meta["stream"]):
        raise ValueError("rotation settings differ from existing segments")
    if type(meta["clearing"]) is not bool:
        raise ValueError("invalid rotation metadata")
    for key in ("lost_segments", "lost_events"):
        if type(meta[key]) is not int or meta[key] < 0:
            raise ValueError("invalid rotation metadata")
    segments = meta["segments"]
    if not isinstance(segments, list) or not 1 <= len(segments) <= count:
        raise ValueError("invalid rotation segments")
    seen = set()
    previous = -1
    for seg in segments:
        if not isinstance(seg, dict) or set(seg) != {"slot", "start"}:
            raise ValueError("invalid rotation segments")
        slot, start = seg["slot"], seg["start"]
        if (type(slot) is not int or not 0 <= slot < count or slot in seen
                or type(start) is not int or start < 0 or start <= previous):
            raise ValueError("invalid rotation segments")
        seen.add(slot)
        previous = start


class GateEventRotation:
    """Bounded ring of preopened event segments; no files are opened after startup."""

    def __init__(self, output: "GateEventOutput", cfg: "GateConfig"):
        self.output = output
        self.fds: list[int] = []
        self.meta_fd = -1
        self.cursor_fd = -1
        self.broken = False
        self.identities: set[tuple[int, int]] = set()
        count = cfg.events_segments
        if type(count) is not int or not 2 <= count <= ROTATION_MAX_SEGMENTS:
            raise ValueError("events_segments must be between 2 and 16")
        base = _check_event_output_path(cfg)
        paths = _rotation_paths(base, count)
        others = [cfg.pending_file, cfg.deny_log, cfg.broker_socket, cfg.events_health]
        for path in paths[1:]:
            for other in others:
                if other and (os.path.realpath(path) == os.path.realpath(other)):
                    raise ValueError("rotation file overlaps another gate file")
        directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in [p for p in os.path.dirname(base).split(os.sep) if p]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=directory)
                os.close(directory)
                directory = nxt
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
                raise ValueError("event rotation requires a private directory owned by the gate")
            flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY

            def exists(path):
                try:
                    os.stat(os.path.basename(path), dir_fd=directory, follow_symlinks=False)
                    return True
                except FileNotFoundError:
                    return False

            recovery_files = [
                base + ".consumer-pending",
                os.path.join(os.path.dirname(base), "." + os.path.basename(base) + ".consumer-pending.tmp"),
            ]
            for path in recovery_files:
                for other in others:
                    if other and os.path.realpath(path) == os.path.realpath(other):
                        raise ValueError("rotation file overlaps another gate file")
            existing = exists(base + ".rotation")
            if not existing and any(exists(p) for p in paths[1:]):
                raise ValueError("rotation files exist without rotation metadata")

            self.fds.append(output._fd)
            for path in paths[1:count]:
                mode = flags | os.O_APPEND
                if not existing:
                    mode |= os.O_CREAT | os.O_EXCL
                fd = os.open(os.path.basename(path), mode, 0o600, dir_fd=directory)
                self.fds.append(fd)
            for attr, path in (("meta_fd", base + ".rotation"), ("cursor_fd", base + ".cursor")):
                mode = flags if existing else flags | os.O_CREAT | os.O_EXCL
                fd = os.open(os.path.basename(path), mode, 0o600, dir_fd=directory)
                setattr(self, attr, fd)
            for fd in self.fds + [self.meta_fd, self.cursor_fd]:
                st = _rotation_private(fd)
                identity = (st.st_dev, st.st_ino)
                if identity in self.identities:
                    raise ValueError("rotation files overlap")
                self.identities.add(identity)

            fcntl.flock(self.meta_fd, fcntl.LOCK_EX)
            try:
                if not existing:
                    _rotation_count_lines(self.fds[0])
                    self.meta = {
                        "schema": "wcos.security.event-rotation.v1",
                        "generation": 0,
                        "stream": os.urandom(16).hex(),
                        "count": count,
                        "segments": [{"slot": 0, "start": 0}],
                        "lost_segments": 0,
                        "lost_events": 0,
                        "clearing": False,
                    }
                    _rotation_save(self.cursor_fd, {
                        "schema": "wcos.security.event-cursor.v1",
                        "stream": self.meta["stream"], "offset": 0,
                    }, initial=True)
                    _rotation_save(self.meta_fd, self.meta, initial=True)
                else:
                    _, self.meta = _rotation_read(self.meta_fd)
                    self.meta.pop("checksum", None)
                    _rotation_validate(dict(self.meta, checksum=""), count)
                active = self.meta["segments"][-1]
                if self.meta["clearing"]:
                    os.ftruncate(self.fds[active["slot"]], 0)
                    self.meta["clearing"] = False
                    _rotation_save(self.meta_fd, self.meta)
                for seg in self.meta["segments"][:-1]:
                    _rotation_count_lines(self.fds[seg["slot"]])
                output._seq = active["start"] + _rotation_count_lines(self.fds[active["slot"]])
                output._fd = self.fds[active["slot"]]
                st = os.fstat(output._fd)
                output._identity = (st.st_dev, st.st_ino)
                self._snapshot()
            finally:
                fcntl.flock(self.meta_fd, fcntl.LOCK_UN)
        except BaseException:
            # The caller still owns and closes the original output descriptor.
            for fd in self.fds[1:] + [self.meta_fd, self.cursor_fd]:
                if fd >= 0:
                    _close_quiet(fd)
            output._fd = self.fds[0] if self.fds else output._fd
            raise
        finally:
            os.close(directory)

    def _snapshot(self) -> None:
        with self.output._cond:
            self.output._rotation_losses = (
                self.meta["stream"], self.meta["lost_segments"], self.meta["lost_events"])
            if self.output._health is not None:
                self.output._health.notify()

    def lock(self) -> None:
        fcntl.flock(self.meta_fd, fcntl.LOCK_EX)

    def unlock(self) -> None:
        fcntl.flock(self.meta_fd, fcntl.LOCK_UN)

    def rotate(self) -> None:
        out = self.output
        try:
            meta = json.loads(json.dumps(self.meta))
            segments = meta["segments"]
            count = meta["count"]
            if len(segments) < count:
                used = {s["slot"] for s in segments}
                slot = next(i for i in range(count) if i not in used)
            else:
                old = segments.pop(0)
                slot = old["slot"]
                end = segments[0]["start"]
                try:
                    _rotation_private(self.cursor_fd)
                    _, cursor = _rotation_read(self.cursor_fd)
                    if (set(cursor) != {"schema", "generation", "stream", "offset", "checksum"}
                            or cursor["schema"] != "wcos.security.event-cursor.v1"
                            or cursor["stream"] != meta["stream"]
                            or type(cursor["offset"]) is not int
                            or not 0 <= cursor["offset"] <= out._seq):
                        raise ValueError("invalid event cursor")
                    consumed = cursor["offset"]
                except (OSError, ValueError):
                    consumed = old["start"]
                lost = max(0, end - max(consumed, old["start"]))
                if lost:
                    meta["lost_segments"] += 1
                    meta["lost_events"] += lost
            fd = self.fds[slot]
            _rotation_private(fd)
            segments.append({"slot": slot, "start": out._seq})
            meta["clearing"] = True
            _rotation_save(self.meta_fd, meta)
            self.meta = meta
            self._snapshot()
            os.ftruncate(fd, 0)
            meta["clearing"] = False
            _rotation_save(self.meta_fd, meta)
            out._fd = fd
            st = os.fstat(fd)
            out._identity = (st.st_dev, st.st_ino)
        except BaseException:
            self.broken = True
            raise

    def close(self, already_closed: int) -> None:
        for fd in self.fds + [self.meta_fd, self.cursor_fd]:
            if fd >= 0 and fd != already_closed:
                _close_quiet(fd)
        self.fds = []
        self.meta_fd = -1
        self.cursor_fd = -1


class GateEventOutput:
    """Optional bounded writer for FAN_CLOSE_WRITE events. Never changes gate decisions."""

    def __init__(self, cfg: "GateConfig", proc_root: str = "/proc", *,
                 deferred: bool = False, start_worker: bool = True,
                 defer_health: bool = False):
        self._health: GateMonitoringHealth | None = None
        self.output_failures = 0
        self.last_output_failure = ""
        self._rotation: GateEventRotation | None = None
        self._rotation_losses = None
        self._init_output(cfg, proc_root, deferred=deferred, start_worker=start_worker)
        if cfg.events_rotation and self._fd >= 0:
            try:
                self._rotation = GateEventRotation(self, cfg)
                if start_worker:
                    self._thread = threading.Thread(target=self._worker, name="wcos-gate-events", daemon=True)
                    self._thread.start()
            except (OSError, ValueError, RuntimeError):
                self._release_files()
                self._thread = None
                print("WCOS-GATE warning: event rotation unavailable; gate continues", file=sys.stderr)
        if cfg.events_health:
            if self._fd < 0:
                self.output_failures = 1
                self.last_output_failure = "output_unavailable"
            if defer_health:
                print("WCOS-GATE warning: skipping events_health on inherited marked filesystem", file=sys.stderr)
            else:
                try:
                    self._health = GateMonitoringHealth(self, cfg)
                except (OSError, ValueError, RuntimeError):
                    print("WCOS-GATE warning: monitoring health unavailable; gate continues", file=sys.stderr)

    def _init_output(self, cfg: "GateConfig", proc_root: str = "/proc", *,
                     deferred: bool = False, start_worker: bool = True):
        self.proc_root = proc_root
        self.process_identity = cfg.events_process_identity
        self._boot_id = ""
        self.capacity = cfg.events_queue_size
        if isinstance(self.capacity, bool) or not isinstance(self.capacity, int) or not 1 <= self.capacity <= 4096:
            raise ValueError("events_queue_size must be between 1 and 4096")
        self._cond = threading.Condition()
        self._write_lock = threading.Lock()
        self._queue: collections.deque = collections.deque()
        self._fd = -1
        self._identity: tuple[int, int] | None = None
        self._closed = False
        self._thread: threading.Thread | None = None
        self.dropped = 0
        self.written = 0
        self._unreported = 0
        self._seq = 0
        if deferred:
            print("WCOS-GATE warning: skipping events_out on inherited marked filesystem", file=sys.stderr)
            return
        fd = -1
        try:
            path = _check_event_output_path(cfg)
            if not cfg.events_rotation and os.path.lexists(path + ".rotation"):
                raise ValueError("event output belongs to a rotated set")
            access = os.O_RDWR if cfg.events_rotation else os.O_WRONLY
            fd = os.open(path, access | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC |
                         os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
                raise ValueError("events_out must be a private regular file owned by the gate")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fd = fd
            self._identity = (st.st_dev, st.st_ino)
            fd = -1
            if start_worker and not cfg.events_rotation:
                self._thread = threading.Thread(target=self._worker, name="wcos-gate-events", daemon=True)
                self._thread.start()
        except (OSError, ValueError, RuntimeError):
            _close_quiet(fd)
            _close_quiet(self._fd)
            self._fd = -1
            self._thread = None
            print("WCOS-GATE warning: event output unavailable; gate continues", file=sys.stderr)

    def _drop_locked(self, count: int = 1) -> None:
        self.dropped += count
        self._unreported += count
        if self._health is not None:
            self._health.notify()

    def drop(self) -> None:
        with self._cond:
            self._drop_locked()

    def _read(self, path: str, limit: int = 16384) -> bytes:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise ValueError("process metadata too large")
        return data

    def _process_stat(self, pid: int) -> tuple[int, int]:
        data = self._read(os.path.join(self.proc_root, str(pid), "stat"))
        head, sep, tail = data.rpartition(b")")
        if not sep or int(head.split(b" ", 1)[0]) != pid:
            raise ValueError("invalid process stat")
        fields = tail.split()
        ppid, start = int(fields[1]), int(fields[19])
        if ppid < 0 or start < 0:
            raise ValueError("invalid process stat")
        return ppid, start

    def _check_pidfd(self, ev: FanEvent) -> None:
        if ev.pidfd == FAN_EPIDFD:
            raise ValueError("process identity unavailable")
        if ev.pidfd >= 0 and _pid_from_pidfd(ev.pidfd, self.proc_root) != ev.pid:
            raise ValueError("process identity changed")

    def _record(self, ev: FanEvent) -> dict:
        pid = ev.pid
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("invalid process id")
        self._check_pidfd(ev)
        ppid, start = self._process_stat(pid)
        base = os.path.join(self.proc_root, str(pid))
        uid = None
        status_pid = None
        for line in self._read(os.path.join(base, "status")).splitlines():
            if line.startswith(b"Uid:"):
                uid = int(line.split()[1])
            elif line.startswith(b"Pid:"):
                status_pid = int(line.split()[1])
        if uid is None or uid < 0 or status_pid != pid:
            raise ValueError("invalid process status")
        app_id = "unknown"
        for line in self._read(os.path.join(base, "cgroup")).decode("utf-8").splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
                for component in reversed(parts[2].split("/")):
                    if component.startswith("app-") and component.endswith(".scope"):
                        app_id = component
                        break
                break
        try:
            exe = os.readlink(os.path.join(base, "exe"))
        except FileNotFoundError:
            exe = ""
        except PermissionError:
            exe = ""
        path = os.readlink(os.path.join("/proc/self/fd", str(ev.fd)))
        after_ppid, after_start = self._process_stat(pid)
        self._check_pidfd(ev)
        if after_start != start:
            raise ValueError("process identity changed")
        rec = {
            "schema": "wcos.security.event.v1",
            "ts": time.time(),
            "source": "fanotify",
            "kind": "write",
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "app_id": _event_text(app_id),
            "exe": _event_text(exe),
            "path": _event_text(path),
            "dst_path": "",
            "seq": 0,
            "ring_drops": 0,
        }
        if self.process_identity:
            rec["process_start_time"] = start
            if not self._boot_id:
                try:
                    boot = self._read(os.path.join(self.proc_root, "sys", "kernel", "random", "boot_id"), 128)
                    boot_id = boot.decode("ascii").strip()
                    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id):
                        self._boot_id = boot_id
                except (OSError, ValueError):
                    pass
            if self._boot_id:
                rec["boot_id"] = self._boot_id
        # Leave room for the numeric counters added when the record is written.
        if len(self._encode(rec)) > EVENT_MAX_LINE - 64:
            raise ValueError("event record too large")
        return rec

    @staticmethod
    def _encode(rec: dict) -> bytes:
        return (json.dumps(rec, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")

    def submit(self, ev: FanEvent) -> None:
        try:
            if ev.pid == os.getpid():
                return
            if ev.fd >= 0 and self._identity is not None:
                try:
                    st = os.fstat(ev.fd)
                    if (st.st_dev, st.st_ino) == self._identity:
                        return
                    if self._health is not None and (st.st_dev, st.st_ino) == self._health.identity:
                        return
                    if self._rotation is not None and (st.st_dev, st.st_ino) in self._rotation.identities:
                        return
                except OSError:
                    pass
            with self._cond:
                if self._closed or self._fd < 0 or len(self._queue) >= self.capacity:
                    self._drop_locked()
                    return
            if ev.fd < 0:
                raise ValueError("missing event file")
            rec = self._record(ev)
            with self._cond:
                if self._closed or len(self._queue) >= self.capacity:
                    self._drop_locked()
                    return
                self._queue.append(rec)
                self._cond.notify()
        except Exception:
            self.drop()

    def _write_one(self, rec: dict) -> None:
        if self._rotation is None:
            self._write_record(rec)
            return
        self._rotation.lock()
        try:
            self._write_record(rec)
        finally:
            self._rotation.unlock()

    def _write_record(self, rec: dict) -> None:
        with self._cond:
            drops = self._unreported
            self._unreported = 0
        original_size = None
        try:
            rec = dict(rec)
            rec["seq"] = self._seq
            rec["ring_drops"] = drops
            data = self._encode(rec)
            original_size = os.fstat(self._fd).st_size
            if self._rotation is not None:
                if self._rotation.broken:
                    raise OSError(errno.EIO, "event rotation failed")
                if (original_size > 0 and len(data) <= EVENT_MAX_LINE
                        and len(data) <= EVENT_MAX_FILE
                        and original_size + len(data) > EVENT_MAX_FILE):
                    original_size = None
                    self._rotation.rotate()
                    original_size = os.fstat(self._fd).st_size
            if len(data) > EVENT_MAX_LINE or original_size + len(data) > EVENT_MAX_FILE:
                raise OSError(errno.EFBIG, "event output limit reached")
            view = memoryview(data)
            while view:
                n = os.write(self._fd, view)
                if n <= 0:
                    raise OSError(errno.EIO, "short event write")
                view = view[n:]
        except Exception as exc:
            failure = "output_full" if isinstance(exc, OSError) and exc.errno in (
                errno.EFBIG, errno.ENOSPC, errno.EDQUOT) else "write_failed"
            if original_size is not None:
                try:
                    if os.fstat(self._fd).st_size != original_size:
                        os.ftruncate(self._fd, original_size)
                except OSError:
                    pass
            with self._cond:
                self._unreported += drops
                if self._health is not None:
                    self.output_failures += 1
                    self.last_output_failure = failure
                self._drop_locked()
            return
        with self._cond:
            self.written += 1
            self._seq += 1

    def _release_files(self) -> None:
        fd = self._fd
        _close_quiet(fd)
        self._fd = -1
        if self._rotation is not None:
            self._rotation.close(fd)

    def flush(self) -> None:
        """Write currently queued records; used directly when no worker is running."""
        with self._write_lock:
            while True:
                with self._cond:
                    if not self._queue:
                        return
                    rec = self._queue.popleft()
                self._write_one(rec)

    def _worker(self) -> None:
        try:
            while True:
                with self._cond:
                    while not self._queue and not self._closed:
                        self._cond.wait()
                    if not self._queue and self._closed:
                        break
                self.flush()
        finally:
            with self._write_lock:
                with self._cond:
                    self._release_files()

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        else:
            try:
                self.flush()
            finally:
                self._release_files()
        with self._cond:
            dropped = self.dropped
            unreported = self._unreported
            pending = len(self._queue)
        if self._thread is not None and self._thread.is_alive():
            print(f"WCOS-GATE warning: event output shutdown timed out; queued={pending}", file=sys.stderr)
            if self._health is not None:
                with self._cond:
                    self.output_failures += 1
                    self.last_output_failure = "shutdown_timeout"
        if self._health is not None:
            try:
                self._health.close()
            except Exception:
                pass
        if dropped:
            print(f"WCOS-GATE event output dropped={dropped} unreported={unreported}", file=sys.stderr)


# ----------------------------------------------------------------------------- gate engine
@dataclasses.dataclass
class _InFlight:
    event_fd: int
    is_perm: bool
    base_key: tuple
    cacheable: bool
    deadline: float
    sock: socket.socket
    path: str
    pid: int
    started_at: float = 0.0
    recv_buf: bytearray = dataclasses.field(default_factory=bytearray)
    expected_len: int | None = None


class OpenGate:
    """Non-blocking fanotify event loop talking to the broker over a private AF_UNIX socket."""

    def __init__(
        self,
        cfg: GateConfig,
        fan_fd: int,
        *,
        system_dev: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        proc_root: str = "/proc",
        fs_type_fn: Callable[[int], int | None] = fstatfs_type,
        lease_fn: Callable[[int], bool] = has_no_writers,
        deny_callback: Callable[[dict], None] | None = None,
        write_response_fn: Callable[[int, bytes], None] | None = None,
        pending_fd: int | None = None,
        deny_log_fd: int | None = None,
        defer_pending_open: bool = False,
        defer_deny_log_open: bool = False,
        defer_events_out_open: bool = False,
        events_worker: bool = True,
        defer_events_health_open: bool = False,
    ):
        self.cfg = cfg
        self.fan_fd = fan_fd
        self.system_dev = system_dev
        self.clock = clock
        self.proc_root = proc_root
        self.fs_type_fn = fs_type_fn
        self.lease_fn = lease_fn
        self.deny_callback = deny_callback
        self._write_response_fn = write_response_fn or self._default_write_response
        self.cache = CleanCache(cfg.cache_entries)
        self.pending_store = PendingStore(
            cfg.pending_file, fd=pending_fd, defer_open=defer_pending_open
        )
        self._deny_log_fd: int = -1
        self._owns_deny_log_fd: bool = False
        if deny_log_fd is not None and deny_log_fd >= 0:
            self._deny_log_fd = deny_log_fd
            self._owns_deny_log_fd = False
        elif cfg.deny_log and not defer_deny_log_open:
            try:
                _check_safe_path(cfg.deny_log, "deny_log", check_final_symlink=True)
                if _is_readonly_ancestor(cfg.deny_log):
                    raise PermissionError(errno.EACCES, "deny_log directory is read-only")
                dfd = os.open(
                    cfg.deny_log,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_APPEND
                    | os.O_CLOEXEC
                    | os.O_NOFOLLOW
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_NOCTTY", 0),
                    0o600,
                )
                try:
                    if not stat.S_ISREG(os.fstat(dfd).st_mode):
                        os.close(dfd)
                        dfd = -1
                except OSError:
                    os.close(dfd)
                    dfd = -1
                self._deny_log_fd = dfd
                self._owns_deny_log_fd = dfd >= 0
            except (OSError, ValueError):
                self._deny_log_fd = -1
        self.defs_version = ""
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.fan_fd, selectors.EVENT_READ, data="fan")
        self.in_flight: dict[socket.socket, _InFlight] = {}
        self.bg_count = 0
        self.stats: collections.Counter = collections.Counter()
        self.denied_events: list[dict] = []
        self.slow_events: list[dict] = []
        self.marked_devs: dict[str, int] = {}
        self._stop = False
        self.event_output: GateEventOutput | None = None
        if cfg.events_out:
            try:
                health_args = {"defer_health": True} if defer_events_health_open else {}
                self.event_output = GateEventOutput(
                    cfg, proc_root, deferred=defer_events_out_open, start_worker=events_worker,
                    **health_args)
            except (OSError, ValueError):
                print("WCOS-GATE warning: invalid event output settings; gate continues", file=sys.stderr)
        elif cfg.events_health:
            print("WCOS-GATE warning: events_health requires events_out; gate continues", file=sys.stderr)


    def _default_write_response(self, fan_fd: int, payload: bytes) -> None:
        os.write(fan_fd, payload)

    def _respond(self, event_fd: int, allow: bool) -> None:
        try:
            self._write_response_fn(self.fan_fd, encode_response(event_fd, allow))
        except OSError:
            pass
        self.pending_store.remove(event_fd)

    def _log_deny(
        self,
        reason: str,
        path: str,
        pid: int,
        detections: list | None = None,
        *,
        elapsed_ms: int | None = None,
        deadline_ms: int | None = None,
    ) -> None:
        assert reason in DENY_REASONS, reason
        rec: dict = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": "deny",
            "reason": reason,
            "path": path,
            "pid": pid,
        }
        if elapsed_ms is not None:
            rec["elapsed_ms"] = elapsed_ms
        if deadline_ms is not None:
            rec["deadline_ms"] = deadline_ms
        if detections:
            rec["detections"] = detections
        self.denied_events.append(rec)
        if len(self.denied_events) > 512:
            del self.denied_events[:-512]
        line = json.dumps(rec, separators=(",", ":"), allow_nan=False)
        print(f"WCOS-GATE {line}", file=sys.stderr, flush=True)
        if self._deny_log_fd >= 0:
            try:
                os.write(self._deny_log_fd, (line + "\n").encode("utf-8"))
            except OSError:
                pass
        if self.deny_callback is not None:
            self.deny_callback(rec)

    def _log_slow_scan(
        self,
        verdict: str,
        path: str,
        pid: int,
        *,
        elapsed_ms: int,
        deadline_ms: int,
        bg: bool,
    ) -> None:
        rec = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": "slow_scan",
            "verdict": verdict,
            "elapsed_ms": elapsed_ms,
            "deadline_ms": deadline_ms,
            "bg": bg,
            "path": path,
            "pid": pid,
        }
        self.slow_events.append(rec)
        if len(self.slow_events) > 512:
            del self.slow_events[:-512]
        self.stats["slow_scans"] += 1
        line = json.dumps(rec, separators=(",", ":"), allow_nan=False)
        print(f"WCOS-GATE {line}", file=sys.stderr, flush=True)

    def deny_leftover_pending(self) -> int:
        """After a restart with an inherited fanotify fd, deny any opens the old gate hadn't answered."""
        leftovers = self.pending_store.load_leftovers()
        for old_fd in leftovers:
            try:
                self._write_response_fn(self.fan_fd, encode_response(old_fd, False))
            except OSError:
                pass
            self.stats["deny_restart"] += 1
            self._log_deny("scanner_down", "", 0)
        self.pending_store.clear()
        return len(leftovers)

    def clear_cache(self) -> None:
        self.cache.clear()

    def _can_cache_fd(self, fd: int) -> bool:
        ft = self.fs_type_fn(fd)
        return ft is not None and ft not in UNCACHEABLE_FS_TYPES

    def _handle_event(self, ev: FanEvent) -> None:
        output = self.event_output
        if output is None:
            self._handle_gate_event(ev)
            return
        if ev.mask & FAN_Q_OVERFLOW:
            output.drop()
        if not (ev.mask & FAN_CLOSE_WRITE):
            self._handle_gate_event(ev)
            return
        if ev.mask & FAN_OPEN_PERM:
            # Preserve the permission decision and answer it before recording anything.
            copies = []
            try:
                fd_copy = os.dup(ev.fd) if ev.fd >= 0 else FAN_NOFD
                if fd_copy >= 0:
                    copies.append(fd_copy)
                pidfd_copy = ev.pidfd
                if ev.pidfd >= 0:
                    pidfd_copy = os.dup(ev.pidfd)
                    copies.append(pidfd_copy)
            except OSError:
                for copied in copies:
                    _close_quiet(copied)
                output.drop()
                self._handle_gate_event(ev)
                return
            try:
                self._handle_gate_event(ev)
                output.submit(FanEvent(ev.mask, fd_copy, ev.pid, pidfd_copy))
            finally:
                for copied in copies:
                    _close_quiet(copied)
            return
        try:
            output.submit(ev)
        except Exception:
            pass
        self._handle_gate_event(ev)

    def _handle_gate_event(self, ev: FanEvent) -> None:
        is_perm = bool(ev.mask & FAN_OPEN_PERM)
        is_close_write = bool(ev.mask & FAN_CLOSE_WRITE)
        fd = ev.fd
        pidfd = ev.pidfd
        try:
            if fd < 0:
                return
            # Rule 1: only wcos.slice
            if not in_app_slice(ev.pid, pidfd, self.proc_root, self.cfg.slice_name):
                if is_perm:
                    self._respond(fd, True)
                    self.stats["allow_outside_slice"] += 1
                _close_quiet(fd)
                return
            try:
                st = os.fstat(fd)
            except OSError:
                if is_perm:
                    self._respond(fd, False)
                    self.stats["deny_scanner_down"] += 1
                    self._log_deny("scanner_down", "", ev.pid)
                _close_quiet(fd)
                return
            if not stat.S_ISREG(st.st_mode):
                if is_perm:
                    self._respond(fd, True)
                    self.stats["allow_non_regular"] += 1
                _close_quiet(fd)
                return
            # Rule 3: root-owned non-writable file on system filesystem
            if is_trusted_system_file(st, self.system_dev):
                if is_perm:
                    self._respond(fd, True)
                    self.stats["allow_system_file"] += 1
                _close_quiet(fd)
                return
            # Rule 2: only MZ or ELF by magic bytes
            if not is_executable_header(fd):
                if is_perm:
                    self._respond(fd, True)
                    self.stats["allow_non_exec"] += 1
                _close_quiet(fd)
                return

            base_key = stat_key_base(st)
            cacheable = self._can_cache_fd(fd)

            if is_perm:
                # Cache lookup only if fs is cacheable AND nobody holds a writer/writable mmap
                if cacheable and self.defs_version and self.cache.contains(base_key, self.defs_version):
                    if self.lease_fn(fd):
                        self._respond(fd, True)
                        self.stats["allow_cached"] += 1
                        _close_quiet(fd)
                        return
                    self.stats["cache_bypass_writer"] += 1
                self.pending_store.add(fd)
                self._dispatch_broker(fd, True, base_key, cacheable, ev.pid)
            elif is_close_write:
                if self.bg_count >= self.cfg.max_bg_scans:
                    self.stats["bg_dropped_busy"] += 1
                    _close_quiet(fd)
                    return
                self._dispatch_broker(fd, False, base_key, cacheable, ev.pid)
            else:
                _close_quiet(fd)
        finally:
            _close_quiet(pidfd)

    def _dispatch_broker(self, event_fd: int, is_perm: bool, base_key: tuple,
                         cacheable: bool, pid: int) -> None:
        path = fd_path_best_effort(event_fd, self.proc_root)
        started = self.clock()
        deadline_ms = max(0, int(round(self.cfg.deadline_s * 1000)))
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.setblocking(False)
            try:
                sock.connect(self.cfg.broker_socket)
            except BlockingIOError:
                pass
            sock.setblocking(True)
            sock.settimeout(min(1.0, max(0.05, self.cfg.deadline_s)))
            ipc.send_msg(sock, {"v": ipc.PROTO, "op": "scan_fd", "bg": not is_perm, "pid": pid}, fds=[event_fd])
            sock.setblocking(False)
            req = _InFlight(
                event_fd=event_fd,
                is_perm=is_perm,
                base_key=base_key,
                cacheable=cacheable,
                deadline=started + self.cfg.deadline_s,
                sock=sock,
                path=path,
                pid=pid,
                started_at=started,
            )
            self.sel.register(sock, selectors.EVENT_READ, data=req)
        except (OSError, ValueError, ipc.IpcError):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            if is_perm:
                elapsed_ms = max(0, int(round((self.clock() - started) * 1000)))
                self._respond(event_fd, False)
                self.stats["deny_scanner_down"] += 1
                self._log_deny(
                    "scanner_down", path, pid,
                    elapsed_ms=elapsed_ms, deadline_ms=deadline_ms,
                )
            else:
                self.stats["bg_error"] += 1
            _close_quiet(event_fd)
            return

        self.in_flight[sock] = req
        if not is_perm:
            self.bg_count += 1

    def _finish_inflight(self, req: _InFlight, verdict: str, defs_version: str = "",
                         detections: list | None = None, reason: str = "") -> None:
        try:
            self.sel.unregister(req.sock)
        except (KeyError, ValueError):
            pass
        self.in_flight.pop(req.sock, None)
        if not req.is_perm:
            self.bg_count = max(0, self.bg_count - 1)
        try:
            req.sock.close()
        except OSError:
            pass

        if defs_version:
            if self.defs_version and defs_version != self.defs_version:
                self.cache.clear()
            self.defs_version = defs_version

        elapsed_s = max(0.0, self.clock() - req.started_at) if req.started_at else 0.0
        elapsed_ms = max(0, int(round(elapsed_s * 1000)))
        deadline_ms = max(0, int(round(self.cfg.deadline_s * 1000)))
        slow_thresh = self.cfg.slow_warn_s if self.cfg.slow_warn_s > 0 else min(2.0, self.cfg.deadline_s * 0.5)
        try:
            if verdict == "clean":
                if req.is_perm:
                    self._respond(req.event_fd, True)
                    self.stats["allow_scanned"] += 1
                else:
                    self.stats["bg_clean"] += 1
                if slow_thresh > 0 and elapsed_s >= slow_thresh:
                    self._log_slow_scan(
                        "clean", req.path, req.pid,
                        elapsed_ms=elapsed_ms, deadline_ms=deadline_ms, bg=not req.is_perm,
                    )
                # Store in cache only if fs is cacheable, key unchanged, and read lease succeeds
                if req.cacheable and self.defs_version:
                    try:
                        st_after = os.fstat(req.event_fd)
                        if stat_key_base(st_after) == req.base_key and self.lease_fn(req.event_fd):
                            self.cache.put(req.base_key, self.defs_version)
                            self.stats["cache_put"] += 1
                    except OSError:
                        pass
            elif verdict == "malicious":
                if req.is_perm:
                    self._respond(req.event_fd, False)
                    self.stats["deny_malicious"] += 1
                    self._log_deny(
                        "malicious", req.path, req.pid, detections or [],
                        elapsed_ms=elapsed_ms, deadline_ms=deadline_ms,
                    )
                else:
                    self.stats["bg_malicious"] += 1
            else:
                deny_reason = reason if reason in DENY_REASONS else "scanner_down"
                if req.is_perm:
                    self._respond(req.event_fd, False)
                    self.stats[f"deny_{deny_reason}"] += 1
                    self._log_deny(
                        deny_reason, req.path, req.pid,
                        elapsed_ms=elapsed_ms, deadline_ms=deadline_ms,
                    )
                else:
                    self.stats["bg_error"] += 1
        finally:
            _close_quiet(req.event_fd)

    def _on_broker_readable(self, req: _InFlight) -> None:
        try:
            chunk = req.sock.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            self._finish_inflight(req, "error", reason="scanner_down")
            return
        if not chunk:
            self._finish_inflight(req, "error", reason="scanner_down")
            return
        req.recv_buf.extend(chunk)
        if req.expected_len is None and len(req.recv_buf) >= 4:
            (n,) = struct.unpack(">I", req.recv_buf[:4])
            if not (0 < n <= ipc.MAX_MSG):
                self._finish_inflight(req, "error", reason="scanner_down")
                return
            req.expected_len = n
        if req.expected_len is not None and len(req.recv_buf) >= 4 + req.expected_len:
            raw = bytes(req.recv_buf[4:4 + req.expected_len])
            try:
                obj = json.loads(raw.decode("utf-8"))
                if not isinstance(obj, dict):
                    raise ValueError("not dict")
            except (ValueError, UnicodeDecodeError):
                self._finish_inflight(req, "error", reason="scanner_down")
                return
            verdict = str(obj.get("verdict", "error"))
            defs_v = str(obj.get("defs_version", ""))
            dets = obj.get("detections") if isinstance(obj.get("detections"), list) else []
            self._finish_inflight(req, verdict, defs_version=defs_v, detections=dets)

    def _check_deadlines(self) -> None:
        now = self.clock()
        expired = [r for r in self.in_flight.values() if now >= r.deadline]
        for req in expired:
            self._finish_inflight(req, "error", reason="deadline_passed")

    def step(self, timeout: float = 0.1) -> int:
        """Process one selector cycle and deadlines. Returns number of events handled."""
        now = self.clock()
        wait = timeout
        for req in self.in_flight.values():
            rem = max(0.0, req.deadline - now)
            if rem < wait:
                wait = rem
        ready = self.sel.select(timeout=wait)
        handled = 0
        for key, _mask in ready:
            if key.data == "fan":
                try:
                    buf = os.read(self.fan_fd, 65536)
                except BlockingIOError:
                    continue
                except OSError as e:
                    if e.errno in (errno.EAGAIN, errno.EINTR):
                        continue
                    self._stop = True
                    break
                if not buf:
                    self._stop = True
                    break
                for ev in parse_events(buf):
                    self._handle_event(ev)
                    handled += 1
            else:
                self._on_broker_readable(key.data)
                handled += 1
        self._check_deadlines()
        return handled

    def refresh_marks(
        self,
        *,
        mark_fn: Callable[[int, str], None] = fanotify_mark_filesystem,
        stat_fn: Callable[[str], os.stat_result] = os.stat,
    ) -> list[str]:
        """Mark any configured mark_paths that appeared or changed device (DN-0006 late mounts).

        Skips paths sitting on system_dev (an unmounted mountpoint on the read-only system root)
        so a late mount onto that mountpoint is marked the moment its st_dev changes.
        Returns the list of paths newly marked in this call.
        """
        newly_marked: list[str] = []
        for p in self.cfg.mark_paths:
            try:
                st = stat_fn(p)
            except OSError:
                self.marked_devs.pop(p, None)
                continue
            dev = st.st_dev
            if self.system_dev is not None and dev == self.system_dev:
                self.marked_devs.pop(p, None)
                continue
            if self.marked_devs.get(p) == dev:
                continue
            mark_fn(self.fan_fd, p)
            self.marked_devs[p] = dev
            newly_marked.append(p)
            self.stats["marks_added"] += 1
        return newly_marked

    def close(self) -> None:
        for req in list(self.in_flight.values()):
            self._finish_inflight(req, "error", reason="scanner_down")
        try:
            self.sel.unregister(self.fan_fd)
        except (KeyError, ValueError):
            pass
        self.sel.close()
        self.pending_store.close()
        if self._owns_deny_log_fd and self._deny_log_fd >= 0:
            _close_quiet(self._deny_log_fd)
        self._deny_log_fd = -1
        self._owns_deny_log_fd = False
        if self.event_output is not None:
            try:
                self.event_output.close()
            except Exception:
                pass


# ----------------------------------------------------------------------------- CLI
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wcos_open_gate.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the scan-on-open gate (exits 0 immediately if disabled)")
    r.add_argument("--config", default="", help="JSON config file")
    r.add_argument("--enable", action="store_true", help="override enabled=false (for testing)")
    r.add_argument("--deadline", type=float, default=None, help="override open deadline in seconds")
    r.add_argument("--events-process-identity", action="store_true",
                   help="include process start time and boot ID in optional write events (disabled by default)")
    r.add_argument("--events-out", default=None, metavar="PATH",
                   help="write optional FAN_CLOSE_WRITE events to this absolute JSONL path (disabled by default)")
    r.add_argument("--events-rotation", action="store_true",
                   help="rotate optional event output through a bounded set of private segments (disabled by default)")
    r.add_argument("--events-segments", type=int, default=None, metavar="N",
                   help="number of retained event segments when rotation is enabled, 2 to 16 (default 4)")
    r.add_argument("--events-health", default=None, metavar="PATH",
                   help="write an optional private monitoring health record to this absolute path (disabled by default)")
    return p


def main(argv=None) -> int:
    os.umask(0o077)
    args = build_arg_parser().parse_args(argv)
    try:
        cfg = GateConfig.load(_check_safe_path(args.config, "--config", check_final_symlink=True)) if args.config is not None else GateConfig()
    except (OSError, ValueError, RecursionError) as exc:
        print(f"WCOS-GATE error: bad config: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    if args.enable:
        cfg.enabled = True
    if args.deadline is not None:
        if not math.isfinite(args.deadline) or args.deadline <= 0:
            print("WCOS-GATE error: --deadline must be > 0", file=sys.stderr)
            return 2
        cfg.deadline_s = float(args.deadline)
    if not cfg.enabled:
        print("WCOS-GATE disabled (off by default); exiting without setting fanotify marks", file=sys.stderr)
        return 0

    if args.events_process_identity:
        cfg.events_process_identity = True
    if args.events_out is not None:
        cfg.events_out = args.events_out
    if cfg.events_out or args.events_out is not None:
        try:
            _check_event_output_path(cfg, args.config)
        except (OSError, ValueError) as exc:
            print(f"WCOS-GATE error: bad event output: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2

    if args.events_rotation:
        cfg.events_rotation = True
    if args.events_segments is not None:
        if not 2 <= args.events_segments <= ROTATION_MAX_SEGMENTS:
            print("WCOS-GATE error: --events-segments must be between 2 and 16", file=sys.stderr)
            return 2
        cfg.events_segments = args.events_segments
    if cfg.events_rotation and cfg.events_out:
        for path in _rotation_paths(cfg.events_out, cfg.events_segments)[1:]:
            if args.config and os.path.realpath(path) == os.path.realpath(args.config):
                print("WCOS-GATE error: event rotation overlaps gate configuration", file=sys.stderr)
                return 2

    if args.events_health is not None:
        cfg.events_health = args.events_health
    if cfg.events_health or args.events_health is not None:
        try:
            _check_monitoring_health_path(cfg, args.config)
        except (OSError, ValueError):
            print("WCOS-GATE warning: invalid monitoring health settings; gate continues", file=sys.stderr)
            cfg.events_health = ""

    try:
        system_dev = os.stat(cfg.system_root).st_dev if cfg.system_root else None
    except OSError:
        system_dev = None

    inh = inherited_fds()
    fan_fd = inh.get("fanotify")
    inherited = fan_fd is not None
    pending_fd = inh.get("pending")
    deny_log_fd = inh.get("deny_log")
    defer_pending = False
    defer_deny_log = False
    if inherited:
        if cfg.pending_file and pending_fd is None and _path_on_marked_fs(cfg.pending_file, cfg.mark_paths):
            print("WCOS-GATE warning: skipping uninherited pending_file on marked fs to avoid self-deadlock", file=sys.stderr)
            defer_pending = True
        if cfg.deny_log and deny_log_fd is None and _path_on_marked_fs(cfg.deny_log, cfg.mark_paths):
            print("WCOS-GATE warning: skipping uninherited deny_log on marked fs to avoid self-deadlock", file=sys.stderr)
            defer_deny_log = True

    defer_events_out = bool(
        inherited and cfg.events_out and _path_on_marked_fs(cfg.events_out, cfg.mark_paths))

    defer_events_health = bool(
        inherited and cfg.events_health and _path_on_marked_fs(cfg.events_health, cfg.mark_paths))

    if fan_fd is None:
        try:
            fan_fd = fanotify_init(report_pidfd=True)
        except OSError as exc:
            print(f"WCOS-GATE error: fanotify_init failed: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2

    # Open pending_file and deny_log BEFORE refresh_marks() places FAN_OPEN_PERM marks.
    gate = OpenGate(
        cfg,
        fan_fd,
        system_dev=system_dev,
        pending_fd=pending_fd,
        deny_log_fd=deny_log_fd,
        defer_pending_open=defer_pending,
        defer_deny_log_open=defer_deny_log,
        defer_events_out_open=defer_events_out,
        **({"defer_events_health_open": True} if defer_events_health else {}),
    )
    if not inherited:
        sd_notify("FDSTORE=1\nFDNAME=fanotify", fds=[fan_fd])
        if gate.pending_store.fileno() >= 0:
            sd_notify("FDSTORE=1\nFDNAME=pending", fds=[gate.pending_store.fileno()])
        if gate._deny_log_fd >= 0:
            sd_notify("FDSTORE=1\nFDNAME=deny_log", fds=[gate._deny_log_fd])
    try:
        gate.refresh_marks()
    except OSError as exc:
        print(f"WCOS-GATE error: initial refresh_marks failed: {_scrub_user_path(exc)}", file=sys.stderr)
        gate.close()
        if not inherited:
            _close_quiet(fan_fd)
        return 2
    if inherited:
        gate.deny_leftover_pending()

    def _on_term(_sig, _frame):
        gate._stop = True

    def _on_hup(_sig, _frame):
        gate.clear_cache()
        try:
            gate.refresh_marks()
        except OSError as exc:
            print(f"WCOS-GATE warning: SIGHUP refresh_marks failed: {_scrub_user_path(exc)}", file=sys.stderr)

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)
    signal.signal(signal.SIGHUP, _on_hup)
    sd_notify("READY=1\nSTATUS=marks set")
    next_mount_check = time.monotonic() + 1.0
    try:
        while not gate._stop:
            gate.step(timeout=0.5)
            now = time.monotonic()
            if now >= next_mount_check:
                next_mount_check = now + 1.0
                try:
                    gate.refresh_marks()
                except OSError as exc:
                    print(f"WCOS-GATE warning: late-mount refresh_marks failed: {_scrub_user_path(exc)}", file=sys.stderr)
    finally:
        gate.close()
        if not inherited:
            _close_quiet(fan_fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
