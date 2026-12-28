#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-09) Privacy Indicators Monitor & State Feed.

Clean-room local watcher for active microphone, camera, and screen-capture
streams. Inspects PipeWire state (`pw-dump` JSON) and bounded xdg-desktop-portal
session descriptors, then exports a sanitized JSON snapshot (atomic file +
optional AF_UNIX local socket) for `wcos-shell` to display in the bar/tray.

Security & privacy invariants:
  - Offline-only, zero telemetry, zero TCP/UDP/internet sockets (AF_UNIX only).
  - Never records audio, video, or screen pixels — metadata only.
  - Fail-closed: malformed, oversized, symlinked, or missing probe inputs mark
    the affected probe `degraded` rather than silently reporting `idle`.
  - Redacts PII and token-like substrings from app names before export.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-privacy-indicators-v1"
SCHEMA_VERSION = 1

DEFAULT_STATE_PATH = "/run/wcos/privacy-indicators.json"
DEFAULT_SOCKET_PATH = "/run/wcos/privacy-indicators.sock"
DEFAULT_PORTAL_DIR = "/run/wcos/portal-sessions"

MAX_PW_DUMP_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap on pw-dump JSON
MAX_PORTAL_FILE_BYTES = 64 * 1024    # 64 KiB hard cap per portal session JSON
MAX_PORTAL_FILES = 64                # cap session files scanned per pass
MAX_APP_NAME_LEN = 128
MAX_ACTIVE_SESSIONS = 128

CHANNELS = ("microphone", "camera", "screen_capture")

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HOME_PATH_RE = re.compile(r"(?:/(?:home|Users|run/media|media|mnt)/[A-Za-z0-9._-]+|/root(?:[/\\][A-Za-z0-9._-]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[A-Za-z0-9._-]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SECRET_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{8,})\b"
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_app_label(raw: Any, fallback: str = "unknown-app") -> str:
    """Return a bounded, printable, PII/secret-redacted application label."""
    if not isinstance(raw, str):
        return fallback
    cleaned = _CTRL_RE.sub(" ", raw).strip()
    if not cleaned:
        return fallback
    cleaned = _SECRET_PREFIX_RE.sub("<redacted-token>", cleaned)
    cleaned = _EMAIL_RE.sub("<redacted-email>", cleaned)
    cleaned = _HOME_PATH_RE.sub("/home/<user>", cleaned)
    cleaned = _WIN_PATH_RE.sub(r"C:\\Users\\<user>", cleaned)
    cleaned = _IPV4_RE.sub("<redacted-ip>", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > MAX_APP_NAME_LEN:
        cleaned = cleaned[: MAX_APP_NAME_LEN - 3] + "..."
    return cleaned or fallback


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token!r}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)


def _parse_cli_path(raw: str | Path | None, label: str = "path") -> Path | None:
    if raw is None:
        return None
    raw_s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(raw_s, str) or not raw_s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_s):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    return Path(raw_s)


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\s\'\"`:;,)\]]+|/root(?:[/\\][^/\\\s\'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s\'\"`:;,)\]]+)",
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


_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _best_effort_chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _assert_writable_dir(path: Path, label: str = "directory") -> None:
    cur = os.path.abspath(os.fspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if not parent or parent == cur:
                return
            cur = parent
            continue
        except OSError as exc:
            raise PermissionError(errno.EACCES, f"cannot inspect {label} ({_scrub_user_path(cur)}): {_scrub_user_path(exc)}") from None
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor for {label}: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor for {label}: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(errno.EACCES, f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            flag = getattr(sv, "f_flag", None)
            if isinstance(flag, int) and (flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise PermissionError(errno.EROFS, f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _check_safe_path(path: Path, label: str = "path", *, allow_socket_leaf: bool = False) -> None:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"invalid {label}")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing parent-traversal {label}: {_scrub_user_path(path)}")
    for candidate in (os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        norm_c = "/" + candidate.lstrip("/") if candidate.startswith("/") else candidate
        if norm_c in ("/dev", "/proc", "/sys") or norm_c.startswith(("/dev/", "/proc/", "/sys/")):
            raise ValueError(f"refusing system {label}: {_scrub_user_path(path)}")
    abs_p = Path(os.path.abspath(raw))
    cur = Path(abs_p.anchor)
    parts = abs_p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component for {label}: {_scrub_user_path(cur)}")
        is_leaf = idx == len(parts) - 1
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component for {label}: {_scrub_user_path(cur)}")
        if stat.S_ISSOCK(st.st_mode) and not (allow_socket_leaf and is_leaf):
            raise ValueError(f"refusing socket component for {label}: {_scrub_user_path(cur)}")
        if not is_leaf and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor for {label}: {_scrub_user_path(cur)}")


def _read_regular_bounded(path: Path, max_bytes: int) -> bytes:
    """Read a regular non-symlink file with O_NOFOLLOW, O_NONBLOCK and a strict byte cap."""
    _check_safe_path(path, "input path")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path.name}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, f"file is not readable: {path.name}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit: {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file stream exceeds {max_bytes} byte limit: {path.name}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class ActiveSession:
    channel: str
    app_name: str
    binary: str
    pid: int | None
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "app_name": self.app_name,
            "binary": self.binary,
            "pid": self.pid,
            "source": self.source,
        }


@dataclass
class ProbeResult:
    sessions: list[ActiveSession] = field(default_factory=list)
    status: str = "ok"  # "ok" | "degraded"
    reason: str = ""


def _classify_pipewire_node(obj: dict[str, Any]) -> ActiveSession | None:
    """Classify a single PipeWire:Interface:Node object if it is actively capturing."""
    if obj.get("type") != "PipeWire:Interface:Node":
        return None
    info = obj.get("info")
    if not isinstance(info, dict):
        return None
    if info.get("state") != "running":
        return None
    props = info.get("props")
    if not isinstance(props, dict):
        return None

    media_class = str(props.get("media.class") or "")
    media_role = str(props.get("media.role") or "").lower()
    node_name = str(props.get("node.name") or "")
    app_name_raw = (
        props.get("application.name")
        or props.get("node.description")
        or node_name
        or "unknown-app"
    )
    binary_raw = props.get("application.process.binary") or node_name or "unknown"
    pid_raw = props.get("application.process.id")
    pid: int | None = None
    if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw > 0:
        pid = pid_raw
    elif isinstance(pid_raw, str) and pid_raw.isdigit() and int(pid_raw) > 0:
        pid = int(pid_raw)

    channel: str | None = None
    if media_class == "Stream/Input/Audio":
        channel = "microphone"
    elif media_class == "Stream/Input/Video":
        lower_hint = f"{node_name} {app_name_raw} {media_role}".lower()
        if "screencast" in lower_hint or "screen" in lower_hint or "portal" in lower_hint:
            channel = "screen_capture"
        else:
            channel = "camera"
    elif media_class == "Video/Source" and (
        "screencast" in node_name.lower() or "xdg-desktop-portal" in str(binary_raw).lower()
    ):
        channel = "screen_capture"

    if channel is None:
        return None

    return ActiveSession(
        channel=channel,
        app_name=sanitize_app_label(str(app_name_raw)),
        binary=sanitize_app_label(Path(str(binary_raw)).name, fallback="unknown"),
        pid=pid,
        source="pipewire",
    )


def parse_pipewire_dump(raw_bytes: bytes) -> ProbeResult:
    """Parse pw-dump JSON bytes into active microphone/camera/screen_capture sessions."""
    if len(raw_bytes) > MAX_PW_DUMP_BYTES:
        return ProbeResult(status="degraded", reason="pw-dump payload exceeds size cap")
    try:
        data = _strict_json_loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ProbeResult(status="degraded", reason="malformed pw-dump JSON")
    if not isinstance(data, list):
        return ProbeResult(status="degraded", reason="pw-dump root is not a JSON list")

    sessions: list[ActiveSession] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        sess = _classify_pipewire_node(item)
        if sess is not None:
            sessions.append(sess)
            if len(sessions) >= MAX_ACTIVE_SESSIONS:
                break
    return ProbeResult(sessions=sessions, status="ok")


def probe_pipewire(pw_dump_path: Path | None = None) -> ProbeResult:
    """Read PipeWire state from an injected dump file or live `pw-dump` command."""
    if pw_dump_path is not None:
        try:
            raw = _read_regular_bounded(pw_dump_path, MAX_PW_DUMP_BYTES)
        except (OSError, ValueError) as exc:
            return ProbeResult(status="degraded", reason=f"pw-dump file error: {exc}")
        return parse_pipewire_dump(raw)

    try:
        proc = subprocess.run(
            ["pw-dump"],
            capture_output=True,
            check=False,
            timeout=5,
        )
    except FileNotFoundError:
        return ProbeResult(status="degraded", reason="pw-dump binary unavailable")
    except subprocess.TimeoutExpired:
        return ProbeResult(status="degraded", reason="pw-dump timed out")
    except OSError as exc:
        return ProbeResult(status="degraded", reason=f"pw-dump exec failed: {exc}")

    if proc.returncode != 0:
        return ProbeResult(status="degraded", reason=f"pw-dump exited {proc.returncode}")
    return parse_pipewire_dump(proc.stdout)


def probe_portal_sessions(portal_dir: Path | None) -> ProbeResult:
    """Inspect bounded local xdg-desktop-portal session JSON files (fail-closed)."""
    if portal_dir is None:
        return ProbeResult(status="ok")
    try:
        _check_safe_path(portal_dir, "portal_dir")
    except ValueError as exc:
        return ProbeResult(status="degraded", reason=str(exc))
    if not portal_dir.exists():
        return ProbeResult(status="ok")
    if not portal_dir.is_dir():
        return ProbeResult(status="degraded", reason="portal_dir is not a real directory")

    sessions: list[ActiveSession] = []
    degraded_reasons: list[str] = []
    try:
        entries = sorted(portal_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        return ProbeResult(status="degraded", reason=f"portal_dir unreadable: {exc.strerror or exc}")
    if len(entries) > MAX_PORTAL_FILES:
        degraded_reasons.append("portal_dir exceeded file cap")
        entries = entries[:MAX_PORTAL_FILES]

    for entry in entries:
        if entry.suffix != ".json":
            continue
        try:
            raw = _read_regular_bounded(entry, MAX_PORTAL_FILE_BYTES)
            obj = _strict_json_loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            degraded_reasons.append(f"{entry.name}: {exc}")
            continue
        if not isinstance(obj, dict):
            degraded_reasons.append(f"{entry.name}: root is not object")
            continue
        if obj.get("active") is not True:
            continue
        channel = obj.get("channel")
        if channel not in CHANNELS:
            degraded_reasons.append(f"{entry.name}: unknown channel")
            continue
        pid_raw = obj.get("pid")
        pid = pid_raw if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw > 0 else None
        sessions.append(
            ActiveSession(
                channel=channel,
                app_name=sanitize_app_label(obj.get("app_name")),
                binary=sanitize_app_label(obj.get("binary"), fallback="unknown"),
                pid=pid,
                source="portal",
            )
        )
        if len(sessions) >= MAX_ACTIVE_SESSIONS:
            break

    if degraded_reasons:
        return ProbeResult(
            sessions=sessions,
            status="degraded",
            reason="; ".join(degraded_reasons[:4]),
        )
    return ProbeResult(sessions=sessions, status="ok")


def _proc_camera_label(pid_fd: int, pid: int) -> str:
    """Read only the process name; never read command lines or open devices."""
    fallback = f"process {pid}"
    try:
        fd = os.open(
            "comm",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=pid_fd,
        )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return fallback
            data = os.read(fd, 256)
        finally:
            os.close(fd)
    except OSError:
        return fallback
    return sanitize_app_label(data.decode("utf-8", errors="replace"), fallback=fallback)


def probe_proc_cameras(proc_root: Path) -> ProbeResult:
    """Find processes holding video or ALSA capture devices by reading descriptor links."""
    sessions: list[ActiveSession] = []
    reasons: list[str] = []

    def degrade(reason: str) -> None:
        if reason not in reasons and len(reasons) < 4:
            reasons.append(reason)

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    raw = os.fspath(proc_root)
    if ".." in raw.split("/"):
        return ProbeResult(status="degraded", reason="proc-root contains parent traversal")
    try:
        root_fd = os.open(raw, flags)
    except OSError as exc:
        return ProbeResult(status="degraded", reason=f"proc-root unreadable: {exc.strerror or 'error'}")

    def gone(name: str) -> bool:
        try:
            os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        except OSError as exc:
            return exc.errno in (errno.ENOENT, errno.ESRCH)
        return False

    try:
        try:
            names = os.listdir(root_fd)
        except OSError as exc:
            return ProbeResult(status="degraded", reason=f"proc-root unreadable: {exc.strerror or 'error'}")

        pids: list[str] = []
        for name in names:
            if re.fullmatch(r"[0-9]+", name):
                if len(name) > 10:
                    degrade("proc-root contains an invalid process identifier")
                elif int(name) > 0:
                    pids.append(name)
        pids.sort(key=int)

        for name in pids:
            pid = int(name)
            pid_fd = None
            fd_dir = None
            channels: set[str] = set()
            capped = False
            try:
                try:
                    pid_fd = os.open(name, flags, dir_fd=root_fd)
                    fd_dir = os.open("fd", flags, dir_fd=pid_fd)
                    descriptors = os.listdir(fd_dir)
                except OSError as exc:
                    if not gone(name):
                        degrade(f"process {pid} descriptors unreadable: {exc.strerror or 'error'}")
                    continue

                for desc in descriptors:
                    if not re.fullmatch(r"[0-9]+", desc):
                        continue
                    try:
                        target = os.readlink(desc, dir_fd=fd_dir)
                    except OSError as exc:
                        if gone(name):
                            channels.clear()
                            break
                        if exc.errno in (errno.ENOENT, errno.ESRCH):
                            # The descriptor was closed while the process remained alive.
                            continue
                        degrade(f"process {pid} descriptor unreadable: {exc.strerror or 'error'}")
                        continue
                    if target.startswith("/dev/video") and "/" not in target[len("/dev/video"):]:
                        channels.add("camera")
                    elif re.fullmatch(r"/dev/snd/pcmC[0-9]+D[0-9]+c(?: \(deleted\))?", target):
                        channels.add("microphone")

                if channels and not gone(name):
                    label = _proc_camera_label(pid_fd, pid)
                    if not gone(name):
                        for channel in ("camera", "microphone"):
                            if channel not in channels:
                                continue
                            if len(sessions) >= MAX_ACTIVE_SESSIONS:
                                degrade("proc-root sessions reached session cap")
                                capped = True
                                break
                            sessions.append(
                                ActiveSession(
                                    channel=channel,
                                    app_name=label,
                                    binary=label,
                                    pid=pid,
                                    source="proc",
                                )
                            )
                            if len(sessions) >= MAX_ACTIVE_SESSIONS:
                                degrade("proc-root sessions reached session cap")
                                capped = True
                                break
            finally:
                if fd_dir is not None:
                    os.close(fd_dir)
                if pid_fd is not None:
                    os.close(pid_fd)
            if capped:
                break

        try:
            current = os.stat(raw, follow_symlinks=False)
            opened = os.fstat(root_fd)
            if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                degrade("proc-root changed during scan")
        except OSError as exc:
            degrade(f"proc-root unreadable: {exc.strerror or 'error'}")
    finally:
        os.close(root_fd)

    return ProbeResult(
        sessions=sessions,
        status="degraded" if reasons else "ok",
        reason="; ".join(reasons),
    )


def _process_session_key(session: ActiveSession) -> tuple[str, int] | None:
    """Identify camera and microphone sessions only by a known positive process ID."""
    pid = session.pid
    if (session.channel in ("camera", "microphone")
            and isinstance(pid, int) and not isinstance(pid, bool) and pid > 0):
        return (session.channel, pid)
    return None


def _deduplicate_with_proc(sessions: list[ActiveSession]) -> list[ActiveSession]:
    """Keep the first session when different sources report the same process and channel."""
    seen: set[tuple[str, str, int | None, str]] = set()
    first_sources: dict[tuple[str, int], str] = {}
    unique: list[ActiveSession] = []
    for session in sessions:
        exact = (session.channel, session.app_name, session.pid, session.source)
        if exact in seen:
            continue
        key = _process_session_key(session)
        if key is not None:
            if key in first_sources and first_sources[key] != session.source:
                continue
            first_sources[key] = session.source
        seen.add(exact)
        unique.append(session)
    return unique


def build_snapshot(
    pw_result: ProbeResult,
    portal_result: ProbeResult,
    timestamp_unix: int | None = None,
    proc_result: ProbeResult | None = None,
) -> dict[str, Any]:
    """Combine probe results into the canonical wcos-privacy-indicators-v1 snapshot."""
    ts = int(time.time()) if timestamp_unix is None else int(timestamp_unix)
    combined = pw_result.sessions + portal_result.sessions
    proc_status = proc_result.status if proc_result is not None else "ok"
    proc_reason = proc_result.reason if proc_result is not None else ""
    if proc_result is not None:
        combined = _deduplicate_with_proc(combined + proc_result.sessions)
        if len(combined) >= MAX_ACTIVE_SESSIONS:
            proc_status = "degraded"
            if len(combined) > MAX_ACTIVE_SESSIONS:
                proc_reason = "; ".join(r for r in (proc_reason, "snapshot exceeded session cap") if r)
            elif not proc_reason:
                proc_reason = "snapshot reached session cap"
    all_sessions = combined[:MAX_ACTIVE_SESSIONS]

    # Deduplicate by (channel, app_name, pid, source)
    seen: set[tuple[str, str, int | None, str]] = set()
    unique: list[ActiveSession] = []
    for s in all_sessions:
        key = (s.channel, s.app_name, s.pid, s.source)
        if key not in seen:
            seen.add(key)
            unique.append(s)

    by_channel: dict[str, list[dict[str, Any]]] = {ch: [] for ch in CHANNELS}
    for s in unique:
        by_channel[s.channel].append(s.to_dict())

    degraded = pw_result.status != "ok" or portal_result.status != "ok" or proc_status != "ok"
    any_active = any(bool(by_channel[ch]) for ch in CHANNELS)
    if any_active:
        overall_status = "active"
    elif degraded:
        overall_status = "degraded"
    else:
        overall_status = "idle"

    snapshot = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "timestamp_unix": ts,
        "telemetry_enabled": False,
        "status": overall_status,
        "indicators": {
            ch: {
                "active": bool(by_channel[ch]),
                "count": len(by_channel[ch]),
                "sessions": by_channel[ch],
            }
            for ch in CHANNELS
        },
        "probes": {
            "pipewire": {"status": pw_result.status, "reason": pw_result.reason},
            "portal": {"status": portal_result.status, "reason": portal_result.reason},
        },
    }
    if proc_result is not None:
        snapshot["probes"]["proc"] = {"status": proc_status, "reason": proc_reason}
    return snapshot


def validate_snapshot(obj: Any) -> list[str]:
    """Validate a wcos-privacy-indicators-v1 snapshot; return list of error strings."""
    errors: list[str] = []
    if not isinstance(obj, dict):
        return ["snapshot root must be a JSON object"]
    if obj.get("schema") != SCHEMA_ID:
        errors.append(f"schema must be {SCHEMA_ID!r}")
    if isinstance(obj.get("schema_version"), bool) or obj.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    if obj.get("telemetry_enabled") is not False:
        errors.append("telemetry_enabled must be false")
    if obj.get("status") not in ("active", "idle", "degraded"):
        errors.append("status must be 'active', 'idle', or 'degraded'")
    indicators = obj.get("indicators")
    if not isinstance(indicators, dict):
        errors.append("indicators must be an object")
    else:
        for ch in CHANNELS:
            entry = indicators.get(ch)
            if not isinstance(entry, dict):
                errors.append(f"missing indicator channel {ch!r}")
                continue
            if not isinstance(entry.get("active"), bool):
                errors.append(f"{ch}.active must be bool")
            sessions = entry.get("sessions")
            if not isinstance(sessions, list):
                errors.append(f"{ch}.sessions must be list")
            elif isinstance(entry.get("count"), bool) or entry.get("count") != len(sessions):
                errors.append(f"{ch}.count must equal len(sessions)")
    return errors


def write_snapshot_atomic(out_path: Path, snapshot: dict[str, Any], mode: int = 0o640) -> None:
    """Atomically write snapshot JSON without following symlinks on parent or target."""
    _check_safe_path(out_path, "snapshot path")
    if out_path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {_scrub_user_path(out_path)}")
    parent = out_path.parent
    _assert_writable_dir(parent, "snapshot directory")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(snapshot, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(parent / f".wcos-priv-{secrets.token_hex(6)}.tmp")
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_name, wflags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting privacy snapshot")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(out_path))
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def serve_unix_snapshot(
    socket_path: Path,
    snapshot: dict[str, Any],
    *,
    max_requests: int = 1,
    timeout_sec: float = 5.0,
) -> int:
    """Serve read-only JSON snapshots over a local AF_UNIX stream socket (no IP/TCP)."""
    _check_safe_path(socket_path, "socket path", allow_socket_leaf=True)
    if socket_path.exists():
        st = os.lstat(str(socket_path))
        if not stat.S_ISSOCK(st.st_mode):
            raise ValueError(f"refusing to unlink non-socket path: {_scrub_user_path(socket_path)}")
        socket_path.unlink()

    _assert_writable_dir(socket_path.parent, "socket directory")
    socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(snapshot, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    served = 0
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(socket_path))
        _best_effort_chmod(str(socket_path), 0o660)
        srv.listen(4)
        srv.settimeout(timeout_sec)
        while served < max_requests:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                break
            with conn:
                conn.settimeout(1.0)
                conn.sendall(payload)
            served += 1
    return served


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="privacy_indicators.py",
        description="WCOS P7-09 microphone, camera, and screen-capture active indicators monitor (offline, zero telemetry).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Collect current privacy indicators and emit JSON.")
    p_snap.add_argument("--pw-dump", type=str, default=None, help="Read pw-dump JSON from file instead of executing pw-dump.")
    p_snap.add_argument("--portal-dir", type=str, default=None, help="Directory of portal session JSON files.")
    p_snap.add_argument("--out", type=str, default=None, help="Write snapshot atomically to this path.")

    p_snap.add_argument("--proc-root", type=str, default=None, help="Optional process directory to inspect for directly opened camera and ALSA capture devices.")

    p_val = sub.add_parser("validate", help="Validate a wcos-privacy-indicators-v1 JSON file.")
    p_val.add_argument("path", type=str, help="Path to snapshot JSON file.")

    p_srv = sub.add_parser("serve", help="Serve one or more snapshots over a local AF_UNIX socket.")
    p_srv.add_argument("--socket", type=str, default=DEFAULT_SOCKET_PATH, help="AF_UNIX socket path.")
    p_srv.add_argument("--pw-dump", type=str, default=None, help="Optional pw-dump JSON file.")
    p_srv.add_argument("--portal-dir", type=str, default=None, help="Optional portal session dir.")
    p_srv.add_argument("--max-requests", type=int, default=1, help="Number of client reads before exiting.")
    p_srv.add_argument("--timeout", type=float, default=5.0, help="Accept timeout in seconds.")

    p_srv.add_argument("--proc-root", type=str, default=None, help="Optional process directory to inspect for directly opened camera and ALSA capture devices.")

    return parser


def _cli_snapshot(
    args: argparse.Namespace,
    pw: ProbeResult,
    portal: ProbeResult,
    output: Path | None,
) -> dict[str, Any]:
    if args.proc_root is None:
        return build_snapshot(pw, portal)
    proc_root = _parse_cli_path(args.proc_root, "proc-root path")
    assert proc_root is not None
    if output is not None:
        root = os.path.realpath(proc_root)
        dest = os.path.realpath(output)
        if dest == root or dest.startswith(root.rstrip("/") + "/"):
            raise ValueError("refusing to write privacy indicator output inside proc-root")
    return build_snapshot(pw, portal, proc_result=probe_proc_cameras(proc_root))


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "snapshot":
        try:
            pw_dump = _parse_cli_path(args.pw_dump, "pw-dump path")
            portal_dir = _parse_cli_path(args.portal_dir, "portal-dir path")
            out_path = _parse_cli_path(args.out, "snapshot path")
            pw = probe_pipewire(pw_dump)
            portal = probe_portal_sessions(portal_dir)
            snap = _cli_snapshot(args, pw, portal, out_path)
            if out_path is not None:
                write_snapshot_atomic(out_path, snap)
            else:
                print(json.dumps(snap, indent=2, sort_keys=True, allow_nan=False))
        except (OSError, ValueError) as exc:
            print(f"error: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "validate":
        try:
            val_path = _parse_cli_path(args.path, "snapshot path")
            assert val_path is not None
            raw = _read_regular_bounded(val_path, MAX_PW_DUMP_BYTES)
            obj = _strict_json_loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"invalid: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        errs = validate_snapshot(obj)
        if errs:
            for e in errs:
                print(f"invalid: {e}", file=sys.stderr)
            return 1
        print("OK")
        return 0

    if args.cmd == "serve":
        try:
            sock_path = _parse_cli_path(args.socket, "socket path")
            assert sock_path is not None
            pw_dump = _parse_cli_path(args.pw_dump, "pw-dump path")
            portal_dir = _parse_cli_path(args.portal_dir, "portal-dir path")
            pw = probe_pipewire(pw_dump)
            portal = probe_portal_sessions(portal_dir)
            snap = _cli_snapshot(args, pw, portal, sock_path)
            serve_unix_snapshot(
                sock_path,
                snap,
                max_requests=max(1, args.max_requests),
                timeout_sec=max(0.1, args.timeout),
            )
        except (OSError, ValueError) as exc:
            print(f"error: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
