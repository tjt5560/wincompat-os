#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-26) — App Activity Receipts Engine & CLI.

Clean-room, offline-only, bounded local-only ring buffer recording high-level
per-app security and privacy events (schema ``wcos-app-receipt-v1``).

Design invariants:
- Bounded local-only JSONL ring buffer capped at ``10 MiB`` by default
  (configurable for tests), rotated/trimmed atomically with mode ``0640``.
- Refuses symlinks on both the receipts directory and ring-buffer file.
- Records high-level summaries only (``device_access``, ``permission_denied``,
  ``scan_verdict``, ``sandbox_run``, ``file_touch_summary``, ``network_egress``)
  — never keystrokes, audio, video, or raw file contents.
- Mandatory PII & token redaction on every string field before writing to disk.
- Per-app query, retention pruning (default 7 days), and one-click clear.
- Zero network I/O, zero telemetry. ``wcos_dbus`` loads this module only when
  ``receipts_store`` is enabled; ``engine_worker`` does not import it.
"""

from __future__ import annotations

import argparse
import fcntl
import functools
import errno
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-app-receipt-v1"
SCHEMA_VERSION = 1
DEFAULT_RECEIPTS_PATH = Path("/var/lib/wcos-security/receipts/receipts.jsonl")
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB ring buffer cap
DEFAULT_RETENTION_DAYS = 7
MAX_SUMMARY_LEN = 240
MAX_LABEL_LEN = 128

EVENT_TYPES = frozenset(
    {
        "device_access",
        "permission_denied",
        "scan_verdict",
        "sandbox_run",
        "file_touch_summary",
        "network_egress",
    }
)
VALID_OUTCOMES = frozenset({"allowed", "denied", "started", "stopped", "clean", "quarantined", "info"})

APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HOME_PATH_RE = re.compile(
    r"((?:/home|/Users|/run/media|/media|/mnt)/[A-Za-z0-9._-]+|/root(?:[/\\][A-Za-z0-9._-]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\\\?|/)Users(?:\\\\?|/)[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|glpat|sk|pk|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9]{10,}\b")


def scrub_text(raw: Any, max_len: int = MAX_SUMMARY_LEN) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in raw).strip()
    cleaned = _EMAIL_RE.sub("<redacted-email>", cleaned)
    if "%" in cleaned or "\\" in cleaned or "&" in cleaned:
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
            sub = _HOME_PATH_RE.sub("<redacted-path>", dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _HOME_PATH_RE.sub("<redacted-path>", norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        cleaned = re.sub(r"\S+", _pct_tok, cleaned)
    cleaned = _HOME_PATH_RE.sub("<redacted-path>", cleaned)
    cleaned = _IPV4_RE.sub("<redacted-ip>", cleaned)
    cleaned = _TOKEN_RE.sub("<redacted-token>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def normalize_app_id(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("app_id must be a string")
    aid = raw.strip().lower()
    if not APP_ID_RE.match(aid):
        raise ValueError(f"invalid app_id: {raw!r}")
    return aid


def build_receipt(
    *,
    app_id: str,
    app_name: str,
    event_type: str,
    resource: str,
    outcome: str,
    summary: str,
    timestamp_unix: int | None = None,
) -> dict[str, Any]:
    aid = normalize_app_id(app_id)
    if event_type not in EVENT_TYPES:
        raise ValueError(f"invalid event_type: {event_type!r}")
    if outcome not in VALID_OUTCOMES:
        raise ValueError(f"invalid outcome: {outcome!r}")
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "timestamp_unix": int(time.time()) if timestamp_unix is None else int(timestamp_unix),
        "app_id": aid,
        "app_name": scrub_text(app_name, max_len=MAX_LABEL_LEN) or aid,
        "event_type": event_type,
        "resource": scrub_text(resource, max_len=64) or "unknown",
        "outcome": outcome,
        "summary": scrub_text(summary, max_len=MAX_SUMMARY_LEN),
    }


def validate_receipt(rec: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(rec, dict):
        return ["receipt must be a JSON object"]
    if rec.get("schema") != SCHEMA_ID:
        errs.append(f"schema must be {SCHEMA_ID!r}")
    if rec.get("schema_version") != SCHEMA_VERSION:
        errs.append(f"schema_version must be {SCHEMA_VERSION}")
    if rec.get("telemetry_enabled") is not False:
        errs.append("telemetry_enabled must be false")
    ts = rec.get("timestamp_unix")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        errs.append("timestamp_unix must be a non-negative int")
    aid = rec.get("app_id")
    if not isinstance(aid, str) or not APP_ID_RE.match(aid):
        errs.append("invalid app_id")
    if rec.get("event_type") not in EVENT_TYPES:
        errs.append("invalid event_type")
    if rec.get("outcome") not in VALID_OUTCOMES:
        errs.append("invalid outcome")
    for field in ("app_name", "resource", "summary"):
        if field in rec and not isinstance(rec[field], str):
            errs.append(f"{field} must be a string")
    allowed_keys = {
        "schema",
        "schema_version",
        "telemetry_enabled",
        "timestamp_unix",
        "app_id",
        "app_name",
        "event_type",
        "resource",
        "outcome",
        "summary",
    }
    extra = sorted(set(rec.keys()) - allowed_keys)
    if extra:
        errs.append(f"unexpected fields: {', '.join(extra)}")
    return errs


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


def _parse_cli_path(raw: str | Path) -> Path:
    if isinstance(raw, Path):
        raw_s = str(raw)
    elif isinstance(raw, str):
        raw_s = raw
    else:
        raise ValueError("invalid receipts path")
    if not raw_s.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("receipts path must be non-empty and free of control characters")
    return Path(raw_s)


_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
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


def _assert_writable_dir(dir_path: Path, label: str = "receipts_dir") -> None:
    cur = Path(os.path.abspath(str(dir_path)))
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(dir_path)}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlinked {label} ancestor: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory {label} ancestor: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise PermissionError(f"read-only {label} (0o555/no write bits): {_scrub_user_path(cur)}")
        if hasattr(os, "statvfs"):
            try:
                stv = os.statvfs(cur)
            except OSError:
                stv = None
            if stv is not None and isinstance(getattr(stv, "f_flag", None), int) and (stv.f_flag & getattr(os, "ST_RDONLY", 1)):
                raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(str(cur), os.W_OK | os.X_OK):
            raise PermissionError(f"{label} is not writable: {_scrub_user_path(cur)}")
        return


def _reject_system_path(path: Path) -> None:
    raw = str(path)
    if not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("invalid receipts path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing parent-traversal path: {_scrub_user_path(path)}")
    raw_norm = raw.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for candidate in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        if candidate in ("/dev", "/proc", "/sys") or candidate.startswith(("/dev/", "/proc/", "/sys/")):
            raise ValueError(f"refusing system path: {_scrub_user_path(path)}")
    try:
        st_self = os.lstat(raw)
    except (FileNotFoundError, NotADirectoryError):
        st_self = None
    if st_self is not None:
        if stat.S_ISLNK(st_self.st_mode):
            raise ValueError(f"refusing symlinked receipts path: {_scrub_user_path(path)}")
        if stat.S_ISFIFO(st_self.st_mode) or stat.S_ISSOCK(st_self.st_mode) or stat.S_ISBLK(st_self.st_mode) or stat.S_ISCHR(st_self.st_mode):
            raise ValueError(f"refusing special file receipts path: {_scrub_user_path(path)}")
    cur = Path(os.path.abspath(raw)).parent
    seen: set[str] = set()
    while str(cur) not in seen:
        seen.add(str(cur))
        try:
            st_cur = os.lstat(str(cur))
        except (FileNotFoundError, NotADirectoryError):
            st_cur = None
        if st_cur is not None:
            if stat.S_ISLNK(st_cur.st_mode):
                raise ValueError(f"refusing symlinked receipts ancestor: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st_cur.st_mode):
                raise ValueError(f"refusing non-directory receipts ancestor: {_scrub_user_path(cur)}")
        if cur.parent == cur:
            break
        cur = cur.parent


def _read_lines_no_follow(path: Path, max_bytes: int) -> list[bytes]:
    _reject_system_path(path)
    if not path.exists():
        return []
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
            raise ValueError(f"not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"receipts file is unreadable (mode 000): {_scrub_user_path(path)}")
        cap = max_bytes * 2
        if st.st_size > cap:
            raise ValueError(f"receipts file unexpectedly large: {st.st_size} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise ValueError(f"receipts stream exceeds cap: {cap} bytes")
            chunks.append(chunk)
        return [ln for ln in b"".join(chunks).splitlines() if ln.strip()]
    finally:
        os.close(fd)


RECEIPT_TRANSACTION_XATTR = "user.wcos.receipt_transactions"


def _receipt_transactions(path: Path) -> dict[str, str]:
    """Read commit markers stored atomically with the receipt file."""
    if not hasattr(os, "getxattr"):
        return {}
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return {}
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("receipts path is not a regular file")
        try:
            raw = os.getxattr(fd, RECEIPT_TRANSACTION_XATTR)
        except OSError as exc:
            if exc.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                return {}
            raise
    finally:
        os.close(fd)
    try:
        data = json.loads(raw.decode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid receipt transaction markers") from exc
    if not isinstance(data, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError("invalid receipt transaction markers")
    return data


def _write_lines_atomic(path: Path, lines: list[bytes], mode: int = 0o640, *,
                        transactions: dict[str, str] | None = None,
                        prepare: Any = None) -> None:
    _reject_system_path(path)
    if path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {path}")
    _assert_writable_dir(path.parent, "receipts_dir")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = b"".join(ln.rstrip(b"\r\n") + b"\n" for ln in lines)
    if transactions is None:
        transactions = _receipt_transactions(path)
    fd, tmp_name = tempfile.mkstemp(prefix=".wcos-receipts-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as chmod_err:
            if chmod_err.errno not in (
                errno.EPERM,
                errno.EOPNOTSUPP,
                getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                errno.EINVAL,
            ):
                raise
        if payload:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while persisting receipts")
                written += n
        if transactions:
            try:
                os.setxattr(fd, RECEIPT_TRANSACTION_XATTR,
                            json.dumps(transactions, sort_keys=True, separators=(",", ":")).encode("ascii"))
                marked = True
            except OSError as exc:
                if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
                    raise
                marked = False
        else:
            marked = False
        if prepare is not None:
            st = os.fstat(fd)
            info: dict[str, Any] = {"marked": marked, "dev": st.st_dev, "ino": st.st_ino}
            if not marked:
                try:
                    previous = os.lstat(path)
                except FileNotFoundError:
                    info["previous"] = None
                else:
                    info["previous"] = [previous.st_dev, previous.st_ino]
            prepare(info)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(path))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def _trim_to_cap(lines: list[bytes], max_bytes: int) -> list[bytes]:
    if max_bytes <= 0:
        return []
    kept: list[bytes] = []
    total = 0
    for ln in reversed(lines):
        size = len(ln) + 1
        if total + size > max_bytes:
            break
        kept.append(ln)
        total += size
    kept.reverse()
    return kept


def _serialized_receipts(fn):
    """Serialize receipt store changes made through this module."""
    @functools.wraps(fn)
    def wrapper(path: Path, *args, **kwargs):
        fd = -1
        try:
            parent = Path(path).parent
            fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                         | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except (OSError, TypeError, ValueError):
            fd = -1
        try:
            if fd >= 0:
                fcntl.flock(fd, fcntl.LOCK_EX)
            return fn(path, *args, **kwargs)
        finally:
            if fd >= 0:
                os.close(fd)
    return wrapper


@_serialized_receipts
def append_receipt(
    path: Path,
    receipt: dict[str, Any],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    errs = validate_receipt(receipt)
    if errs:
        raise ValueError(f"invalid receipt: {'; '.join(errs)}")
    encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) + 1 > max_bytes:
        raise ValueError("single receipt exceeds ring buffer max_bytes")
    lines = _read_lines_no_follow(path, max_bytes=max_bytes)
    lines.append(encoded)
    trimmed = _trim_to_cap(lines, max_bytes)
    _write_lines_atomic(path, trimmed)
    return receipt


def receipt_batch_applied(path: Path, stream: str, transaction: str, prepared: dict | None) -> bool:
    _reject_system_path(path)
    if _receipt_transactions(path).get(stream) == transaction:
        return True
    if prepared and not prepared.get("marked"):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            current = None
        else:
            if (st.st_dev, st.st_ino) == (prepared.get("dev"), prepared.get("ino")):
                return True
            current = [st.st_dev, st.st_ino]
        if "previous" in prepared and current != prepared["previous"]:
            raise ValueError("receipt store changed during recovery; cannot determine whether receipts were written")
    return False


@_serialized_receipts
def append_receipt_batch(
    path: Path,
    receipts: list[dict[str, Any]],
    *,
    stream: str,
    transaction: str,
    prepare: Any = None,
) -> tuple[int, int]:
    """Atomically append a rotated consumer batch and its recovery marker."""
    encoded: list[bytes] = []
    failed = 0
    for receipt in receipts:
        if validate_receipt(receipt):
            failed += 1
            continue
        data = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(data) + 1 > DEFAULT_MAX_BYTES:
            failed += 1
            continue
        encoded.append(data)
    if not encoded:
        return 0, failed
    lines = _read_lines_no_follow(path, max_bytes=DEFAULT_MAX_BYTES)
    lines.extend(encoded)
    markers = _receipt_transactions(path)
    markers[stream] = transaction
    if len(markers) > 64:
        raise ValueError("too many receipt transaction markers")
    _write_lines_atomic(path, _trim_to_cap(lines, DEFAULT_MAX_BYTES),
                        transactions=markers, prepare=prepare)
    dfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return len(encoded), failed


@_serialized_receipts
def finish_receipt_batch(path: Path, stream: str, transaction: str) -> None:
    """Remove a completed batch marker without changing receipt contents."""
    _reject_system_path(path)
    if not hasattr(os, "getxattr"):
        return
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        markers = _receipt_transactions(path)
        if markers.get(stream) != transaction:
            return
        del markers[stream]
        if markers:
            os.setxattr(fd, RECEIPT_TRANSACTION_XATTR,
                        json.dumps(markers, sort_keys=True, separators=(",", ":")).encode("ascii"))
        else:
            os.removexattr(fd, RECEIPT_TRANSACTION_XATTR)
    finally:
        os.close(fd)


def query_receipts(
    path: Path,
    *,
    app_id: str | None = None,
    event_type: str | None = None,
    since_unix: int | None = None,
    limit: int = 100,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> list[dict[str, Any]]:
    aid = normalize_app_id(app_id) if app_id is not None else None
    if event_type is not None and event_type not in EVENT_TYPES:
        raise ValueError(f"invalid event_type: {event_type!r}")
    lines = _read_lines_no_follow(path, max_bytes=max_bytes)
    results: list[dict[str, Any]] = []
    for ln in lines:
        try:
            rec = _strict_json_loads(ln.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if validate_receipt(rec):
            continue
        if aid is not None and rec["app_id"] != aid:
            continue
        if event_type is not None and rec["event_type"] != event_type:
            continue
        if since_unix is not None and rec["timestamp_unix"] < since_unix:
            continue
        results.append(rec)
    results.sort(key=lambda r: r["timestamp_unix"], reverse=True)
    return results[: max(0, limit)]


@_serialized_receipts
def prune_receipts(
    path: Path,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now_unix: int | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> int:
    if retention_days < 0:
        raise ValueError("retention_days must be >= 0")
    now = int(time.time()) if now_unix is None else int(now_unix)
    cutoff = now - (retention_days * 86400)
    lines = _read_lines_no_follow(path, max_bytes=max_bytes)
    kept: list[bytes] = []
    removed = 0
    for ln in lines:
        try:
            rec = _strict_json_loads(ln.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            removed += 1
            continue
        if validate_receipt(rec) or rec["timestamp_unix"] < cutoff:
            removed += 1
            continue
        kept.append(ln)
    if path.exists():
        _write_lines_atomic(path, _trim_to_cap(kept, max_bytes))
    return removed


@_serialized_receipts
def clear_receipts(path: Path) -> bool:
    _reject_system_path(path)
    if path.is_symlink():
        raise ValueError(f"refusing symlinked receipts file: {path}")
    if path.parent.is_symlink():
        raise ValueError(f"refusing symlinked receipts dir: {path.parent}")
    if not path.exists():
        return False
    _write_lines_atomic(path, [])
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="app_receipts.py",
        description="WCOS P7-26 clean-room local app activity receipts ring buffer & CLI.",
    )
    parser.add_argument("--path", type=str, default=str(DEFAULT_RECEIPTS_PATH), help="Receipts JSONL path.")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Ring buffer byte cap.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rec = sub.add_parser("record", help="Append one redacted activity receipt.")
    p_rec.add_argument("--app-id", required=True)
    p_rec.add_argument("--app-name", required=True)
    p_rec.add_argument("--event-type", required=True, choices=sorted(EVENT_TYPES))
    p_rec.add_argument("--resource", required=True)
    p_rec.add_argument("--outcome", required=True, choices=sorted(VALID_OUTCOMES))
    p_rec.add_argument("--summary", required=True)

    p_q = sub.add_parser("query", help="Query receipts (newest first) as JSON.")
    p_q.add_argument("--app-id")
    p_q.add_argument("--event-type", choices=sorted(EVENT_TYPES))
    p_q.add_argument("--limit", type=int, default=100)

    p_pr = sub.add_parser("prune", help="Prune receipts older than retention window.")
    p_pr.add_argument("--retention-days", type=int, default=DEFAULT_RETENTION_DAYS)

    sub.add_parser("clear", help="One-click clear all receipts.")

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        args.path = _parse_cli_path(args.path)
        if args.max_bytes < 1 or args.max_bytes > 128 * 1024 * 1024:
            raise ValueError("--max-bytes must be between 1 and 134217728")
        if args.cmd == "query" and (args.limit < 1 or args.limit > 10000):
            raise ValueError("--limit must be between 1 and 10000")
        if args.cmd == "prune" and (args.retention_days < 0 or args.retention_days > 3650):
            raise ValueError("--retention-days must be between 0 and 3650")
        return _dispatch_cli(args)
    except (OSError, ValueError) as exc:
        msg = _scrub_user_path(exc)
        print(f"app-receipts: {msg}", file=sys.stderr)
        return 2


def _dispatch_cli(args: argparse.Namespace) -> int:
    if args.cmd == "record":
        rec = build_receipt(
            app_id=args.app_id,
            app_name=args.app_name,
            event_type=args.event_type,
            resource=args.resource,
            outcome=args.outcome,
            summary=args.summary,
        )
        append_receipt(args.path, rec, max_bytes=args.max_bytes)
        print(json.dumps(rec, indent=2, sort_keys=True, allow_nan=False))
        return 0
    if args.cmd == "query":
        rows = query_receipts(
            args.path,
            app_id=args.app_id,
            event_type=args.event_type,
            limit=args.limit,
            max_bytes=args.max_bytes,
        )
        print(json.dumps({"schema": SCHEMA_ID, "count": len(rows), "receipts": rows}, indent=2, sort_keys=True, allow_nan=False))
        return 0
    if args.cmd == "prune":
        removed = prune_receipts(args.path, retention_days=args.retention_days, max_bytes=args.max_bytes)
        print(json.dumps({"removed": removed}, indent=2, sort_keys=True, allow_nan=False))
        return 0
    if args.cmd == "clear":
        cleared = clear_receipts(args.path)
        print(json.dumps({"cleared": cleared}, indent=2, sort_keys=True, allow_nan=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
