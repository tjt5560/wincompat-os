#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline Security Center UI v1 local status aggregator (M2).

Aggregates local protection/degraded state, signed definition version and expiry,
quarantine summary, behavioural alert summary (via behavioural_cli.read_alert_log),
active exclusions counts, and explicit `telemetry_enabled: false` into a clean
versioned JSON document.

Properties:
- Strictly offline: zero network I/O, zero external uploads, no ads/upsell.
- Strictly read-only: never mutates definition slots, quarantine, or logs.
- Fail-closed: missing/unreadable broker state or missing/corrupt definitions
  surface as `overall: "degraded"` with machine-readable `reasons`.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import re
import stat
import sys
import time
from typing import Any, Callable

PROTO_DIR = os.path.dirname(os.path.abspath(__file__))
if PROTO_DIR not in sys.path:
    sys.path.insert(0, PROTO_DIR)

import behavioural_cli as bcli
import crash_rollback as cr
import definitions as defs
import quarantine as quar
import wcos_dbus as wd

SCHEMA_NAME = "wcos.security_center.status.v1"
SCHEMA_VERSION = 1
MAX_CONFIG_BYTES = 1 << 20  # 1 MiB cap for local JSON status/config inputs
DEFAULT_RECENT_LIMIT = 10
MAX_RECENT_LIMIT = 100
VALID_PROTECTION_STATES = ("ready", "degraded", "unavailable")


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _check_safe_path(path: str, label: str = "path", *, check_final_symlink: bool = False) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in path.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    for cand in (os.path.normpath(absp), os.path.realpath(absp)):
        norm_c = "/" + cand.lstrip("/") if cand.startswith("/") else cand
        for root in _FORBIDDEN_ROOTS:
            if norm_c == root or norm_c.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(cand)}")
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode) and (check_final_symlink or idx < len(parts) - 1):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return absp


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


def _open_regular_nofollow(path: str, max_bytes: int = MAX_CONFIG_BYTES) -> bytes:
    """Open a regular file without following symlinks and read up to max_bytes."""
    safe = _check_safe_path(path, "file", check_final_symlink=False)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(safe, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(errno.EACCES, "file is not readable")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_json_file(path: str) -> dict[str, Any]:
    raw = _open_regular_nofollow(path)
    obj = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=defs._no_dups,
        parse_constant=bcli._reject_json_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    return obj


def summarize_protection(
    broker_status: dict[str, Any] | None = None,
    broker_status_path: str | None = None,
) -> dict[str, Any]:
    """Summarize protection/degraded state (fail-closed if missing or invalid)."""
    src = broker_status
    if src is None and broker_status_path:
        try:
            src = _load_json_file(broker_status_path)
        except OSError as exc:
            reason = "broker_status_missing" if exc.errno == errno.ENOENT else "broker_status_unreadable"
            return {
                "state": "unavailable",
                "degraded": True,
                "degraded_reason": reason,
                "fail_closed": True,
                "capabilities": [],
            }
        except (ValueError, UnicodeDecodeError):
            return {
                "state": "unavailable",
                "degraded": True,
                "degraded_reason": "broker_status_invalid",
                "fail_closed": True,
                "capabilities": [],
            }

    if not isinstance(src, dict):
        return {
            "state": "unavailable",
            "degraded": True,
            "degraded_reason": "broker_status_missing",
            "fail_closed": True,
            "capabilities": [],
        }

    raw_state = src.get("state", "unavailable")
    state = raw_state if isinstance(raw_state, str) and raw_state in VALID_PROTECTION_STATES else "unavailable"
    raw_reason = src.get("degraded_reason", "")
    degraded_reason = raw_reason if isinstance(raw_reason, str) else ""
    if state != "ready" and not degraded_reason:
        degraded_reason = "broker_degraded" if state == "degraded" else "broker_unavailable"
    if state == "ready":
        degraded_reason = ""

    raw_caps = src.get("capabilities", [])
    caps = sorted(c for c in raw_caps if isinstance(c, str)) if isinstance(raw_caps, list) else []

    return {
        "state": state,
        "degraded": state != "ready",
        "degraded_reason": degraded_reason,
        "fail_closed": True,
        "capabilities": caps,
    }


def _whole_seconds(value: Any) -> Any:
    """Return a copy with every float rounded up to whole seconds (non-finite floats become None).

    The desktop shell's status reader accepts integers only, so crash-guard timings are
    published as whole seconds. Rounding up never under-reports a remaining window.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return int(math.ceil(value)) if value >= 0 else int(math.floor(value))
    if isinstance(value, dict):
        return {k: _whole_seconds(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_whole_seconds(v) for v in value]
    return value


def summarize_definitions(
    defs_dir: str | None = None,
    keys_dir: str | None = None,
    now_fn: Callable[[], float] = time.time,
    backend: str | None = None,
) -> dict[str, Any]:
    """Read-only verification of active signed definitions (never mutates slots/state)."""
    base = {
        "status": "missing",
        "slot": None,
        "sequence": None,
        "version": None,
        "created": None,
        "expires": None,
        "expired": True,
        "seconds_until_expiry": None,
        "rule_files": 0,
        "error": None,
    }
    if not defs_dir or not keys_dir:
        base["error"] = "definitions_not_configured"
        return base
    if os.path.islink(defs_dir):
        base["status"] = "corrupt"
        base["error"] = "definitions_dir_symlink"
        return base
    try:
        _check_safe_path(defs_dir, "defs_dir", check_final_symlink=True)
    except ValueError as exc:
        base["status"] = "corrupt"
        base["error"] = f"definitions_dir_unsafe: {_scrub_user_path(exc)}"
        return base
    if not os.path.isdir(defs_dir):
        base["error"] = "definitions_dir_missing"
        return base
    if os.path.islink(keys_dir):
        base["status"] = "corrupt"
        base["error"] = "keys_dir_symlink"
        return base
    try:
        _check_safe_path(keys_dir, "keys_dir", check_final_symlink=True)
    except ValueError as exc:
        base["status"] = "corrupt"
        base["error"] = f"keys_dir_unsafe: {_scrub_user_path(exc)}"
        return base
    if not os.path.isdir(keys_dir):
        base["status"] = "corrupt"
        base["error"] = "keys_dir_missing"
        return base

    try:
        keys = defs.load_keys(keys_dir)
    except (defs.DefinitionsError, OSError) as exc:
        base["status"] = "corrupt"
        base["error"] = f"keys_error: {_scrub_user_path(exc)}"
        return base

    store = defs.DefinitionStore(defs_dir, keys, now=now_fn, backend=backend)
    try:
        st = store.load_state()
    except (defs.DefinitionsError, OSError) as exc:
        base["status"] = "corrupt"
        base["error"] = f"state_error: {_scrub_user_path(exc)}"
        return base

    active_slot = st.get("active")
    if active_slot not in ("A", "B"):
        base["status"] = "missing"
        base["error"] = "no_active_slot"
        return base

    slot_dir = store.slot_path(active_slot)
    try:
        manifest = defs.verify_set(slot_dir, keys, backend=backend)
    except (defs.DefinitionsError, OSError) as exc:
        base["status"] = "corrupt"
        base["slot"] = active_slot
        base["error"] = f"verification_failed: {_scrub_user_path(exc)}"
        return base

    now_epoch = int(now_fn())
    expires_ts = int(manifest["expires_ts"])
    remaining = expires_ts - now_epoch
    expired = remaining <= 0
    seq = int(manifest["sequence"])
    rule_files = sum(1 for f in manifest["files"] if f["path"].startswith("rules/"))
    version = manifest.get("version") if isinstance(manifest.get("version"), str) else f"seq-{seq}"

    try:
        cg_status = _whole_seconds(cr.CrashLoopGuard(store, now_fn=now_fn).status())
    except Exception:
        cg_status = None
    return {
        "status": "stale" if expired else "ok",
        "slot": active_slot,
        "sequence": seq,
        "version": version,
        "created": manifest.get("created"),
        "expires": manifest["expires"],
        "expired": expired,
        "seconds_until_expiry": remaining,
        "rule_files": rule_files,
        "crash_guard": cg_status,
        "error": None,
    }


def summarize_quarantine(
    quarantine_dir: str | None = None,
    recent_limit: int = DEFAULT_RECENT_LIMIT,
) -> dict[str, Any]:
    """Summarize local quarantine store without ever exposing quarantined file payloads."""
    if isinstance(recent_limit, bool) or not isinstance(recent_limit, int):
        raise ValueError("recent_limit must be an integer")
    limit = max(0, min(recent_limit, MAX_RECENT_LIMIT))
    if quarantine_dir:
        try:
            _check_safe_path(quarantine_dir, "quarantine_dir", check_final_symlink=True)
        except ValueError:
            return {
                "status": "corrupt",
                "count": 0,
                "valid_count": 0,
                "corrupt_count": 1,
                "total_bytes": 0,
                "recent": [],
            }
    if quarantine_dir and os.path.islink(quarantine_dir):
        return {
            "status": "corrupt",
            "count": 0,
            "valid_count": 0,
            "corrupt_count": 1,
            "total_bytes": 0,
            "recent": [],
        }
    if not quarantine_dir or not os.path.isdir(quarantine_dir):
        return {
            "status": "missing" if quarantine_dir else "not_configured",
            "count": 0,
            "valid_count": 0,
            "corrupt_count": 0,
            "total_bytes": 0,
            "recent": [],
        }

    records = quar.list_quarantine(quarantine_dir)
    valid_count = 0
    corrupt_count = 0
    total_bytes = 0
    for rec in records:
        if rec.get("corrupt"):
            corrupt_count += 1
        else:
            valid_count += 1
            total_bytes += int(rec.get("size", 0))

    ordered = sorted(
        records,
        key=lambda r: (int(r.get("mtime_ns", 0)), str(r.get("id", ""))),
        reverse=True,
    )
    recent = [
        {
            "id": str(r.get("id", "")),
            "original_path": str(r.get("original_path", "?")),
            "size": int(r.get("size", 0)),
            "detection_count": len(r.get("detections", [])) if isinstance(r.get("detections"), list) else 0,
            "corrupt": bool(r.get("corrupt", False)),
        }
        for r in ordered[:limit]
    ]
    return {
        "status": "corrupt" if corrupt_count > 0 else "ok",
        "count": len(records),
        "valid_count": valid_count,
        "corrupt_count": corrupt_count,
        "total_bytes": total_bytes,
        "recent": recent,
    }


def summarize_behavioural_alerts(
    alerts_log_path: str | None = None,
    recent_limit: int = DEFAULT_RECENT_LIMIT,
) -> dict[str, Any]:
    """Summarize local behavioural JSONL alert log via behavioural_cli.read_alert_log."""
    limit = max(1, min(int(recent_limit), MAX_RECENT_LIMIT))
    empty = {
        "status": "missing" if alerts_log_path else "not_configured",
        "total_valid": 0,
        "malformed_lines": 0,
        "by_rule": {},
        "by_severity": {},
        "recent": [],
    }
    if not alerts_log_path:
        return empty

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(alerts_log_path, flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return empty
        empty["status"] = "unreadable"
        return empty

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
            empty["status"] = "unreadable"
            return empty
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            report = bcli.read_alert_log(stream, limit=limit)
    except (OSError, ValueError):
        empty["status"] = "unreadable"
        return empty
    finally:
        if fd >= 0:
            os.close(fd)

    return {
        "status": "ok",
        "total_valid": report["total_valid"],
        "malformed_lines": report["malformed_lines"],
        "by_rule": report["by_rule"],
        "by_severity": report["by_severity"],
        "recent": report["alerts"],
    }


def summarize_exclusions(
    exclusions: dict[str, Any] | None = None,
    exclusions_path: str | None = None,
) -> dict[str, Any]:
    """Summarize active validated exclusions counts (paths, extensions, app_ids)."""
    raw = exclusions
    if raw is None and exclusions_path:
        try:
            loaded = _load_json_file(exclusions_path)
            raw = loaded.get("exclusions", loaded)
        except OSError as exc:
            return {
                "status": "missing" if exc.errno == errno.ENOENT else "invalid",
                "total_count": 0,
                "paths_count": 0,
                "extensions_count": 0,
                "app_ids_count": 0,
            }
        except (ValueError, UnicodeDecodeError):
            return {
                "status": "invalid",
                "total_count": 0,
                "paths_count": 0,
                "extensions_count": 0,
                "app_ids_count": 0,
            }

    if raw is None:
        return {
            "status": "ok",
            "total_count": 0,
            "paths_count": 0,
            "extensions_count": 0,
            "app_ids_count": 0,
        }

    try:
        validated = wd.normalize_exclusions(raw)
    except ValueError:
        return {
            "status": "invalid",
            "total_count": 0,
            "paths_count": 0,
            "extensions_count": 0,
            "app_ids_count": 0,
        }

    paths_n = len(validated["paths"])
    exts_n = len(validated["extensions"])
    apps_n = len(validated["app_ids"])
    return {
        "status": "ok",
        "total_count": paths_n + exts_n + apps_n,
        "paths_count": paths_n,
        "extensions_count": exts_n,
        "app_ids_count": apps_n,
    }


def _load_app_permissions():
    import importlib.util

    path = os.path.join(PROTO_DIR, "app_permissions.py")
    spec = importlib.util.spec_from_file_location("wcos_security_center_app_permissions", path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load app permissions module")
    mod = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def summarize_app_permissions(permissions_store_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read an explicitly supplied permissions store without creating or changing it."""
    reason = "app_permissions_invalid"
    try:
        ap = _load_app_permissions()
        raw_path = os.fspath(permissions_store_path)
        safe = ap._check_safe_path(raw_path, "permissions_store_path")
        # load_store() treats a missing file as an empty store; an explicitly
        # supplied store must exist, so read it directly without following links.
        try:
            raw = ap._read_regular_no_follow(safe, ap.MAX_STORE_BYTES)
        except FileNotFoundError:
            reason = "app_permissions_missing"
            raise
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=ap._no_duplicate_keys,
            parse_constant=ap._reject_constant,
        )
        if ap.validate_store(doc):
            raise ValueError("invalid permissions store")
        if type(doc.get("schema_version")) is not int:
            raise ValueError("invalid permissions schema version")
        for app_id, rec in doc["apps"].items():
            if not isinstance(rec.get("display_name"), str):
                raise ValueError("invalid application display name")
            updated = rec.get("updated_unix")
            if isinstance(updated, bool) or not isinstance(updated, int) or updated < 0:
                raise ValueError("invalid application timestamp")
            if "app_id" in rec and rec["app_id"] != app_id:
                raise ValueError("mismatched application identifier")
        summary = ap.export_shell_summary(doc)
        for app in summary["apps"]:
            app["display_name"] = ap.sanitize_label(app["display_name"])
        json.dumps(summary, allow_nan=False, ensure_ascii=False).encode("utf-8")
        granted = [
            {"app_id": app["app_id"], "capability": cap}
            for app in summary["apps"]
            for cap in ap.CAPABILITIES
            if app["capabilities"][cap] == "allow"
        ]
        return {
            "status": "ok",
            "read_only": True,
            "fail_closed": False,
            "reason": "",
            "summary": summary,
            "granted_permissions": granted,
            "granted_count": len(granted),
        }
    except Exception:
        return {
            "status": "degraded",
            "read_only": True,
            "fail_closed": True,
            "reason": reason,
            "summary": {
                "schema": "wcos-app-permissions-v1",
                "schema_version": 1,
                "telemetry_enabled": False,
                "default_policy": "deny",
                "capabilities": [
                    "microphone", "camera", "screen_capture", "network", "documents",
                    "downloads", "pictures", "removable_drives", "usb_hid", "autostart",
                ],
                "apps": [],
            },
            "granted_permissions": [],
            "granted_count": 0,
        }


def _load_app_receipts():
    import importlib.util

    path = os.path.join(PROTO_DIR, "app_receipts.py")
    spec = importlib.util.spec_from_file_location("wcos_security_center_app_receipts", path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def summarize_app_receipts(
    receipts_store_path: str | os.PathLike[str],
    recent_limit: int = DEFAULT_RECENT_LIMIT,
) -> dict[str, Any]:
    """Read an explicitly supplied receipts store without creating or changing it."""
    reason = "app_receipts_invalid"
    try:
        from pathlib import Path

        ar = _load_app_receipts()
        if isinstance(recent_limit, bool) or not isinstance(recent_limit, int):
            raise ValueError("invalid receipts limit")
        limit = min(max(recent_limit, 1), MAX_RECENT_LIMIT)
        raw_path = os.fspath(receipts_store_path)
        if not isinstance(raw_path, str):
            raise ValueError("invalid receipts path")
        _check_safe_path(raw_path, "receipts_store_path", check_final_symlink=True)
        path = Path(raw_path)
        ar._reject_system_path(path)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError:
            reason = "app_receipts_missing"
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("receipts store is not a regular file")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError("receipts store is unreadable")
            cap = ar.DEFAULT_MAX_BYTES
            if st.st_size > cap:
                raise ValueError("receipts store exceeds size limit")
            chunks: list[bytes] = []
            total_bytes = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > cap:
                    raise ValueError("receipts store exceeds size limit")
                chunks.append(chunk)
        finally:
            os.close(fd)

        # query_receipts() skips invalid lines and treats a missing store as empty.
        # Validate the whole snapshot and give the query those same lines.
        lines = [ln for ln in b"".join(chunks).splitlines() if ln.strip()]
        by_event: dict[str, int] = {}
        by_outcome: dict[str, int] = {}
        for ln in lines:
            rec = ar._strict_json_loads(ln.decode("utf-8"))
            if ar.validate_receipt(rec):
                raise ValueError("invalid receipt")
            if type(rec.get("schema_version")) is not int:
                raise ValueError("invalid receipt schema version")
            if ar.normalize_app_id(rec["app_id"]) != rec["app_id"]:
                raise ValueError("invalid receipt application identifier")
            by_event[rec["event_type"]] = by_event.get(rec["event_type"], 0) + 1
            by_outcome[rec["outcome"]] = by_outcome.get(rec["outcome"], 0) + 1

        original_read = ar._read_lines_no_follow
        ar._read_lines_no_follow = lambda _path, max_bytes=ar.DEFAULT_MAX_BYTES: list(lines)
        try:
            rows = ar.query_receipts(path, limit=limit)
        finally:
            ar._read_lines_no_follow = original_read
        if len(rows) != min(limit, len(lines)):
            raise ValueError("inconsistent receipts query")

        receipts = []
        for rec in rows:
            if ar.validate_receipt(rec):
                raise ValueError("invalid receipt")
            item = dict(rec)
            for field, max_len in (
                ("app_name", ar.MAX_LABEL_LEN),
                ("resource", 64),
                ("summary", ar.MAX_SUMMARY_LEN),
            ):
                if field in item:
                    item[field] = ar.scrub_text(item[field], max_len=max_len)
            receipts.append(item)

        result = {
            "status": "ok",
            "read_only": True,
            "fail_closed": False,
            "reason": "",
            "schema": ar.SCHEMA_ID,
            "total_count": len(lines),
            "returned_count": len(receipts),
            "truncated": len(receipts) < len(lines),
            "by_event_type": dict(sorted(by_event.items())),
            "by_outcome": dict(sorted(by_outcome.items())),
            "receipts": receipts,
        }
        json.dumps(result, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return result
    except Exception:
        return {
            "status": "degraded",
            "read_only": True,
            "fail_closed": True,
            "reason": reason,
            "schema": "wcos-app-receipt-v1",
            "total_count": 0,
            "returned_count": 0,
            "truncated": False,
            "by_event_type": {},
            "by_outcome": {},
            "receipts": [],
        }


PRIVACY_SNAPSHOT_CHANNELS = ("camera", "microphone", "screen_capture")
PRIVACY_SNAPSHOT_MAX_AGE_SECONDS = 300
PRIVACY_SNAPSHOT_MAX_BYTES = 256 * 1024


class _PrivacySnapshotError(Exception):
    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _privacy_unavailable(status: str, reason: str) -> dict[str, Any]:
    return {
        "status": status,
        "reason": reason,
        "indicators": {
            ch: {"status": status, "active": None, "session_count": None}
            for ch in PRIVACY_SNAPSHOT_CHANNELS
        },
    }


def _read_privacy_snapshot(path: str | os.PathLike[str]) -> bytes:
    try:
        raw_path = os.fspath(path)
    except TypeError:
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_invalid_path") from None
    if (not isinstance(raw_path, str) or not raw_path.strip()
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path)
            or ".." in raw_path.replace("\\", "/").split("/")):
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_invalid_path")
    absolute = os.path.abspath(raw_path)
    for root in _FORBIDDEN_ROOTS:
        if absolute == root or absolute.startswith(root + os.sep):
            raise _PrivacySnapshotError("unknown", "privacy_snapshot_invalid_path")

    parts = [part for part in absolute.split(os.sep) if part]
    if not parts:
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_invalid_path")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    current = None
    try:
        current = os.open(os.sep, dir_flags)
        for idx, part in enumerate(parts):
            final = idx == len(parts) - 1
            try:
                info = os.stat(part, dir_fd=current, follow_symlinks=False)
            except FileNotFoundError:
                raise _PrivacySnapshotError("unknown", "privacy_snapshot_missing") from None
            if stat.S_ISLNK(info.st_mode):
                raise _PrivacySnapshotError("unknown", "privacy_snapshot_symlink")
            if not final:
                nxt = os.open(part, dir_flags, dir_fd=current)
                os.close(current)
                current = nxt
                continue
            if not stat.S_ISREG(info.st_mode):
                raise _PrivacySnapshotError("unknown", "privacy_snapshot_unreadable")
            fd = os.open(
                part,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY,
                dir_fd=current,
            )
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
                    raise _PrivacySnapshotError("unknown", "privacy_snapshot_unreadable")
                if st.st_size > PRIVACY_SNAPSHOT_MAX_BYTES:
                    raise _PrivacySnapshotError("degraded", "privacy_snapshot_malformed")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > PRIVACY_SNAPSHOT_MAX_BYTES:
                        raise _PrivacySnapshotError("degraded", "privacy_snapshot_malformed")
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                os.close(fd)
    except FileNotFoundError:
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_missing") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _PrivacySnapshotError("unknown", "privacy_snapshot_symlink") from None
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_unreadable") from None
    except ValueError:
        raise _PrivacySnapshotError("unknown", "privacy_snapshot_invalid_path") from None
    finally:
        if current is not None:
            os.close(current)
    raise _PrivacySnapshotError("unknown", "privacy_snapshot_unreadable")


def summarize_privacy_snapshot(
    path: str | os.PathLike[str],
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Summarize a saved privacy snapshot without exposing identifying session details."""
    try:
        raw = _read_privacy_snapshot(path)

        def malformed() -> None:
            raise _PrivacySnapshotError("degraded", "privacy_snapshot_malformed")

        def unique_pairs(pairs):
            out = {}
            for key, value in pairs:
                if key in out:
                    malformed()
                out[key] = value
            return out

        def reject_constant(_value):
            malformed()

        try:
            doc = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=unique_pairs,
                parse_constant=reject_constant,
            )
        except (ValueError, UnicodeError, RecursionError):
            raise _PrivacySnapshotError("degraded", "privacy_snapshot_malformed") from None

        if (not isinstance(doc, dict)
                or doc.get("schema") != "wcos-privacy-indicators-v1"
                or type(doc.get("schema_version")) is not int
                or doc.get("schema_version") != 1
                or doc.get("telemetry_enabled") is not False
                or doc.get("status") not in ("active", "idle", "degraded")):
            malformed()
        timestamp = doc.get("timestamp_unix")
        if type(timestamp) is not int or timestamp < 0:
            malformed()
        indicators = doc.get("indicators")
        probes = doc.get("probes")
        if not isinstance(indicators, dict) or not isinstance(probes, dict):
            malformed()
        if not {"pipewire", "portal"}.issubset(probes):
            malformed()

        degraded = doc["status"] == "degraded"
        for probe in probes.values():
            if not isinstance(probe, dict) or probe.get("status") not in ("ok", "degraded"):
                malformed()
            if probe["status"] != "ok":
                degraded = True

        counts: dict[str, int] = {}
        for ch in PRIVACY_SNAPSHOT_CHANNELS:
            entry = indicators.get(ch)
            if not isinstance(entry, dict):
                malformed()
            sessions = entry.get("sessions")
            count = entry.get("count")
            active = entry.get("active")
            if (not isinstance(sessions, list) or type(count) is not int
                    or count != len(sessions) or not isinstance(active, bool)
                    or active != bool(count)):
                malformed()
            for session in sessions:
                if not isinstance(session, dict) or session.get("channel") != ch:
                    malformed()
            counts[ch] = count

        total = sum(counts.values())
        if total > 128:
            malformed()
        if (doc["status"] == "active") != bool(total):
            malformed()

        age = now_fn() - timestamp
        if age > PRIVACY_SNAPSHOT_MAX_AGE_SECONDS:
            raise _PrivacySnapshotError("degraded", "privacy_snapshot_stale")
        if age < 0:
            raise _PrivacySnapshotError("degraded", "privacy_snapshot_future")

        summary: dict[str, Any] = {}
        for ch in PRIVACY_SNAPSHOT_CHANNELS:
            count = counts[ch]
            if count:
                summary[ch] = {"status": "active", "active": True, "session_count": count}
            elif degraded:
                summary[ch] = {"status": "degraded", "active": None, "session_count": None}
            else:
                summary[ch] = {"status": "idle", "active": False, "session_count": 0}
        return {
            "status": "degraded" if degraded else ("active" if total else "idle"),
            "reason": "privacy_snapshot_probe_degraded" if degraded else "",
            "indicators": summary,
        }
    except _PrivacySnapshotError as exc:
        return _privacy_unavailable(exc.status, exc.reason)


class _MonitoringHealthError(Exception):
    pass


def summarize_monitoring_health(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a private monitoring health record without returning any file paths."""
    def unavailable(reason: str) -> dict[str, Any]:
        return {
            "status": "degraded",
            "reasons": [reason],
            "dropped_events": None,
            "output_failures": None,
            "last_output_failure": None,
            "pending_events": None,
            "state": None,
        }

    directory = None
    fd = None
    try:
        try:
            raw_path = os.fspath(path)
        except TypeError:
            raise _MonitoringHealthError("monitoring_health_invalid_path") from None
        if (not isinstance(raw_path, str) or not raw_path.startswith("/")
                or raw_path.endswith("/") or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path)
                or ".." in raw_path.split("/")):
            raise _MonitoringHealthError("monitoring_health_invalid_path")
        absolute = os.path.abspath(raw_path)
        for root in _FORBIDDEN_ROOTS:
            if absolute == root or absolute.startswith(root + os.sep):
                raise _MonitoringHealthError("monitoring_health_invalid_path")
        parts = [part for part in absolute.split(os.sep) if part]
        if not parts:
            raise _MonitoringHealthError("monitoring_health_invalid_path")
        directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=directory)
            os.close(directory)
            directory = nxt
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC | os.O_NOCTTY, dir_fd=directory)
        parent = os.fstat(directory)
        st = os.fstat(fd)
        uid = os.geteuid()
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1 or parent.st_uid != st.st_uid
                or stat.S_IMODE(parent.st_mode) != 0o700
                or (uid != 0 and st.st_uid != uid)):
            raise _MonitoringHealthError("monitoring_health_not_private")

        keys = {"schema", "generation", "dropped_events", "output_failures",
                "last_output_failure", "pending_events", "state", "checksum"}

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate key")
                result[key] = value
            return result

        best = None
        for attempt in range(3):
            raw = os.pread(fd, 2049, 0)
            if len(raw) != 2048:
                raise _MonitoringHealthError("monitoring_health_malformed")
            valid = []
            for index in range(2):
                try:
                    doc = json.loads(raw[index * 1024:(index + 1) * 1024].decode("ascii"),
                                     object_pairs_hook=unique)
                    rotation_keys = {"rotation_lost_segments", "rotation_lost_events", "rotation_stream",
                                     "rotation_stream_segments", "rotation_stream_events"}
                    if (not isinstance(doc, dict) or set(doc) not in (keys, keys | rotation_keys)
                            or doc["schema"] != "wcos.security.monitoring-health.v1"):
                        continue
                    if rotation_keys <= set(doc):
                        if any(type(doc[k]) is not int or not 0 <= doc[k] <= (1 << 63) - 1
                               for k in rotation_keys - {"rotation_stream"}):
                            continue
                        if not isinstance(doc["rotation_stream"], str) or not re.fullmatch(
                                "[0-9a-f]{32}", doc["rotation_stream"]):
                            continue
                    if any(type(doc[k]) is not int or not 0 <= doc[k] <= (1 << 63) - 1
                           for k in ("generation", "dropped_events", "output_failures", "pending_events")):
                        continue
                    if doc["last_output_failure"] not in (
                            "", "output_unavailable", "output_full", "write_failed", "shutdown_timeout"):
                        continue
                    if doc["state"] not in ("running", "stopped"):
                        continue
                    body = {k: v for k, v in doc.items() if k != "checksum"}
                    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                                           allow_nan=False).encode("ascii")
                    if doc["checksum"] != hashlib.sha256(canonical).hexdigest():
                        continue
                    valid.append(doc)
                except (ValueError, UnicodeError, TypeError, RecursionError):
                    continue
            best = max(valid, key=lambda item: item["generation"]) if valid else best
            if len(valid) == 2:
                best = max(valid, key=lambda item: item["generation"])
                break
            if attempt < 2:
                time.sleep(0.01)
        if best is None:
            raise _MonitoringHealthError("monitoring_health_malformed")
        reasons = []
        if best["dropped_events"]:
            reasons.append("monitoring_events_dropped")
        if best["output_failures"]:
            reasons.append("monitoring_output_failed")
        if best.get("rotation_lost_segments", 0):
            reasons.append("monitoring_rotation_loss")
        result = {
            "status": "degraded" if reasons else "ok",
            "reasons": reasons,
            "dropped_events": best["dropped_events"],
            "output_failures": best["output_failures"],
            "last_output_failure": best["last_output_failure"],
            "pending_events": best["pending_events"],
            "state": best["state"],
        }
        if "rotation_lost_segments" in best:
            result["rotation_lost_segments"] = best["rotation_lost_segments"]
            result["rotation_lost_events"] = best["rotation_lost_events"]
        return result
    except _MonitoringHealthError as exc:
        return unavailable(str(exc))
    except FileNotFoundError:
        return unavailable("monitoring_health_missing")
    except (OSError, ValueError):
        return unavailable("monitoring_health_unreadable")
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


_FIREWALL_LIVE_REASONS = {
    "matching": ("policy_matches",),
    "fallback": ("builtin_fallback", "last_resort_fallback"),
    "missing": ("table_missing", "rules_missing"),
    "changed": ("rules_changed",),
    "unknown": (
        "permission_denied", "rules_unreadable", "rules_unrecognized",
        "policy_unavailable", "expected_rules_unavailable",
        "firewall_module_unavailable", "diagnostic_unavailable",
        "collector_missing", "collector_stale", "collector_malformed", "collector_untrusted",
    ),
}
_FIREWALL_LIVE_COUNTS = (
    "expected_rules", "loaded_rules", "missing_rules", "changed_rules",
    "extra_rules", "missing_chains", "changed_chains", "extra_chains",
    "extra_object_lines",
)


def _firewall_live_unknown(reason: str = "diagnostic_unavailable") -> dict[str, Any]:
    return {
        "schema": "wcos.security_firewall_live.v1",
        "status": "unknown",
        "state": "unknown",
        "reason": reason,
    }


def _sanitize_firewall_live(report: Any) -> dict[str, Any]:
    """Copy only fixed diagnostic categories and nonnegative integer counts."""
    if not isinstance(report, dict) or report.get("schema") != "wcos.security_firewall_live.v1":
        return _firewall_live_unknown()
    state, reason = report.get("state"), report.get("reason")
    if not isinstance(state, str) or state not in _FIREWALL_LIVE_REASONS:
        return _firewall_live_unknown()
    if not isinstance(reason, str) or reason not in _FIREWALL_LIVE_REASONS[state]:
        return _firewall_live_unknown()
    status = "pass" if state == "matching" else "unknown" if state == "unknown" else "warn"
    if report.get("status") != status:
        return _firewall_live_unknown()
    if state == "unknown":
        return _firewall_live_unknown(reason)
    result = {
        "schema": "wcos.security_firewall_live.v1",
        "status": status,
        "state": state,
        "reason": reason,
    }
    if "counts" in report:
        counts = report["counts"]
        if not isinstance(counts, dict):
            return _firewall_live_unknown()
        clean = {}
        for key in _FIREWALL_LIVE_COUNTS:
            value = counts.get(key)
            if type(value) is not int or value < 0 or value > (1 << 31) - 1:
                return _firewall_live_unknown()
            clean[key] = value
        result["counts"] = clean
    if state == "matching":
        counts = result.get("counts")
        if (counts is None or counts["expected_rules"] != counts["loaded_rules"]
                or any(counts[key] for key in _FIREWALL_LIVE_COUNTS[2:])):
            return _firewall_live_unknown()
    return result


def summarize_firewall_live(
    policy_path: str | os.PathLike[str] | None = None,
    *,
    cgroup_root: str | os.PathLike[str] | None = None,
    nft_run: Any = None,
) -> dict[str, Any]:
    """Collect the optional read-only loaded firewall diagnostic."""
    import importlib.util
    from pathlib import Path

    here = Path(PROTO_DIR)
    source = here / "security_system_check.py"
    # The desktop status publisher installs Security Center separately from System Check.
    if here == Path("/usr/lib/wcos/security") and not os.path.lexists(source):
        source = Path("/usr/libexec/wcos/security_system_check.py")
    try:
        mode = os.lstat(source).st_mode
    except OSError:
        return _firewall_live_unknown("firewall_module_unavailable")
    if not stat.S_ISREG(mode):
        return _firewall_live_unknown("firewall_module_unavailable")

    name = "_wcos_security_center_firewall_diagnostic"
    absent = object()
    previous = sys.modules.get(name, absent)
    saved_path = list(sys.path)
    saved_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(name, source)
        if spec is None or spec.loader is None:
            return _firewall_live_unknown("firewall_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        report = module.check_firewall_live(policy_path, cgroup_root=cgroup_root, nft_run=nft_run)
        return _sanitize_firewall_live(report)
    except Exception:
        return _firewall_live_unknown()
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


def summarize_firewall_collected(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read the separate collector's result without inspecting firewall rules."""
    import importlib.util
    from pathlib import Path

    here = Path(PROTO_DIR)
    source = here / "firewall_live_collector.py"
    if here == Path("/usr/lib/wcos/security") and not os.path.lexists(source):
        source = Path("/usr/libexec/wcos/firewall_live_collector.py")
    name = "_wcos_security_center_firewall_collector"
    absent = object()
    previous = sys.modules.get(name, absent)
    saved_bytecode = sys.dont_write_bytecode
    try:
        if not stat.S_ISREG(os.lstat(source).st_mode):
            return _firewall_live_unknown("firewall_module_unavailable")
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(name, source)
        if spec is None or spec.loader is None:
            return _firewall_live_unknown("firewall_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return _sanitize_firewall_live(module.read_collected(path))
    except FileNotFoundError:
        return _firewall_live_unknown("firewall_module_unavailable")
    except Exception:
        return _firewall_live_unknown()
    finally:
        sys.dont_write_bytecode = saved_bytecode
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous



_HARDWARE_DIAG_SCHEMA = "wcos.security_hardware_diagnostics.v1"
_HARDWARE_DIAG_STATUSES = frozenset({"pass", "warn", "unknown"})
_HARDWARE_DIAG_REASONS = frozenset({
    "missing", "unreadable", "invalid", "incomplete", "too_many_entries",
    "hardware_module_unavailable", "diagnostic_unavailable",
})
_HARDWARE_DIAG_VALUES: dict[str, dict[str, frozenset[str]]] = {
    "address_space_randomization": {
        "pass": frozenset({"full"}),
        "warn": frozenset({"disabled", "partial"}),
        "unknown": frozenset({"unknown"}),
    },
    "kernel_pointer_restriction": {
        "pass": frozenset({"restricted", "hidden"}),
        "warn": frozenset({"unrestricted"}),
        "unknown": frozenset({"unknown"}),
    },
    "ptrace_restriction": {
        "pass": frozenset({"restricted", "admin_only", "no_attach"}),
        "warn": frozenset({"classic"}),
        "unknown": frozenset({"unknown"}),
    },
    "kernel_lockdown": {
        "pass": frozenset({"integrity", "confidentiality"}),
        "warn": frozenset({"none"}),
        "unknown": frozenset({"unknown"}),
    },
    "cpu_vulnerabilities": {
        "pass": frozenset({"mitigated", "not_affected"}),
        "warn": frozenset({"vulnerable"}),
        "unknown": frozenset({"unknown"}),
    },
}
_HARDWARE_CPU_VULNERABILITIES = frozenset({
    "gather_data_sampling", "ghostwrite", "indirect_target_selection", "itlb_multihit",
    "l1tf", "mds", "meltdown", "mmio_stale_data", "old_microcode",
    "reg_file_data_sampling", "retbleed", "spec_rstack_overflow", "spec_store_bypass",
    "spectre_v1", "spectre_v2", "spectre_v2_user", "srbds", "tsa",
    "tsx_async_abort", "vmscape",
})
_HARDWARE_CPU_STATES = frozenset({"not_affected", "mitigated", "vulnerable", "unknown"})


def _hardware_diagnostics_unknown(reason: str = "diagnostic_unavailable") -> dict[str, Any]:
    if reason not in _HARDWARE_DIAG_REASONS:
        reason = "diagnostic_unavailable"
    return {
        "schema": _HARDWARE_DIAG_SCHEMA,
        "status": "unknown",
        "reason": reason,
        "checks": [],
        "counts": {"pass": 0, "warn": 0, "unknown": 0},
    }


def _sanitize_hardware_diagnostics(report: Any) -> dict[str, Any]:
    """Copy only fixed hardware security diagnostic categories and counts."""
    if not isinstance(report, dict) or report.get("schema") != _HARDWARE_DIAG_SCHEMA:
        return _hardware_diagnostics_unknown()
    checks_raw = report.get("checks")
    counts_raw = report.get("counts")
    if not isinstance(checks_raw, list) or not isinstance(counts_raw, dict):
        return _hardware_diagnostics_unknown()
    if len(checks_raw) == 0:
        reason = report.get("reason")
        if (
            report.get("status") == "unknown"
            and isinstance(reason, str)
            and reason in _HARDWARE_DIAG_REASONS
            and all(type(counts_raw.get(k)) is int and counts_raw.get(k) == 0 for k in ("pass", "warn", "unknown"))
        ):
            return _hardware_diagnostics_unknown(reason)
        return _hardware_diagnostics_unknown()
    if len(checks_raw) != len(_HARDWARE_DIAG_VALUES):
        return _hardware_diagnostics_unknown()

    clean_checks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    computed = {"pass": 0, "warn": 0, "unknown": 0}
    for item in checks_raw:
        if not isinstance(item, dict):
            return _hardware_diagnostics_unknown()
        cid = item.get("id")
        st = item.get("status")
        val = item.get("value")
        if (
            not isinstance(cid, str)
            or cid not in _HARDWARE_DIAG_VALUES
            or cid in seen_ids
            or not isinstance(st, str)
            or st not in _HARDWARE_DIAG_STATUSES
            or not isinstance(val, str)
            or val not in _HARDWARE_DIAG_VALUES[cid][st]
        ):
            return _hardware_diagnostics_unknown()
        seen_ids.add(cid)
        computed[st] += 1
        clean_item: dict[str, Any] = {"id": cid, "status": st, "value": val}
        if "reason" in item:
            rsn = item["reason"]
            if not isinstance(rsn, str) or rsn not in _HARDWARE_DIAG_REASONS:
                return _hardware_diagnostics_unknown()
            clean_item["reason"] = rsn
        if cid == "cpu_vulnerabilities" and "vulnerabilities" in item:
            vulns_raw = item["vulnerabilities"]
            unrec = item.get("unrecognized_count", 0)
            if (
                not isinstance(vulns_raw, list)
                or len(vulns_raw) > len(_HARDWARE_CPU_VULNERABILITIES)
                or type(unrec) is not int
                or unrec < 0
                or unrec > 128
            ):
                return _hardware_diagnostics_unknown()
            clean_vulns: list[dict[str, Any]] = []
            seen_vulns: set[str] = set()
            for v in vulns_raw:
                if not isinstance(v, dict):
                    return _hardware_diagnostics_unknown()
                vname = v.get("name")
                vstate = v.get("state")
                if (
                    not isinstance(vname, str)
                    or vname not in _HARDWARE_CPU_VULNERABILITIES
                    or vname in seen_vulns
                    or not isinstance(vstate, str)
                    or vstate not in _HARDWARE_CPU_STATES
                ):
                    return _hardware_diagnostics_unknown()
                seen_vulns.add(vname)
                clean_v: dict[str, Any] = {"name": vname, "state": vstate}
                if "reason" in v:
                    vrsn = v["reason"]
                    if not isinstance(vrsn, str) or vrsn not in _HARDWARE_DIAG_REASONS:
                        return _hardware_diagnostics_unknown()
                    clean_v["reason"] = vrsn
                clean_vulns.append(clean_v)
            clean_item["vulnerabilities"] = clean_vulns
            clean_item["unrecognized_count"] = unrec
        clean_checks.append(clean_item)

    for k in ("pass", "warn", "unknown"):
        v = counts_raw.get(k)
        if type(v) is not int or v != computed[k]:
            return _hardware_diagnostics_unknown()
    expected_status = "warn" if computed["warn"] else "unknown" if computed["unknown"] else "pass"
    if report.get("status") != expected_status:
        return _hardware_diagnostics_unknown()
    return {
        "schema": _HARDWARE_DIAG_SCHEMA,
        "status": expected_status,
        "checks": clean_checks,
        "counts": computed,
    }


def summarize_hardware_diagnostics(
    hardware_root: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Collect the optional read-only kernel and CPU hardware security diagnostics."""
    import importlib.util
    from pathlib import Path

    root_arg: str | None = None
    if hardware_root is not None:
        root_arg = _check_safe_path(os.fspath(hardware_root), "--hardware-root", check_final_symlink=True)

    here = Path(PROTO_DIR)
    source = here / "security_system_check.py"
    if here == Path("/usr/lib/wcos/security") and not os.path.lexists(source):
        source = Path("/usr/libexec/wcos/security_system_check.py")
    try:
        mode = os.lstat(source).st_mode
    except OSError:
        return _hardware_diagnostics_unknown("hardware_module_unavailable")
    if not stat.S_ISREG(mode):
        return _hardware_diagnostics_unknown("hardware_module_unavailable")

    name = "_wcos_security_center_hardware_diagnostic"
    absent = object()
    previous = sys.modules.get(name, absent)
    saved_path = list(sys.path)
    saved_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(name, source)
        if spec is None or spec.loader is None:
            return _hardware_diagnostics_unknown("hardware_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        report = module.check_hardware_diagnostics(root_arg)
        return _sanitize_hardware_diagnostics(report)
    except Exception:
        return _hardware_diagnostics_unknown()
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous




PACK_STATUS_SCHEMA_NAME = "wcos.defs.pack_status.v1"
VALID_PACK_STATUSES = frozenset(("absent", "valid", "skipped", "mismatch", "invalid", "unknown"))


def _pack_status_unknown(reason: str = "pack_status_unavailable") -> dict[str, Any]:
    return {
        "schema": PACK_STATUS_SCHEMA_NAME,
        "status": "unknown",
        "reason": _scrub_user_path(reason)[:160],
        "rule_count": None,
        "pack_yara_build": None,
        "local_yara_build": None,
        "yara_build_match": None,
        "pack_sha256": None,
        "pack_size": None,
        "skip_record_checked": False,
        "skipped": False,
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }


def _sanitize_pack_status(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        return _pack_status_unknown("pack_status_malformed")
    status = report.get("status")
    if not isinstance(status, str) or status not in VALID_PACK_STATUSES:
        return _pack_status_unknown("pack_status_malformed")
    raw_reason = report.get("reason")
    reason = _scrub_user_path(raw_reason)[:160] if isinstance(raw_reason, str) and raw_reason else status
    rule_count = report.get("rule_count")
    if type(rule_count) is not int or rule_count < 0:
        rule_count = None
    pack_yb = report.get("pack_yara_build")
    pack_yb = _scrub_user_path(pack_yb)[:160] if isinstance(pack_yb, str) and pack_yb else None
    local_yb = report.get("local_yara_build")
    local_yb = _scrub_user_path(local_yb)[:160] if isinstance(local_yb, str) and local_yb else None
    yb_match = report.get("yara_build_match")
    yb_match = yb_match if isinstance(yb_match, bool) else None
    pack_sha = report.get("pack_sha256")
    pack_sha = pack_sha if isinstance(pack_sha, str) and len(pack_sha) == 64 else None
    pack_size = report.get("pack_size")
    if type(pack_size) is not int or pack_size < 0:
        pack_size = None
    return {
        "schema": PACK_STATUS_SCHEMA_NAME,
        "status": status,
        "reason": reason,
        "rule_count": rule_count,
        "pack_yara_build": pack_yb,
        "local_yara_build": local_yb,
        "yara_build_match": yb_match,
        "pack_sha256": pack_sha,
        "pack_size": pack_size,
        "skip_record_checked": bool(report.get("skip_record_checked", False)),
        "skipped": bool(report.get("skipped", False)),
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }


def summarize_pack_status(
    defs_dir: str | os.PathLike[str] | None = None,
    keys_dir: str | os.PathLike[str] | None = None,
    compiled_pack_dir: str | os.PathLike[str] | None = None,
    skip_record: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Collect optional read-only compiled YARA rule pack status via wcos_defs.py."""
    import importlib.util
    from pathlib import Path

    pack_arg: str | None = None
    if compiled_pack_dir is not None:
        pack_arg = _check_safe_path(os.fspath(compiled_pack_dir), "--compiled-pack-dir", check_final_symlink=True)
    skip_arg: str | None = None
    if skip_record is not None:
        skip_arg = _check_safe_path(os.fspath(skip_record), "--pack-skip-record", check_final_symlink=True)

    if not pack_arg:
        return _pack_status_unknown("pack_dir_not_configured")
    if not defs_dir or not keys_dir:
        return _pack_status_unknown("definitions_not_configured")

    defs_arg = _check_safe_path(os.fspath(defs_dir), "--defs-dir", check_final_symlink=True)
    keys_arg = _check_safe_path(os.fspath(keys_dir), "--keys-dir", check_final_symlink=True)

    here = Path(PROTO_DIR)
    source = here / "wcos_defs.py"
    try:
        mode = os.lstat(source).st_mode
    except OSError:
        return _pack_status_unknown("pack_status_module_unavailable")
    if not stat.S_ISREG(mode):
        return _pack_status_unknown("pack_status_module_unavailable")

    name = "_wcos_security_center_pack_status"
    absent = object()
    previous = sys.modules.get(name, absent)
    saved_path = list(sys.path)
    saved_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(name, source)
        if spec is None or spec.loader is None:
            return _pack_status_unknown("pack_status_module_unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        report = module.inspect_pack_status(defs_arg, keys_arg, pack_arg, skip_record=skip_arg)
        return _sanitize_pack_status(report)
    except defs.DefinitionsError:
        return _pack_status_unknown("definitions_unavailable")
    except Exception:
        return _pack_status_unknown("pack_status_error")
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        if previous is absent:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


def build_status(
    *,
    broker_status: dict[str, Any] | None = None,
    broker_status_path: str | None = None,
    defs_dir: str | None = None,
    keys_dir: str | None = None,
    quarantine_dir: str | None = None,
    alerts_log_path: str | None = None,
    exclusions: dict[str, Any] | None = None,
    exclusions_path: str | None = None,
    recent_limit: int = DEFAULT_RECENT_LIMIT,
    now_fn: Callable[[], float] = time.time,
    defs_backend: str | None = None,
    permissions_store_path: str | os.PathLike[str] | None = None,
    receipts_store_path: str | os.PathLike[str] | None = None,
    privacy_snapshot_path: str | os.PathLike[str] | None = None,
    monitoring_health_path: str | os.PathLike[str] | None = None,
    firewall_live: bool = False,
    firewall_policy_path: str | os.PathLike[str] | None = None,
    firewall_cgroup_root: str | os.PathLike[str] | None = None,
    firewall_nft_run: Any = None,
    firewall_collected_path: str | os.PathLike[str] | None = None,
    hardware_diagnostics: bool = False,
    hardware_root: str | os.PathLike[str] | None = None,
    pack_status: bool = False,
    compiled_pack_dir: str | os.PathLike[str] | None = None,
    pack_skip_record: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Assemble the complete offline Security Center UI v1 local status document."""
    if not isinstance(firewall_live, bool):
        raise ValueError("firewall_live must be a boolean")
    if not firewall_live and any(v is not None for v in (
            firewall_policy_path, firewall_cgroup_root, firewall_nft_run)):
        raise ValueError("firewall diagnostic inputs require firewall_live")
    if firewall_live and firewall_collected_path is not None:
        raise ValueError("firewall_live and firewall_collected_path are mutually exclusive")
    if not isinstance(hardware_diagnostics, bool):
        raise ValueError("hardware_diagnostics must be a boolean")
    if hardware_root is not None and not hardware_diagnostics:
        raise ValueError("hardware_root requires hardware_diagnostics")
    if not isinstance(pack_status, bool):
        raise ValueError("pack_status must be a boolean")
    if (compiled_pack_dir is not None or pack_skip_record is not None) and not pack_status:
        raise ValueError("compiled_pack_dir and pack_skip_record require pack_status")
    prot = summarize_protection(broker_status=broker_status, broker_status_path=broker_status_path)
    def_sum = summarize_definitions(defs_dir=defs_dir, keys_dir=keys_dir, now_fn=now_fn, backend=defs_backend)
    quar_sum = summarize_quarantine(quarantine_dir=quarantine_dir, recent_limit=recent_limit)
    alert_sum = summarize_behavioural_alerts(alerts_log_path=alerts_log_path, recent_limit=recent_limit)
    excl_sum = summarize_exclusions(exclusions=exclusions, exclusions_path=exclusions_path)

    degraded_reasons: list[str] = []
    attention_reasons: list[str] = []

    if prot["degraded"]:
        degraded_reasons.append(prot["degraded_reason"] or "broker_degraded")
    if def_sum["status"] in ("missing", "corrupt"):
        degraded_reasons.append(f"definitions_{def_sum['status']}")
    elif def_sum["status"] == "stale":
        attention_reasons.append("definitions_expired")

    if quar_sum["corrupt_count"] > 0:
        attention_reasons.append("quarantine_corrupt")
    if alert_sum["by_severity"].get("high", 0) > 0 or alert_sum["by_severity"].get("critical", 0) > 0:
        attention_reasons.append("behavioural_high_alerts")
    if excl_sum["status"] == "invalid":
        attention_reasons.append("exclusions_invalid")

    permissions = None
    if permissions_store_path is not None:
        permissions = summarize_app_permissions(permissions_store_path)
        if permissions["status"] != "ok":
            degraded_reasons.append(permissions["reason"])

    receipts = None
    if receipts_store_path is not None:
        receipts = summarize_app_receipts(receipts_store_path, recent_limit=recent_limit)
        if receipts["status"] != "ok":
            degraded_reasons.append(receipts["reason"])

    monitoring = None
    if monitoring_health_path is not None:
        monitoring = summarize_monitoring_health(monitoring_health_path)
        degraded_reasons.extend(monitoring["reasons"])

    firewall = None
    if firewall_live or firewall_collected_path is not None:
        if firewall_live:
            firewall = summarize_firewall_live(
                firewall_policy_path, cgroup_root=firewall_cgroup_root, nft_run=firewall_nft_run)
        else:
            firewall = summarize_firewall_collected(firewall_collected_path)
        state = firewall["state"]
        if state == "fallback":
            attention_reasons.append("firewall_live_fallback")
        elif state != "matching":
            degraded_reasons.append(f"firewall_live_{state}")

    hardware = None
    if hardware_diagnostics:
        hardware = summarize_hardware_diagnostics(hardware_root)
        hw_status = hardware["status"]
        if hw_status != "pass":
            attention_reasons.append(f"hardware_diagnostics_{hw_status}")

    pack = None
    if pack_status:
        pack = summarize_pack_status(
            defs_dir=defs_dir,
            keys_dir=keys_dir,
            compiled_pack_dir=compiled_pack_dir,
            skip_record=pack_skip_record,
        )
        pk_status = pack["status"]
        if pk_status not in ("valid", "absent"):
            attention_reasons.append(f"pack_status_{pk_status}")

    if degraded_reasons:
        overall = "degraded"
    elif attention_reasons:
        overall = "attention"
    else:
        overall = "protected"

    reasons = sorted(set(degraded_reasons + attention_reasons))

    result = {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "generated_at": defs.fmt_ts(now_fn()),
        "overall": overall,
        "reasons": reasons,
        "telemetry_enabled": False,
        "network_io": False,
        "protection": prot,
        "definitions": def_sum,
        "quarantine": quar_sum,
        "behavioural_alerts": alert_sum,
        "exclusions": excl_sum,
    }
    if permissions is not None:
        result["app_permissions"] = permissions
    if receipts is not None:
        result["app_receipts"] = receipts
    if privacy_snapshot_path is not None:
        result["privacy"] = summarize_privacy_snapshot(privacy_snapshot_path, now_fn=now_fn)
    if monitoring is not None:
        result["monitoring"] = monitoring
    if firewall is not None:
        result["firewall_live"] = firewall
    if hardware is not None:
        result["hardware_diagnostics"] = hardware
    if pack is not None:
        result["pack_status"] = pack
    return result



# ---------------------------------------------------------------------------
# Phase 6 (FUTURE_STRUCTURE.md Areas 2 & 5): Fail-closed recovery &
# blocked-file plain-language explanations (zero PII, zero secrets, offline)
# ---------------------------------------------------------------------------

_HOME_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/home/[A-Za-z0-9._-]+(?:/[^\s'\"]*)?"),
    re.compile(r"/Users/[A-Za-z0-9._-]+(?:/[^\s'\"]*)?"),
    re.compile(r"/run/media/[A-Za-z0-9._-]+(?:/[^\s'\"]*)?"),
    re.compile(r"/media/[A-Za-z0-9._-]+(?:/[^\s'\"]*)?"),
    re.compile(r"/root(?:[/\\][^\s'\"`:;,\)\]]*)?(?![A-Za-z0-9_-])", re.IGNORECASE),
    re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+(?:\\[^\s'\"]*)?"),
)
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_MAC_PATTERN = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_IPV6_PATTERN = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:(?:[0-9A-Fa-f]{0,4}:){1,6}[0-9A-Fa-f]{0,4}|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])")
_HOST_SERIAL_KV_PATTERN = re.compile(
    r"(?i)\b(hostname|machine[_-]?id|(?:(?:board|chassis|product|disk|nvme|system|bios|dmi)[_-]?)?serial(?:[_-]?number)?|(?:product|system)[_-]?uuid)(\s*[:=]\s*)([^\s,;\"'}\)\]]+)"
)
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{16,}"),
)


def redact_explanation_text(text: str) -> str:
    """Strip local user paths, removable-media usernames, emails, MAC/IP addresses, hostnames/serials, and secrets."""
    def _core(text: object) -> str:
        out = str(text or "")
        for pat in _SECRET_PATTERNS:
            out = pat.sub("<redacted-secret>", out)
        for pat in _HOME_PATH_PATTERNS:
            out = pat.sub("<user-home>", out)
        out = _EMAIL_PATTERN.sub("<redacted-email>", out)
        out = _MAC_PATTERN.sub("<redacted-mac>", out)
        out = _IPV4_PATTERN.sub("<redacted-ip>", out)
        out = _IPV6_PATTERN.sub("<redacted-ip>", out)
        out = _HOST_SERIAL_KV_PATTERN.sub(r"\1\2<redacted-id>", out)
        return out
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


def _safe_display_filename(file_path: str) -> str:
    """Return only a redacted basename so local user directories never leak."""
    raw = str(file_path or "").strip()
    if not raw:
        return "this file"
    base = raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    cleaned = redact_explanation_text(base).strip()
    if not cleaned or cleaned in (".", "..") or "<redacted-secret>" in cleaned:
        return "this file"
    return cleaned[:120]


def explain_recovery_state(
    status: dict[str, Any],
    *,
    firewall_fallback_active: bool = False,
    safe_mode: bool = False,
) -> dict[str, Any]:
    """Return a plain-language, fail-closed explanation for Security Center recovery/safe-mode states."""
    overall = str(status.get("overall", "degraded"))
    raw_reasons = status.get("reasons", [])
    reasons = [str(r) for r in raw_reasons if isinstance(r, str)] if isinstance(raw_reasons, list) else []

    if safe_mode:
        state = "safe_mode"
        headline = "Safe mode protection is active"
        explanation = (
            "WCOS started in safe mode with basic graphics and no third-party startup apps. "
            "Your files are untouched, incoming network connections stay blocked, and the scanner "
            "still blocks unverified files."
        )
        next_action = "Open Security Status to review recent changes or restart normally when ready."
    elif firewall_fallback_active:
        state = "firewall_fallback"
        headline = "Firewall is using its safe backup rules"
        explanation = (
            "Your custom firewall policy could not be loaded, so WCOS switched to its built-in "
            "backup rules. Incoming connections remain blocked while your files stay untouched."
        )
        next_action = "Open Security Status to restore the default firewall policy."
    elif overall == "degraded":
        if any(r.startswith("definitions_") for r in reasons):
            state = "definitions_degraded"
            headline = "Threat definitions need attention"
            explanation = (
                "Local threat definitions are missing or damaged. To keep you safe, the scanner "
                "stays fail-closed and blocks files it cannot verify."
            )
            next_action = "Open Security Status to roll back to the previous definitions or import an offline update."
        else:
            state = "broker_unavailable"
            headline = "Security scanner is recovering"
            explanation = (
                "The local scanner service is not ready yet. To keep you safe, WCOS blocks "
                "unverified files until protection finishes restarting, and your firewall still blocks incoming connections."
            )
            next_action = "Wait a moment and refresh Security Status, or restart the computer if this continues."
    elif overall == "attention":
        state = "attention_needed"
        headline = "Security Status has an item to review"
        explanation = (
            "Core protection is still active and incoming connections remain blocked, "
            "but an item such as expired definitions or a recent alert needs your review."
        )
        next_action = "Open Security Status to review the highlighted item."
    else:
        state = "healthy_protected"
        headline = "Your computer is protected"
        explanation = (
            "Real-time protection is running, incoming connections are blocked by default, "
            "and telemetry is off."
        )
        next_action = "No action needed."

    quiet_when_healthy = (state == "healthy_protected")
    return {
        "schema": "wcos-security-recovery-explanation-v1",
        "state": state,
        "overall": overall,
        "quiet_when_healthy": quiet_when_healthy,
        "headline": redact_explanation_text(headline),
        "explanation": redact_explanation_text(explanation),
        "next_action": redact_explanation_text(next_action),
        "scanner_fail_closed": True,
        "firewall_inbound_default": "deny",
        "user_data_preserved": True,
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }


def explain_blocked_file(
    file_path: str,
    verdict: str,
    *,
    rule_name: str = "",
    quarantined: bool = False,
    sha256: str = "",
) -> dict[str, Any]:
    """Return a plain-language, fail-closed explanation for a blocked or quarantined file."""
    display_name = _safe_display_filename(file_path)
    norm_verdict = str(verdict or "unknown").strip().lower()
    clean_rule = redact_explanation_text(str(rule_name or "").strip())[:80]
    clean_sha = str(sha256 or "").strip().lower()
    if len(clean_sha) != 64 or any(c not in "0123456789abcdef" for c in clean_sha):
        clean_sha = ""

    if norm_verdict in ("malicious", "infected", "threat", "blocked"):
        reason_code = "threat_detected"
        headline = f"Blocked {display_name}"
        if quarantined:
            explanation = (
                f"WCOS blocked {display_name} and moved it to Quarantine because it matched a known threat. "
                "The file cannot run while quarantined."
            )
            next_action = "Open Security Status -> Quarantine to delete the file permanently."
        else:
            explanation = (
                f"WCOS blocked {display_name} because it matched a known threat. "
                "The file stays blocked so it cannot run."
            )
            next_action = "Delete this file or review it in Security Status."
    elif norm_verdict in ("timeout", "error", "unverified", "degraded"):
        reason_code = "scanner_fail_closed"
        headline = f"Blocked {display_name} for your safety"
        explanation = (
            f"WCOS could not finish checking {display_name}, so it stayed blocked. "
            "WCOS never runs a file when the security check cannot complete."
        )
        next_action = "Check Security Status to make sure protection is ready, then try again."
    else:
        reason_code = "unknown_verdict_fail_closed"
        headline = f"Blocked {display_name} for your safety"
        explanation = (
            f"WCOS received an unrecognized scan result for {display_name}, so the file stayed blocked."
        )
        next_action = "Open Security Status to inspect the scanner state before trying again."

    return {
        "schema": "wcos-blocked-file-explanation-v1",
        "file_name": display_name,
        "verdict": norm_verdict,
        "reason_code": reason_code,
        "rule_name": clean_rule,
        "sha256_prefix": clean_sha[:16] if clean_sha else "",
        "quarantined": bool(quarantined),
        "file_stays_blocked": True,
        "headline": redact_explanation_text(headline),
        "explanation": redact_explanation_text(explanation),
        "next_action": redact_explanation_text(next_action),
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }


def _redact_nested(value: Any) -> Any:
    """Recursively redact strings inside diagnostic structures."""
    if isinstance(value, str):
        return redact_explanation_text(value)
    if isinstance(value, list):
        return [_redact_nested(v) for v in value]
    if isinstance(value, tuple):
        return [_redact_nested(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _redact_nested(v) for k, v in value.items()}
    return value


def build_progressive_views(
    status: dict[str, Any],
    *,
    firewall_policy: Any | None = None,
    firewall_fallback_active: bool = False,
    safe_mode: bool = False,
) -> dict[str, Any]:
    """Build Area 4 progressive-disclosure payloads: calm simple_view + redacted advanced_view."""
    rec = explain_recovery_state(
        status,
        firewall_fallback_active=firewall_fallback_active,
        safe_mode=safe_mode,
    )

    outbound_default = "allow"
    deny_mode = "reject"
    wineserver_network = "deny"
    per_app_rules: list[dict[str, str]] = []
    if firewall_policy is not None:
        outbound_default = str(getattr(firewall_policy, "outbound_default", "allow"))
        deny_mode = str(getattr(firewall_policy, "deny_mode", "reject"))
        wineserver_network = str(getattr(firewall_policy, "wineserver_network", "deny"))
        for app in getattr(firewall_policy, "apps", ()) or ():
            per_app_rules.append({
                "app_id": redact_explanation_text(str(getattr(app, "id", "unknown"))),
                "action": str(getattr(app, "action", "deny")),
            })

    fw_simple = {
        "enabled": True,
        "status": "backup_rules" if firewall_fallback_active else "on",
        "label": "Firewall is using backup rules" if firewall_fallback_active else "Firewall is on",
        "inbound_default": "deny",
        "outbound_default": outbound_default,
    }

    simple_view = {
        "overall": rec["overall"],
        "state": rec["state"],
        "quiet_when_healthy": rec["quiet_when_healthy"],
        "headline": rec["headline"],
        "summary": rec["explanation"],
        "next_action": rec["next_action"],
        "firewall_simple": fw_simple,
        "advanced_available": True,
    }

    advanced_view = {
        "reasons": _redact_nested(status.get("reasons", [])),
        "protection": _redact_nested(status.get("protection", {})),
        "definitions": _redact_nested(status.get("definitions", {})),
        "quarantine": _redact_nested(status.get("quarantine", {})),
        "behavioural_alerts": _redact_nested(status.get("behavioural_alerts", {})),
        "exclusions": _redact_nested(status.get("exclusions", {})),
        "firewall_advanced": {
            "inbound_default": "deny",
            "outbound_default": outbound_default,
            "deny_mode": deny_mode,
            "wineserver_network": wineserver_network,
            "fallback_active": bool(firewall_fallback_active),
            "per_app_rule_count": len(per_app_rules),
            "per_app_rules": per_app_rules,
        },
    }

    if "app_permissions" in status:
        advanced_view["app_permissions"] = _redact_nested(status["app_permissions"])
    if "app_receipts" in status:
        advanced_view["app_receipts"] = _redact_nested(status["app_receipts"])

    return {
        "schema": "wcos-security-progressive-views-v1",
        "simple_view": simple_view,
        "advanced_view": advanced_view,
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }


def explain_firewall_alert(
    alert_type: str,
    *,
    app_id: str = "",
    direction: str = "inbound",
    fallback_active: bool = False,
) -> dict[str, Any]:
    """Return offline plain-language contextual help for a firewall alert or fallback state."""
    kind = str(alert_type or "unknown").strip().lower()
    clean_app = redact_explanation_text(str(app_id or "").strip())[:80]
    if "<user-home>" in clean_app or "<redacted-secret>" in clean_app or "<redacted-email>" in clean_app:
        clean_app = "this app"
    app_label = clean_app or "an app"
    norm_dir = "outbound" if str(direction or "").strip().lower() == "outbound" else "inbound"

    if fallback_active or kind == "policy_fallback":
        code = "firewall_policy_fallback"
        headline = "Firewall switched to safe backup rules"
        explanation = (
            "Your saved firewall rules could not be loaded, so WCOS applied its built-in "
            "backup rules. Incoming connections stay blocked."
        )
        next_action = "Open Security Status to restore the default firewall policy."
    elif kind == "inbound_blocked":
        code = "firewall_inbound_blocked"
        headline = "Blocked an incoming connection"
        explanation = (
            "WCOS blocks unexpected incoming network connections by default so other devices "
            "cannot reach your computer uninvited."
        )
        next_action = "No action needed unless you expected another device to connect."
    elif kind == "app_outbound_blocked":
        code = "firewall_app_outbound_blocked"
        headline = f"Blocked {app_label} from connecting online"
        explanation = (
            f"Your firewall rules currently block {app_label} from making outgoing network connections."
        )
        next_action = "Open Security Status -> Firewall -> Advanced to review or allow this app."
    elif kind == "wineserver_blocked":
        code = "firewall_wineserver_blocked"
        headline = "Blocked a background compatibility service from connecting online"
        explanation = (
            "The Windows app background coordinator is blocked from direct network access by default "
            "to keep each app's network rules separate."
        )
        next_action = "No action needed; allow the specific app in Security Status -> Firewall if it needs internet."
    else:
        code = "firewall_alert_fail_closed"
        headline = "Firewall blocked a network connection"
        explanation = (
            "WCOS blocked a network connection that did not match an allowed rule. "
            "Incoming connections remain blocked by default."
        )
        next_action = "Open Security Status -> Firewall to review recent firewall activity."

    return {
        "schema": "wcos-firewall-alert-explanation-v1",
        "alert_type": kind,
        "reason_code": code,
        "direction": norm_dir,
        "app_id": clean_app,
        "firewall_inbound_default": "deny",
        "connection_blocked": True,
        "headline": redact_explanation_text(headline),
        "explanation": redact_explanation_text(explanation),
        "next_action": redact_explanation_text(next_action),
        "telemetry_enabled": False,
        "offline_only": True,
        "network_io": False,
    }

MAX_DESKTOP_STATUS_BYTES = 64 * 1024


def _encode_desktop_status(doc: dict[str, Any], pretty: bool = False) -> bytes:
    return (json.dumps(doc, indent=2 if pretty else None, sort_keys=True,
                       allow_nan=False) + "\n").encode("utf-8")


def _bounded_desktop_status(doc: dict[str, Any], pretty: bool = False) -> bytes:
    data = _encode_desktop_status(doc, pretty)
    if len(data) <= MAX_DESKTOP_STATUS_BYTES:
        return data
    if pretty:
        data = _encode_desktop_status(doc, False)
        if len(data) <= MAX_DESKTOP_STATUS_BYTES:
            return data

    # Replace any previous report rather than leave stale permissions visible.
    reason = "security_status_too_large"
    fallback: dict[str, Any] = {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "generated_at": doc.get("generated_at", ""),
        "overall": "degraded",
        "reasons": [reason],
        "telemetry_enabled": False,
        "network_io": False,
        "protection": {
            "state": "unavailable", "degraded": True, "degraded_reason": reason,
            "fail_closed": True, "capabilities": [],
        },
        "definitions": {"status": "missing", "error": reason},
        "quarantine": {"status": "unavailable", "recent": []},
        "behavioural_alerts": {"status": "unavailable", "recent": []},
        "exclusions": {"status": "unavailable"},
    }
    if "app_permissions" in doc:
        fallback["reasons"].append("app_permissions_too_large")
        fallback["app_permissions"] = {
            "status": "degraded",
            "read_only": True,
            "fail_closed": True,
            "reason": "app_permissions_too_large",
            "summary": {
                "schema": "wcos-app-permissions-v1",
                "schema_version": 1,
                "telemetry_enabled": False,
                "default_policy": "deny",
                "capabilities": [],
                "apps": [],
            },
            "granted_permissions": [],
            "granted_count": 0,
        }
    if "app_receipts" in doc:
        fallback["reasons"].append("app_receipts_too_large")
        fallback["app_receipts"] = {
            "status": "degraded",
            "read_only": True,
            "fail_closed": True,
            "reason": "app_receipts_too_large",
            "schema": "wcos-app-receipt-v1",
            "total_count": 0,
            "returned_count": 0,
            "truncated": False,
            "by_event_type": {},
            "by_outcome": {},
            "receipts": [],
        }
    if "privacy" in doc:
        fallback["privacy"] = doc["privacy"]
    if "monitoring" in doc:
        fallback["monitoring"] = doc["monitoring"]
        fallback["reasons"].extend(doc["monitoring"].get("reasons", []))
    if "firewall_live" in doc:
        firewall = _sanitize_firewall_live(doc["firewall_live"])
        fallback["firewall_live"] = firewall
        if firewall["state"] != "matching":
            fallback["reasons"].append(f"firewall_live_{firewall['state']}")
    if "hardware_diagnostics" in doc:
        hardware = _sanitize_hardware_diagnostics(doc["hardware_diagnostics"])
        fallback["hardware_diagnostics"] = hardware
        if hardware["status"] != "pass":
            fallback["reasons"].append(f"hardware_diagnostics_{hardware['status']}")
    fallback["reasons"].sort()
    data = _encode_desktop_status(fallback, pretty)
    if len(data) > MAX_DESKTOP_STATUS_BYTES:
        raise ValueError("desktop status exceeds size limit")
    return data


def _output_path(output: str) -> str:
    if not isinstance(output, str) or not output.strip():
        raise ValueError("invalid --output path")
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in output):
        raise ValueError("invalid --output path: control character")
    if output.endswith("/") or output.split("/")[-1] in ("", ".", ".."):
        raise ValueError("--output must name a file")
    path = _check_safe_path(output, "--output", check_final_symlink=True)
    if len(os.fsencode(path)) > 4096:
        raise ValueError("--output path is too long")
    return path


def _open_output_dir(parent: str) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(os.sep, flags)
    try:
        for part in parent.split(os.sep):
            if not part:
                continue
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _same_or_inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _check_output_target(
    dir_fd: int,
    path: str,
    input_files: list[str],
    input_dirs: list[str],
) -> None:
    name = os.path.basename(path)
    try:
        target = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        target = None
    if target is not None and not stat.S_ISREG(target.st_mode):
        raise ValueError("--output must not be a symlink or a non-regular file")

    parent_stat = os.fstat(dir_fd)
    for source, is_dir in [(p, False) for p in input_files] + [(p, True) for p in input_dirs]:
        if not isinstance(source, str) or not source:
            continue
        try:
            source_abs = os.path.abspath(source)
            source_real = os.path.realpath(source)
        except (ValueError, OSError):
            continue
        pairs = ((path, source_abs), (path, source_real))
        for out, src in pairs:
            if out == src or (is_dir and _same_or_inside(out, src)):
                raise ValueError("--output must not overwrite or be inside an input store")
        try:
            src_stat = os.stat(source)
        except (OSError, ValueError):
            src_stat = None
        if src_stat is not None and target is not None:
            if (src_stat.st_dev, src_stat.st_ino) == (target.st_dev, target.st_ino):
                raise ValueError("--output must not overwrite an input store")
        if is_dir and src_stat is not None:
            # Also detect directory aliases through bind mounts.
            current = os.path.dirname(path)
            while True:
                try:
                    cur_stat = os.stat(current)
                    if (cur_stat.st_dev, cur_stat.st_ino) == (src_stat.st_dev, src_stat.st_ino):
                        raise ValueError("--output must not be inside an input store")
                except (FileNotFoundError, NotADirectoryError):
                    pass
                parent = os.path.dirname(current)
                if parent == current:
                    break
                current = parent
        if not is_dir:
            try:
                src_parent = os.stat(os.path.dirname(source_abs))
            except (OSError, ValueError):
                src_parent = None
            if (
                src_parent is not None
                and (src_parent.st_dev, src_parent.st_ino) == (parent_stat.st_dev, parent_stat.st_ino)
                and os.path.basename(source_abs) == name
            ):
                raise ValueError("--output must not overwrite an input store")

    if target is not None:
        # Only replace a report previously published by this command.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DESKTOP_STATUS_BYTES:
                raise ValueError("--output would overwrite an existing file that is not a status report")
            chunks = []
            size = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DESKTOP_STATUS_BYTES:
                    raise ValueError("--output would overwrite an existing file that is not a status report")
                chunks.append(chunk)
        finally:
            os.close(fd)
        try:
            previous = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            previous = None
        if not isinstance(previous, dict) or previous.get("schema") != SCHEMA_NAME:
            raise ValueError("--output would overwrite an existing file that is not a status report")


def _check_desktop_output(output: str, input_files: list[str], input_dirs: list[str]) -> str:
    path = _output_path(output)
    fd = _open_output_dir(os.path.dirname(path))
    try:
        _check_output_target(fd, path, input_files, input_dirs)
    finally:
        os.close(fd)
    return path


def publish_desktop_status(
    output: str,
    doc: dict[str, Any],
    *,
    input_files: list[str] | None = None,
    input_dirs: list[str] | None = None,
    pretty: bool = False,
) -> None:
    """Atomically publish a bounded status report for the desktop."""
    input_files = input_files or []
    input_dirs = input_dirs or []
    path = _output_path(output)
    data = _bounded_desktop_status(doc, pretty)
    dir_fd = _open_output_dir(os.path.dirname(path))
    temp_name = None
    try:
        _check_output_target(dir_fd, path, input_files, input_dirs)
        parent_stat = os.fstat(dir_fd)
        candidate = ".wcos-security-status-" + os.urandom(16).hex() + ".tmp"
        fd = os.open(
            candidate,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        temp_name = candidate
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("could not write desktop status")
                view = view[written:]
            if parent_stat.st_mode & stat.S_ISGID:
                if os.fstat(fd).st_gid != parent_stat.st_gid:
                    os.fchown(fd, -1, parent_stat.st_gid)
                os.fchmod(fd, 0o640)
            else:
                os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        _output_path(output)
        _check_output_target(dir_fd, path, input_files, input_dirs)
        os.replace(temp_name, os.path.basename(path), src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        temp_name = None
        os.fsync(dir_fd)
    finally:
        try:
            if temp_name is not None:
                try:
                    os.unlink(temp_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
        finally:
            os.close(dir_fd)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="WCOS Security Center UI v1 offline local status aggregator (zero network I/O).",
    )
    p.add_argument("--broker-status", help="Path to local broker status JSON file")
    p.add_argument("--defs-dir", help="Path to local definitions store directory")
    p.add_argument("--keys-dir", help="Path to trusted Ed25519 definition public keys directory")
    p.add_argument("--quarantine-dir", help="Path to local quarantine store directory")
    p.add_argument("--alerts-log", help="Path to local behavioural alerts JSONL file")
    p.add_argument("--exclusions-file", help="Path to local JSON file containing exclusions config")
    p.add_argument("--permissions-store", help="Path to local per-app permissions store (read-only)")
    p.add_argument("--receipts-store", help="Path to local app activity receipts JSONL store (read-only)")
    p.add_argument("--privacy-snapshot", metavar="PATH",
                   help="Path to a saved privacy indicators snapshot; snapshots older than 300 seconds are stale (read-only)")
    p.add_argument("--monitoring-health", metavar="PATH",
                   help="Path to the optional private open-gate monitoring health record (read-only)")
    p.add_argument("--firewall-live", action="store_true",
                   help="Include a read-only comparison of loaded firewall rules with the saved policy (default: off)")
    p.add_argument("--firewall-policy", metavar="PATH",
                   help="Saved firewall policy for --firewall-live (default: /etc/wcos/firewall.toml)")
    p.add_argument("--firewall-cgroup-root", metavar="PATH",
                   help="Cgroup root for --firewall-live (default: /sys/fs/cgroup)")
    p.add_argument("--firewall-collected", metavar="PATH",
                   help="Read the optional separate firewall collector's protected result (read-only; default: off)")
    p.add_argument("--hardware-diagnostics", action="store_true",
                   help="Include read-only kernel and CPU hardware security diagnostics (default: off)")
    p.add_argument("--hardware-root", metavar="PATH",
                   help="Alternate root directory for --hardware-diagnostics (host testing only)")
    p.add_argument("--pack-status", action="store_true",
                   help="Include read-only compiled YARA rule pack status via wcos_defs.py (default: off)")
    p.add_argument("--compiled-pack-dir", metavar="PATH",
                   help="Directory containing the optional compiled rule pack for --pack-status")
    p.add_argument("--pack-skip-record", metavar="PATH",
                   help="Optional bad-pack skip record file for --pack-status")
    p.add_argument("--recent-limit", type=int, default=DEFAULT_RECENT_LIMIT, help="Max recent items per list")
    p.add_argument("--output", metavar="PATH", help="Atomically publish the report to this file for the desktop")
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = p.parse_args(argv)
    if args.firewall_collected is not None and (
            args.firewall_live or args.firewall_policy is not None or args.firewall_cgroup_root is not None):
        p.error("--firewall-collected cannot be combined with --firewall-live, --firewall-policy, or --firewall-cgroup-root")
    if not args.firewall_live and (args.firewall_policy is not None or args.firewall_cgroup_root is not None):
        p.error("--firewall-policy and --firewall-cgroup-root require --firewall-live")
    if args.hardware_root is not None and not args.hardware_diagnostics:
        p.error("--hardware-root requires --hardware-diagnostics")
    if not args.pack_status and (args.compiled_pack_dir is not None or args.pack_skip_record is not None):
        p.error("--compiled-pack-dir and --pack-skip-record require --pack-status")
    return args


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)
    if args.recent_limit < 1 or args.recent_limit > MAX_RECENT_LIMIT:
        sys.stderr.write(f"error: --recent-limit must be between 1 and {MAX_RECENT_LIMIT}\n")
        return 2
    try:
        for flag, val, final_sym in (
            ("--broker-status", args.broker_status, True),
            ("--defs-dir", args.defs_dir, True),
            ("--keys-dir", args.keys_dir, True),
            ("--quarantine-dir", args.quarantine_dir, True),
            ("--alerts-log", args.alerts_log, True),
            ("--exclusions-file", args.exclusions_file, True),
        ):
            if val is not None:
                _check_safe_path(val, flag, check_final_symlink=final_sym)
    except (ValueError, OSError) as exc:
        msg = _scrub_user_path(exc)
        sys.stderr.write(f"error: {msg}\n")
        return 2
    try:
        input_files = [
            value for value in (
                args.broker_status, args.alerts_log, args.exclusions_file,
                args.permissions_store, args.receipts_store, args.privacy_snapshot,
                args.monitoring_health,
            ) if value is not None
        ]
        input_dirs = [
            value for value in (args.defs_dir, args.keys_dir, args.quarantine_dir)
            if value is not None
        ]
        if args.firewall_collected is not None:
            input_files.append(args.firewall_collected)
            if args.firewall_collected:
                input_dirs.append(os.path.dirname(os.path.abspath(args.firewall_collected)))
        if args.firewall_live:
            input_files.append(args.firewall_policy if args.firewall_policy is not None else "/etc/wcos/firewall.toml")
            input_dirs.append(args.firewall_cgroup_root if args.firewall_cgroup_root is not None else "/sys/fs/cgroup")
        if args.hardware_diagnostics and args.hardware_root is not None:
            _check_safe_path(args.hardware_root, "--hardware-root", check_final_symlink=True)
            input_dirs.append(args.hardware_root)
        if args.pack_status:
            if args.compiled_pack_dir is not None:
                _check_safe_path(args.compiled_pack_dir, "--compiled-pack-dir", check_final_symlink=True)
                input_dirs.append(args.compiled_pack_dir)
            if args.pack_skip_record is not None:
                _check_safe_path(args.pack_skip_record, "--pack-skip-record", check_final_symlink=True)
                input_files.append(args.pack_skip_record)
        if args.output is not None:
            _check_desktop_output(args.output, input_files, input_dirs)
        privacy_args: dict[str, Any] = {}
        if args.privacy_snapshot is not None:
            privacy_args["privacy_snapshot_path"] = args.privacy_snapshot
        if args.monitoring_health is not None:
            privacy_args["monitoring_health_path"] = args.monitoring_health
        if args.firewall_collected is not None:
            privacy_args["firewall_collected_path"] = args.firewall_collected
        if args.firewall_live:
            privacy_args["firewall_live"] = True
            if args.firewall_policy is not None:
                privacy_args["firewall_policy_path"] = args.firewall_policy
            if args.firewall_cgroup_root is not None:
                privacy_args["firewall_cgroup_root"] = args.firewall_cgroup_root
        if args.hardware_diagnostics:
            privacy_args["hardware_diagnostics"] = True
            if args.hardware_root is not None:
                privacy_args["hardware_root"] = args.hardware_root
        if args.pack_status:
            privacy_args["pack_status"] = True
            if args.compiled_pack_dir is not None:
                privacy_args["compiled_pack_dir"] = args.compiled_pack_dir
            if args.pack_skip_record is not None:
                privacy_args["pack_skip_record"] = args.pack_skip_record
        doc = build_status(
            **privacy_args,
            broker_status_path=args.broker_status,
            defs_dir=args.defs_dir,
            keys_dir=args.keys_dir,
            quarantine_dir=args.quarantine_dir,
            alerts_log_path=args.alerts_log,
            exclusions_path=args.exclusions_file,
            recent_limit=args.recent_limit,
            permissions_store_path=args.permissions_store,
            receipts_store_path=args.receipts_store,
        )
    except (ValueError, OSError) as exc:
        msg = _scrub_user_path(exc)
        sys.stderr.write(f"error: {msg}\n")
        return 2
    if args.output is not None:
        try:
            publish_desktop_status(
                args.output, doc, input_files=input_files, input_dirs=input_dirs,
                pretty=args.pretty,
            )
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"error: {_scrub_user_path(exc)}\n")
            return 2
        return 0
    indent = 2 if args.pretty else None
    sys.stdout.write(json.dumps(doc, indent=indent, sort_keys=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
