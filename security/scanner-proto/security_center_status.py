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
import json
import os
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


def _open_regular_nofollow(path: str, max_bytes: int = MAX_CONFIG_BYTES) -> bytes:
    """Open a regular file without following symlinks and read up to max_bytes."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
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
    if not os.path.isdir(defs_dir):
        base["error"] = "definitions_dir_missing"
        return base
    if os.path.islink(keys_dir):
        base["status"] = "corrupt"
        base["error"] = "keys_dir_symlink"
        return base
    if not os.path.isdir(keys_dir):
        base["status"] = "corrupt"
        base["error"] = "keys_dir_missing"
        return base

    try:
        keys = defs.load_keys(keys_dir)
    except (defs.DefinitionsError, OSError) as exc:
        base["status"] = "corrupt"
        base["error"] = f"keys_error: {exc}"
        return base

    store = defs.DefinitionStore(defs_dir, keys, now=now_fn, backend=backend)
    try:
        st = store.load_state()
    except (defs.DefinitionsError, OSError) as exc:
        base["status"] = "corrupt"
        base["error"] = f"state_error: {exc}"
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
        base["error"] = f"verification_failed: {exc}"
        return base

    now_epoch = int(now_fn())
    expires_ts = int(manifest["expires_ts"])
    remaining = expires_ts - now_epoch
    expired = remaining <= 0
    seq = int(manifest["sequence"])
    rule_files = sum(1 for f in manifest["files"] if f["path"].startswith("rules/"))
    version = manifest.get("version") if isinstance(manifest.get("version"), str) else f"seq-{seq}"

    try:
        cg_status = cr.CrashLoopGuard(store, now_fn=now_fn).status()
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
    limit = max(0, min(int(recent_limit), MAX_RECENT_LIMIT))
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
        if not stat.S_ISREG(st.st_mode):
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
) -> dict[str, Any]:
    """Assemble the complete offline Security Center UI v1 local status document."""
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

    if degraded_reasons:
        overall = "degraded"
    elif attention_reasons:
        overall = "attention"
    else:
        overall = "protected"

    reasons = sorted(set(degraded_reasons + attention_reasons))

    return {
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
    p.add_argument("--recent-limit", type=int, default=DEFAULT_RECENT_LIMIT, help="Max recent items per list")
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.recent_limit < 1 or args.recent_limit > MAX_RECENT_LIMIT:
        sys.stderr.write(f"error: --recent-limit must be between 1 and {MAX_RECENT_LIMIT}\n")
        return 2
    doc = build_status(
        broker_status_path=args.broker_status,
        defs_dir=args.defs_dir,
        keys_dir=args.keys_dir,
        quarantine_dir=args.quarantine_dir,
        alerts_log_path=args.alerts_log,
        exclusions_path=args.exclusions_file,
        recent_limit=args.recent_limit,
    )
    indent = 2 if args.pretty else None
    sys.stdout.write(json.dumps(doc, indent=indent, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
