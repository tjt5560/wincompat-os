#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-24) — Per-App Permissions Store, Policy Renderer & CLI.

Clean-room, offline-only, fail-closed per-application permissions manager
(schema ``wcos-app-permissions-v1``).

Design invariants:
- Deny-by-default for all sensitive capabilities: ``microphone``, ``camera``,
  ``screen_capture``, ``network``, ``documents``, ``downloads``, ``pictures``,
  ``removable_drives``, ``usb_hid``, and ``autostart``.
- Atomic ``0640`` persistence via ``mkstemp`` + ``fsync`` + ``os.replace``;
  refuses symlinked store files or parent symlink traversal on read/write.
- Strict input validation: canonical lowercase ``app_id`` (``[a-z0-9._-]{1,96}``),
  PII/token redaction on display labels, bounded file size (``<= 2 MiB``).
- Enforcement hooks: renders clean-room Landlock path rules and ``nftables``
  egress verdicts for each registered app.
- Zero network I/O, zero telemetry, standalone (not imported by ``wcos_dbus``
  or ``engine_worker``).
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-app-permissions-v1"
SCHEMA_VERSION = 1
DEFAULT_STORE_PATH = Path("/var/lib/wcos-security/app-permissions.json")
MAX_STORE_BYTES = 2 * 1024 * 1024
MAX_APPS = 1024
MAX_LABEL_LEN = 128

CAPABILITIES: tuple[str, ...] = (
    "microphone",
    "camera",
    "screen_capture",
    "network",
    "documents",
    "downloads",
    "pictures",
    "removable_drives",
    "usb_hid",
    "autostart",
)

# Deny-by-default for every sensitive capability.
DEFAULT_CAPABILITIES: dict[str, str] = {cap: "deny" for cap in CAPABILITIES}
VALID_STATES = frozenset({"allow", "deny", "ask"})
VALID_ORIGINS = frozenset({"linux", "wine", "system"})

APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,95}$")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HOME_PATH_RE = re.compile(
    r"((?:/home|/Users|/run/media|/media|/mnt)/[A-Za-z0-9._-]+|[A-Za-z]:(?:\\\\?|/)Users(?:\\\\?|/)[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|glpat|sk|pk|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9]{10,}\b")

FOLDER_CAPABILITY_PATHS: dict[str, str] = {
    "documents": "$HOME/Documents",
    "downloads": "$HOME/Downloads",
    "pictures": "$HOME/Pictures",
    "removable_drives": "/run/media",
}


def sanitize_label(raw: Any) -> str:
    if not isinstance(raw, str):
        return "Unknown App"
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in raw).strip()
    cleaned = _EMAIL_RE.sub("<redacted-email>", cleaned)
    cleaned = _HOME_PATH_RE.sub("<redacted-path>", cleaned)
    cleaned = _IPV4_RE.sub("<redacted-ip>", cleaned)
    cleaned = _TOKEN_RE.sub("<redacted-token>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return "Unknown App"
    if len(cleaned) > MAX_LABEL_LEN:
        return cleaned[: MAX_LABEL_LEN - 3] + "..."
    return cleaned


def normalize_app_id(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("app_id must be a string")
    app_id = raw.strip().lower()
    if not APP_ID_RE.match(app_id):
        raise ValueError(f"invalid app_id: {raw!r}")
    return app_id


def _coerce_timestamp(timestamp_unix: int | None) -> int:
    if timestamp_unix is None:
        return int(time.time())
    if isinstance(timestamp_unix, bool) or not isinstance(timestamp_unix, int) or timestamp_unix < 0:
        raise ValueError("timestamp_unix must be a non-negative integer")
    return timestamp_unix


def empty_store(timestamp_unix: int | None = None) -> dict[str, Any]:
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "default_policy": "deny",
        "updated_unix": _coerce_timestamp(timestamp_unix),
        "apps": {},
    }


def validate_store(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["root must be a JSON object"]
    if doc.get("schema") != SCHEMA_ID:
        errs.append(f"schema must be {SCHEMA_ID!r}")
    if doc.get("schema_version") != SCHEMA_VERSION:
        errs.append(f"schema_version must be {SCHEMA_VERSION}")
    if doc.get("telemetry_enabled") is not False:
        errs.append("telemetry_enabled must be false")
    if doc.get("default_policy") != "deny":
        errs.append("default_policy must be 'deny'")
    if isinstance(doc.get("updated_unix"), bool) or not isinstance(doc.get("updated_unix"), int):
        errs.append("updated_unix must be an int")
    apps = doc.get("apps")
    if not isinstance(apps, dict):
        errs.append("apps must be an object")
        return errs
    if len(apps) > MAX_APPS:
        errs.append(f"apps count exceeds {MAX_APPS}")
    for app_id, rec in apps.items():
        if not isinstance(app_id, str) or not APP_ID_RE.match(app_id):
            errs.append(f"invalid app_id key: {app_id!r}")
            continue
        if not isinstance(rec, dict):
            errs.append(f"apps.{app_id} must be an object")
            continue
        if rec.get("origin") not in VALID_ORIGINS:
            errs.append(f"apps.{app_id}.origin invalid")
        caps = rec.get("capabilities")
        if not isinstance(caps, dict):
            errs.append(f"apps.{app_id}.capabilities must be an object")
            continue
        for cap in CAPABILITIES:
            if caps.get(cap) not in VALID_STATES:
                errs.append(f"apps.{app_id}.capabilities.{cap} invalid")
        extra = set(caps.keys()) - set(CAPABILITIES)
        if extra:
            errs.append(f"apps.{app_id}.capabilities has unknown keys: {sorted(extra)}")
    return errs


_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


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


def _assert_writable_dir(dir_path: Path, label: str = "store_dir") -> Path:
    safe = _check_safe_path(dir_path, label)
    cur = safe
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise PermissionError(f"no existing ancestor for {label}: {_scrub_user_path(safe)}") from None
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink ancestor in {label}: {_scrub_user_path(cur)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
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
        return safe


def _check_safe_path(path: Path | str, label: str = "path") -> Path:
    raw = os.fspath(path)
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or "\x00" in raw
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)
    ):
        raise ValueError(f"invalid {label}: empty, NUL, or control character")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    raw_norm = raw.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise ValueError(f"refusing system path in {label}: {_scrub_user_path(raw)}")
    p = Path(os.path.abspath(raw))
    cur = Path(p.anchor)
    parts = p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return p


def _read_regular_no_follow(path: Path, max_bytes: int) -> bytes:
    safe = _check_safe_path(path, "store_path")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(safe), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_user_path(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"permissions store is unreadable (mode 000): {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_user_path(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_user_path(path)}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_store(path: Path) -> dict[str, Any]:
    """Load and validate permissions store; returns empty deny-by-default store if absent.

    Fail-closed: raises ValueError / OSError on symlink, malformed JSON, or invalid schema.
    """
    safe = _check_safe_path(path, "store_path")
    if not safe.exists():
        return empty_store()
    raw = _read_regular_no_follow(safe, MAX_STORE_BYTES)
    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"malformed permissions store JSON: {exc}") from exc
    errs = validate_store(doc)
    if errs:
        raise ValueError(f"invalid permissions store: {'; '.join(errs)}")
    return doc


def save_store_atomic(path: Path, doc: dict[str, Any], mode: int = 0o640) -> None:
    errs = validate_store(doc)
    if errs:
        raise ValueError(f"invalid permissions store: {'; '.join(errs)}")
    safe = _check_safe_path(path, "store_path")
    if safe.exists() and safe.is_dir():
        raise ValueError(f"refusing to overwrite directory: {_scrub_user_path(safe)}")
    _assert_writable_dir(safe.parent, "store_dir")
    safe.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_safe_path(safe.parent, "store_dir")
    path = safe
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(payload) > MAX_STORE_BYTES:
        raise ValueError("serialized permissions store exceeds size cap")
    tmp_path = path.parent / f".wcos-perms-{os.getpid()}-{secrets.token_hex(6)}.tmp"
    wflags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(tmp_path), wflags, mode)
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
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while saving permissions store")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(path))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise


def register_app(
    doc: dict[str, Any],
    app_id: str,
    *,
    display_name: str,
    origin: str = "wine",
    timestamp_unix: int | None = None,
) -> dict[str, Any]:
    aid = normalize_app_id(app_id)
    if origin not in VALID_ORIGINS:
        raise ValueError(f"invalid origin: {origin!r}")
    now = _coerce_timestamp(timestamp_unix)
    existing = doc["apps"].get(aid)
    if existing is None:
        if len(doc["apps"]) >= MAX_APPS:
            raise ValueError(f"cannot exceed {MAX_APPS} registered apps")
        doc["apps"][aid] = {
            "app_id": aid,
            "display_name": sanitize_label(display_name),
            "origin": origin,
            "capabilities": dict(DEFAULT_CAPABILITIES),
            "updated_unix": now,
        }
    else:
        existing["display_name"] = sanitize_label(display_name)
        existing["origin"] = origin
        existing["updated_unix"] = now
    doc["updated_unix"] = now
    return doc["apps"][aid]


def set_capability(
    doc: dict[str, Any],
    app_id: str,
    capability: str,
    state: str,
    *,
    timestamp_unix: int | None = None,
) -> dict[str, Any]:
    aid = normalize_app_id(app_id)
    if capability not in CAPABILITIES:
        raise ValueError(f"unknown capability: {capability!r}")
    if state not in VALID_STATES:
        raise ValueError(f"invalid state: {state!r}")
    if aid not in doc["apps"]:
        raise KeyError(f"app not registered: {aid}")
    now = _coerce_timestamp(timestamp_unix)
    doc["apps"][aid]["capabilities"][capability] = state
    doc["apps"][aid]["updated_unix"] = now
    doc["updated_unix"] = now
    return doc["apps"][aid]


def check_capability(doc: dict[str, Any], app_id: str, capability: str) -> dict[str, Any]:
    """Fail-closed permission check: unknown app or unknown capability returns deny."""
    try:
        aid = normalize_app_id(app_id)
    except ValueError:
        return {"app_id": "", "capability": capability, "state": "deny", "allowed": False, "reason": "invalid_app_id"}
    if capability not in CAPABILITIES:
        return {"app_id": aid, "capability": capability, "state": "deny", "allowed": False, "reason": "unknown_capability"}
    rec = doc.get("apps", {}).get(aid)
    if not isinstance(rec, dict):
        return {"app_id": aid, "capability": capability, "state": "deny", "allowed": False, "reason": "unregistered_app"}
    state = rec.get("capabilities", {}).get(capability, "deny")
    if state not in VALID_STATES:
        state = "deny"
    return {
        "app_id": aid,
        "capability": capability,
        "state": state,
        "allowed": state == "allow",
        "reason": "explicit_policy",
    }


def render_enforcement_hooks(doc: dict[str, Any], app_id: str) -> dict[str, Any]:
    """Render clean-room Landlock + nftables + PipeWire enforcement directives for one app."""
    aid = normalize_app_id(app_id)
    rec = doc.get("apps", {}).get(aid)
    caps = rec["capabilities"] if isinstance(rec, dict) else dict(DEFAULT_CAPABILITIES)
    landlock_paths = [
        {"path": f"$XDG_DATA_HOME/wcos-apps/{aid}", "access": "rw"},
    ]
    for cap, path_template in FOLDER_CAPABILITY_PATHS.items():
        if caps.get(cap) == "allow":
            landlock_paths.append({"path": path_template, "access": "rw"})
    return {
        "schema": "wcos-app-enforcement-v1",
        "app_id": aid,
        "registered": isinstance(rec, dict),
        "landlock_allowed_paths": landlock_paths,
        "nftables_egress": "accept" if caps.get("network") == "allow" else "drop",
        "pipewire_devices": {
            "microphone": caps.get("microphone", "deny"),
            "camera": caps.get("camera", "deny"),
            "screen_capture": caps.get("screen_capture", "deny"),
        },
        "usb_hid": caps.get("usb_hid", "deny"),
        "autostart": caps.get("autostart", "deny"),
    }


def export_shell_summary(doc: dict[str, Any]) -> dict[str, Any]:
    """Export a clean JSON payload for Shell's P7-24 Per-App Permissions Settings page."""
    apps_list = []
    for aid in sorted(doc.get("apps", {}).keys()):
        rec = doc["apps"][aid]
        apps_list.append(
            {
                "app_id": aid,
                "display_name": rec["display_name"],
                "origin": rec["origin"],
                "capabilities": dict(rec["capabilities"]),
                "updated_unix": rec["updated_unix"],
            }
        )
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "default_policy": "deny",
        "capabilities": list(CAPABILITIES),
        "apps": apps_list,
    }


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        prog="app_permissions.py",
        description="WCOS P7-24 clean-room per-app permissions store & CLI (offline, deny-by-default).",
    )
    parser.add_argument("--store", type=str, default=str(DEFAULT_STORE_PATH), help="Permissions JSON store path.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_reg = sub.add_parser("register", help="Register an app with deny-by-default capabilities.")
    p_reg.add_argument("app_id")
    p_reg.add_argument("--name", required=True)
    p_reg.add_argument("--origin", choices=sorted(VALID_ORIGINS), default="wine")

    p_set = sub.add_parser("set", help="Set a capability state for a registered app.")
    p_set.add_argument("app_id")
    p_set.add_argument("capability", choices=CAPABILITIES)
    p_set.add_argument("state", choices=sorted(VALID_STATES))

    p_chk = sub.add_parser("check", help="Check whether an app is allowed a capability (fail-closed).")
    p_chk.add_argument("app_id")
    p_chk.add_argument("capability")

    p_enf = sub.add_parser("render-hooks", help="Render Landlock/nftables/PipeWire enforcement hooks.")
    p_enf.add_argument("app_id")

    sub.add_parser("export", help="Export clean JSON summary for Shell Settings UI.")
    sub.add_parser("validate", help="Validate the permissions store file.")

    args = parser.parse_args(argv)
    try:
        store_path = _check_safe_path(args.store, "store_path")
        if args.cmd == "register":
            doc = load_store(store_path)
            rec = register_app(doc, args.app_id, display_name=args.name, origin=args.origin)
            save_store_atomic(store_path, doc)
            print(json.dumps(rec, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "set":
            doc = load_store(store_path)
            rec = set_capability(doc, args.app_id, args.capability, args.state)
            save_store_atomic(store_path, doc)
            print(json.dumps(rec, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "check":
            doc = load_store(store_path)
            verdict = check_capability(doc, args.app_id, args.capability)
            print(json.dumps(verdict, indent=2, sort_keys=True, allow_nan=False))
            return 0 if verdict["allowed"] else 3
        if args.cmd == "render-hooks":
            doc = load_store(store_path)
            print(json.dumps(render_enforcement_hooks(doc, args.app_id), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "export":
            doc = load_store(store_path)
            print(json.dumps(export_shell_summary(doc), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "validate":
            doc = load_store(store_path)
            errs = validate_store(doc)
            if errs:
                for e in errs:
                    print(f"ERROR: {e}", file=sys.stderr)
                return 1
            print("OK")
            return 0
        return 2
    except (ValueError, KeyError, OSError) as exc:
        msg = _scrub_user_path(exc)
        print(f"ERROR: {msg}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
