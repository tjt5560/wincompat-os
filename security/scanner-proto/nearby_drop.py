#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-32) — Opt-In Local LAN Nearby Drop Backend & CLI.

Clean-room, offline-first, fail-closed LAN Nearby Drop state machine, transfer
staging/verification manager, and CLI (schema ``wcos-nearby-drop-v1``).

Design invariants:
- Off by default (``enabled: false``): opens zero sockets in default or unit-test
  mode; temporary receive sessions default to 10 minutes (``600 s``, max ``3600 s``)
  and auto-expire.
- LAN-only bind validation: accepts only RFC1918 IPv4, IPv4 link-local, or IPv6
  ULA/link-local addresses; rejects wildcard (``0.0.0.0`` / ``::``) and public WAN
  addresses.
- Explicit sender confirmation: 6-digit Short Authentication String (SAS/PIN)
  must match and user must explicitly accept before any file is promoted out of
  quarantined staging.
- Mandatory ``wcos_scan`` pre-accept gate (only ``clean`` verdict promoted),
  bounded size cap (``2 GiB`` default), symlink and path-traversal refusal into
  ``~/Downloads/NearbyDrop/``, and redacted ``P7-26`` receipt emission.
- Zero network I/O in this module, zero telemetry, standalone (not imported by
  ``wcos_dbus`` or ``engine_worker``).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-nearby-drop-v1"
SCHEMA_VERSION = 1
DEFAULT_TIMEOUT_SECS = 600
MAX_TIMEOUT_SECS = 3600
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
PIN_RE = re.compile(r"^\d{6}$")

_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")

_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(r"\1<redacted>", str(text))
        s = _ROOT_PATH_RE.sub("/<user-dir>", s)
        return _WIN_USER_PATH_RE.sub("<user-path>", s)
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


def _assert_writable_dir(dir_path: str | Path, label: str = "output directory") -> None:
    cur = os.path.abspath(os.fspath(dir_path))
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            parent = os.path.dirname(cur)
            if parent == cur:
                return
            cur = parent
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"{label} ancestor is not a real directory: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise PermissionError(f"{label} is read-only (mode {oct(stat.S_IMODE(st.st_mode))}): {_scrub_user_path(cur)}")
    if hasattr(os, "statvfs"):
        is_ro = False
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise PermissionError(f"{label} is on a read-only filesystem: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"{label} is not writable: {_scrub_user_path(cur)}")


def _best_effort_chmod(target: int | Path, mode: int) -> None:
    try:
        if isinstance(target, int):
            os.fchmod(target, mode)
        else:
            os.chmod(target, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise



def _parse_cli_path(raw: str | Path, *, label: str = "path") -> Path:
    raw_s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(raw_s, str) or not raw_s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_s):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    return Path(raw_s)


def _assert_safe_path(path: Path, *, label: str = "path") -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in {label}: {_scrub_user_path(raw)}")
    slash_norm = re.sub(r"^/+", "/", raw) if raw.startswith("/") else raw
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
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing symlink component in {label}: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"refusing special file component in {label}: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}")
    return p


def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def is_lan_only_address(addr: str) -> bool:
    """Return True only for non-wildcard local LAN addresses (RFC1918, link-local, IPv6 ULA)."""
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        return False
    return bool(ip.is_private or ip.is_link_local)


def sanitize_drop_filename(raw_name: str) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError("filename must be a non-empty string")
    if "/" in raw_name or "\\" in raw_name or ".." in raw_name:
        raise ValueError(f"path traversal rejected in filename: {raw_name!r}")
    base = Path(raw_name).name
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    if not cleaned:
        raise ValueError(f"filename has no safe characters: {raw_name!r}")
    return cleaned[:120]


def default_state(now_unix: int | None = None) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "enabled": False,
        "bind_address": None,
        "port": None,
        "expires_unix": 0,
        "tls_min_version": "TLSv1.3",
        "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "pending_transfers": {},
        "updated_unix": now,
    }


def is_receive_active(state: dict[str, Any], *, now_unix: int | None = None) -> bool:
    now = int(time.time()) if now_unix is None else int(now_unix)
    return bool(state.get("enabled")) and int(state.get("expires_unix", 0)) > now


def enable_receive_window(
    state: dict[str, Any],
    *,
    bind_address: str,
    port: int = 53317,
    timeout_secs: int = DEFAULT_TIMEOUT_SECS,
    now_unix: int | None = None,
) -> dict[str, Any]:
    if not is_lan_only_address(bind_address):
        raise ValueError(f"refusing non-LAN or wildcard bind address: {bind_address!r}")
    if not (1024 <= int(port) <= 65535):
        raise ValueError(f"port must be an unprivileged port 1024..65535, got {port!r}")
    if not (30 <= int(timeout_secs) <= MAX_TIMEOUT_SECS):
        raise ValueError(f"timeout_secs must be within 30..{MAX_TIMEOUT_SECS}")
    now = int(time.time()) if now_unix is None else int(now_unix)
    state["enabled"] = True
    state["bind_address"] = bind_address.strip()
    state["port"] = int(port)
    state["expires_unix"] = now + int(timeout_secs)
    state["updated_unix"] = now
    return state


def disable_receive_window(state: dict[str, Any], *, now_unix: int | None = None) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    state["enabled"] = False
    state["bind_address"] = None
    state["port"] = None
    state["expires_unix"] = 0
    state["pending_transfers"] = {}
    state["updated_unix"] = now
    return state


def generate_sas_pin() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def stage_incoming_transfer(
    state: dict[str, Any],
    *,
    sender_label: str,
    filename: str,
    payload_bytes: bytes,
    staging_root: Path,
    now_unix: int | None = None,
) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    if not is_receive_active(state, now_unix=now):
        raise PermissionError("nearby drop receive window is disabled or expired")
    if len(payload_bytes) <= 0:
        raise ValueError("incoming payload is empty")
    if len(payload_bytes) > int(state.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)):
        raise ValueError("incoming payload exceeds max_file_bytes cap")
    safe_name = sanitize_drop_filename(filename)

    _assert_safe_path(staging_root, label="staging_root")
    _assert_writable_dir(staging_root, label="staging_root")
    staging_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    tid = f"drop-{uuid.uuid4().hex[:12]}"
    pin = generate_sas_pin()
    staged_file = staging_root / f"{tid}.part"
    sflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(staged_file), sflags, 0o600)
    try:
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while staging nearby drop transfer")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)

    rec = {
        "transfer_id": tid,
        "sender_label": SAFE_NAME_RE.sub(" ", sender_label).strip()[:64] or "LAN Peer",
        "filename": safe_name,
        "byte_size": len(payload_bytes),
        "sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "sas_pin": pin,
        "staged_path": str(staged_file),
        "created_unix": now,
    }
    state.setdefault("pending_transfers", {})[tid] = rec
    state["updated_unix"] = now
    return rec


def accept_staged_transfer(
    state: dict[str, Any],
    *,
    transfer_id: str,
    confirmed_pin: str,
    user_accepted: bool,
    scan_verdict: str,
    dest_dir: Path,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Fail-closed promotion: requires active window, exact 6-digit PIN, explicit Accept, and 'clean' scan."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    pending = state.get("pending_transfers", {})
    rec = pending.get(transfer_id)
    if not isinstance(rec, dict):
        raise KeyError(f"unknown transfer_id: {transfer_id}")
    raw_staged = rec.get("staged_path")
    if not isinstance(raw_staged, str) or not raw_staged.strip():
        pending.pop(transfer_id, None)
        raise ValueError("invalid staged_path in transfer record")
    staged = Path(raw_staged)
    try:
        _assert_safe_path(staged, label="staged_path")
    except ValueError:
        pending.pop(transfer_id, None)
        raise

    def _cleanup() -> None:
        staged.unlink(missing_ok=True)
        pending.pop(transfer_id, None)

    if not is_receive_active(state, now_unix=now):
        _cleanup()
        raise PermissionError("receive window expired before acceptance")
    if not user_accepted:
        _cleanup()
        return {"status": "declined", "transfer_id": transfer_id, "dest_path": None}
    if not PIN_RE.match(confirmed_pin or "") or not secrets.compare_digest(confirmed_pin, rec["sas_pin"]):
        _cleanup()
        raise PermissionError("SAS/PIN mismatch — transfer aborted and purged")
    if scan_verdict != "clean":
        _cleanup()
        raise PermissionError(f"transfer blocked by wcos_scan verdict: {scan_verdict!r}")
    try:
        _assert_safe_path(dest_dir, label="dest_dir")
    except ValueError:
        _cleanup()
        raise
    _assert_writable_dir(dest_dir, label="dest_dir")
    dest_dir.mkdir(parents=True, exist_ok=True)

    expected_sha = rec.get("sha256")
    expected_size = rec.get("byte_size")
    if (
        not isinstance(expected_sha, str)
        or len(expected_sha) != 64
        or isinstance(expected_size, bool)
        or not isinstance(expected_size, int)
        or expected_size <= 0
    ):
        _cleanup()
        raise ValueError("invalid transfer integrity metadata — aborted and purged")
    max_bytes = int(state.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES))
    rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        rfd = os.open(str(staged), rflags)
    except OSError:
        _cleanup()
        raise ValueError(f"staged transfer missing or unreadable: {_scrub_user_path(staged)}") from None
    try:
        rst = os.fstat(rfd)
        if not stat.S_ISREG(rst.st_mode) or (rst.st_mode & 0o444) == 0 or rst.st_size > max_bytes:
            _cleanup()
            raise ValueError("staged transfer is not a readable regular file within size cap")
        h = hashlib.sha256()
        total = 0
        while True:
            buf = os.read(rfd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                _cleanup()
                raise ValueError("staged transfer exceeds max_file_bytes cap")
            h.update(buf)
        actual_sha = h.hexdigest()
    finally:
        os.close(rfd)
    if total != expected_size or not secrets.compare_digest(actual_sha, expected_sha):
        _cleanup()
        raise ValueError("staged transfer payload integrity mismatch — aborted and purged")

    final_path = dest_dir / rec["filename"]
    if final_path.is_symlink():
        _cleanup()
        raise ValueError(f"refusing symlinked destination file: {_scrub_user_path(final_path)}")
    if final_path.exists():
        stem = final_path.stem
        suf = final_path.suffix
        final_path = dest_dir / f"{stem}-{transfer_id[-6:]}{suf}"
        if final_path.is_symlink():
            _cleanup()
            raise ValueError(f"refusing symlinked destination file: {_scrub_user_path(final_path)}")
    dest_res = dest_dir.resolve()
    final_res = final_path.resolve(strict=False)
    if dest_res not in final_res.parents:
        _cleanup()
        raise ValueError("destination path escapes NearbyDrop directory")

    shutil.move(str(staged), str(final_path))
    _best_effort_chmod(final_path, 0o640)
    pending.pop(transfer_id, None)
    state["updated_unix"] = now
    return {
        "schema": SCHEMA_ID,
        "status": "accepted",
        "transfer_id": transfer_id,
        "dest_path": str(final_path),
        "sha256": rec["sha256"],
        "byte_size": rec["byte_size"],
        "receipt_event": {
            "app_id": "wcos-nearby-drop",
            "app_name": "WCOS Nearby Drop",
            "event_type": "scan_verdict",
            "resource": rec["filename"],
            "outcome": "clean",
            "summary": f"Accepted LAN transfer ({rec['byte_size']} bytes) after PIN & wcos_scan clean",
        },
    }


def load_state(path: Path) -> dict[str, Any]:
    _assert_safe_path(path, label="state_path")
    if not path.exists():
        return default_state()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        max_bytes = 1024 * 1024
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError("invalid nearby drop state file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"nearby drop state file is unreadable (mode 0000): {_scrub_user_path(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError("nearby drop state file exceeds 1 MiB cap")
            chunks.append(buf)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_reject_constant)
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_ID:
        raise ValueError("unexpected nearby drop schema")
    return doc


def save_state_atomic(path: Path, state: dict[str, Any], mode: int = 0o600) -> None:
    _assert_safe_path(path, label="state_path")
    _assert_writable_dir(path.parent, label="state_path parent")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(state, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = path.parent / f".wcos-drop-{secrets.token_hex(6)}.tmp"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(tmp_path), wflags, mode)
    try:
        _best_effort_chmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while saving nearby drop state")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nearby_drop.py",
        description="WCOS P7-32 clean-room opt-in LAN Nearby Drop state & transfer CLI (off by default).",
    )
    parser.add_argument("--state", type=str, default=str(Path(tempfile.gettempdir()) / "wcos-nearby-drop.json"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show current Nearby Drop receive state.")
    p_en = sub.add_parser("enable", help="Enable temporary LAN-only receive window.")
    p_en.add_argument("--bind", required=True, help="Local RFC1918/ULA LAN IP address.")
    p_en.add_argument("--timeout-secs", type=int, default=DEFAULT_TIMEOUT_SECS)
    sub.add_parser("disable", help="Disable receive window and clear pending transfers.")

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        state_path = _parse_cli_path(args.state, label="state_path")
        st = load_state(state_path)
        if args.cmd == "status":
            out = dict(st, active=is_receive_active(st))
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "enable":
            enable_receive_window(st, bind_address=args.bind, timeout_secs=args.timeout_secs)
            save_state_atomic(state_path, st)
            print(json.dumps(dict(st, active=True), indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "disable":
            disable_receive_window(st)
            save_state_atomic(state_path, st)
            print(json.dumps(dict(st, active=False), indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
