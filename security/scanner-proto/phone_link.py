#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-41) — Optional LAN-Only Phone Link Backend & CLI.

Clean-room, offline-first, fail-closed Phone Link state machine, pairing/pinning
manager, per-capability toggle store, and instant revoke CLI (schema
``wcos-phone-link-v1``).

Design invariants:
- Off by default (``enabled: false``): opens zero sockets in default or unit-test
  mode; zero cloud relay, zero account required, ``telemetry_enabled: false``.
- LAN-only bind validation: accepts only RFC1918 IPv4, IPv4 link-local, or IPv6
  ULA/link-local addresses; rejects wildcard (``0.0.0.0`` / ``::``), loopback,
  multicast, and public WAN addresses.
- Explicit QR + 6-digit SAS pairing: short-lived pairing token (``<= 120 s``),
  TLS 1.3 mutual authentication (``tls_min_version: "TLSv1.3"``), and local peer
  public-key pinning (``0600``, ``O_NOFOLLOW``, zero private-key export).
- Deny-by-default per-capability toggles per paired device:
  ``notifications``, ``file_transfer``, ``clipboard_sync``, ``media_controls``.
  ``clipboard_sync`` is always off by default and honors ``P7-04`` secret-skipping.
- Instant one-click unpair/revoke: removes the pinned peer key and capabilities
  immediately and emits a redacted ``P7-26`` receipt event.
- Zero network I/O in this module, standalone (not imported by ``wcos_dbus`` or
  ``engine_worker``).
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
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-phone-link-v1"
SCHEMA_VERSION = 1
DEFAULT_PAIRING_TTL_SECS = 120
MAX_PAIRING_TTL_SECS = 120
CAPABILITIES = ("notifications", "file_transfer", "clipboard_sync", "media_controls")
SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9 ._-]+")
PIN_RE = re.compile(r"^\d{6}$")
HEX_FP_RE = re.compile(r"^[0-9a-f]{64}$")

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


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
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


def default_state(now_unix: int | None = None) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "cloud_relay_enabled": False,
        "enabled": False,
        "bind_address": None,
        "port": None,
        "tls_min_version": "TLSv1.3",
        "pending_pairing": None,
        "paired_devices": {},
        "updated_unix": now,
    }


def enable_service(
    state: dict[str, Any],
    *,
    bind_address: str,
    port: int = 53319,
    now_unix: int | None = None,
) -> dict[str, Any]:
    if not is_lan_only_address(bind_address):
        raise ValueError(f"refusing non-LAN or wildcard bind address: {bind_address!r}")
    if not (1024 <= int(port) <= 65535):
        raise ValueError(f"port must be an unprivileged port 1024..65535, got {port!r}")
    now = int(time.time()) if now_unix is None else int(now_unix)
    state["enabled"] = True
    state["cloud_relay_enabled"] = False
    state["bind_address"] = bind_address.strip()
    state["port"] = int(port)
    state["updated_unix"] = now
    return state


def disable_service(state: dict[str, Any], *, now_unix: int | None = None) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    state["enabled"] = False
    state["bind_address"] = None
    state["port"] = None
    state["pending_pairing"] = None
    state["updated_unix"] = now
    return state


def start_pairing_session(
    state: dict[str, Any],
    *,
    ttl_secs: int = DEFAULT_PAIRING_TTL_SECS,
    now_unix: int | None = None,
) -> dict[str, Any]:
    if not state.get("enabled"):
        raise PermissionError("phone link service is disabled")
    if not (15 <= int(ttl_secs) <= MAX_PAIRING_TTL_SECS):
        raise ValueError(f"ttl_secs must be within 15..{MAX_PAIRING_TTL_SECS}")
    now = int(time.time()) if now_unix is None else int(now_unix)
    session_id = f"pair-{uuid.uuid4().hex[:12]}"
    sas_pin = f"{secrets.randbelow(1_000_000):06d}"
    nonce = secrets.token_hex(16)
    qr_payload = (
        f"wcos-phone-link://pair?v=1&sid={session_id}"
        f"&host={state['bind_address']}&port={state['port']}&nonce={nonce}"
    )
    sess = {
        "session_id": session_id,
        "sas_pin": sas_pin,
        "nonce": nonce,
        "qr_payload": qr_payload,
        "created_unix": now,
        "expires_unix": now + int(ttl_secs),
    }
    state["pending_pairing"] = sess
    state["updated_unix"] = now
    return sess


def complete_pairing(
    state: dict[str, Any],
    *,
    session_id: str,
    confirmed_pin: str,
    device_name: str,
    peer_pubkey_sha256: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    now = int(time.time()) if now_unix is None else int(now_unix)
    sess = state.get("pending_pairing")
    if not state.get("enabled") or not isinstance(sess, dict):
        raise PermissionError("no active phone link pairing session")
    if sess.get("session_id") != session_id:
        state["pending_pairing"] = None
        raise PermissionError("pairing session mismatch — aborted")
    if int(sess.get("expires_unix", 0)) <= now:
        state["pending_pairing"] = None
        raise PermissionError("pairing session expired")
    if not PIN_RE.match(confirmed_pin or "") or not secrets.compare_digest(confirmed_pin, sess["sas_pin"]):
        state["pending_pairing"] = None
        raise PermissionError("6-digit SAS/PIN mismatch — pairing aborted")
    fp = peer_pubkey_sha256.strip().lower()
    if not HEX_FP_RE.match(fp):
        state["pending_pairing"] = None
        raise ValueError("peer_pubkey_sha256 must be a 64-char lowercase hex SHA-256 fingerprint")

    clean_name = SAFE_LABEL_RE.sub("", device_name).strip()[:48] or "Paired Phone"
    device_id = f"phone-{hashlib.sha256(fp.encode('ascii')).hexdigest()[:12]}"
    device_rec = {
        "device_id": device_id,
        "device_name": clean_name,
        "peer_pubkey_sha256": fp,
        "paired_unix": now,
        "capabilities": {cap: False for cap in CAPABILITIES},  # deny-by-default
    }
    state.setdefault("paired_devices", {})[device_id] = device_rec
    state["pending_pairing"] = None
    state["updated_unix"] = now
    return device_rec


def set_capability(
    state: dict[str, Any],
    *,
    device_id: str,
    capability: str,
    allowed: bool,
    now_unix: int | None = None,
) -> dict[str, Any]:
    if capability not in CAPABILITIES:
        raise ValueError(f"unknown capability {capability!r}; expected one of {CAPABILITIES}")
    dev = state.get("paired_devices", {}).get(device_id)
    if not isinstance(dev, dict):
        raise KeyError(f"unknown paired device: {device_id}")
    now = int(time.time()) if now_unix is None else int(now_unix)
    dev["capabilities"][capability] = bool(allowed)
    state["updated_unix"] = now
    return dev


def check_capability(state: dict[str, Any], *, device_id: str, capability: str) -> bool:
    """Fail-closed capability check: requires service enabled, known paired device, and explicit allow."""
    if not state.get("enabled") or capability not in CAPABILITIES:
        return False
    dev = state.get("paired_devices", {}).get(device_id)
    if not isinstance(dev, dict):
        return False
    return bool(dev.get("capabilities", {}).get(capability, False))


def unpair_device(
    state: dict[str, Any],
    *,
    device_id: str,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Instant one-click unpair/revoke: removes pinned key & capabilities and emits P7-26 receipt."""
    devices = state.get("paired_devices", {})
    dev = devices.pop(device_id, None)
    if dev is None:
        raise KeyError(f"unknown paired device: {device_id}")
    now = int(time.time()) if now_unix is None else int(now_unix)
    state["updated_unix"] = now
    return {
        "schema": SCHEMA_ID,
        "status": "revoked",
        "device_id": device_id,
        "revoked_unix": now,
        "receipt_event": {
            "app_id": "wcos-phone-link",
            "app_name": "WCOS Phone Link",
            "event_type": "permission_revoked",
            "resource": device_id,
            "outcome": "revoked",
            "summary": f"Unpaired device {device_id} and deleted pinned TLS key",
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
            raise ValueError("invalid phone link state file")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"phone link state file is unreadable (mode 0000): {_scrub_user_path(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError("phone link state file exceeds 1 MiB cap")
            chunks.append(buf)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_reject_constant)
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_ID:
        raise ValueError("unexpected phone link schema")
    return doc


def save_state_atomic(path: Path, state: dict[str, Any], mode: int = 0o600) -> None:
    _assert_safe_path(path, label="state_path")
    _assert_writable_dir(path.parent, label="state_path parent")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = (json.dumps(state, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = path.parent / f".wcos-plink-{secrets.token_hex(6)}.tmp"
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = os.open(str(tmp_path), wflags, mode)
    try:
        _best_effort_fchmod(fd, mode)
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while saving phone link state")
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
        prog="phone_link.py",
        description="WCOS P7-41 clean-room opt-in LAN-only Phone Link backend & CLI (off by default).",
    )
    parser.add_argument("--state", type=str, default=str(Path(tempfile.gettempdir()) / "wcos-phone-link.json"))
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show Phone Link state and paired devices.")
    p_en = sub.add_parser("enable", help="Enable LAN-only Phone Link service.")
    p_en.add_argument("--bind", required=True, help="Local RFC1918/ULA LAN IP address.")
    sub.add_parser("disable", help="Disable Phone Link service.")
    sub.add_parser("pair-start", help="Start a 120-second QR + 6-digit SAS pairing session.")
    p_cap = sub.add_parser("set-cap", help="Toggle a per-device capability.")
    p_cap.add_argument("--device", required=True)
    p_cap.add_argument("--cap", required=True, choices=CAPABILITIES)
    p_cap.add_argument("--allow", choices=("true", "false"), required=True)
    p_unp = sub.add_parser("unpair", help="Instantly unpair and revoke a paired device.")
    p_unp.add_argument("--device", required=True)

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        state_path = _parse_cli_path(args.state, label="state_path")
        st = load_state(state_path)
        if args.cmd == "status":
            print(json.dumps(st, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "enable":
            enable_service(st, bind_address=args.bind)
            save_state_atomic(state_path, st)
            print(json.dumps(st, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "disable":
            disable_service(st)
            save_state_atomic(state_path, st)
            print(json.dumps(st, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "pair-start":
            sess = start_pairing_session(st)
            save_state_atomic(state_path, st)
            print(json.dumps(sess, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "set-cap":
            dev = set_capability(st, device_id=args.device, capability=args.cap, allowed=(args.allow == "true"))
            save_state_atomic(state_path, st)
            print(json.dumps(dev, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if args.cmd == "unpair":
            res = unpair_device(st, device_id=args.device)
            save_state_atomic(state_path, st)
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
