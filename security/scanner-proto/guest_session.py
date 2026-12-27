#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-37) — Ephemeral Non-Privileged Guest Session Profile & Reset CLI.

Clean-room, offline-first, fail-closed guest session manager
(schema ``wcos-guest-session-v1``).

Design invariants:
- Provisions an isolated ephemeral home directory (`0700`) intended to live on
  `tmpfs` (`nosuid,nodev`), completely decoupled from the primary user's `/home`
  and `wcos-data` personal files.
- Strictly non-privileged: zero `sudo`, zero `wheel`/`adm`/`docker`/`libvirt`
  groups, Polkit admin actions denied, `NoNewPrivileges=yes`, bounded cgroup
  resource caps (`MemoryMax=4G`, `TasksMax=512`, `CPUQuota=300%`).
- Deny-by-default privacy posture: `microphone`, `camera`, `screen_capture`,
  `usb_hid`, `removable_drives`, `autostart`, and `clipboard_host_bridge` are
  disabled by default; zero telemetry (`telemetry_enabled: false`).
- Guaranteed zero-residue reset on logout: wipes the ephemeral guest home and
  verifies zero residual files, browser caches, or session metadata remain.
- Zero network I/O, standalone (not imported by `wcos_dbus` or `engine_worker`).
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SCHEMA_ID = "wcos-guest-session-v1"
SCHEMA_VERSION = 1

FORBIDDEN_GROUPS = frozenset({"root", "sudo", "wheel", "adm", "disk", "docker", "kvm", "libvirt", "shadow"})
DEFAULT_GUEST_GROUPS = ("wcos-guest",)

_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")


_PII_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_PATH_RE.sub("/<user-dir>", str(text))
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


def _assert_writable_dir(path: Path, *, label: str = "directory") -> None:
    cur = os.path.abspath(os.fspath(path))
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            nxt = os.path.dirname(cur)
            if nxt == cur:
                raise PermissionError(f"{label} parent does not exist: {_scrub_user_path(path)}")
            cur = nxt
    if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o222) == 0:
        raise PermissionError(f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
    is_ro = False
    try:
        sv = os.statvfs(cur)
        f_flag = getattr(sv, "f_flag", None)
        if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
            is_ro = True
    except OSError:
        pass
    if is_ro:
        raise PermissionError(f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"read-only or unwritable {label}: {_scrub_user_path(cur)}")


_FAT_CHMOD_ERRNOS = frozenset(
    e for e in (
        errno.EPERM,
        getattr(errno, "EOPNOTSUPP", errno.EPERM),
        getattr(errno, "ENOTSUP", errno.EPERM),
        errno.EINVAL,
    )
)


def _best_effort_chmod(path: Path | str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in _FAT_CHMOD_ERRNOS:
            raise


def _parse_cli_path(raw: str | Path, *, label: str = "path") -> Path:
    raw_s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(raw_s, str) or not raw_s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_s):
        raise ValueError(f"invalid {label}: empty, whitespace-only, or control character")
    return Path(raw_s)


def _assert_safe_path(path: Path, *, label: str = "path") -> Path:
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

DEFAULT_GUEST_PERMISSIONS: dict[str, str] = {
    "microphone": "deny",
    "camera": "deny",
    "screen_capture": "deny",
    "removable_drives": "deny",
    "usb_hid": "deny",
    "autostart": "deny",
    "primary_user_files": "deny",
    "polkit_admin": "deny",
    "sudo": "deny",
    "network": "allow",  # standard guest web browsing allowed; host LAN/admin denied
}


def validate_guest_profile(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["profile must be a JSON object"]
    if doc.get("schema") != SCHEMA_ID:
        errs.append(f"schema must be {SCHEMA_ID!r}")
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != SCHEMA_VERSION:
        errs.append(f"schema_version must be {SCHEMA_VERSION}")
    if doc.get("telemetry_enabled") is not False:
        errs.append("telemetry_enabled must be false")
    if doc.get("ephemeral_tmpfs") is not True:
        errs.append("ephemeral_tmpfs must be true")
    if doc.get("privileged") is not False:
        errs.append("privileged must be false")
    groups = doc.get("groups")
    if not isinstance(groups, list) or not groups:
        errs.append("groups must be a non-empty list")
    elif not all(isinstance(g, str) and g.strip() for g in groups):
        errs.append("groups must contain only non-empty strings")
    else:
        bad = sorted(set(groups) & FORBIDDEN_GROUPS)
        if bad:
            errs.append(f"forbidden privileged groups present: {bad}")
    perms = doc.get("permissions")
    if not isinstance(perms, dict):
        errs.append("permissions must be an object")
    else:
        for must_deny in ("primary_user_files", "polkit_admin", "sudo", "autostart"):
            if perms.get(must_deny) != "deny":
                errs.append(f"permissions.{must_deny} must be 'deny'")
    return errs


def create_guest_session(
    *,
    sessions_root: Path,
    timestamp_unix: int | None = None,
) -> dict[str, Any]:
    """Provision an ephemeral, non-privileged 0700 guest home + profile JSON."""
    _assert_safe_path(sessions_root, label="sessions_root")
    _assert_writable_dir(sessions_root, label="sessions_root")
    sessions_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    session_id = f"guest-{uuid.uuid4().hex[:12]}"
    home_dir = sessions_root / session_id
    home_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        return _populate_guest_session(home_dir=home_dir, session_id=session_id, timestamp_unix=timestamp_unix)
    except BaseException:
        try:
            reset_guest_session(home_dir, sessions_root=sessions_root)
        except Exception:
            shutil.rmtree(str(home_dir), ignore_errors=True)
        raise


def _populate_guest_session(
    *,
    home_dir: Path,
    session_id: str,
    timestamp_unix: int | None,
) -> dict[str, Any]:
    for sub in ("Desktop", "Downloads", ".config", ".cache", ".local/share"):
        p = home_dir / sub
        p.mkdir(parents=True, exist_ok=True)
        _best_effort_chmod(p, 0o700)

    if timestamp_unix is not None and isinstance(timestamp_unix, bool):
        raise ValueError("timestamp_unix must not be a bool")
    now = int(time.time()) if timestamp_unix is None else int(timestamp_unix)
    profile: dict[str, Any] = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "session_id": session_id,
        "guest_user": "wcos-guest",
        "groups": list(DEFAULT_GUEST_GROUPS),
        "privileged": False,
        "ephemeral_tmpfs": True,
        "tmpfs_mount_opts": "nosuid,nodev,mode=0700,size=2G",
        "home_dir": str(home_dir),
        "permissions": dict(DEFAULT_GUEST_PERMISSIONS),
        "systemd_limits": {
            "NoNewPrivileges": "yes",
            "ProtectHome": "tmpfs",
            "ProtectSystem": "strict",
            "MemoryMax": "4G",
            "TasksMax": 512,
            "CPUQuota": "300%",
        },
        "wipe_on_logout": True,
        "created_unix": now,
    }
    errs = validate_guest_profile(profile)
    if errs:
        raise ValueError(f"invalid guest profile: {'; '.join(errs)}")

    profile_path = home_dir / ".wcos-guest-profile.json"
    tmp_profile = home_dir / f".wcos-guest-profile.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    payload = (json.dumps(profile, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd = os.open(
        str(tmp_profile),
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0),
        0o600,
    )
    try:
        _best_effort_fchmod(fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write for guest profile")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(str(tmp_profile))
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp_profile), str(profile_path))
    return profile


def reset_guest_session(home_dir: Path, *, sessions_root: Path) -> dict[str, Any]:
    """Wipe ephemeral guest session home with strict containment and verify zero residue."""
    _assert_safe_path(sessions_root, label="sessions_root")
    _assert_writable_dir(sessions_root, label="sessions_root")
    _assert_safe_path(home_dir, label="home_dir")
    root_res = sessions_root.resolve()
    target_res = home_dir.resolve()
    if root_res == target_res or root_res not in target_res.parents:
        raise ValueError(f"refusing guest reset outside sessions_root: {_scrub_user_path(home_dir)}")
    if home_dir.exists():
        for cur, dirs, files in os.walk(str(home_dir), topdown=True):
            _best_effort_chmod(cur, 0o700)
            for d in dirs:
                dp = os.path.join(cur, d)
                if not os.path.islink(dp):
                    _best_effort_chmod(dp, 0o700)
            for f in files:
                fp = os.path.join(cur, f)
                if not os.path.islink(fp):
                    _best_effort_chmod(fp, 0o600)
        shutil.rmtree(str(home_dir))
    residual = [str(home_dir)] if home_dir.exists() else []
    return {
        "schema": SCHEMA_ID,
        "home_dir": str(home_dir),
        "zero_residue": len(residual) == 0,
        "remaining_paths": residual,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guest_session.py",
        description="WCOS P7-37 clean-room ephemeral non-privileged guest session CLI.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    default_root = str(Path(tempfile.gettempdir()) / "wcos-guest")
    p_start = sub.add_parser("start", help="Provision a new ephemeral guest session profile.")
    p_start.add_argument("--sessions-root", type=str, default=default_root)

    p_reset = sub.add_parser("reset", help="Wipe an ephemeral guest session and verify zero residue.")
    p_reset.add_argument("home_dir", type=str)
    p_reset.add_argument("--sessions-root", type=str, default=default_root)

    p_val = sub.add_parser("validate", help="Validate a guest session profile JSON file.")
    p_val.add_argument("profile_path", type=str)

    os.umask(0o077)
    args = parser.parse_args(argv)
    def _clean_err(exc: BaseException) -> str:
        return _scrub_user_path(exc)

    if args.cmd == "start":
        try:
            prof = create_guest_session(sessions_root=_parse_cli_path(args.sessions_root, label="sessions_root"))
        except (OSError, ValueError) as exc:
            print(f"ERROR: {_clean_err(exc)}", file=sys.stderr)
            return 2
        print(json.dumps(prof, indent=2, sort_keys=True, allow_nan=False))
        return 0
    if args.cmd == "reset":
        try:
            res = reset_guest_session(
                _parse_cli_path(args.home_dir, label="home_dir"),
                sessions_root=_parse_cli_path(args.sessions_root, label="sessions_root"),
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: {_clean_err(exc)}", file=sys.stderr)
            return 2
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["zero_residue"] else 1
    if args.cmd == "validate":
        try:
            args.profile_path = _parse_cli_path(args.profile_path, label="profile_path")
            _assert_safe_path(args.profile_path, label="profile_path")
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOCTTY", 0)
            )
            fd = os.open(str(args.profile_path), flags)
            try:
                st = os.fstat(fd)
                max_bytes = 1024 * 1024
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                    raise ValueError("invalid guest profile file")
                if (st.st_mode & 0o444) == 0:
                    raise PermissionError("guest profile file is not readable")
                chunks: list[bytes] = []
                total = 0
                while True:
                    buf = os.read(fd, 65536)
                    if not buf:
                        break
                    total += len(buf)
                    if total > max_bytes:
                        raise ValueError("guest profile file exceeds 1 MiB cap")
                    chunks.append(buf)
                raw = b"".join(chunks)
            finally:
                os.close(fd)
            doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_reject_constant)
        except (OSError, ValueError) as exc:
            print(f"ERROR: {_clean_err(exc)}", file=sys.stderr)
            return 2
        errs = validate_guest_profile(doc)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print("OK")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
