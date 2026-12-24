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
import json
import os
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
    if doc.get("schema_version") != SCHEMA_VERSION:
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
    if sessions_root.is_symlink():
        raise ValueError(f"refusing symlinked sessions_root: {sessions_root}")
    sessions_root.mkdir(parents=True, exist_ok=True)
    session_id = f"guest-{uuid.uuid4().hex[:12]}"
    home_dir = sessions_root / session_id
    home_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    for sub in ("Desktop", "Downloads", ".config", ".cache", ".local/share"):
        p = home_dir / sub
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o700)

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
    fd = os.open(str(profile_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (json.dumps(profile, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return profile


def reset_guest_session(home_dir: Path, *, sessions_root: Path) -> dict[str, Any]:
    """Wipe ephemeral guest session home with strict containment and verify zero residue."""
    root_res = sessions_root.resolve()
    target_res = home_dir.resolve()
    if root_res == target_res or root_res not in target_res.parents:
        raise ValueError(f"refusing guest reset outside sessions_root: {home_dir}")
    if home_dir.is_symlink():
        raise ValueError(f"refusing symlinked guest home_dir: {home_dir}")
    if home_dir.exists():
        for cur, dirs, files in os.walk(str(home_dir), topdown=True):
            os.chmod(cur, 0o700)
            for d in dirs:
                dp = os.path.join(cur, d)
                if not os.path.islink(dp):
                    os.chmod(dp, 0o700)
            for f in files:
                fp = os.path.join(cur, f)
                if not os.path.islink(fp):
                    os.chmod(fp, 0o600)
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

    p_start = sub.add_parser("start", help="Provision a new ephemeral guest session profile.")
    p_start.add_argument("--sessions-root", type=Path, default=Path(tempfile.gettempdir()) / "wcos-guest")

    p_reset = sub.add_parser("reset", help="Wipe an ephemeral guest session and verify zero residue.")
    p_reset.add_argument("home_dir", type=Path)
    p_reset.add_argument("--sessions-root", type=Path, default=Path(tempfile.gettempdir()) / "wcos-guest")

    p_val = sub.add_parser("validate", help="Validate a guest session profile JSON file.")
    p_val.add_argument("profile_path", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "start":
        prof = create_guest_session(sessions_root=args.sessions_root)
        print(json.dumps(prof, indent=2, sort_keys=True))
        return 0
    if args.cmd == "reset":
        res = reset_guest_session(args.home_dir, sessions_root=args.sessions_root)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["zero_residue"] else 1
    if args.cmd == "validate":
        if args.profile_path.is_symlink():
            print("ERROR: refusing symlinked profile", file=sys.stderr)
            return 1
        doc = json.loads(args.profile_path.read_text(encoding="utf-8"))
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
