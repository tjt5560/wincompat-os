#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-39) Live USB persistence partition & recovery CLI.

Manages an optional writable persistence area on the Live USB (encrypted if the
user chooses), validates integrity fail-closed, generates overlay mount and
kernel cmdline parameters, and supports clean recovery/reset without ever
touching internal disks or read-only base Live ISO images.

Host-testable, offline, local-only, zero network.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import shutil
import sys
import tempfile

SCHEMA_VERSION = "wcos-live-persistence-v1"
PERSIST_PARTUUID = "0fc63daf-0000-4000-8000-000000009e51"
MIN_SIZE_MIB = 512
MAX_SIZE_MIB = 65536

FORBIDDEN_SYSTEM_ROOTS: frozenset[str] = frozenset({
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/efi",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
})


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wcos-lp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _validate_persist_root(persist_root: pathlib.Path) -> pathlib.Path:
    if persist_root.is_symlink():
        raise ValueError("persist_root must not be a symlink")
    res = persist_root.resolve()
    if str(res) in FORBIDDEN_SYSTEM_ROOTS:
        raise ValueError(f"refusing to operate on protected system root: {res}")
    return res


def init_persistence(
    persist_root: pathlib.Path,
    encrypted: bool = False,
    size_mib: int = 4096,
) -> dict:
    root = _validate_persist_root(persist_root)
    if size_mib < MIN_SIZE_MIB or size_mib > MAX_SIZE_MIB:
        raise ValueError(f"size_mib must be between {MIN_SIZE_MIB} and {MAX_SIZE_MIB}")

    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    for sub in ("upper/home", "upper/apps", "work"):
        d = root / sub
        if d.is_symlink():
            raise ValueError(f"refusing symlink inside persistence root: {sub}")
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    meta = {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "partuuid": PERSIST_PARTUUID,
        "encrypted": bool(encrypted),
        "cipher": "luks2-aes-xts-plain64" if encrypted else "none",
        "size_mib": int(size_mib),
        "created_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_reset_at_utc": None,
        "readonly_base_untouched": True,
        "internal_disks_untouched": True,
        "safe_mode_bypass_flag": "wcos.persist=0",
    }
    _write_atomic(root / "PERSISTENCE.json", json.dumps(meta, indent=2) + "\n", mode=0o600)
    return {"schema": SCHEMA_VERSION, "ok": True, "status": "ready", "metadata": meta}


def get_status(persist_root: pathlib.Path) -> dict:
    root = _validate_persist_root(persist_root)
    meta_path = root / "PERSISTENCE.json"
    if not root.exists() or not meta_path.exists():
        return {
            "schema": SCHEMA_VERSION,
            "ok": True,
            "telemetry_enabled": False,
            "status": "uninitialized",
            "persist_root": str(root),
            "overlay_options": None,
            "safe_mode_hint": "Boot with wcos.persist=0 to start a clean ephemeral Live session.",
        }
    if meta_path.is_symlink():
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": "PERSISTENCE.json is a symlink",
        }
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": f"invalid PERSISTENCE.json: {exc}",
        }

    missing = []
    for sub in ("upper/home", "upper/apps", "work"):
        d = root / sub
        if d.is_symlink() or not d.is_dir():
            missing.append(sub)
    if missing or meta.get("schema") != SCHEMA_VERSION:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": f"persistence layout invalid (missing/bad: {', '.join(missing) or 'schema'})",
        }

    overlay_opts = f"lowerdir=/run/wcos-live-ro,upperdir={root / 'upper'},workdir={root / 'work'}"
    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "telemetry_enabled": False,
        "status": "ready",
        "persist_root": str(root),
        "metadata": meta,
        "overlay_options": overlay_opts,
        "safe_mode_hint": "Pick Safe Mode or pass wcos.persist=0 to bypass saved Live USB changes.",
    }


def reset_persistence(persist_root: pathlib.Path, confirm: bool) -> dict:
    if not confirm:
        raise ValueError("reset requires --confirm")
    root = _validate_persist_root(persist_root)
    st = get_status(root)
    if st["status"] == "uninitialized":
        raise ValueError("persistence root is not initialized")

    for sub in ("upper", "work"):
        d = root / sub
        if d.is_symlink():
            raise ValueError(f"refusing to remove symlink: {sub}")
        if d.exists():
            shutil.rmtree(d)
    for sub in ("upper/home", "upper/apps", "work"):
        d = root / sub
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    meta = st.get("metadata") or {
        "schema": SCHEMA_VERSION,
        "telemetry_enabled": False,
        "partuuid": PERSIST_PARTUUID,
        "encrypted": False,
        "cipher": "none",
        "size_mib": 4096,
        "readonly_base_untouched": True,
        "internal_disks_untouched": True,
        "safe_mode_bypass_flag": "wcos.persist=0",
    }
    meta["last_reset_at_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_atomic(root / "PERSISTENCE.json", json.dumps(meta, indent=2) + "\n", mode=0o600)
    return {"schema": SCHEMA_VERSION, "ok": True, "status": "ready", "reset": True, "metadata": meta}


def boot_cmdline(persist_root: pathlib.Path, ephemeral: bool = False) -> dict:
    if ephemeral:
        return {
            "schema": SCHEMA_VERSION,
            "ok": True,
            "ephemeral": True,
            "cmdline": "wcos.persist=0",
        }
    st = get_status(persist_root)
    if st["status"] != "ready":
        raise ValueError(f"cannot enable persistence: status is {st['status']}")
    meta = st["metadata"]
    enc_flag = " wcos.persist_luks=1" if meta.get("encrypted") else ""
    return {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "ephemeral": False,
        "cmdline": f"wcos.persist=1 wcos.persist_partuuid={meta['partuuid']}{enc_flag}",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="WCOS P7-39 Live USB persistence partition & recovery CLI.")
    ap.add_argument("--persist-root", type=pathlib.Path, required=True)
    ap.add_argument("--json", action="store_true")

    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="Initialize a Live USB persistence directory layout")
    p_init.add_argument("--encrypted", action="store_true")
    p_init.add_argument("--size-mib", type=int, default=4096)

    sub.add_parser("status", help="Inspect persistence readiness and overlay options")

    p_rst = sub.add_parser("reset", help="Reset saved Live USB changes cleanly")
    p_rst.add_argument("--confirm", action="store_true")

    p_cmd = sub.add_parser("boot-cmdline", help="Emit safe Live USB kernel cmdline flags")
    p_cmd.add_argument("--ephemeral", action="store_true")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "init":
            out = init_persistence(args.persist_root, encrypted=args.encrypted, size_mib=args.size_mib)
        elif args.cmd == "status":
            out = get_status(args.persist_root)
        elif args.cmd == "reset":
            out = reset_persistence(args.persist_root, confirm=args.confirm)
        elif args.cmd == "boot-cmdline":
            out = boot_cmdline(args.persist_root, ephemeral=args.ephemeral)
        else:
            return 2
    except ValueError as exc:
        err = {"schema": SCHEMA_VERSION, "ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(err, indent=2))
        else:
            print(f"LIVE-PERSISTENCE: ERROR - {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"LIVE-PERSISTENCE ({args.cmd.upper()}): {out.get('status', 'ok')}")
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
