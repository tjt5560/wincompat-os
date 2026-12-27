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
import errno
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import sys

SCHEMA_VERSION = "wcos-live-persistence-v1"
PERSIST_PARTUUID = "0fc63daf-0000-4000-8000-000000009e51"
MIN_SIZE_MIB = 512
MAX_SIZE_MIB = 65536
MAX_META_BYTES = 1024 * 1024  # 1 MiB safety cap

PARTUUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
FORBIDDEN_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")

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



USER_PATH_PII_RE = re.compile(
    r"""(?:([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\])[^/\\\s'"\,;]+|([A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'",;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))([/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))))""",
    re.IGNORECASE,
)


def _decode_pct_ascii(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"(?i)%(?:u00)?([0-9A-Fa-f]{2})|&#(?:x([0-9A-Fa-f]{1,4})|([0-9]{1,4}));|&(bsol|sol);",
            lambda m: (
                chr(int(m.group(1), 16)) if (m.group(1) and 0x20 <= int(m.group(1), 16) <= 0x7E)
                else chr(int(m.group(2), 16)) if (m.group(2) and 0x20 <= int(m.group(2), 16) <= 0x7E)
                else chr(int(m.group(3), 10)) if (m.group(3) and 0x20 <= int(m.group(3), 10) <= 0x7E)
                else ("\\" if (m.group(4) or "").lower() == "bsol" else "/" if m.group(4) else m.group(0))
            ),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    return cur


def _redact_user_path(text: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        if m.group(3):
            return "/<user-dir>"
        return f"{m.group(1) or m.group(2)}[REDACTED]"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_sub, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_sub, text)
    return out


def _is_readonly_fs(path: pathlib.Path) -> bool:
    probe = path
    while not probe.exists() and not probe.is_symlink() and probe != probe.parent:
        probe = probe.parent
    try:
        st_mode = os.lstat(probe).st_mode
        if stat.S_ISLNK(st_mode):
            return False
        if stat.S_ISDIR(st_mode) and (stat.S_IMODE(st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    fl = getattr(st, "f_flag", None)
    return isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1))


def _best_effort_chmod(target: pathlib.Path | int, mode: int) -> None:
    try:
        if isinstance(target, int):
            os.fchmod(target, mode)
        else:
            os.chmod(target, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _is_forbidden_virtual_path(path: pathlib.Path) -> bool:
    raw = str(path).replace("\\", "/")
    candidates = (
        raw,
        os.path.normpath(raw),
        str(path.resolve(strict=False)),
    )
    for cand in candidates:
        c = cand
        while c.startswith("//"):
            c = c[1:]
        for pref in FORBIDDEN_VIRTUAL_PREFIXES:
            if c == pref or c.startswith(pref + "/"):
                return True
    return False


def _strict_json_loads(raw: str) -> dict:
    def _reject_const(val: str) -> None:
        raise ValueError(f"non-finite JSON constant not allowed: {val}")

    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    data = json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise ValueError("PERSISTENCE.json must be a JSON object")
    return data


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _validate_persist_root(path)
    if path.exists() and path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {_redact_user_path(str(path))}")
    if _is_readonly_fs(path.parent):
        raise PermissionError(f"read-only directory refused: {_redact_user_path(str(path.parent))}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".wcos-lp-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            _best_effort_chmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _validate_persist_root(persist_root: pathlib.Path) -> pathlib.Path:
    raw_s = str(persist_root)
    if not raw_s.strip() or "\x00" in raw_s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("persist_root must not be empty or contain NUL/control characters")
    if ".." in persist_root.parts or ".." in raw_s.replace("\\", "/").split("/"):
        raise ValueError(f"persist_root must not contain '..' traversal: {_redact_user_path(str(persist_root))}")
    if _is_forbidden_virtual_path(persist_root):
        raise ValueError(f"refusing to operate on protected system root: {_redact_user_path(str(persist_root))}")
    if persist_root.is_symlink():
        raise ValueError("persist_root must not be a symlink")
    cur = persist_root.parent
    while True:
        if cur.is_symlink():
            raise ValueError(f"persist_root must not traverse a symlinked parent: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"non-directory ancestor refused for persist_root: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    res = persist_root.resolve(strict=False)
    if str(res) in FORBIDDEN_SYSTEM_ROOTS or _is_forbidden_virtual_path(res):
        raise ValueError(f"refusing to operate on protected system root: {_redact_user_path(str(res))}")
    if os.path.lexists(raw_s):
        st = os.lstat(raw_s)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"persist_root must not be a special file: {_redact_user_path(str(persist_root))}")
    return res


def init_persistence(
    persist_root: pathlib.Path,
    encrypted: bool = False,
    size_mib: int = 4096,
) -> dict:
    root = _validate_persist_root(persist_root)
    if isinstance(size_mib, bool) or size_mib < MIN_SIZE_MIB or size_mib > MAX_SIZE_MIB:
        raise ValueError(f"size_mib must be between {MIN_SIZE_MIB} and {MAX_SIZE_MIB}")

    if _is_readonly_fs(root):
        raise ValueError("persistence root is on a read-only filesystem; boot with wcos.persist=0 for an ephemeral Live session")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    _best_effort_chmod(root, 0o700)
    for sub in ("upper", "upper/home", "upper/apps", "work"):
        d = root / sub
        if d.is_symlink():
            raise ValueError(f"refusing symlink inside persistence root: {_redact_user_path(str(sub))}")
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        _best_effort_chmod(d, 0o700)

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
    _write_atomic(root / "PERSISTENCE.json", json.dumps(meta, indent=2, allow_nan=False) + "\n", mode=0o600)
    return {"schema": SCHEMA_VERSION, "ok": True, "status": "ready", "metadata": meta}


def get_status(persist_root: pathlib.Path) -> dict:
    root = _validate_persist_root(persist_root)
    meta_path = root / "PERSISTENCE.json"
    if not root.exists() or (not meta_path.exists() and not meta_path.is_symlink()):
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
        fd = os.open(meta_path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": f"cannot open PERSISTENCE.json: {_redact_user_path(str(exc))}",
        }
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("PERSISTENCE.json is not a regular file")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError("PERSISTENCE.json is unreadable")
        if st.st_size > MAX_META_BYTES:
            raise ValueError(f"PERSISTENCE.json exceeds size limit ({MAX_META_BYTES} bytes)")
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_META_BYTES + 1)
        if len(raw_bytes) > MAX_META_BYTES:
            raise ValueError(f"PERSISTENCE.json exceeds size limit ({MAX_META_BYTES} bytes)")
        raw = raw_bytes.decode("utf-8")
        meta = _strict_json_loads(raw)
    except (OSError, ValueError) as exc:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": f"invalid PERSISTENCE.json: {_redact_user_path(str(exc))}",
        }

    missing = []
    for sub in ("upper", "upper/home", "upper/apps", "work"):
        d = root / sub
        if d.is_symlink() or not d.is_dir():
            missing.append(sub)
    partuuid = meta.get("partuuid")
    valid_partuuid = isinstance(partuuid, str) and bool(PARTUUID_RE.match(partuuid))
    valid_encrypted = isinstance(meta.get("encrypted"), bool)
    if missing or meta.get("schema") != SCHEMA_VERSION or not valid_partuuid or not valid_encrypted:
        reason = ", ".join(missing) if missing else (
            "schema" if meta.get("schema") != SCHEMA_VERSION else (
                "partuuid" if not valid_partuuid else "encrypted"
            )
        )
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "telemetry_enabled": False,
            "status": "corrupted",
            "error": f"persistence layout invalid (missing/bad: {reason})",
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
    if _is_readonly_fs(root):
        raise ValueError("persistence root is on a read-only filesystem; boot with wcos.persist=0 for an ephemeral Live session")
    st = get_status(root)
    if st["status"] == "uninitialized":
        raise ValueError("persistence root is not initialized")

    for sub in ("upper", "work"):
        d = root / sub
        if d.is_symlink():
            raise ValueError(f"refusing to remove symlink: {_redact_user_path(str(sub))}")
        if d.exists():
            shutil.rmtree(d)
    for sub in ("upper", "upper/home", "upper/apps", "work"):
        d = root / sub
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        _best_effort_chmod(d, 0o700)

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
    _write_atomic(root / "PERSISTENCE.json", json.dumps(meta, indent=2, allow_nan=False) + "\n", mode=0o600)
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
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="WCOS P7-39 Live USB persistence partition & recovery CLI.")
    ap.add_argument("--persist-root", type=str, required=True)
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

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    for idx, tok in enumerate(raw_argv):
        if tok == "--persist-root" and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print("LIVE-PERSISTENCE: ERROR - --persist-root must not be empty", file=sys.stderr)
            return 2
        if tok.startswith("--persist-root=") and not tok.split("=", 1)[1].strip():
            print("LIVE-PERSISTENCE: ERROR - --persist-root must not be empty", file=sys.stderr)
            return 2
    args = ap.parse_args(argv)
    if not isinstance(args.persist_root, str) or not args.persist_root.strip():
        print("LIVE-PERSISTENCE: ERROR - --persist-root must not be empty", file=sys.stderr)
        return 2
    args.persist_root = pathlib.Path(args.persist_root)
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
    except (ValueError, OSError) as exc:
        msg = _redact_user_path(str(exc))
        err = {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "fallback": "ephemeral",
            "cmdline": "wcos.persist=0",
            "error": msg,
        }
        if args.json:
            print(json.dumps(err, indent=2, allow_nan=False))
        else:
            print(f"LIVE-PERSISTENCE: ERROR - {msg}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"LIVE-PERSISTENCE ({args.cmd.upper()}): {out.get('status', 'ok')}")
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
