#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 7 (P7-40) HDR & VRR capability detector and safe Wayland profile CLI.

Inspects DRM sysfs connectors (/sys/class/drm/card*-*), detects per-monitor
VRR and HDR readiness while automatically keeping virtual/basic QEMU displays
on safe SDR fixed-refresh defaults, and persists validated per-monitor Wayland
profiles fail-closed.

Host-testable, offline, zero network.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import pathlib
import re
import secrets
import stat
import sys

CAPS_SCHEMA = "wcos-display-caps-v1"
PROFILE_SCHEMA = "wcos-display-profile-v1"
MAX_PROFILE_BYTES = 1024 * 1024  # 1 MiB safety cap

CONNECTOR_RE = re.compile(r"^card(\d+)-([A-Za-z0-9_-]+)$")
MODE_RE = re.compile(r"^\d{3,5}x\d{3,5}[ip]?(?:@\d+(?:\.\d+)?)?$")
EDID_HEADER = b"\x00\xff\xff\xff\xff\xff\xff\x00"
USER_PATH_PII_RE = re.compile(
    r"""(?:([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\])[^/\\\s'"\,;]+|([A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s'",;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))([/\\]root(?:[/\\][^/\\\s'"\,;]*|(?![A-Za-z0-9_-]))))""",
    re.IGNORECASE,
)
VIRTUAL_PREFIXES = ("Virtual", "Unknown", "Writeback")
FORBIDDEN_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")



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


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _probe_edid_status(path: pathlib.Path, max_bytes: int = 512) -> str:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "missing"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes)
    except OSError:
        return "missing"
    finally:
        if fd >= 0:
            os.close(fd)
    if not raw:
        return "missing"
    if len(raw) < 128 or not raw.startswith(EDID_HEADER) or (sum(raw[:128]) % 256) != 0:
        return "malformed"
    return "valid"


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


def _assert_safe_profile_path(path: pathlib.Path) -> None:
    raw_s = str(path)
    if not raw_s.strip() or "\x00" in raw_s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("refusing empty, NUL, or control-character profile path")
    if ".." in path.parts or ".." in raw_s.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in profile path: {_redact_user_path(str(path))}")
    if _is_forbidden_virtual_path(path):
        raise ValueError(f"refusing virtual/system path for display profile: {_redact_user_path(str(path))}")
    if path.is_symlink():
        raise ValueError(f"refusing symlinked profile file: {_redact_user_path(str(path))}")
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise ValueError(f"refusing symlinked parent directory for profile: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"non-directory ancestor refused for profile: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    if os.path.lexists(raw_s):
        st = os.lstat(raw_s)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"refusing special file for display profile: {_redact_user_path(str(path))}")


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
        raise ValueError("display profile JSON must be an object")
    return data


def _read_text(path: pathlib.Path, max_bytes: int = 65536) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors="replace").strip()
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _read_int(path: pathlib.Path) -> int | None:
    txt = _read_text(path)
    if txt is None:
        return None
    try:
        return int(txt)
    except ValueError:
        return None


def _write_atomic(path: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _assert_safe_profile_path(path)
    if path.exists() and path.is_dir():
        raise ValueError(f"refusing to overwrite directory: {_redact_user_path(str(path))}")
    if _is_readonly_fs(path.parent):
        raise PermissionError(f"read-only directory refused for display profile: {_redact_user_path(str(path.parent))}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.parent / f".wcos-disp-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            _best_effort_fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _assert_safe_drm_root(drm_root: pathlib.Path) -> None:
    raw_s = str(drm_root)
    safe_s = _redact_user_path(raw_s)
    if not raw_s.strip() or "\x00" in raw_s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_s):
        raise ValueError("refusing empty, NUL, or control-character drm_root")
    if ".." in drm_root.parts or ".." in raw_s.replace("\\", "/").split("/"):
        raise ValueError(f"refusing '..' traversal in drm_root: {safe_s}")
    if drm_root.is_symlink():
        raise ValueError(f"refusing symlinked drm_root: {safe_s}")
    cur = drm_root.parent
    while True:
        if cur.is_symlink():
            raise ValueError(f"refusing symlinked ancestor in drm_root: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"non-directory ancestor refused in drm_root: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    if os.path.lexists(raw_s):
        st = os.lstat(raw_s)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"refusing non-directory drm_root: {safe_s}")


def probe_displays(drm_root: pathlib.Path = pathlib.Path("/sys/class/drm")) -> dict:
    _assert_safe_drm_root(drm_root)
    outputs: list[dict] = []
    if drm_root.is_dir():
        try:
            raw_entries = list(drm_root.iterdir())
        except OSError:
            raw_entries = []
        matched: list[tuple[int, str, pathlib.Path]] = []
        for entry in raw_entries:
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            m = CONNECTOR_RE.match(entry.name)
            if not m:
                continue
            matched.append((int(m.group(1)), m.group(2), entry))
        for _card_idx, output_name, entry in sorted(matched, key=lambda item: (item[0], item[1])):
            conn_status = _read_text(entry / "status") or "unknown"
            if conn_status != "connected":
                continue

            is_virtual = output_name.startswith(VIRTUAL_PREFIXES)
            modes_raw = _read_text(entry / "modes") or ""
            modes = [
                ln.strip()
                for ln in modes_raw.splitlines()
                if ln.strip() and MODE_RE.fullmatch(ln.strip())
            ]
            edid_status = _probe_edid_status(entry / "edid")
            vrr_raw = _read_int(entry / "vrr_capable")
            raw_bpc = _read_int(entry / "max_bpc")
            max_bpc = raw_bpc if (raw_bpc is not None and 6 <= raw_bpc <= 16) else 8
            hdr_meta = _read_text(entry / "hdr_output_metadata")
            hdr_flag = _read_int(entry / "hdr_capable")

            vrr_capable = (not is_virtual) and (vrr_raw == 1)
            hdr_capable = (not is_virtual) and (
                hdr_flag == 1 or (max_bpc >= 10 and hdr_meta is not None)
            )
            if is_virtual:
                fallback_reason: str | None = "virtual-or-basic-display"
            elif edid_status == "malformed":
                fallback_reason = "malformed-edid"
            elif not modes:
                fallback_reason = "no-valid-modes"
            else:
                fallback_reason = None
            outputs.append({
                "connector": entry.name,
                "output": output_name,
                "status": conn_status,
                "virtual_display": is_virtual,
                "edid_status": edid_status,
                "preferred_mode": modes[0] if modes else "unknown",
                "mode_count": len(modes),
                "max_bpc": max_bpc,
                "vrr_capable": vrr_capable,
                "hdr_capable": hdr_capable,
                "recommended_vrr": "auto" if vrr_capable else "off",
                "recommended_hdr": "off",  # SDR default until user opts in
                "fallback_reason": fallback_reason,
            })

    return {
        "schema": CAPS_SCHEMA,
        "telemetry_enabled": False,
        "safe_default": "sdr-fixed",
        "connected_count": len(outputs),
        "outputs": outputs,
    }


def load_profile(profile_file: pathlib.Path) -> dict:
    _assert_safe_profile_path(profile_file)
    if not profile_file.exists():
        return {"schema": PROFILE_SCHEMA, "telemetry_enabled": False, "outputs": {}}
    try:
        fd = os.open(profile_file, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        raise ValueError(f"cannot open display profile: {_redact_user_path(str(exc))}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"display profile is not a regular file: {_redact_user_path(str(profile_file))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"display profile is unreadable: {_redact_user_path(str(profile_file))}")
        if st.st_size > MAX_PROFILE_BYTES:
            raise ValueError(f"display profile exceeds size limit ({MAX_PROFILE_BYTES} bytes)")
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_PROFILE_BYTES + 1)
        if len(raw_bytes) > MAX_PROFILE_BYTES:
            raise ValueError(f"display profile exceeds size limit ({MAX_PROFILE_BYTES} bytes)")
        raw = raw_bytes.decode("utf-8")
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    data = _strict_json_loads(raw)
    if data.get("schema") != PROFILE_SCHEMA:
        raise ValueError("unexpected display profile schema")
    if not isinstance(data.get("outputs"), dict):
        raise ValueError("display profile outputs must be an object")
    return data


def set_monitor_profile(
    profile_file: pathlib.Path,
    output_name: str,
    vrr: str,
    hdr: str,
    drm_root: pathlib.Path = pathlib.Path("/sys/class/drm"),
) -> dict:
    if vrr not in ("off", "auto", "on"):
        raise ValueError(f"invalid vrr mode: {vrr!r}")
    if hdr not in ("off", "on"):
        raise ValueError(f"invalid hdr mode: {hdr!r}")

    caps = probe_displays(drm_root)
    by_connector = {o["connector"]: o for o in caps["outputs"]}
    by_name: dict[str, dict] = {}
    for o in caps["outputs"]:
        by_name.setdefault(o["output"], o)
    info = by_connector.get(output_name) or by_name.get(output_name)
    if info is None:
        raise ValueError(f"connected output not found: {output_name}")

    if vrr in ("auto", "on") and not info["vrr_capable"]:
        raise ValueError(f"output {output_name} does not support VRR")
    if hdr == "on" and not info["hdr_capable"]:
        raise ValueError(f"output {output_name} does not support HDR")

    prof = load_profile(profile_file)
    prof["outputs"][output_name] = {
        "vrr": vrr,
        "hdr": hdr,
        "max_bpc": info["max_bpc"],
        "wayland_env": {
            "WCOS_VRR_MODE": vrr,
            "WCOS_HDR_MODE": hdr,
            "WLR_DRM_NO_ATOMIC": "0",
        },
    }
    _write_atomic(profile_file, json.dumps(prof, indent=2, allow_nan=False) + "\n", mode=0o640)
    return {"schema": PROFILE_SCHEMA, "ok": True, "output": output_name, "config": prof["outputs"][output_name]}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="WCOS P7-40 HDR & VRR capability and Wayland profile CLI.")
    ap.add_argument("--drm-root", type=str, default="/sys/class/drm")
    ap.add_argument("--json", action="store_true")

    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe", help="Probe connected DRM outputs for VRR and HDR capabilities")

    p_set = sub.add_parser("set-profile", help="Validate and save per-monitor VRR/HDR profile")
    p_set.add_argument("--profile-file", type=str, required=True)
    p_set.add_argument("--output", required=True)
    p_set.add_argument("--vrr", choices=("off", "auto", "on"), required=True)
    p_set.add_argument("--hdr", choices=("off", "on"), required=True)

    p_get = sub.add_parser("get-profile", help="Read saved per-monitor display profile")
    p_get.add_argument("--profile-file", type=str, required=True)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {"--drm-root", "--profile-file"}
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"DISPLAY-CAPS: ERROR - empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"DISPLAY-CAPS: ERROR - empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = ap.parse_args(argv)
    if not isinstance(args.drm_root, str) or not args.drm_root.strip():
        print("DISPLAY-CAPS: ERROR - empty path argument refused for --drm-root", file=sys.stderr)
        return 2
    args.drm_root = pathlib.Path(args.drm_root)
    if hasattr(args, "profile_file"):
        if not isinstance(args.profile_file, str) or not args.profile_file.strip():
            print("DISPLAY-CAPS: ERROR - empty path argument refused for --profile-file", file=sys.stderr)
            return 2
        args.profile_file = pathlib.Path(args.profile_file)
    try:
        if args.cmd == "probe":
            out = probe_displays(args.drm_root)
        elif args.cmd == "set-profile":
            out = set_monitor_profile(args.profile_file, args.output, args.vrr, args.hdr, args.drm_root)
        elif args.cmd == "get-profile":
            out = load_profile(args.profile_file)
        else:
            return 2
    except (ValueError, OSError) as exc:
        msg = _redact_user_path(str(exc))
        err = {"schema": CAPS_SCHEMA, "ok": False, "error": msg}
        if args.json:
            print(json.dumps(err, indent=2, allow_nan=False))
        else:
            print(f"DISPLAY-CAPS: ERROR - {msg}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(out, indent=2, allow_nan=False))
    else:
        print(f"DISPLAY-CAPS ({args.cmd.upper()}): OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
