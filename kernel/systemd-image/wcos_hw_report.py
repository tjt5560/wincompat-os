#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline, PII-scrubbed WCOS hardware diagnostic bundler (wcos-hw-report).

Unifies wcos-hwcheck.py, wcos_sleep_check.py (P7-31), wcos_display_caps.py
(P7-40), wcos_ab_rollback.py (P7-27), and optional staged firmware manifest
metadata into one offline JSON report with serials, MACs, UUIDs, hostnames,
usernames, emails, and IPv4 addresses scrubbed.

Zero network, zero telemetry, zero QEMU.
"""

from __future__ import annotations

import argparse
import errno
import importlib.util
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos-hw-report-v1"
HERE = Path(__file__).resolve().parent
UNSAFE_OUT_PREFIXES = ("/dev", "/proc", "/sys")

SENSITIVE_KEY_TOKENS = (
    "serial",
    "asset_tag",
    "machine_id",
    "product_uuid",
    "board_uuid",
    "hostname",
    "host_name",
    "username",
    "user_name",
    "mac_address",
    "hwaddr",
    "email",
    "ip_address",
    "ipv4",
    "ipv6",
    "bssid",
    "ssid",
    "essid",
    "partuuid",
    "fs_uuid",
    "disk_uuid",
    "wwid",
    "eui64",
)

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"(?<![0-9a-fA-F:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?)(?![0-9a-fA-F:])")
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
SERIAL_KV_RE = re.compile(r"(?i)\b(serial(?:[_\s-]*number)?|s/n)\s*([:=])\s*[A-Za-z0-9._-]+")
HOST_KV_RE = re.compile(r"(?i)\b(hostname|host_name|user|username)\s*([:=])\s*[A-Za-z0-9._-]+")
SSID_KV_RE = re.compile(r'(?i)\b(e?ssid)\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)')
LINUX_HOME_RE = re.compile(r"(?i)[/\\](?:var[/\\])?home[/\\][^/\\\s\"']+")
MEDIA_USER_RE = re.compile(r"(?i)[/\\](?:(?:run[/\\])?media|mnt)[/\\][^/\\\s\"']+")
MACOS_HOME_RE = re.compile(r"(?i)[/\\]Users[/\\][^/\\\s\"']+")
ROOT_SUBPATH_RE = re.compile(r"(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root[/\\][^/\\\s\"']+")
ROOT_HOME_RE = re.compile(r"""(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?![A-Za-z0-9_-])""")
WIN_HOME_RE = re.compile(r"(?i)([A-Z]:[/\\]+Users[/\\]+)[^/\\\s\"']+")
SAFE_GENERIC_TOKENS = frozenset({"root", "wcos", "live", "user", "localhost", "linux"})


def _load_sibling_module(filename: str, mod_name: str) -> Any:
    candidates = (HERE / filename, HERE.parent / "libexec" / "wcos" / filename)
    path = next((cand for cand in candidates if cand.is_file() and not cand.is_symlink()), None)
    if path is None:
        raise RuntimeError(f"unable to locate sibling module {filename} in {[str(c) for c in candidates]}")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load sibling module {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    if low in ("mac", "uuid", "partuuid", "hostname", "username", "serial"):
        return True
    return any(tok in low for tok in SENSITIVE_KEY_TOKENS)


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


def scrub_text(text: str, *, extra_tokens: tuple[str, ...] = ()) -> str:
    out = UUID_RE.sub("<uuid>", text)
    out = MAC_RE.sub("<mac>", out)
    out = EMAIL_RE.sub("<email>", out)
    out = IPV4_RE.sub("<ip>", out)
    out = IPV6_RE.sub("<ip>", out)
    out = SERIAL_KV_RE.sub(r"\1\2<redacted>", out)
    out = HOST_KV_RE.sub(r"\1\2<redacted>", out)
    out = SSID_KV_RE.sub(r"\1\2<redacted>", out)
    def _scrub_paths(s: str) -> str:
        s = LINUX_HOME_RE.sub("/home/<user>", s)
        s = MEDIA_USER_RE.sub("/media/<user>", s)
        s = MACOS_HOME_RE.sub("/Users/<user>", s)
        s = ROOT_SUBPATH_RE.sub("/root/<user>", s)
        s = ROOT_HOME_RE.sub("/<user-dir>", s)
        return WIN_HOME_RE.sub(r"\1<user>", s)

    if "%" in out or "&" in out:
        dec = _decode_pct_ascii(out)
        if dec != out:
            dec_out = _scrub_paths(dec)
            if dec_out != dec:
                out = dec_out
            else:
                out = _scrub_paths(out)
        else:
            out = _scrub_paths(out)
    else:
        out = _scrub_paths(out)
    for tok in extra_tokens:
        cleaned = tok.strip()
        if len(cleaned) >= 3 and cleaned.lower() not in SAFE_GENERIC_TOKENS:
            out = re.sub(re.escape(cleaned), "<redacted>", out)
    return out


def scrub_value(value: Any, *, extra_tokens: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if _is_sensitive_key(ks):
                cleaned[ks] = "<redacted>"
            else:
                cleaned[ks] = scrub_value(v, extra_tokens=extra_tokens)
        return cleaned
    if isinstance(value, list):
        return [scrub_value(item, extra_tokens=extra_tokens) for item in value]
    if isinstance(value, tuple):
        return [scrub_value(item, extra_tokens=extra_tokens) for item in value]
    if isinstance(value, str):
        return scrub_text(value, extra_tokens=extra_tokens)
    return value


def _collect_local_identity_tokens(extra_redact: list[str] | None = None) -> tuple[str, ...]:
    tokens: list[str] = []
    try:
        nodename = os.uname().nodename
        if nodename:
            tokens.append(nodename)
    except AttributeError:
        pass
    for env_key in ("USER", "LOGNAME", "USERNAME", "HOSTNAME"):
        val = os.environ.get(env_key, "").strip()
        if val:
            tokens.append(val)
    if extra_redact:
        tokens.extend(extra_redact)
    # Deduplicate preserving order, longest first so substrings do not split matches.
    seen: set[str] = set()
    uniq: list[str] = []
    for tok in sorted(tokens, key=len, reverse=True):
        if tok and tok not in seen:
            seen.add(tok)
            uniq.append(tok)
    return tuple(uniq)


def _strict_json_loads(raw: str, label: str) -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-standard JSON constant {tok!r} in {label}")

    return json.loads(raw, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _read_firmware_manifest_summary(manifest_path: Path | None) -> dict[str, Any]:
    if manifest_path is None:
        return {"present": False}
    try:
        _check_safe_out_path(manifest_path)
    except (ValueError, OSError) as exc:
        return {"present": False, "error": str(exc)}
    if not manifest_path.is_file():
        return {"present": False}
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0)
        )
        fd = os.open(str(manifest_path), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return {"present": False, "error": "manifest is not a regular file"}
            if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
                return {"present": False, "error": "manifest is unreadable"}
            if st.st_size > MAX_MANIFEST_BYTES:
                return {"present": False, "error": "manifest exceeds 16 MiB size cap"}
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(MAX_MANIFEST_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > MAX_MANIFEST_BYTES:
            return {"present": False, "error": "manifest exceeds 16 MiB size cap"}
        doc = _strict_json_loads(data.decode("utf-8"), "firmware_manifest")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return {"present": False, "error": str(exc)}
    if not isinstance(doc, dict):
        return {"present": False, "error": "manifest is not a JSON object"}
    cats = doc.get("categories") if isinstance(doc.get("categories"), dict) else {}
    cat_counts = {str(k): len(v) for k, v in cats.items() if isinstance(v, list)}
    return {
        "present": True,
        "schema": doc.get("schema", "unknown"),
        "upstream_tag": doc.get("upstream_tag", "unknown"),
        "offline_only": bool(doc.get("offline_only", False)),
        "category_counts": cat_counts,
        "blob_count": sum(cat_counts.values()),
    }


def _check_safe_out_path(path: Path) -> None:
    raw = str(path)
    if "\x00" in raw or not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("output path is empty or contains NUL/control characters")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"path traversal refused: {scrub_text(raw)}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for prefix in UNSAFE_OUT_PREFIXES:
        if raw == prefix or raw.startswith(prefix + "/") or norm_raw == prefix or norm_raw.startswith(prefix + "/"):
            raise ValueError(f"unsafe output path refused: {scrub_text(raw)}")
    if path.is_symlink():
        raise ValueError(f"symlink output path refused: {scrub_text(raw)}")
    parent = path.parent
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"symlink ancestor directory refused: {scrub_text(str(ancestor))}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"non-directory ancestor refused: {scrub_text(str(ancestor))}")
    parent_raw = str(parent)
    for prefix in UNSAFE_OUT_PREFIXES:
        if parent_raw == prefix or parent_raw.startswith(prefix + "/"):
            raise ValueError(f"unsafe output parent refused: {scrub_text(parent_raw)}")
    resolved = str(path.resolve(strict=False))
    resolved_parent = str(parent.resolve(strict=False))
    for prefix in UNSAFE_OUT_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            raise ValueError(f"unsafe resolved output path refused: {scrub_text(raw)}")
        if resolved_parent == prefix or resolved_parent.startswith(prefix + "/"):
            raise ValueError(f"unsafe resolved output parent refused: {scrub_text(parent_raw)}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"special file refused: {scrub_text(raw)}")


def _is_readonly_target(directory: Path) -> bool:
    cur = directory
    while not os.path.lexists(str(cur)) and cur != cur.parent:
        cur = cur.parent
    if cur.is_symlink():
        return False
    try:
        st_vfs = os.statvfs(str(cur))
        flag = getattr(st_vfs, "f_flag", None)
        if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
            return True
    except OSError:
        pass
    try:
        st = os.lstat(str(cur))
        if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    return False


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


def _read_cmdline_safe(cmdline_file: Path, max_bytes: int = 65536) -> str:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = -1
    try:
        fd = os.open(str(cmdline_file), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            return ""
        if st.st_size > max_bytes:
            return ""
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return ""
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    finally:
        if fd >= 0:
            os.close(fd)


def _write_atomic_0600(path: Path, payload: str) -> None:
    _check_safe_out_path(path)
    if _is_readonly_target(path.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(path.parent))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _is_readonly_target(path.parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(path.parent))
    tmp_path = path.parent / f".wcos-hw-report.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        _best_effort_fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_boot_permission_error(exc: BaseException, esp_dir: Path) -> bool:
    """Return True only for permission failures while reading boot partition data."""
    frames: set[str] = set()
    tb = exc.__traceback__
    while tb is not None:
        frames.add(tb.tb_frame.f_code.co_name)
        tb = tb.tb_next
    if "_read_state" in frames or not frames.intersection({"scan_slots", "_read_loader_default"}):
        return False
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, PermissionError) or (
            isinstance(current, OSError) and current.errno in (errno.EACCES, errno.EPERM)
        ):
            filename = current.filename
            if filename is None:
                return True
            denied = Path(os.path.abspath(os.fsdecode(filename)))
            base = Path(os.path.abspath(esp_dir))
            return denied == base or base in denied.parents
        current = current.__cause__
    return False


def _unknown_boot_status(ab_mod: Any, esp_dir: Path, cmdline: str | None) -> dict[str, Any]:
    message = "Boot information is unknown because the current user does not have permission to read the boot partition."
    data: dict[str, Any] = {
        "schema": ab_mod.SCHEMA_VERSION,
        "status": "unknown",
        "reason": "permission_denied",
        "esp_dir": str(esp_dir),
        "loader_default": None,
        "active_slot": None,
        "previous_slot": None,
        "slots": {},
        "rollback_available": None,
        "rollback_armed": None,
        "rollback_reason": message,
        "armed_receipt": None,
        "safe_mode_entry": None,
        "user_data_protected": True,
        "wcos_data_partuuid": ab_mod.WCOS_DATA_PARTUUID,
        "boot_menu_hint": message,
    }
    # Keep boot information that is still readable, including the running slot
    # identified by the kernel command line.
    active = None
    if cmdline:
        for slot, uuid in ab_mod.SLOT_PARTUUIDS.items():
            if f"root=PARTUUID={uuid}" in cmdline:
                active = slot
                break
    try:
        slots, safe_entry = ab_mod.scan_slots(esp_dir)
    except (ValueError, OSError) as exc:
        if not _is_boot_permission_error(exc, esp_dir):
            raise
    else:
        from dataclasses import asdict
        data["slots"] = {k: asdict(v) for k, v in sorted(slots.items())}
        data["safe_mode_entry"] = safe_entry
        active = ab_mod.detect_active_slot(slots, cmdline=cmdline)
    try:
        data["loader_default"] = ab_mod._read_loader_default(esp_dir)
    except (ValueError, OSError) as exc:
        if not _is_boot_permission_error(exc, esp_dir):
            raise
    data["active_slot"] = active
    if active in ("a", "b"):
        data["previous_slot"] = "b" if active == "a" else "a"
    return data


def collect_hw_report(
    *,
    sysfs_dir: Path = Path("/sys"),
    proc_dir: Path = Path("/proc"),
    dev_dir: Path = Path("/dev"),
    disk_path: Path = Path("/"),
    esp_dir: Path = Path("/efi"),
    cmdline: str | None = None,
    ab_state_file: Path | None = None,
    firmware_manifest: Path | None = None,
    min_ram_mib: int = 3800,
    min_disk_gib: float = 20.0,
    disk_total_gib: float | None = None,
    disk_free_gib: float | None = None,
    extra_redact: list[str] | None = None,
    allow_unreadable_esp: bool = False,
) -> dict[str, Any]:
    hwcheck_mod = _load_sibling_module("wcos-hwcheck.py", "wcos_hwcheck_mod")
    sleep_mod = _load_sibling_module("wcos_sleep_check.py", "wcos_sleep_check_mod")
    display_mod = _load_sibling_module("wcos_display_caps.py", "wcos_display_caps_mod")
    ab_mod = _load_sibling_module("wcos_ab_rollback.py", "wcos_ab_rollback_mod")

    hwcheck_data = hwcheck_mod.run_preflight(
        sysfs_dir=sysfs_dir,
        proc_dir=proc_dir,
        dev_dir=dev_dir,
        disk_path=disk_path,
        min_ram_mib=min_ram_mib,
        min_disk_gib=min_disk_gib,
        disk_total_gib=disk_total_gib,
        disk_free_gib=disk_free_gib,
    )
    sleep_data = sleep_mod.probe_sleep_readiness(sysfs_root=sysfs_dir)
    display_data = display_mod.probe_displays(drm_root=sysfs_dir / "class" / "drm")

    effective_cmdline = cmdline
    if effective_cmdline is None:
        cmdline_file = proc_dir / "cmdline"
        effective_cmdline = _read_cmdline_safe(cmdline_file)
    try:
        ab_data = ab_mod.build_status(
            esp_dir=esp_dir,
            cmdline=effective_cmdline,
            state_file=ab_state_file,
        )
    except (ValueError, OSError) as exc:
        if not allow_unreadable_esp or not _is_boot_permission_error(exc, esp_dir):
            raise
        ab_data = _unknown_boot_status(ab_mod, esp_dir, effective_cmdline)

    fw_path = firmware_manifest
    if fw_path is None:
        default_fw = Path("/usr/share/licenses/wcos-firmware/FIRMWARE_MANIFEST.json")
        if default_fw.is_file() and not default_fw.is_symlink():
            fw_path = default_fw
    fw_data = _read_firmware_manifest_summary(fw_path)

    raw_report = {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "sections": {
            "hwcheck": hwcheck_data,
            "sleep": sleep_data,
            "display": display_data,
            "ab_rollback": ab_data,
            "firmware": fw_data,
        },
    }

    tokens = _collect_local_identity_tokens(extra_redact=extra_redact)
    return scrub_value(raw_report, extra_tokens=tokens)


def format_summary(report: dict[str, Any]) -> str:
    sec = report.get("sections", {})
    hw = sec.get("hwcheck", {})
    sl = sec.get("sleep", {})
    dp = sec.get("display", {})
    ab = sec.get("ab_rollback", {})
    fw = sec.get("firmware", {})
    rollback_text = "unknown" if ab.get("status") == "unknown" else ab.get("rollback_available", False)
    return (
        f"WCOS-HW-REPORT: schema={report.get('schema')} offline_only={report.get('offline_only')} "
        f"pii_scrubbed={report.get('pii_scrubbed')} "
        f"hwcheck_overall={hw.get('preflight_status') or hw.get('overall') or 'unknown'} "
        f"sleep_status={sl.get('status', 'unknown')} "
        f"displays={dp.get('connected_count', len(dp.get('outputs', [])))} "
        f"ab_active={ab.get('active_slot', 'none')} "
        f"ab_rollback_available={rollback_text} "
        f"firmware_blobs={fw.get('blob_count', 0)}"
    )


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(
        prog="wcos-hw-report",
        description="Capture an offline, PII-scrubbed WCOS hardware diagnostic JSON report.",
    )
    ap.add_argument("--sysfs", type=str, default="/sys")
    ap.add_argument("--proc", type=str, default="/proc")
    ap.add_argument("--dev", type=str, default="/dev")
    ap.add_argument("--disk", type=str, default="/")
    ap.add_argument("--esp", type=str, default="/efi")
    ap.add_argument("--cmdline", type=str, default=None)
    ap.add_argument("--ab-state-file", type=str, default=None)
    ap.add_argument("--firmware-manifest", type=str, default=None)
    ap.add_argument("--redact-token", action="append", default=[])
    ap.add_argument("--out", type=str, default=None, help="Optional atomic 0600 JSON output file.")
    ap.add_argument("--summary", action="store_true", help="Print a one-line summary instead of JSON.")
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {
        "--sysfs", "--proc", "--dev", "--disk", "--esp",
        "--ab-state-file", "--firmware-manifest", "--out",
    }
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"error: empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"error: empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = ap.parse_args(argv)
    for _lbl, _attr in (
        ("--sysfs", "sysfs"),
        ("--proc", "proc"),
        ("--dev", "dev"),
        ("--disk", "disk"),
        ("--esp", "esp"),
        ("--ab-state-file", "ab_state_file"),
        ("--firmware-manifest", "firmware_manifest"),
        ("--out", "out"),
    ):
        _val = getattr(args, _attr)
        if _val is not None:
            if not isinstance(_val, str) or not _val.strip():
                print(f"error: empty path argument refused for {_lbl}", file=sys.stderr)
                return 2
            setattr(args, _attr, Path(_val))

    try:
        if args.out is not None:
            _check_safe_out_path(args.out)
        report = collect_hw_report(
            sysfs_dir=args.sysfs,
            proc_dir=args.proc,
            dev_dir=args.dev,
            disk_path=args.disk,
            esp_dir=args.esp,
            cmdline=args.cmdline,
            ab_state_file=args.ab_state_file,
            firmware_manifest=args.firmware_manifest,
            extra_redact=args.redact_token,
        )
        encoded = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.out is not None:
            _write_atomic_0600(args.out, encoded)
        if args.summary:
            print(format_summary(report))
        else:
            print(encoded, end="")
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {scrub_text(str(exc), extra_tokens=_collect_local_identity_tokens())}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
