#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate and verify reproducible build manifests and input pins for WCOS desktop images.

Records SHA-256 hashes and sizes for staged desktop components (wcos-shell,
wcos-explorer, wcos-open-gate, open-gate.json, wcos-open, desktop_metadata.py, wcos-hung.exe,
archive scanning and desktop security status publishing),
alongside the image and kernel digests, without wall-clock timestamps or
host-specific paths.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import sys
from typing import Any

SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_JSON_BYTES = 16 * 1024 * 1024
FORBIDDEN_VIRTUAL_PREFIXES = ("/dev", "/proc", "/sys")

COMPONENT_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("desktop-metadata", "/usr/lib/wcos/desktop_metadata.py", True),
    ("gpu-tiers", "/usr/lib/wcos/gpu_tiers.py", True),
    ("wcos-d3d", "/usr/libexec/wcos/wcos_d3d.py", True),
    ("wcos-explorer", "/usr/bin/wcos-explorer", False),
    ("wcos-hung", "/usr/lib/wcos/wcos-hung.exe", True),
    ("wcos-open", "/usr/bin/wcos-open", True),
    ("wcos-open-gate", "/usr/lib/wcos/security/wcos_open_gate.py", True),
    ("wcos-open-gate-config", "/etc/wcos/security/open-gate.json", True),
    ("wcos-run-helper", "/usr/libexec/wcos/wcos-run-helper", True),
    ("wcos-shell", "/usr/libexec/wcos/wcos-shell", True),
)


# Desktop security files are recorded only by new desktop manifests. Older
# manifests omit this marker and remain verifiable against their original files.
DESKTOP_SECURITY_VERSION = 1
DESKTOP_SECURITY_RULES = "/usr/lib/wcos/security/rules"
DESKTOP_SECURITY_LINK = "/etc/systemd/system/multi-user.target.wants/wcos-security-status.service"
DESKTOP_SECURITY_LINK_TARGET = "/etc/systemd/system/wcos-security-status.service"
DESKTOP_SECURITY_MODULES = (
    "amsi_stub", "app_permissions", "app_receipts", "archive_scan",
    "behavioural_cli", "behavioural_rules", "crash_rollback", "definitions",
    "engine_worker", "ipc", "quarantine", "sandbox", "security_center_status",
    "wcos_broker", "wcos_dbus", "wcos_scan",
)
DESKTOP_SECURITY_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("archive-scan-hook", "/usr/libexec/wcos/archive_scan_hook.py", True),
    ("security-status-publisher", "/usr/libexec/wcos/wcos_security_status_publisher.py", True),
    ("security-status-service", "/etc/systemd/system/wcos-security-status.service", True),
    ("security-status-tmpfiles", "/usr/lib/tmpfiles.d/wcos-security-status.conf", True),
    ("desktop-service", "/etc/systemd/system/wcos-desktop.service", True),
    ("security-broker-config", "/etc/wcos/security/broker.json", True),
    ("security-rule:hashes.json", DESKTOP_SECURITY_RULES + "/hashes.json", True),
    ("security-rule:wcos-test.yar", DESKTOP_SECURITY_RULES + "/wcos-test.yar", True),
) + tuple(
    ("security-module:" + name, "/usr/lib/wcos/security/" + name + ".py", True)
    for name in DESKTOP_SECURITY_MODULES
)

# Earlier desktop manifests predate the optional firewall collector.
FIREWALL_COLLECTOR_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("firewall-collector", "/usr/libexec/wcos/firewall_live_collector.py", True),
    ("firewall-collector-service", "/etc/systemd/system/wcos-firewall-collector.service", True),
    ("firewall-collector-timer", "/etc/systemd/system/wcos-firewall-collector.timer", True),
    ("firewall-collector-dropin", "/usr/lib/wcos/optional/wcos-security-status-firewall.conf", True),
)

# Earlier desktop manifests predate the optional pack-status helper modules.
PACK_STATUS_HELPER_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("security-module:precompiled_rules", "/usr/lib/wcos/security/precompiled_rules.py", True),
    ("security-module:wcos_defs", "/usr/lib/wcos/security/wcos_defs.py", True),
)

USER_PATH_PII_RE = re.compile(
    r"""(?i)([/\\](?:home|Users|run[/\\]media|media|mnt)[/\\]|[A-Za-z]:[/\\]+Users[/\\]+)[^/\s'"\\,;]+|(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?:[/\\][^/\s'"\\,;]*|(?![A-Za-z0-9_-]))"""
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
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]"
    if "%" in text or "&" in text:
        dec = _decode_pct_ascii(text)
        if dec != text:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, text)
    return out


def _is_readonly_dir(directory: pathlib.Path) -> bool:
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


class ManifestError(RuntimeError):
    """Raised when a manifest or pin input is missing, unsafe, or fails verification."""


def _assert_safe_host_path(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ManifestError(f"empty, NUL, or control-character path refused for {label}: {raw!r}")
    safe_p = _redact_user_path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ManifestError(f"path traversal refused for {label}: {safe_p}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for cand in (raw, norm_raw, os.path.normpath(raw), str(path.resolve(strict=False))):
        for pref in FORBIDDEN_VIRTUAL_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ManifestError(f"virtual/system path refused for {label}: {safe_p}")
    if path.is_symlink():
        raise ManifestError(f"symlink refused for {label}: {safe_p}")
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise ManifestError(f"symlinked parent directory refused for {label}: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise ManifestError(f"non-directory ancestor refused for {label}: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ManifestError(f"special file refused for {label}: {safe_p}")


def _strict_json_loads(raw: str, label: str) -> Any:
    def _reject_const(val: str) -> None:
        raise ManifestError(f"non-finite JSON constant in {label}: {val}")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ManifestError(f"duplicate JSON key in {label}: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)


def _validate_source_name(name: str, label: str) -> str:
    if not name:
        return ""
    if (
        "/" in name
        or "\\" in name
        or name in (".", "..")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name)
    ):
        raise ManifestError(f"unsafe {label} source name: {name!r}")
    return name


def _validate_sha256(value: str, label: str) -> str:
    norm = value.strip().lower()
    if not SHA256_RE.fullmatch(norm):
        raise ManifestError(f"invalid sha256 for {label}: {value!r}")
    return norm


def _open_regular_nofollow(path: pathlib.Path) -> tuple[int, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ManifestError(f"cannot open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"not a regular file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise ManifestError(f"unreadable file refused: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd, st


def _hash_regular_file(path: pathlib.Path) -> tuple[str, int, bytes | None]:
    fd, st = _open_regular_nofollow(path)
    h = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
    except OSError as exc:
        raise ManifestError(f"failed reading {path}: {exc}") from exc
    if total != st.st_size:
        raise ManifestError(f"size changed while hashing {path}: {total} != {st.st_size}")
    return h.hexdigest(), total, None


def _resolve_in_rootfs(rootfs: pathlib.Path, guest_path: str) -> pathlib.Path:
    if not guest_path.startswith("/"):
        raise ManifestError(f"guest path must be absolute: {guest_path!r}")
    parts = [p for p in guest_path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ManifestError(f"unsafe guest path: {guest_path!r}")
    cur = rootfs
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise ManifestError(f"symlinked directory in rootfs path: {guest_path}")
    target = cur / parts[-1]
    if target.is_symlink():
        raise ManifestError(f"symlinked component file is not allowed: {guest_path}")
    return target


def _parse_open_gate_enabled(path: pathlib.Path) -> bool:
    fd, _ = _open_regular_nofollow(path)
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(65537)
            if len(raw) > 65536:
                raise ManifestError(f"open-gate config exceeds size limit (65536 bytes): {_redact_user_path(str(path))}")
    except OSError as exc:
        raise ManifestError(f"failed reading open-gate config {path}: {exc}") from exc
    try:
        data = _strict_json_loads(raw.decode("utf-8"), "open-gate config")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"invalid JSON in open-gate config: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("enabled"), bool):
        raise ManifestError("open-gate.json must contain a boolean 'enabled' field")
    return data["enabled"]


def _parse_flag(value: str, name: str) -> bool:
    if value in ("0", "false", "False"):
        return False
    if value in ("1", "true", "True"):
        return True
    raise ManifestError(f"invalid boolean flag for {name}: {value!r}")


def load_pins(pins_path: pathlib.Path) -> dict[str, Any]:
    _assert_safe_host_path(pins_path, "pins path")
    fd, st = _open_regular_nofollow(pins_path)
    if st.st_size > MAX_JSON_BYTES:
        os.close(fd)
        raise ManifestError(f"pins file exceeds size limit: {pins_path}")
    try:
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_JSON_BYTES + 1)
            if len(raw_bytes) > MAX_JSON_BYTES:
                raise ManifestError(f"pins file exceeds size limit: {_redact_user_path(str(pins_path))}")
            data = _strict_json_loads(raw_bytes.decode("utf-8"), _redact_user_path(str(pins_path)))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot parse pins file {pins_path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ManifestError(f"unsupported pins schema_version in {pins_path}")
    shell_rev = data.get("shell_rev")
    if not isinstance(shell_rev, str) or not shell_rev:
        raise ManifestError(f"missing shell_rev in {pins_path}")
    for key in ("wcos-shell", "wcos-explorer"):
        entry = data.get(key)
        if not isinstance(entry, dict):
            raise ManifestError(f"missing {key} pin in {pins_path}")
        fname = entry.get("filename")
        if not isinstance(fname, str) or not fname:
            raise ManifestError(f"missing {key}.filename in {pins_path}")
        _validate_source_name(fname, key)
        _validate_sha256(str(entry.get("sha256", "")), f"{key}.sha256")
        size = entry.get("size_bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ManifestError(f"invalid {key}.size_bytes in {pins_path}")
    return data


def check_inputs(
    shell_bin: pathlib.Path,
    *,
    explorer_bin: pathlib.Path | None = None,
    pins_path: pathlib.Path | None = None,
    shell_sha256: str = "",
    explorer_sha256: str = "",
    require_pinned: bool = False,
) -> dict[str, str]:
    pins = load_pins(pins_path) if pins_path is not None else None
    if require_pinned and pins is None:
        raise ManifestError("--require-pinned requires --pins")

    if shell_bin.is_symlink():
        raise ManifestError(f"wcos-shell input must not be a symlink: {shell_bin}")
    shell_sha, shell_size, _ = _hash_regular_file(shell_bin)

    exp_sha = "none"
    exp_size = 0
    if explorer_bin is not None:
        if explorer_bin.is_symlink():
            raise ManifestError(f"wcos-explorer input must not be a symlink: {explorer_bin}")
        exp_sha, exp_size, _ = _hash_regular_file(explorer_bin)
    elif require_pinned:
        raise ManifestError("pinned desktop build requires WCOS_EXPLORER_BIN")

    if shell_sha256:
        want = _validate_sha256(shell_sha256, "--shell-sha256")
        if shell_sha != want:
            raise ManifestError(f"wcos-shell sha256 mismatch: got {shell_sha}, expected {want}")
    if explorer_sha256:
        if explorer_bin is None:
            raise ManifestError("--explorer-sha256 set but no --explorer-bin provided")
        want = _validate_sha256(explorer_sha256, "--explorer-sha256")
        if exp_sha != want:
            raise ManifestError(f"wcos-explorer sha256 mismatch: got {exp_sha}, expected {want}")

    pins_rev = pins["shell_rev"] if pins is not None else "none"
    pins_status = "custom"

    if pins is not None:
        ps = pins["wcos-shell"]
        pe = pins["wcos-explorer"]
        shell_matches_name = shell_bin.name == ps["filename"]
        exp_matches_name = explorer_bin is not None and explorer_bin.name == pe["filename"]

        if shell_matches_name or require_pinned:
            if shell_bin.name != ps["filename"]:
                raise ManifestError(
                    f"wcos-shell input {shell_bin.name!r} does not match pinned {ps['filename']!r}"
                )
            if shell_sha != ps["sha256"].lower():
                raise ManifestError(
                    f"wcos-shell pin sha256 mismatch for {shell_bin.name}: got {shell_sha}, pinned {ps['sha256']}"
                )
            if shell_size != ps["size_bytes"]:
                raise ManifestError(
                    f"wcos-shell pin size mismatch for {shell_bin.name}: got {shell_size}, pinned {ps['size_bytes']}"
                )

        if exp_matches_name or require_pinned:
            assert explorer_bin is not None
            if explorer_bin.name != pe["filename"]:
                raise ManifestError(
                    f"wcos-explorer input {explorer_bin.name!r} does not match pinned {pe['filename']!r}"
                )
            if exp_sha != pe["sha256"].lower():
                raise ManifestError(
                    f"wcos-explorer pin sha256 mismatch for {explorer_bin.name}: got {exp_sha}, pinned {pe['sha256']}"
                )
            if exp_size != pe["size_bytes"]:
                raise ManifestError(
                    f"wcos-explorer pin size mismatch for {explorer_bin.name}: got {exp_size}, pinned {pe['size_bytes']}"
                )

        if shell_matches_name and exp_matches_name:
            pins_status = "pinned"
        elif shell_bin.name == "wcos-shell-placeholder" and explorer_bin is None:
            pins_status = "placeholder"

    return {
        "explorer_bin_sha256": exp_sha,
        "pins_rev": pins_rev,
        "pins_status": pins_status,
        "shell_bin_sha256": shell_sha,
    }


def check_manifest_pins(manifest_path: pathlib.Path, pins_path: pathlib.Path) -> list[str]:
    pins = load_pins(pins_path)
    _assert_safe_host_path(manifest_path, "manifest path")
    fd, st = _open_regular_nofollow(manifest_path)
    if st.st_size > MAX_JSON_BYTES:
        os.close(fd)
        raise ManifestError(f"manifest exceeds size limit: {manifest_path}")
    try:
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_JSON_BYTES + 1)
            if len(raw_bytes) > MAX_JSON_BYTES:
                raise ManifestError(f"manifest exceeds size limit: {_redact_user_path(str(manifest_path))}")
            recorded = _strict_json_loads(raw_bytes.decode("utf-8"), _redact_user_path(str(manifest_path)))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot parse manifest {manifest_path}: {exc}") from exc

    errors: list[str] = []
    if not isinstance(recorded, dict) or recorded.get("schema_version") != SCHEMA_VERSION:
        return ["unsupported manifest schema_version"]
    comps = recorded.get("components")
    if not isinstance(comps, dict):
        return ["missing or invalid 'components' object"]

    for key in ("wcos-shell", "wcos-explorer"):
        pin = pins[key]
        rec = comps.get(key)
        if not isinstance(rec, dict) or not rec.get("present"):
            errors.append(f"{key}: absent in manifest (pinned {pin['filename']})")
            continue
        if rec.get("sha256") != pin["sha256"].lower():
            errors.append(f"{key}: manifest sha256 drift ({rec.get('sha256')} != pinned {pin['sha256']})")
        if rec.get("size_bytes") != pin["size_bytes"]:
            errors.append(f"{key}: manifest size drift ({rec.get('size_bytes')} != pinned {pin['size_bytes']})")
    return errors


def _desktop_security_rules(rootfs: pathlib.Path) -> dict[str, str]:
    directory = _resolve_in_rootfs(rootfs, DESKTOP_SECURITY_RULES)
    if not directory.is_dir():
        raise ManifestError(f"missing security rules directory ({DESKTOP_SECURITY_RULES})")
    rules: dict[str, str] = {}

    def fail(exc: OSError) -> None:
        raise ManifestError(f"cannot read security rules directory: {exc}") from exc

    for base, dirs, files in os.walk(directory, followlinks=False, onerror=fail):
        base_path = pathlib.Path(base)
        for name in dirs:
            if (base_path / name).is_symlink():
                raise ManifestError(f"symlinked directory in security rules: {_redact_user_path(str(base_path / name))}")
        for name in files:
            path = base_path / name
            relative = path.relative_to(directory).as_posix()
            guest_path = DESKTOP_SECURITY_RULES + "/" + relative
            target = _resolve_in_rootfs(rootfs, guest_path)
            if not stat.S_ISREG(os.lstat(target).st_mode):
                raise ManifestError(f"not a regular security rule file: {guest_path}")
            rules["security-rule:" + relative] = guest_path
    return rules


def _check_desktop_security_link(rootfs: pathlib.Path) -> None:
    # Check parent directories without rejecting the final symlink itself.
    parent, _, name = DESKTOP_SECURITY_LINK.rpartition("/")
    directory = _resolve_in_rootfs(rootfs, parent)
    link = directory / name
    if not link.is_symlink() or os.readlink(link) != DESKTOP_SECURITY_LINK_TARGET:
        raise ManifestError(f"missing or unexpected security status service link ({DESKTOP_SECURITY_LINK})")


FIRMWARE_RECORDS_VERSION = 1
FIRMWARE_ROOT = "/usr/lib/firmware"
FIRMWARE_DOCS_ROOT = "/usr/share/licenses/wcos-firmware"
FIRMWARE_LIST = FIRMWARE_DOCS_ROOT + "/FIRMWARE_MANIFEST.json"


def _firmware_relpath(value: Any) -> str:
    if (not isinstance(value, str) or not value.strip() or "\\" in value
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
            or value.startswith("/") or re.match(r"^[A-Za-z]:", value)
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ManifestError(f"unsafe firmware path: {value!r}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ManifestError("firmware path is not valid UTF-8") from exc
    return value


def _read_firmware_file(rootfs: pathlib.Path, guest_path: str, *, capture: bool = False) -> tuple[dict[str, Any], bytes]:
    """Hash a firmware file, refusing symlinks in every component below rootfs."""
    parts = _firmware_relpath(guest_path[1:] if guest_path.startswith("/") else "").split("/")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = -1
    try:
        fd = os.open(rootfs, dir_flags)
        for idx, part in enumerate(parts):
            last = idx == len(parts) - 1
            st = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ManifestError(f"firmware {guest_path}: symlink is not allowed")
            if not last and not stat.S_ISDIR(st.st_mode):
                raise ManifestError(f"firmware {guest_path}: parent is not a directory")
            if last and not stat.S_ISREG(st.st_mode):
                raise ManifestError(f"firmware {guest_path}: not a regular file")
            flags = dir_flags if not last else (
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
            )
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ManifestError(f"firmware {guest_path}: not a regular file")
        if (stat.S_IMODE(before.st_mode) & 0o444) == 0:
            raise ManifestError(f"firmware {guest_path}: unreadable file refused")
        digest = hashlib.sha256()
        total = 0
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if capture:
                if total > MAX_JSON_BYTES:
                    raise ManifestError(f"firmware {guest_path}: exceeds size limit")
                chunks.append(chunk)
            digest.update(chunk)
        after = os.fstat(fd)
        if (total != before.st_size or after.st_size != before.st_size
                or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns):
            raise ManifestError(f"firmware {guest_path}: changed while reading")
        return {"sha256": digest.hexdigest(), "size_bytes": total}, b"".join(chunks)
    except FileNotFoundError as exc:
        raise ManifestError(f"firmware {guest_path}: missing in rootfs") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ManifestError(f"firmware {guest_path}: symlink is not allowed") from exc
        raise ManifestError(f"firmware {guest_path}: cannot read ({exc.strerror})") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _declared_firmware(rootfs: pathlib.Path) -> tuple[dict[str, str | None], dict[str, Any]]:
    """Return the files declared by the staged firmware list and that list's record."""
    record, raw = _read_firmware_file(rootfs, FIRMWARE_LIST, capture=True)
    try:
        doc = _strict_json_loads(raw.decode("utf-8"), FIRMWARE_LIST)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ManifestError(f"invalid firmware manifest: {FIRMWARE_LIST}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != "wcos-firmware-bundle-v1":
        raise ManifestError(f"unsupported firmware manifest: {FIRMWARE_LIST}")
    categories = doc.get("categories")
    required = {"gpu", "wifi", "bluetooth", "sof_audio"}
    if (not isinstance(categories, dict) or not required.issubset(categories)
            or set(categories) - required - {"ethernet"}):
        raise ManifestError("invalid firmware manifest categories")

    declared: dict[str, str | None] = {FIRMWARE_LIST: None}

    def add_doc(value: Any) -> str:
        rel = _firmware_relpath(value)
        path = FIRMWARE_DOCS_ROOT + "/" + rel
        if path in declared:
            raise ManifestError(f"duplicate firmware documentation path: {path}")
        declared[path] = None
        return path

    add_doc(doc.get("whence_file"))
    licenses: set[str] = set()
    for category in sorted(categories):
        entries = categories[category]
        if not isinstance(entries, list) or not entries:
            raise ManifestError(f"invalid firmware category: {category}")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ManifestError(f"invalid firmware entry in category: {category}")
            path = FIRMWARE_ROOT + "/" + _firmware_relpath(entry.get("path"))
            sha = entry.get("sha256")
            if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
                raise ManifestError(f"invalid firmware sha256: {path}")
            if path in declared:
                raise ManifestError(f"duplicate firmware path: {path}")
            declared[path] = sha
            license_path = FIRMWARE_DOCS_ROOT + "/" + _firmware_relpath(entry.get("license_file"))
            if license_path not in licenses:
                add_doc(entry.get("license_file"))
                licenses.add(license_path)
    return declared, record


def _collect_firmware(rootfs: pathlib.Path) -> dict[str, Any]:
    declared, list_record = _declared_firmware(rootfs)
    files: dict[str, Any] = {}
    for path in sorted(declared):
        if path == FIRMWARE_LIST:
            files[path] = list_record
            continue
        record, _ = _read_firmware_file(rootfs, path)
        expected = declared[path]
        if expected is not None and record["sha256"] != expected:
            raise ManifestError(f"firmware {path}: sha256 does not match FIRMWARE_MANIFEST.json")
        files[path] = record
    current, _ = _read_firmware_file(rootfs, FIRMWARE_LIST)
    if current != list_record:
        raise ManifestError(f"firmware {FIRMWARE_LIST}: changed while reading")
    return {"version": FIRMWARE_RECORDS_VERSION, "files": files}


def _verify_firmware_records(rootfs: pathlib.Path, section: Any) -> list[str]:
    if not isinstance(section, dict) or set(section) != {"version", "files"}:
        return ["invalid 'firmware' object"]
    version = section.get("version")
    if type(version) is not int or version != FIRMWARE_RECORDS_VERSION:
        return [f"unsupported firmware records version: {version!r}"]
    files = section.get("files")
    if not isinstance(files, dict) or FIRMWARE_LIST not in files:
        return ["firmware records must include FIRMWARE_MANIFEST.json"]

    errors: list[str] = []
    for path in sorted(files):
        rec = files[path]
        try:
            if not isinstance(path, str):
                raise ManifestError("unsafe firmware path")
            prefix = next((p for p in (FIRMWARE_ROOT, FIRMWARE_DOCS_ROOT) if path.startswith(p + "/")), None)
            if prefix is None:
                raise ManifestError(f"unexpected firmware path: {path!r}")
            _firmware_relpath(path[len(prefix) + 1:])
            if (not isinstance(rec, dict) or set(rec) != {"sha256", "size_bytes"}
                    or not isinstance(rec.get("sha256"), str) or not SHA256_RE.fullmatch(rec["sha256"])
                    or type(rec.get("size_bytes")) is not int or rec["size_bytes"] < 0):
                raise ManifestError(f"firmware {path}: invalid record")
            actual, _ = _read_firmware_file(rootfs, path)
        except ManifestError as exc:
            errors.append(str(exc))
            continue
        if actual["sha256"] != rec["sha256"]:
            errors.append(f"firmware {path}: sha256 mismatch ({actual['sha256']} != {rec['sha256']})")
        if actual["size_bytes"] != rec["size_bytes"]:
            errors.append(f"firmware {path}: size mismatch ({actual['size_bytes']} != {rec['size_bytes']})")

    try:
        declared, _ = _declared_firmware(rootfs)
    except ManifestError as exc:
        if str(exc) not in errors:
            errors.append(str(exc))
    else:
        for path in sorted(set(declared) - set(files)):
            errors.append(f"firmware {path}: missing record")
        for path in sorted(set(files) - set(declared)):
            errors.append(f"firmware {path}: not declared by FIRMWARE_MANIFEST.json")
    return errors


def build_manifest(
    rootfs: pathlib.Path,
    *,
    image: pathlib.Path | None = None,
    kernel: pathlib.Path | None = None,
    git_rev: str = "unknown",
    wcos_wine: bool = True,
    wcos_desktop: bool = True,
    wcos_data: bool = False,
    root_label: str = "WCOS-TEST-ONLY",
    shell_source: str = "",
    explorer_source: str = "",
    include_firmware: bool = False,
) -> dict[str, Any]:
    _assert_safe_host_path(rootfs, "rootfs")
    if not rootfs.is_dir():
        raise ManifestError(f"rootfs must be a real directory: {rootfs}")

    shell_source = _validate_source_name(shell_source, "wcos-shell")
    explorer_source = _validate_source_name(explorer_source, "wcos-explorer")

    components: dict[str, dict[str, Any]] = {}
    for name, guest_path, base_required in COMPONENT_SPECS:
        required = base_required
        if name == "wcos-hung" and not wcos_desktop:
            required = False
        if name == "wcos-explorer" and explorer_source:
            required = True

        target = _resolve_in_rootfs(rootfs, guest_path)
        if not target.exists():
            if required:
                raise ManifestError(f"missing required component {name} ({guest_path})")
            entry: dict[str, Any] = {
                "guest_path": guest_path,
                "present": False,
                "sha256": None,
                "size_bytes": None,
            }
            components[name] = entry
            continue

        digest, size_bytes, _ = _hash_regular_file(target)
        entry = {
            "guest_path": guest_path,
            "present": True,
            "sha256": digest,
            "size_bytes": size_bytes,
        }
        if name == "wcos-shell" and shell_source:
            entry["source_name"] = shell_source
        elif name == "wcos-explorer" and explorer_source:
            entry["source_name"] = explorer_source
        elif name == "wcos-open-gate-config":
            entry["enabled"] = _parse_open_gate_enabled(target)
        components[name] = entry

    security_rules: dict[str, str] = {}
    if wcos_desktop:
        security_rules = _desktop_security_rules(rootfs)
        security_specs = list(DESKTOP_SECURITY_SPECS)
        if any(
            os.path.lexists(rootfs / path.lstrip("/"))
            for _, path, _ in FIREWALL_COLLECTOR_SPECS
        ):
            security_specs.extend(FIREWALL_COLLECTOR_SPECS)
        if any(
            os.path.lexists(rootfs / path.lstrip("/"))
            for _, path, _ in PACK_STATUS_HELPER_SPECS
        ):
            security_specs.extend(PACK_STATUS_HELPER_SPECS)
        known = {name for name, _, _ in security_specs}
        security_specs.extend(
            (name, path, True) for name, path in sorted(security_rules.items()) if name not in known
        )
        for name, guest_path, _ in security_specs:
            target = _resolve_in_rootfs(rootfs, guest_path)
            if not target.exists():
                raise ManifestError(f"missing required component {name} ({guest_path})")
            digest, size_bytes, _ = _hash_regular_file(target)
            components[name] = {
                "guest_path": guest_path,
                "present": True,
                "sha256": digest,
                "size_bytes": size_bytes,
            }
        _check_desktop_security_link(rootfs)

    manifest: dict[str, Any] = {
        "components": components,
        "schema_version": SCHEMA_VERSION,
        "variant": {
            "git_rev": git_rev or "unknown",
            "root_label": root_label,
            "wcos_data": wcos_data,
            "wcos_desktop": wcos_desktop,
            "wcos_wine": wcos_wine,
        },
    }

    if wcos_desktop:
        manifest["desktop_security_version"] = DESKTOP_SECURITY_VERSION

    if include_firmware:
        manifest["firmware"] = _collect_firmware(rootfs)

    if image is not None:
        if image.is_symlink():
            raise ManifestError(f"image path must not be a symlink: {image}")
        img_sha, img_size, _ = _hash_regular_file(image)
        manifest["image"] = {
            "name": image.name,
            "sha256": img_sha,
            "size_bytes": img_size,
        }

    if kernel is not None:
        if kernel.is_symlink():
            raise ManifestError(f"kernel path must not be a symlink: {kernel}")
        k_sha, k_size, _ = _hash_regular_file(kernel)
        manifest["kernel"] = {
            "name": kernel.name,
            "sha256": k_sha,
            "size_bytes": k_size,
        }

    return manifest


def serialize_manifest(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, sort_keys=True, indent=2, allow_nan=False) + "\n"


def write_manifest_atomic(output: pathlib.Path, manifest: dict[str, Any]) -> None:
    if output.is_symlink():
        raise ManifestError(f"refusing to overwrite symlinked output: {output}")
    _assert_safe_host_path(output, "manifest output")
    if output.exists() and output.is_dir():
        raise ManifestError(f"refusing to overwrite directory: {output}")
    parent = output.parent
    if not parent.is_dir():
        raise ManifestError(f"output parent must be a real directory: {parent}")
    if _is_readonly_dir(parent):
        raise ManifestError(f"read-only output directory refused: {parent}")

    payload = serialize_manifest(manifest).encode("utf-8")
    tmp_path = parent / f".manifest.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(tmp_path, flags, 0o644)
    except OSError as exc:
        raise ManifestError(f"cannot create manifest temp file in {parent}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            _best_effort_fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp_path, output)
    except OSError as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise ManifestError(f"cannot write manifest {output}: {exc}") from exc
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def verify_manifest(
    manifest_path: pathlib.Path,
    rootfs: pathlib.Path,
    *,
    image: pathlib.Path | None = None,
    kernel: pathlib.Path | None = None,
) -> list[str]:
    _assert_safe_host_path(manifest_path, "manifest path")
    _assert_safe_host_path(rootfs, "rootfs")
    if not rootfs.is_dir():
        raise ManifestError(f"rootfs must be a real directory: {rootfs}")
    fd, st = _open_regular_nofollow(manifest_path)
    if st.st_size > MAX_JSON_BYTES:
        os.close(fd)
        raise ManifestError(f"manifest exceeds size limit: {manifest_path}")
    try:
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = fh.read(MAX_JSON_BYTES + 1)
            if len(raw_bytes) > MAX_JSON_BYTES:
                raise ManifestError(f"manifest exceeds size limit: {_redact_user_path(str(manifest_path))}")
            recorded = _strict_json_loads(raw_bytes.decode("utf-8"), _redact_user_path(str(manifest_path)))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot parse manifest {manifest_path}: {exc}") from exc

    errors: list[str] = []
    if not isinstance(recorded, dict) or recorded.get("schema_version") != SCHEMA_VERSION:
        return [f"unsupported schema_version: {recorded.get('schema_version') if isinstance(recorded, dict) else type(recorded).__name__}"]

    variant = recorded.get("variant")
    if not isinstance(variant, dict):
        return ["missing or invalid 'variant' object"]

    comps = recorded.get("components")
    if not isinstance(comps, dict):
        return ["missing or invalid 'components' object"]

    for name, guest_path, base_required in COMPONENT_SPECS:
        rec = comps.get(name)
        if not isinstance(rec, dict):
            errors.append(f"missing component record: {name}")
            continue
        if rec.get("guest_path") != guest_path:
            errors.append(f"{name}: unexpected guest_path {rec.get('guest_path')!r} != {guest_path!r}")
            continue
        try:
            target = _resolve_in_rootfs(rootfs, guest_path)
        except ManifestError as exc:
            errors.append(f"{name}: {exc}")
            continue

        expected_present = bool(rec.get("present"))
        if not target.exists():
            if expected_present or (base_required and not (name == "wcos-hung" and not variant.get("wcos_desktop", True))):
                errors.append(f"{name}: missing in rootfs ({guest_path})")
            continue

        if not expected_present:
            errors.append(f"{name}: present in rootfs ({guest_path}) but manifest says absent")
            continue

        try:
            actual_sha, actual_size, _ = _hash_regular_file(target)
        except ManifestError as exc:
            errors.append(f"{name}: {exc}")
            continue

        if actual_sha != rec.get("sha256"):
            errors.append(f"{name}: sha256 mismatch ({actual_sha} != {rec.get('sha256')})")
        if actual_size != rec.get("size_bytes"):
            errors.append(f"{name}: size mismatch ({actual_size} != {rec.get('size_bytes')})")
        if name == "wcos-open-gate-config":
            try:
                actual_enabled = _parse_open_gate_enabled(target)
                if actual_enabled is not rec.get("enabled"):
                    errors.append(f"{name}: enabled mismatch ({actual_enabled!r} != {rec.get('enabled')!r})")
            except ManifestError as exc:
                errors.append(f"{name}: {exc}")

    security_names = {name for name, _, _ in DESKTOP_SECURITY_SPECS + FIREWALL_COLLECTOR_SPECS + PACK_STATUS_HELPER_SPECS}
    has_security_records = any(
        isinstance(name, str) and (
            name in security_names or name.startswith(("security-rule:", "security-module:"))
        )
        for name in comps
    )
    if "desktop_security_version" in recorded or has_security_records:
        version = recorded.get("desktop_security_version")
        if type(version) is not int or version != DESKTOP_SECURITY_VERSION:
            errors.append(f"unsupported or missing desktop_security_version: {version!r}")
        elif variant.get("wcos_desktop") is not True:
            errors.append("desktop security records require a desktop variant")
        else:
            security_specs_by_name = {name: path for name, path, _ in DESKTOP_SECURITY_SPECS}
            if any(
                name in comps or os.path.lexists(rootfs / path.lstrip("/"))
                for name, path, _ in FIREWALL_COLLECTOR_SPECS
            ):
                security_specs_by_name.update(
                    {name: path for name, path, _ in FIREWALL_COLLECTOR_SPECS}
                )
            if any(
                name in comps or os.path.lexists(rootfs / path.lstrip("/"))
                for name, path, _ in PACK_STATUS_HELPER_SPECS
            ):
                security_specs_by_name.update(
                    {name: path for name, path, _ in PACK_STATUS_HELPER_SPECS}
                )
            actual_rules: dict[str, str] | None
            try:
                actual_rules = _desktop_security_rules(rootfs)
            except (ManifestError, OSError) as exc:
                actual_rules = None
                errors.append(str(exc))
            for name in comps:
                if isinstance(name, str) and name.startswith("security-rule:") and name not in security_specs_by_name:
                    relative = name[len("security-rule:"):]
                    parts = relative.split("/")
                    if (not relative or "\\" in relative or "\x00" in relative
                            or any(part in ("", ".", "..") for part in parts)):
                        errors.append(f"{name}: unsafe security rule path")
                        continue
                    security_specs_by_name[name] = DESKTOP_SECURITY_RULES + "/" + relative
            if actual_rules is not None:
                for name in sorted(set(actual_rules) - set(security_specs_by_name)):
                    errors.append(f"{name}: unrecorded security rule ({actual_rules[name]})")
            for name, guest_path in security_specs_by_name.items():
                rec = comps.get(name)
                if not isinstance(rec, dict):
                    errors.append(f"missing component record: {name}")
                    continue
                if rec.get("guest_path") != guest_path:
                    errors.append(f"{name}: unexpected guest_path {rec.get('guest_path')!r} != {guest_path!r}")
                    continue
                if rec.get("present") is not True:
                    errors.append(f"{name}: required desktop security component is not recorded as present")
                    continue
                try:
                    target = _resolve_in_rootfs(rootfs, guest_path)
                    if not target.exists():
                        errors.append(f"{name}: missing in rootfs ({guest_path})")
                        continue
                    actual_sha, actual_size, _ = _hash_regular_file(target)
                except (ManifestError, OSError) as exc:
                    errors.append(f"{name}: {exc}")
                    continue
                if actual_sha != rec.get("sha256"):
                    errors.append(f"{name}: sha256 mismatch ({actual_sha} != {rec.get('sha256')})")
                if type(rec.get("size_bytes")) is not int or actual_size != rec.get("size_bytes"):
                    errors.append(f"{name}: size mismatch ({actual_size} != {rec.get('size_bytes')})")
            try:
                _check_desktop_security_link(rootfs)
            except (ManifestError, OSError) as exc:
                errors.append(str(exc))

    if "firmware" in recorded:
        errors.extend(_verify_firmware_records(rootfs, recorded["firmware"]))

    if image is not None:
        rec_img = recorded.get("image")
        if not isinstance(rec_img, dict):
            errors.append("manifest has no 'image' section")
        else:
            try:
                actual_sha, actual_size, _ = _hash_regular_file(image)
                if actual_sha != rec_img.get("sha256"):
                    errors.append(f"image: sha256 mismatch ({actual_sha} != {rec_img.get('sha256')})")
                if actual_size != rec_img.get("size_bytes"):
                    errors.append(f"image: size mismatch ({actual_size} != {rec_img.get('size_bytes')})")
            except ManifestError as exc:
                errors.append(f"image: {exc}")

    if kernel is not None:
        rec_k = recorded.get("kernel")
        if not isinstance(rec_k, dict):
            errors.append("manifest has no 'kernel' section")
        else:
            try:
                actual_sha, actual_size, _ = _hash_regular_file(kernel)
                if actual_sha != rec_k.get("sha256"):
                    errors.append(f"kernel: sha256 mismatch ({actual_sha} != {rec_k.get('sha256')})")
                if actual_size != rec_k.get("size_bytes"):
                    errors.append(f"kernel: size mismatch ({actual_size} != {rec_k.get('size_bytes')})")
            except ManifestError as exc:
                errors.append(f"kernel: {exc}")

    return errors


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate or verify a reproducible WCOS desktop build manifest.")
    p.add_argument("--rootfs", type=pathlib.Path, help="Path to staged guest rootfs directory")
    p.add_argument("--output", type=pathlib.Path, help="Write manifest JSON atomically to this path")
    p.add_argument("--verify", type=pathlib.Path, help="Verify an existing manifest JSON against rootfs/image/kernel")
    p.add_argument("--check-inputs", action="store_true", help="Preflight-check staged shell/explorer inputs against pins")
    p.add_argument("--check-manifest-pins", type=pathlib.Path, help="Check an existing manifest JSON against pinned shell handoffs")
    p.add_argument("--pins", type=pathlib.Path, help="Path to shell-handoff.pins.json")
    p.add_argument("--shell-bin", type=pathlib.Path, help="Host path to wcos-shell binary for --check-inputs")
    p.add_argument("--explorer-bin", type=pathlib.Path, help="Host path to wcos-explorer binary for --check-inputs")
    p.add_argument("--shell-sha256", default="", help="Optional explicit expected SHA-256 for wcos-shell")
    p.add_argument("--explorer-sha256", default="", help="Optional explicit expected SHA-256 for wcos-explorer")
    p.add_argument("--require-pinned", action="store_true", help="Fail unless inputs match the pinned handoff filenames & SHA-256s")
    p.add_argument("--image", type=pathlib.Path, help="Built disk image path to hash/verify")
    p.add_argument("--kernel", type=pathlib.Path, help="Kernel bzImage path to hash/verify")
    p.add_argument("--git-rev", default="unknown", help="Short git commit revision")
    p.add_argument("--wcos-wine", default="1", help="WCOS_WINE flag (0 or 1)")
    p.add_argument("--wcos-desktop", default="1", help="WCOS_DESKTOP flag (0 or 1)")
    p.add_argument("--wcos-data", default="0", help="WCOS_DATA flag (0 or 1)")
    p.add_argument("--root-label", default="WCOS-TEST-ONLY", help="Root filesystem label")
    p.add_argument("--shell-source", default="", help="Basename of staged wcos-shell source binary")
    p.add_argument("--explorer-source", default="", help="Basename of staged wcos-explorer source binary")
    p.add_argument("--include-firmware", action="store_true", help="Record staged firmware, licenses, WHENCE, and FIRMWARE_MANIFEST.json when creating a manifest")
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {
        "--rootfs", "--output", "--verify", "--check-manifest-pins",
        "--pins", "--shell-bin", "--explorer-bin", "--image", "--kernel",
    }
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"build-manifest: empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"build-manifest: empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = _build_parser().parse_args(argv)
    modes = sum(bool(x) for x in (args.output, args.verify, args.check_inputs, args.check_manifest_pins))
    if modes != 1:
        print("build-manifest: specify exactly one of --output, --verify, --check-inputs, or --check-manifest-pins", file=sys.stderr)
        return 2

    if args.include_firmware and not args.output:
        print("build-manifest: --include-firmware is only valid with --output; --verify automatically checks recorded firmware", file=sys.stderr)
        return 2

    try:
        if args.check_inputs:
            if args.shell_bin is None:
                print("build-manifest: --check-inputs requires --shell-bin", file=sys.stderr)
                return 2
            info = check_inputs(
                args.shell_bin,
                explorer_bin=args.explorer_bin,
                pins_path=args.pins,
                shell_sha256=args.shell_sha256,
                explorer_sha256=args.explorer_sha256,
                require_pinned=args.require_pinned,
            )
            for k in sorted(info):
                print(f"  {k}={info[k]}")
            return 0

        if args.check_manifest_pins:
            if args.pins is None:
                print("build-manifest: --check-manifest-pins requires --pins", file=sys.stderr)
                return 2
            errors = check_manifest_pins(args.check_manifest_pins, args.pins)
            if errors:
                for err in errors:
                    print(f"build-manifest: DRIFT: {_redact_user_path(str(err))}", file=sys.stderr)
                return 1
            print(f"build-manifest: pins OK ({args.check_manifest_pins.name})")
            return 0

        if args.rootfs is None:
            print("build-manifest: --rootfs is required for --output and --verify", file=sys.stderr)
            return 2

        if args.verify:
            errors = verify_manifest(
                args.verify,
                args.rootfs,
                image=args.image,
                kernel=args.kernel,
            )
            if errors:
                for err in errors:
                    print(f"build-manifest: FAIL: {_redact_user_path(str(err))}", file=sys.stderr)
                return 1
            print(f"build-manifest: OK ({args.verify.name})")
            return 0

        manifest = build_manifest(
            args.rootfs,
            image=args.image,
            kernel=args.kernel,
            git_rev=args.git_rev,
            wcos_wine=_parse_flag(args.wcos_wine, "--wcos-wine"),
            wcos_desktop=_parse_flag(args.wcos_desktop, "--wcos-desktop"),
            wcos_data=_parse_flag(args.wcos_data, "--wcos-data"),
            root_label=args.root_label,
            shell_source=args.shell_source,
            explorer_source=args.explorer_source,
            **({"include_firmware": True} if args.include_firmware else {}),
        )
        write_manifest_atomic(args.output, manifest)
        print(f"build-manifest: wrote {args.output}")
        return 0
    except (ManifestError, OSError) as exc:
        print(f"build-manifest: error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
