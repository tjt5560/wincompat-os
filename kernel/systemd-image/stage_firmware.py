#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline P7-DRV linux-firmware bundle verifier and rootfs stager.

Enforces redistributable license validation (WHENCE + per-vendor license files),
SHA-256 integrity, zstd compression (.zst), required bare-metal categories
(gpu, wifi, bluetooth, sof_audio), zero orphan blobs, and strict symlink /
path-traversal refusal.

Zero network, zero QEMU.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos-firmware-bundle-v1"
MANIFEST_NAME = "FIRMWARE_MANIFEST.json"
REQUIRED_CATEGORIES = ("gpu", "wifi", "bluetooth", "sof_audio")
OPTIONAL_CATEGORIES = ("ethernet",)
ALLOWED_CATEGORIES = REQUIRED_CATEGORIES + OPTIONAL_CATEGORIES
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UNSAFE_ROOT_PREFIXES = ("/dev", "/proc", "/sys")
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_BLOB_BYTES = 256 * 1024 * 1024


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


def _is_readonly_fs(path: Path) -> bool:
    probe = path
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    if probe.is_symlink():
        return False
    try:
        st_mode = os.lstat(probe).st_mode
        if stat.S_ISDIR(st_mode) and (stat.S_IMODE(st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st = os.statvfs(probe)
    except OSError:
        return False
    flag = getattr(st, "f_flag", None)
    return isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1))


def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            raise


class FirmwareContractError(ValueError):
    """Raised when a firmware bundle or destination violates the staging contract."""


def _check_safe_root(path: Path, label: str) -> Path:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise FirmwareContractError(f"empty, NUL, or control-character path in {label}: {raw!r}")
    safe_raw = _redact_user_path(raw)
    if ".." in path.parts or ".." in str(path).replace("\\", "/").split("/"):
        raise FirmwareContractError(f"path traversal in {label} refused: {safe_raw}")
    norm_raw = re.sub(r"/+", "/", raw.replace("\\", "/"))
    for cand in (raw, norm_raw, os.path.normpath(raw), str(path.resolve(strict=False))):
        for prefix in UNSAFE_ROOT_PREFIXES:
            if cand == prefix or cand.startswith(prefix + "/"):
                raise FirmwareContractError(f"unsafe {label} path refused: {safe_raw}")
    if path.is_symlink():
        raise FirmwareContractError(
            f"symlink {label} refused: {safe_raw}. Use the actual directory instead of a symbolic link."
        )
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise FirmwareContractError(f"symlink parent in {label} refused: {_redact_user_path(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise FirmwareContractError(f"non-directory ancestor in {label} refused: {_redact_user_path(str(cur))}")
        if cur == cur.parent:
            break
        cur = cur.parent
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise FirmwareContractError(f"special file {label} refused: {safe_raw}")
    if not path.is_dir():
        raise FirmwareContractError(f"{label} directory not found: {safe_raw}")
    return path.resolve()


def _strict_json_loads(raw: str) -> Any:
    def _reject_const(val: str) -> None:
        raise FirmwareContractError(f"non-finite JSON constant not allowed: {val}")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise FirmwareContractError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)


def _open_regular_ro(path: Path, label: str) -> int:
    ro_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(path, ro_flags)
    except OSError as exc:
        raise FirmwareContractError(f"cannot open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FirmwareContractError(f"{label} must be a regular file: {path}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise FirmwareContractError(f"{label} is unreadable: {path}")
        if st.st_size > MAX_BLOB_BYTES:
            raise FirmwareContractError(f"{label} exceeds size limit ({MAX_BLOB_BYTES} bytes): {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _copy_file_atomic(src: Path, dst: Path, mode: int = 0o644) -> None:
    if dst.is_symlink():
        raise FirmwareContractError(f"refusing to overwrite symlink: {dst}")
    if _is_readonly_fs(dst.parent):
        raise FirmwareContractError(f"read-only destination directory refused: {dst.parent}")
    in_fd = _open_regular_ro(src, str(src.name))
    tmp_path = dst.parent / f".wcos-fw-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(tmp_path, flags, mode)
    except Exception:
        os.close(in_fd)
        raise
    try:
        with os.fdopen(fd, "wb") as out_fh, os.fdopen(in_fd, "rb") as in_fh:
            in_fd = -1
            shutil.copyfileobj(in_fh, out_fh, length=65536)
            out_fh.flush()
            _best_effort_fchmod(out_fh.fileno(), mode)
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dst)
    except Exception:
        if in_fd >= 0:
            os.close(in_fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _validate_relpath(raw: Any, field: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise FirmwareContractError(f"{field} must be a non-empty relative path")
    if "\x00" in raw or "\\" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise FirmwareContractError(
            f"{field} contains forbidden characters: {raw!r}. "
            "Use a relative path inside the firmware bundle with forward slashes."
        )
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise FirmwareContractError(
            f"{field} must be relative, not absolute: {raw!r}. "
            "Give the path relative to the firmware bundle."
        )
    # Check the raw components: pathlib silently drops "." and repeated slashes.
    parts = raw.split("/")
    if not parts or any(part in (".", "..") for part in parts):
        raise FirmwareContractError(
            f"{field} contains path traversal: {raw!r}. "
            "Remove '.' and '..' so the file stays inside the firmware bundle."
        )
    decoded = raw
    for _ in range(4):
        nxt = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if decoded != raw:
        dparts = decoded.replace("\\", "/").split("/")
        if (
            decoded.startswith("/")
            or re.match(r"^[A-Za-z]:", decoded)
            or "\\" in decoded
            or any(part in (".", "..") for part in dparts)
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded)
        ):
            raise FirmwareContractError(
                f"{field} contains encoded path traversal: {raw!r}. "
                "Use a plain relative path inside the firmware bundle."
            )
    if any(part == "" for part in parts):
        raise FirmwareContractError(
            f"{field} contains path traversal or an empty path component: {raw!r}. "
            "Remove repeated or trailing slashes from this path inside the firmware bundle."
        )
    return Path(*parts)


def _ensure_within(root_resolved: Path, rel: Path, label: str) -> Path:
    cur = root_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise FirmwareContractError(f"symlink refused in {label}: {cur}")
    resolved = cur.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise FirmwareContractError(f"{label} escapes bundle root: {rel}") from exc
    return resolved


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    fd = _open_regular_ro(path, str(path.name))
    total = 0
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BLOB_BYTES:
                raise FirmwareContractError(f"blob exceeds size limit while reading: {path}")
            h.update(chunk)
    return h.hexdigest()


def _scan_no_symlinks_and_collect_blobs(fw_root: Path) -> set[Path]:
    """Reject any symlink anywhere under fw_root and return all relative paths under lib/firmware."""
    def _on_walk_err(exc: OSError) -> None:
        raise FirmwareContractError(f"cannot traverse firmware bundle directory: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(fw_root, followlinks=False, onerror=_on_walk_err):
        dp = Path(dirpath)
        for name in dirnames:
            cand = dp / name
            if cand.is_symlink():
                raise FirmwareContractError(
                    f"symlink directory refused in firmware bundle: {cand}. "
                    "Replace the symbolic link with a real directory inside the bundle."
                )
        for name in filenames:
            cand = dp / name
            if cand.is_symlink():
                raise FirmwareContractError(
                    f"symlink file refused in firmware bundle: {cand}. "
                    "Replace the symbolic link with a copy of the actual file."
                )

    lib_fw = fw_root / "lib" / "firmware"
    if not lib_fw.is_dir():
        raise FirmwareContractError(f"missing lib/firmware directory under {fw_root}")

    found: set[Path] = set()
    for dirpath, _dirnames, filenames in os.walk(lib_fw, followlinks=False, onerror=_on_walk_err):
        dp = Path(dirpath)
        for name in filenames:
            cand = dp / name
            if not cand.is_file():
                raise FirmwareContractError(f"non-regular file refused in lib/firmware: {cand}")
            found.add(cand.relative_to(lib_fw))
    return found


CATEGORY_LABELS = {
    "gpu": "graphics",
    "wifi": "Wi-Fi",
    "bluetooth": "Bluetooth",
    "sof_audio": "Sound Open Firmware audio",
    "ethernet": "Ethernet",
}


def _check_documentation_text(path: Path, rel: Path, field: str) -> None:
    fd = _open_regular_ro(path, field)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise FirmwareContractError(
            f"{field} exceeds size limit: {rel}. Supply a smaller plain-text file."
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FirmwareContractError(
            f"{field} is not readable text: {rel}. Supply the original UTF-8 text file."
        ) from exc
    if not text.strip() or "\x00" in text:
        raise FirmwareContractError(
            f"missing or empty {field}, or invalid text: {rel}. "
            "Supply a non-empty plain-text file."
        )


def verify_firmware_bundle(fw_dir: Path) -> dict[str, Any]:
    fw_root = _check_safe_root(fw_dir, "firmware dir")
    actual_blobs = _scan_no_symlinks_and_collect_blobs(fw_root)

    manifest_path = fw_root / MANIFEST_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise FirmwareContractError(f"missing {MANIFEST_NAME} under {fw_root}")

    try:
        fd = os.open(
            manifest_path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0),
        )
    except OSError as exc:
        raise FirmwareContractError(f"cannot open {MANIFEST_NAME}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FirmwareContractError(f"{MANIFEST_NAME} must be a regular file")
        if st.st_size > MAX_MANIFEST_BYTES:
            raise FirmwareContractError(f"{MANIFEST_NAME} exceeds size limit ({MAX_MANIFEST_BYTES} bytes)")
        fd_owned = False
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw_manifest = fh.read(MAX_MANIFEST_BYTES + 1)
            if len(raw_manifest.encode("utf-8")) > MAX_MANIFEST_BYTES:
                raise FirmwareContractError(f"{MANIFEST_NAME} exceeds size limit ({MAX_MANIFEST_BYTES} bytes)")
            manifest = _strict_json_loads(raw_manifest)
    except FirmwareContractError:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise FirmwareContractError(f"invalid {MANIFEST_NAME}: {exc}") from exc

    if not isinstance(manifest, dict):
        raise FirmwareContractError(f"{MANIFEST_NAME} must be a JSON object")
    if manifest.get("schema") != SCHEMA_VERSION:
        raise FirmwareContractError(
            f"unsupported schema {manifest.get('schema')!r}; expected {SCHEMA_VERSION!r}"
        )
    if manifest.get("offline_only") is not True:
        raise FirmwareContractError("manifest must declare offline_only: true")
    if manifest.get("telemetry_enabled") is not False:
        raise FirmwareContractError("manifest must declare telemetry_enabled: false")

    upstream_tag = manifest.get("upstream_tag")
    if not isinstance(upstream_tag, str) or not upstream_tag.strip():
        raise FirmwareContractError("manifest upstream_tag must be a non-empty string")

    whence_rel = _validate_relpath(manifest.get("whence_file"), "whence_file")
    whence_abs = _ensure_within(fw_root, whence_rel, "whence_file")
    if not whence_abs.is_file() or whence_abs.stat().st_size == 0:
        raise FirmwareContractError(
            f"missing or empty whence_file: {whence_rel}. "
            "Include the WHENCE file that records where the firmware came from."
        )
    if whence_rel == Path(MANIFEST_NAME) or whence_rel.parts[:2] == ("lib", "firmware"):
        raise FirmwareContractError(
            f"whence_file cannot be the firmware manifest or a firmware blob: {whence_rel}. "
            "Include a separate WHENCE file."
        )
    _check_documentation_text(whence_abs, whence_rel, "whence_file")

    categories = manifest.get("categories")
    if not isinstance(categories, dict):
        raise FirmwareContractError("manifest categories must be a JSON object")

    unknown_cats = set(categories.keys()) - set(ALLOWED_CATEGORIES)
    if unknown_cats:
        raise FirmwareContractError(f"unknown firmware categories: {sorted(unknown_cats)}")

    lib_fw = fw_root / "lib" / "firmware"
    declared_blobs: dict[Path, dict[str, Any]] = {}
    license_files: set[Path] = set()
    category_counts: dict[str, int] = {}

    cats_to_verify = list(REQUIRED_CATEGORIES) + [
        c for c in OPTIONAL_CATEGORIES if c in categories
    ]
    for cat in cats_to_verify:
        entries = categories.get(cat)
        if not isinstance(entries, list) or len(entries) == 0:
            kind = "required" if cat in REQUIRED_CATEGORIES else "optional"
            raise FirmwareContractError(
                f"{kind} firmware category {cat!r} must be a non-empty list. "
                f"Add at least one redistributable {CATEGORY_LABELS[cat]} firmware file."
            )
        category_counts[cat] = len(entries)

        for idx, entry in enumerate(entries):
            prefix = f"categories.{cat}[{idx}]"
            if not isinstance(entry, dict):
                raise FirmwareContractError(f"{prefix} must be a JSON object")
            if entry.get("redistributable") is not True:
                raise FirmwareContractError(
                    f"{prefix} must declare redistributable: true. "
                    "Only firmware whose licence permits redistribution can be included."
                )

            blob_rel = _validate_relpath(entry.get("path"), f"{prefix}.path")
            if blob_rel.suffix != ".zst":
                raise FirmwareContractError(
                    f"{prefix}.path must be zstd-compressed (.zst): {blob_rel}"
                )
            if blob_rel in declared_blobs:
                raise FirmwareContractError(f"duplicate firmware blob in manifest: {blob_rel}")

            blob_abs = _ensure_within(lib_fw, blob_rel, f"{prefix}.path")
            if not blob_abs.is_file() or blob_abs.stat().st_size == 0:
                raise FirmwareContractError(f"missing or empty firmware blob: {blob_rel}")

            want_sha = entry.get("sha256")
            if not isinstance(want_sha, str) or not SHA256_RE.fullmatch(want_sha):
                raise FirmwareContractError(f"{prefix}.sha256 must be 64 lowercase hex chars")
            got_sha = _sha256_file(blob_abs)
            if got_sha != want_sha:
                raise FirmwareContractError(
                    f"sha256 mismatch for {blob_rel}: expected {want_sha}, got {got_sha}"
                )

            lic_rel = _validate_relpath(entry.get("license_file"), f"{prefix}.license_file")
            lic_abs = _ensure_within(fw_root, lic_rel, f"{prefix}.license_file")
            if not lic_abs.is_file() or lic_abs.stat().st_size == 0:
                raise FirmwareContractError(
                    f"missing or empty license_file: {lic_rel}. "
                    f"Include the licence text for {blob_rel}."
                )
            if (
                lic_rel in (Path(MANIFEST_NAME), whence_rel)
                or lic_rel.parts[:2] == ("lib", "firmware")
            ):
                raise FirmwareContractError(
                    f"invalid license_file: {lic_rel}. "
                    f"Include a separate licence text file for {blob_rel}; "
                    "the manifest, WHENCE, and firmware files are not licence files."
                )
            if lic_rel not in license_files:
                _check_documentation_text(lic_abs, lic_rel, "license_file")

            declared_blobs[blob_rel] = {
                "category": cat,
                "sha256": got_sha,
                "license_file": str(lic_rel),
            }
            license_files.add(lic_rel)

    orphans = actual_blobs - set(declared_blobs.keys())
    if orphans:
        sample = ", ".join(str(p) for p in sorted(orphans)[:5])
        raise FirmwareContractError(
            f"unlisted firmware blobs found under lib/firmware ({len(orphans)}): {sample}. "
            "Remove these files or add them to the manifest with a checksum and licence."
        )

    # Firmware-like files placed outside lib/firmware would otherwise bypass the
    # manifest. Refuse any such undeclared file.
    declared_docs = {Path(MANIFEST_NAME), whence_rel, *license_files}

    def _on_walk_err(exc: OSError) -> None:
        raise FirmwareContractError(f"cannot traverse firmware bundle directory: {exc}") from exc

    misplaced: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(fw_root, followlinks=False, onerror=_on_walk_err):
        dp = Path(dirpath)
        if dp == lib_fw:
            dirnames[:] = []
            continue
        for name in filenames:
            rel = (dp / name).relative_to(fw_root)
            if rel in declared_docs:
                continue
            lower = name.lower()
            if lower.endswith((".zst", ".xz", ".bin", ".ucode", ".sfi", ".ri", ".fw", ".tplg")):
                misplaced.append(rel)
    if misplaced:
        sample = ", ".join(str(p) for p in sorted(misplaced)[:5])
        raise FirmwareContractError(
            f"unlisted firmware blobs found outside lib/firmware ({len(misplaced)}): {sample}. "
            "Remove these files or place them under lib/firmware and add them to the manifest."
        )

    return {
        "schema": SCHEMA_VERSION,
        "upstream_tag": upstream_tag.strip(),
        "whence_file": str(whence_rel),
        "blob_count": len(declared_blobs),
        "category_counts": category_counts,
        "license_count": len(license_files),
        "license_files": sorted(str(p) for p in license_files),
        "blobs": sorted(str(p) for p in declared_blobs.keys()),
    }


def stage_firmware_bundle(fw_dir: Path, rootfs_dir: Path) -> dict[str, Any]:
    summary = verify_firmware_bundle(fw_dir)
    fw_root = fw_dir.resolve()
    rootfs_root = _check_safe_root(rootfs_dir, "stage rootfs")

    dest_fw = rootfs_root / "usr" / "lib" / "firmware"
    dest_lic = rootfs_root / "usr" / "share" / "licenses" / "wcos-firmware"

    if _is_readonly_fs(rootfs_root):
        raise FirmwareContractError(f"stage rootfs is on a read-only filesystem: {rootfs_root}")

    for base in (rootfs_root / "usr", rootfs_root / "usr/lib", dest_fw, rootfs_root / "usr/share", rootfs_root / "usr/share/licenses", dest_lic):
        if base.is_symlink():
            raise FirmwareContractError(
                f"symlink destination refused in rootfs: {base}. "
                "Use a real directory inside the target system."
            )
        if base.exists() and not base.is_dir():
            raise FirmwareContractError(f"non-directory destination refused in rootfs: {base}")

    # Check every nested destination before creating or copying anything, so a
    # refused bundle does not leave a partially staged target system.
    targets = [
        (dest_fw, Path(rel_str), "staged firmware blob") for rel_str in summary["blobs"]
    ] + [
        (dest_lic, rel, "staged firmware license")
        for rel in [Path(MANIFEST_NAME), Path(summary["whence_file"]), *(Path(p) for p in summary["license_files"])]
    ]
    for base, rel, label in targets:
        cur = base
        for idx, part in enumerate(rel.parts):
            cur = cur / part
            if cur.is_symlink():
                raise FirmwareContractError(
                    f"symlink refused in {label}: {cur}. "
                    "Replace the symbolic link in the target system with a real file or directory."
                )
            if os.path.lexists(cur):
                mode = os.lstat(cur).st_mode
                last = idx == len(rel.parts) - 1
                if (last and not stat.S_ISREG(mode)) or (not last and not stat.S_ISDIR(mode)):
                    expected = "regular file" if last else "directory"
                    raise FirmwareContractError(
                        f"conflicting destination in {label}: {cur}. "
                        f"The target system needs a {expected} at this location."
                    )

    dest_fw.mkdir(parents=True, exist_ok=True, mode=0o755)
    dest_lic.mkdir(parents=True, exist_ok=True, mode=0o755)
    for writable_dir in (dest_fw, dest_lic):
        if not os.access(writable_dir, os.W_OK | os.X_OK):
            raise FirmwareContractError(f"staging destination is not writable: {writable_dir}")

    for rel_str in summary["blobs"]:
        rel = Path(rel_str)
        src = fw_root / "lib" / "firmware" / rel
        dst = _ensure_within(dest_fw, rel, "staged firmware blob")
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        _copy_file_atomic(src, dst, mode=0o644)

    # Stage WHENCE, FIRMWARE_MANIFEST.json, and all referenced license files.
    for extra_rel in [Path(MANIFEST_NAME), Path(summary["whence_file"]), *(Path(p) for p in summary["license_files"])]:
        src = fw_root / extra_rel
        dst = _ensure_within(dest_lic, extra_rel, "staged firmware license")
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        _copy_file_atomic(src, dst, mode=0o644)

    return summary


class _StagedPathError(FirmwareContractError):
    def __init__(self, kind: str, path: Path):
        super().__init__(f"{kind}: {path.as_posix()}")
        self.kind = kind
        self.path = path


def _open_tree_path(root: Path, rel: Path, *, directory: bool = False) -> int:
    """Open a path below root without following any symlink."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, dir_flags)
    current = Path()
    try:
        for idx, part in enumerate(rel.parts):
            current = current / part
            last = idx == len(rel.parts) - 1
            want_dir = directory or not last
            try:
                st = os.stat(part, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                raise _StagedPathError("missing", current) from exc
            if stat.S_ISLNK(st.st_mode):
                raise _StagedPathError("symlinks", current)
            if want_dir and not stat.S_ISDIR(st.st_mode):
                raise _StagedPathError("invalid", current)
            if not want_dir and not stat.S_ISREG(st.st_mode):
                raise _StagedPathError("invalid", current)
            flags = dir_flags if want_dir else (
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
            )
            try:
                nxt = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError as exc:
                raise _StagedPathError("missing", current) from exc
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise _StagedPathError("symlinks", current) from exc
                raise
            os.close(fd)
            fd = nxt
            opened = os.fstat(fd)
            if want_dir and not stat.S_ISDIR(opened.st_mode):
                raise _StagedPathError("invalid", current)
            if not want_dir:
                if not stat.S_ISREG(opened.st_mode):
                    raise _StagedPathError("invalid", current)
                if opened.st_size > MAX_BLOB_BYTES:
                    raise _StagedPathError("invalid", current)
        result = fd
        fd = -1
        return result
    finally:
        if fd >= 0:
            os.close(fd)


def _same_bytes(source: int, staged: int) -> bool:
    with os.fdopen(source, "rb") as src, os.fdopen(staged, "rb") as dst:
        if os.fstat(src.fileno()).st_size != os.fstat(dst.fileno()).st_size:
            return False
        total = 0
        while True:
            a = src.read(65536)
            b = dst.read(65536)
            if a != b:
                return False
            if not a:
                return True
            total += len(a)
            if total > MAX_BLOB_BYTES:
                raise FirmwareContractError("file exceeds size limit during staged verification")


def verify_staged_firmware(fw_dir: Path, rootfs_dir: Path) -> dict[str, Any]:
    """Read-only comparison of a verified firmware bundle with its staged copy."""
    summary = verify_firmware_bundle(fw_dir)
    fw_root = _check_safe_root(fw_dir, "firmware dir")
    root = _check_safe_root(rootfs_dir, "stage rootfs")

    fw_base = Path("usr/lib/firmware")
    lic_base = Path("usr/share/licenses/wcos-firmware")
    pairs: list[tuple[Path, Path]] = [
        (Path("lib/firmware") / rel, fw_base / rel) for rel in summary["blobs"]
    ]
    docs = [MANIFEST_NAME, summary["whence_file"], *summary["license_files"]]
    pairs.extend((Path(rel), lic_base / rel) for rel in docs)
    expected = {dst.as_posix() for _, dst in pairs}

    problems: dict[str, set[str]] = {
        "missing": set(), "changed": set(), "symlinks": set(), "invalid": set()
    }
    unrelated: dict[str, list[str]] = {
        fw_base.as_posix(): [], lic_base.as_posix(): []
    }
    verified = 0

    def record(exc: _StagedPathError) -> None:
        problems[exc.kind].add(exc.path.as_posix())

    for src_rel, dst_rel in pairs:
        try:
            staged_fd = _open_tree_path(root, dst_rel)
        except _StagedPathError as exc:
            record(exc)
            continue
        try:
            source_fd = _open_tree_path(fw_root, src_rel)
        except BaseException:
            os.close(staged_fd)
            raise
        if _same_bytes(source_fd, staged_fd):
            verified += 1
        else:
            problems["changed"].add(dst_rel.as_posix())

    def scan(fd: int, rel: Path, base: Path) -> None:
        with os.scandir(fd) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            child = rel / name
            key = child.as_posix()
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                problems["missing"].add(key)
                continue
            if stat.S_ISLNK(st.st_mode):
                problems["symlinks"].add(key)
            elif stat.S_ISDIR(st.st_mode):
                child_fd = _open_tree_path(root, child, directory=True)
                try:
                    scan(child_fd, child, base)
                finally:
                    os.close(child_fd)
            elif not stat.S_ISREG(st.st_mode):
                problems["invalid"].add(key)
            elif key not in expected:
                unrelated[base.as_posix()].append(key)

    for base in (fw_base, lic_base):
        try:
            fd = _open_tree_path(root, base, directory=True)
        except _StagedPathError as exc:
            record(exc)
            continue
        try:
            scan(fd, base, base)
        except _StagedPathError as exc:
            record(exc)
        finally:
            os.close(fd)

    # Make sure the original bundle is still valid after the comparison.
    if verify_firmware_bundle(fw_dir) != summary:
        raise FirmwareContractError("original firmware bundle changed during staged verification")

    failed = any(problems.values())
    return {
        "status": "fail" if failed else "pass",
        "upstream_tag": summary["upstream_tag"],
        "verified_count": verified,
        "expected_count": len(pairs),
        **{kind: sorted(paths) for kind, paths in problems.items()},
        "unrelated_firmware_files": sorted(unrelated[fw_base.as_posix()]),
        "unrelated_license_files": sorted(unrelated[lic_base.as_posix()]),
    }


def _parse_cli_dir(raw: str, label: str) -> Path:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise FirmwareContractError(f"empty, NUL, or control-character path in {label}: {raw!r}")
    return Path(raw)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Verify or stage an offline P7-DRV linux-firmware bundle.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify firmware bundle manifest, licenses, and SHA-256 digests.")
    p_ver.add_argument("--firmware-dir", type=str, required=True)
    p_ver.add_argument("--json", action="store_true")

    p_stg = sub.add_parser("stage", help="Verify and stage firmware blobs and licenses into a rootfs.")
    p_stg.add_argument("--firmware-dir", type=str, required=True)
    p_stg.add_argument("--rootfs", type=str, required=True)
    p_stg.add_argument("--json", action="store_true")

    p_check = sub.add_parser("verify-staged", help="Read-only comparison of staged firmware with the original bundle.")
    p_check.add_argument("--firmware-dir", type=str, required=True)
    p_check.add_argument("--rootfs", type=str, required=True)
    p_check.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    try:
        fw_dir = _parse_cli_dir(args.firmware_dir, "--firmware-dir")
        if args.cmd == "verify-staged":
            rootfs_dir = _parse_cli_dir(args.rootfs, "--rootfs")
            result = verify_staged_firmware(fw_dir, rootfs_dir)
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
            else:
                print(
                    f"VERIFY-STAGED-FIRMWARE: status={result['status']} "
                    f"verified={result['verified_count']}/{result['expected_count']} "
                    f"unrelated={len(result['unrelated_firmware_files'])}"
                )
                for kind in ("missing", "changed", "symlinks", "invalid",
                             "unrelated_firmware_files", "unrelated_license_files"):
                    for item in result[kind]:
                        stream = sys.stderr if kind in ("missing", "changed", "symlinks", "invalid") else sys.stdout
                        print(f"{kind}: {json.dumps(_redact_user_path(item))}", file=stream)
            return 0 if result["status"] == "pass" else 2

        if args.cmd == "verify":
            summary = verify_firmware_bundle(fw_dir)
            if args.json:
                print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
            else:
                cc = summary["category_counts"]
                print(
                    f"VERIFY-FIRMWARE: tag={summary['upstream_tag']} blobs={summary['blob_count']} "
                    f"gpu={cc['gpu']} wifi={cc['wifi']} bluetooth={cc['bluetooth']} sof_audio={cc['sof_audio']} "
                    f"licenses={summary['license_count']}"
                )
            return 0

        rootfs_dir = _parse_cli_dir(args.rootfs, "--rootfs")
        summary = stage_firmware_bundle(fw_dir, rootfs_dir)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False))
        else:
            cc = summary["category_counts"]
            print(
                f"STAGE-FIRMWARE: tag={summary['upstream_tag']} blobs={summary['blob_count']} "
                f"gpu={cc['gpu']} wifi={cc['wifi']} bluetooth={cc['bluetooth']} sof_audio={cc['sof_audio']} "
                f"licenses={summary['license_count']}"
            )
        return 0
    except (FirmwareContractError, OSError) as exc:
        print(f"error: {_redact_user_path(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
