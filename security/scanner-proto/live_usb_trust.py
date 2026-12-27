#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fail-closed Phase 5 Secure Boot / live-USB artifact verifier and USB log redaction gate.

Implements Installer M1 criteria 7 & 8 and ADR-0005:
1. Verifies Ed25519-signed live-USB manifests (WCOS-LIVE-USB-v1\\0), Secure Boot
   signing metadata, PE/COFF Authenticode Security Directory presence on EFI/boot
   binaries, streaming SHA-256 + exact byte sizes, ADR-0005 privacy defaults,
   and rejects unlisted .efi binaries or symlinks in the USB tree.
2. Redacts secrets, credentials, private keys, emails, IPs, MACs, home paths,
   serials, and caller-supplied PII literals from installer error logs, runs a
   fail-closed post-redaction audit, and atomically writes the scrubbed log to
   the target USB directory without ever touching /dev, /proc, or /sys.

Host-only, zero network imports.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import hmac
import json
import os
import re
import stat
import struct
import sys
import tempfile
from typing import Any, Callable

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import definitions as defs
import installer_image_verify as iiv

LIVE_USB_FORMAT = 1
LIVE_USB_TYPE = "wcos-live-usb"
LIVE_USB_DOMAIN = b"WCOS-LIVE-USB-v1\x00"
LIVE_USB_SIG_MAGIC = "wcos-live-usb-sig-v1"

MAX_MANIFEST_BYTES = 1 << 20        # 1 MiB
MAX_SIG_BYTES = 4096                # 4 KiB
MAX_ARTIFACT_BYTES = 64 << 30       # 64 GiB
HASH_CHUNK_BYTES = 1 << 20          # 1 MiB
MAX_USB_LOG_BYTES = 2 << 20         # 2 MiB

ALLOWED_SIGNING_SCHEMES = frozenset({
    "uefi-authenticode+ed25519",
    "uefi-mok+ed25519",
})

ARTIFACT_ROLES = frozenset({
    "efi_shim",
    "efi_bootloader",
    "uki_kernel",
    "kernel",
    "initrd",
    "live_rootfs",
    "installer_image",
})
PE_SIGNED_ROLES = frozenset({
    "efi_shim",
    "efi_bootloader",
    "uki_kernel",
    "kernel",
})
BOOT_CHAIN_ROLES = frozenset({"efi_bootloader", "uki_kernel"})
PAYLOAD_ROLES = frozenset({"live_rootfs", "installer_image"})

REQUIRED_MANIFEST_KEYS = frozenset({
    "format",
    "type",
    "release_version",
    "security_epoch",
    "signing_key_id",
    "privacy_defaults",
    "secure_boot",
    "artifacts",
})
REQUIRED_SECURE_BOOT_KEYS = frozenset({
    "required",
    "signing_scheme",
    "db_cert_sha256",
    "kek_cert_sha256",
    "shim_verified",
    "unsigned_fallback_allowed",
})
REQUIRED_ARTIFACT_KEYS = frozenset({
    "role",
    "rel_path",
    "sha256",
    "size_bytes",
    "pe_signed",
    "signer_cert_sha256",
})

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")

# Ordered PII / secret redaction rules for "save log to USB" (Criterion 7 + ADR-0005).
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_USERINFO_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)([^/\s:@]+:[^/\s@]+)@")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:live|test|proj)?-?[A-Za-z0-9_-]{16,}|"
    r"sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_AUTH_HEADER_RE = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s,;\"']+)")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|psk|wpa_passphrase|wifi[_-]?password)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"']+)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?|(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4})(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9:])")
_UNIX_HOME_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)([A-Za-z0-9._-]+)", re.IGNORECASE)
_WIN_HOME_RE = re.compile(r"([A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^\\/\s\"']+)", re.IGNORECASE)
_SERIAL_KV_RE = re.compile(
    r"(?i)\b((?:(?:board|chassis|product|disk|nvme|system|bios|dmi|motherboard|baseboard)[_-]?)?serial(?:[_-]?number)?|machine[_-]?id|(?:product|system)[_-]?uuid|ssid)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"'}]+)"
)

_SAFE_IPV4 = frozenset({"127.0.0.1", "0.0.0.0"})


class LiveUsbTrustError(RuntimeError):
    """Raised on any Secure Boot, live-USB manifest, or USB log redaction failure."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


import errno


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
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


def _assert_writable_dir(path: str, label: str = "directory") -> None:
    cur = os.path.abspath(path)
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            parent = os.path.dirname(cur)
            if parent == cur:
                return
            cur = parent
            continue
        except OSError as exc:
            raise LiveUsbTrustError("io", f"cannot inspect {label} ({_scrub_user_path(cur)}): {exc.strerror or exc}") from None
        if not stat.S_ISDIR(st.st_mode):
            raise LiveUsbTrustError("io", f"{label} is not a directory: {_scrub_user_path(cur)}")
        if (st.st_mode & 0o222) == 0:
            raise LiveUsbTrustError("io", f"read-only or unwritable {label}: {_scrub_user_path(cur)}")
        is_ro = False
        try:
            sv = os.statvfs(cur)
            f_flag = getattr(sv, "f_flag", None)
            if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
                is_ro = True
        except OSError:
            pass
        if is_ro:
            raise LiveUsbTrustError("io", f"read-only filesystem for {label}: {_scrub_user_path(cur)}")
        if not os.access(cur, os.W_OK | os.X_OK):
            raise LiveUsbTrustError("io", f"unwritable {label}: {_scrub_user_path(cur)}")
        return


def _read_regular_text_nofollow(path: str, label: str, max_bytes: int = MAX_USB_LOG_BYTES) -> str:
    _reject_forbidden_system_path(path)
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
        raise LiveUsbTrustError("io", f"cannot read {label}: {exc.strerror or exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LiveUsbTrustError("io", f"{label} must be a regular file")
        if (st.st_mode & 0o444) == 0:
            raise LiveUsbTrustError("io", f"{label} is not readable")
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as f:
            fd = -1
            return f.read(max_bytes + 1)
    except LiveUsbTrustError:
        raise
    except OSError as exc:
        raise LiveUsbTrustError("io", f"cannot read {label}: {exc.strerror or exc}") from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _best_effort_chmod(path: str, mode: int) -> None:
    """Apply chmod where supported; ignore FAT32/exFAT unsupported-mode errnos."""
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise


def _reject_forbidden_system_path(path: str) -> None:
    if not isinstance(path, str) or not path.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise LiveUsbTrustError("io", "invalid path")
    norm_raw = path.replace("\\", "/")
    if ".." in norm_raw.split("/"):
        raise LiveUsbTrustError("io", f"refusing '..' traversal in path: {_scrub_user_path(path)}")
    lead_norm = "/" + norm_raw.lstrip("/") if norm_raw.startswith("/") else norm_raw
    for cand in (lead_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + "/"):
                raise LiveUsbTrustError("io", f"refusing to access system path: {_scrub_user_path(path)}")
    absp = os.path.abspath(path)
    parts = [p for p in absp.split(os.sep) if p]
    cur = os.sep if absp.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise LiveUsbTrustError("io", f"refusing symlink component in path: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise LiveUsbTrustError("io", f"refusing special file component in path: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise LiveUsbTrustError("io", f"refusing non-directory ancestor in path: {_scrub_user_path(cur)}")


def _validate_rel_path(rel_path: Any) -> str:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path or "\\" in rel_path:
        raise LiveUsbTrustError("bad_manifest", f"invalid artifact rel_path: {rel_path!r}")
    if rel_path.startswith("/") or rel_path.endswith("/"):
        raise LiveUsbTrustError("bad_manifest", f"artifact rel_path must be relative: {rel_path!r}")
    parts = rel_path.split("/")
    for part in parts:
        if not part or part in (".", "..") or any(ord(c) < 32 for c in part):
            raise LiveUsbTrustError("bad_manifest", f"unsafe component in rel_path: {rel_path!r}")
    return rel_path


def _parse_sig_bytes(raw: bytes) -> tuple[str, bytes]:
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise LiveUsbTrustError("bad_sig", "signature file is not valid ASCII") from None
    parts = text.split()
    if len(parts) != 3 or parts[0] != LIVE_USB_SIG_MAGIC:
        raise LiveUsbTrustError("bad_sig", f"signature must start with {LIVE_USB_SIG_MAGIC!r}")
    key_id, sig_b64 = parts[1], parts[2]
    if not iiv.KEY_ID_RE.fullmatch(key_id):
        raise LiveUsbTrustError("bad_sig", f"invalid signing key_id: {key_id!r}")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except ValueError:
        raise LiveUsbTrustError("bad_sig", "invalid base64 signature") from None
    if len(sig) != 64:
        raise LiveUsbTrustError("bad_sig", f"Ed25519 signature must be 64 bytes, got {len(sig)}")
    return key_id, sig


def _check_pe_authenticode_directory(fd: int, size_bytes: int, rel_path: str) -> None:
    """Verify PE/COFF header and non-zero Certificate Table (Authenticode) directory."""
    if size_bytes < 0x100:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: too small to be a signed PE/EFI binary")
    head = os.pread(fd, min(size_bytes, 4096), 0)
    if len(head) < 0x40 or head[:2] != b"MZ":
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: missing MZ DOS header")
    pe_off = struct.unpack_from("<I", head, 0x3C)[0]
    if pe_off < 0x40 or pe_off + 24 > len(head):
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: invalid PE header offset {pe_off}")
    if head[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: missing PE\\0\\0 signature")

    opt_size = struct.unpack_from("<H", head, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_size > len(head) or opt_size < 112:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: truncated PE optional header")

    magic = struct.unpack_from("<H", head, opt_off)[0]
    if magic == 0x10B:  # PE32
        rva_count_off = opt_off + 92
        sec_dir_off = opt_off + 96 + (4 * 8)
    elif magic == 0x20B:  # PE32+
        rva_count_off = opt_off + 108
        sec_dir_off = opt_off + 112 + (4 * 8)
    else:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: unsupported PE optional magic 0x{magic:x}")

    if sec_dir_off + 8 > opt_off + opt_size:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: PE optional header lacks Security Directory")
    num_rvas = struct.unpack_from("<I", head, rva_count_off)[0]
    if num_rvas <= 4:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: PE NumberOfRvaAndSizes ({num_rvas}) excludes Certificate Table")

    cert_file_off, cert_size = struct.unpack_from("<II", head, sec_dir_off)
    if cert_file_off == 0 or cert_size < 8:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: missing Authenticode Certificate Table (unsigned EFI binary)")
    if cert_file_off + cert_size > size_bytes:
        raise LiveUsbTrustError(
            "unsigned_pe",
            f"{rel_path}: Certificate Table ({cert_file_off}+{cert_size}) exceeds file size ({size_bytes})",
        )
    # WIN_CERTIFICATE header: dwLength (4), wRevision (2), wCertificateType (2 == 0x0002 PKCS#7)
    cert_hdr = os.pread(fd, 8, cert_file_off)
    if len(cert_hdr) < 8:
        raise LiveUsbTrustError("unsigned_pe", f"{rel_path}: truncated WIN_CERTIFICATE header")
    dw_len, _w_rev, w_type = struct.unpack("<IHH", cert_hdr)
    if dw_len < 8 or dw_len > cert_size or w_type != 0x0002:
        raise LiveUsbTrustError(
            "unsigned_pe",
            f"{rel_path}: invalid WIN_CERTIFICATE (dwLength={dw_len}, wCertificateType=0x{w_type:04x})",
        )


def parse_live_usb_manifest_bytes(raw: bytes) -> dict[str, Any]:
    """Parse and validate a live-USB manifest JSON payload fail-closed."""
    if len(raw) > MAX_MANIFEST_BYTES:
        raise LiveUsbTrustError("bad_manifest", f"manifest exceeds size cap ({len(raw)} > {MAX_MANIFEST_BYTES})")
    def _reject_const(c: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {c}")

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_const)
    except (UnicodeDecodeError, ValueError) as e:
        raise LiveUsbTrustError("bad_manifest", f"invalid manifest JSON: {e}") from None
    if not isinstance(doc, dict):
        raise LiveUsbTrustError("bad_manifest", "manifest must be a JSON object")

    keys = set(doc.keys())
    missing = sorted(REQUIRED_MANIFEST_KEYS - keys)
    extra = sorted(keys - REQUIRED_MANIFEST_KEYS)
    if missing:
        raise LiveUsbTrustError("bad_manifest", f"manifest missing keys: {', '.join(missing)}")
    if extra:
        raise LiveUsbTrustError("bad_manifest", f"manifest unexpected keys: {', '.join(extra)}")

    if type(doc["format"]) is not int or doc["format"] != LIVE_USB_FORMAT:
        raise LiveUsbTrustError("bad_manifest", f"unsupported format: {doc['format']!r}")
    if doc["type"] != LIVE_USB_TYPE:
        raise LiveUsbTrustError("bad_manifest", f"unexpected manifest type: {doc['type']!r}")
    if not isinstance(doc["release_version"], str) or not iiv.VERSION_RE.fullmatch(doc["release_version"]):
        raise LiveUsbTrustError("bad_manifest", "invalid release_version")
    ep = doc["security_epoch"]
    if type(ep) is not int or ep < 1 or ep > iiv.MAX_SECURITY_EPOCH:
        raise LiveUsbTrustError("bad_manifest", "security_epoch must be a positive integer")
    if not isinstance(doc["signing_key_id"], str) or not iiv.KEY_ID_RE.fullmatch(doc["signing_key_id"]):
        raise LiveUsbTrustError("bad_manifest", "invalid signing_key_id")

    try:
        iiv.validate_privacy_defaults(doc["privacy_defaults"])
    except iiv.InstallerTrustError as e:
        raise LiveUsbTrustError("privacy_policy", e.detail) from None

    sb = doc["secure_boot"]
    if not isinstance(sb, dict):
        raise LiveUsbTrustError("secure_boot", "secure_boot must be an object")
    sb_keys = set(sb.keys())
    if sb_keys != REQUIRED_SECURE_BOOT_KEYS:
        raise LiveUsbTrustError("secure_boot", "secure_boot keys do not match required schema")
    if type(sb["required"]) is not bool or not sb["required"]:
        raise LiveUsbTrustError("secure_boot", "secure_boot.required must be true")
    if sb["signing_scheme"] not in ALLOWED_SIGNING_SCHEMES:
        raise LiveUsbTrustError("secure_boot", f"unsupported signing_scheme: {sb['signing_scheme']!r}")
    if not isinstance(sb["db_cert_sha256"], str) or not iiv.SHA256_RE.fullmatch(sb["db_cert_sha256"]):
        raise LiveUsbTrustError("secure_boot", "invalid secure_boot.db_cert_sha256")
    kek = sb["kek_cert_sha256"]
    if kek is not None and (not isinstance(kek, str) or not iiv.SHA256_RE.fullmatch(kek)):
        raise LiveUsbTrustError("secure_boot", "invalid secure_boot.kek_cert_sha256")
    if type(sb["shim_verified"]) is not bool:
        raise LiveUsbTrustError("secure_boot", "secure_boot.shim_verified must be boolean")
    if type(sb["unsigned_fallback_allowed"]) is not bool or sb["unsigned_fallback_allowed"] is not False:
        raise LiveUsbTrustError("secure_boot", "secure_boot.unsigned_fallback_allowed must be false")

    arts = doc["artifacts"]
    if not isinstance(arts, list) or not arts:
        raise LiveUsbTrustError("bad_manifest", "artifacts must be a non-empty list")

    seen_paths: set[str] = set()
    seen_roles: set[str] = set()
    for idx, entry in enumerate(arts):
        if not isinstance(entry, dict) or set(entry.keys()) != REQUIRED_ARTIFACT_KEYS:
            raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] does not match required schema")
        role = entry["role"]
        if role not in ARTIFACT_ROLES:
            raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] unknown role: {role!r}")
        rp = _validate_rel_path(entry["rel_path"])
        if rp in seen_paths:
            raise LiveUsbTrustError("bad_manifest", f"duplicate artifact rel_path: {rp!r}")
        seen_paths.add(rp)
        seen_roles.add(role)

        if not isinstance(entry["sha256"], str) or not iiv.SHA256_RE.fullmatch(entry["sha256"]):
            raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] invalid sha256")
        sz = entry["size_bytes"]
        if type(sz) is not int or sz < 1 or sz > MAX_ARTIFACT_BYTES:
            raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] invalid size_bytes")
        pe_signed = entry["pe_signed"]
        if type(pe_signed) is not bool:
            raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] pe_signed must be boolean")
        signer = entry["signer_cert_sha256"]

        if role in PE_SIGNED_ROLES:
            if not pe_signed:
                raise LiveUsbTrustError("secure_boot", f"boot artifact {rp!r} ({role}) must have pe_signed=true")
            if not isinstance(signer, str) or not hmac.compare_digest(signer, sb["db_cert_sha256"]):
                raise LiveUsbTrustError(
                    "secure_boot",
                    f"boot artifact {rp!r} signer_cert_sha256 does not match secure_boot.db_cert_sha256",
                )
        else:
            if signer is not None and (not isinstance(signer, str) or not iiv.SHA256_RE.fullmatch(signer)):
                raise LiveUsbTrustError("bad_manifest", f"artifact[{idx}] invalid signer_cert_sha256")

    if not (seen_roles & BOOT_CHAIN_ROLES):
        raise LiveUsbTrustError("secure_boot", "manifest must include an efi_bootloader or uki_kernel artifact")
    if not (seen_roles & PAYLOAD_ROLES):
        raise LiveUsbTrustError("bad_manifest", "manifest must include a live_rootfs or installer_image artifact")

    return doc


def _open_rel_regular_nofollow(root_dir: str, rel_path: str) -> int:
    """Walk rel_path component by component with O_NOFOLLOW to block symlink traversal."""
    _reject_forbidden_system_path(root_dir)
    if os.path.islink(root_dir):
        raise LiveUsbTrustError("io", f"root_dir must not be a symlink: {root_dir}")
    dfd = os.open(root_dir, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC)
    parts = rel_path.split("/")
    try:
        for comp in parts[:-1]:
            ndfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC, dir_fd=dfd)
            os.close(dfd)
            dfd = ndfd
        fd = os.open(parts[-1], os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY, dir_fd=dfd)
    except OSError as e:
        raise LiveUsbTrustError("io", f"cannot open {rel_path}: {e.strerror or e}") from None
    finally:
        os.close(dfd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LiveUsbTrustError("io", f"{rel_path} is not a regular file")
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_regular_in_root(root_dir: str, rel_path: str, max_bytes: int) -> bytes:
    fd = _open_rel_regular_nofollow(root_dir, rel_path)
    try:
        st = os.fstat(fd)
        if st.st_size > max_bytes:
            raise LiveUsbTrustError("bad_manifest", f"{rel_path} exceeds size cap ({st.st_size} > {max_bytes})")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(65536, max_bytes - total + 1))
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise LiveUsbTrustError("bad_manifest", f"{rel_path} exceeded size cap during read")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _audit_unlisted_efi_binaries(root_dir: str, listed_paths: set[str]) -> None:
    """Reject any symlink or unlisted .efi binary anywhere under EFI/ (case-insensitive)."""
    for entry in os.listdir(root_dir):
        if entry.lower() != "efi":
            continue
        efi_root = os.path.join(root_dir, entry)
        if os.path.islink(efi_root):
            raise LiveUsbTrustError("io", f"EFI directory must not be a symlink: {efi_root}")
        if not os.path.isdir(efi_root):
            continue
        for cur, dirs, files in os.walk(efi_root, followlinks=False):
            for d in dirs:
                dp = os.path.join(cur, d)
                if os.path.islink(dp):
                    raise LiveUsbTrustError("io", f"symlink inside EFI tree rejected: {dp}")
            for fname in files:
                fp = os.path.join(cur, fname)
                if os.path.islink(fp):
                    raise LiveUsbTrustError("io", f"symlink inside EFI tree rejected: {fp}")
                rel = os.path.relpath(fp, root_dir).replace(os.sep, "/")
                if fname.lower().endswith(".efi") and rel not in listed_paths:
                    raise LiveUsbTrustError("unlisted_efi", f"unlisted EFI binary in live USB tree: {rel}")


def verify_live_usb_tree(
    usb_root: str,
    keys: dict[str, bytes] | str,
    *,
    manifest_rel_path: str = "live-usb-manifest.json",
    sig_rel_path: str = "live-usb-manifest.sig",
    verify_pe_cert_table: bool = True,
    backend: str | None = None,
) -> dict[str, Any]:
    """Verify a live-USB / ISO directory tree fail-closed (Ed25519 + Secure Boot + SHA-256 + ADR-0005)."""
    _reject_forbidden_system_path(usb_root)
    key_map = defs.load_keys(keys) if isinstance(keys, str) else keys
    if not isinstance(key_map, dict) or not key_map:
        raise LiveUsbTrustError("unknown_key", "trusted key set is empty")

    raw_manifest = _read_regular_in_root(usb_root, _validate_rel_path(manifest_rel_path), MAX_MANIFEST_BYTES)
    raw_sig = _read_regular_in_root(usb_root, _validate_rel_path(sig_rel_path), MAX_SIG_BYTES)

    key_id, sig = _parse_sig_bytes(raw_sig)
    pub = key_map.get(key_id)
    if pub is None:
        raise LiveUsbTrustError("unknown_key", f"signing key {key_id!r} is not trusted")

    if not defs.ed25519_verify(pub, sig, LIVE_USB_DOMAIN + raw_manifest, backend=backend):
        raise LiveUsbTrustError("bad_sig", "Ed25519 signature verification failed")

    doc = parse_live_usb_manifest_bytes(raw_manifest)
    if not hmac.compare_digest(doc["signing_key_id"], key_id):
        raise LiveUsbTrustError("bad_sig", "manifest signing_key_id does not match signature key_id")

    listed_paths: set[str] = set()
    for art in doc["artifacts"]:
        rp = art["rel_path"]
        listed_paths.add(rp)
        fd = _open_rel_regular_nofollow(usb_root, rp)
        try:
            st = os.fstat(fd)
            if st.st_size != art["size_bytes"]:
                raise LiveUsbTrustError(
                    "mismatch",
                    f"{rp}: size mismatch (got {st.st_size}, expected {art['size_bytes']})",
                )
            if verify_pe_cert_table and art["pe_signed"]:
                _check_pe_authenticode_directory(fd, st.st_size, rp)
            h = hashlib.sha256()
            total = 0
            os.lseek(fd, 0, os.SEEK_SET)
            while True:
                buf = os.read(fd, HASH_CHUNK_BYTES)
                if not buf:
                    break
                total += len(buf)
                h.update(buf)
            if total != art["size_bytes"]:
                raise LiveUsbTrustError("mismatch", f"{rp}: read size changed during hashing")
            digest = h.hexdigest()
            if not hmac.compare_digest(digest, art["sha256"]):
                raise LiveUsbTrustError("mismatch", f"{rp}: SHA-256 mismatch")
        finally:
            os.close(fd)

    _audit_unlisted_efi_binaries(usb_root, listed_paths)
    return doc


def build_signed_live_usb_manifest(
    usb_root: str,
    *,
    release_version: str,
    security_epoch: int,
    key_id: str,
    sign_fn: Callable[[bytes], bytes],
    db_cert_sha256: str,
    artifacts_spec: list[dict[str, Any]],
    signing_scheme: str = "uefi-authenticode+ed25519",
    kek_cert_sha256: str | None = None,
    shim_verified: bool = True,
    privacy_defaults: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Hash artifacts under usb_root and write Ed25519-signed live-usb-manifest.json/.sig."""
    _reject_forbidden_system_path(usb_root)
    priv = iiv.default_privacy_defaults() if privacy_defaults is None else dict(privacy_defaults)
    artifacts: list[dict[str, Any]] = []
    for item in artifacts_spec:
        rp = _validate_rel_path(item["rel_path"])
        role = item["role"]
        fd = _open_rel_regular_nofollow(usb_root, rp)
        try:
            h = hashlib.sha256()
            total = 0
            while True:
                buf = os.read(fd, HASH_CHUNK_BYTES)
                if not buf:
                    break
                total += len(buf)
                h.update(buf)
        finally:
            os.close(fd)
        pe_signed = bool(item.get("pe_signed", role in PE_SIGNED_ROLES))
        signer = item.get("signer_cert_sha256", db_cert_sha256 if pe_signed else None)
        artifacts.append({
            "role": role,
            "rel_path": rp,
            "sha256": h.hexdigest(),
            "size_bytes": total,
            "pe_signed": pe_signed,
            "signer_cert_sha256": signer,
        })

    doc: dict[str, Any] = {
        "format": LIVE_USB_FORMAT,
        "type": LIVE_USB_TYPE,
        "release_version": release_version,
        "security_epoch": security_epoch,
        "signing_key_id": key_id,
        "privacy_defaults": priv,
        "secure_boot": {
            "required": True,
            "signing_scheme": signing_scheme,
            "db_cert_sha256": db_cert_sha256,
            "kek_cert_sha256": kek_cert_sha256,
            "shim_verified": shim_verified,
            "unsigned_fallback_allowed": False,
        },
        "artifacts": artifacts,
    }
    raw = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("utf-8")
    parse_live_usb_manifest_bytes(raw)
    sig = sign_fn(LIVE_USB_DOMAIN + raw)
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        raise LiveUsbTrustError("bad_sig", "sign_fn must return a 64-byte Ed25519 signature")
    sig_line = f"{LIVE_USB_SIG_MAGIC} {key_id} {base64.b64encode(bytes(sig)).decode('ascii')}\n".encode("ascii")

    _assert_writable_dir(usb_root, "usb_root")
    for name, data in (("live-usb-manifest.json", raw), ("live-usb-manifest.sig", sig_line)):
        try:
            fd_t, tmp = tempfile.mkstemp(prefix=".wcos-live-usb-", suffix=".tmp", dir=usb_root)
        except OSError as exc:
            raise LiveUsbTrustError("io", f"cannot write {name} into usb_root (read-only or unwritable): {exc.strerror or exc}") from None
        try:
            with os.fdopen(fd_t, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            _best_effort_chmod(tmp, 0o644)
            os.replace(tmp, os.path.join(usb_root, name))
        except OSError as exc:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise LiveUsbTrustError("io", f"cannot persist {name} into usb_root: {exc.strerror or exc}") from None
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    return doc


# ---------------------------------------------------------------------------
# Part 2: "Save log to USB" PII & secret redaction gate (Criterion 7 + ADR-0005)
# ---------------------------------------------------------------------------

def redact_usb_log_text(
    raw_text: str,
    *,
    extra_redact_literals: list[str] | tuple[str, ...] = (),
) -> tuple[str, dict[str, int]]:
    """Scrub secrets, credentials, PII, paths, IPs, MACs, and serials from an installer log."""
    if not isinstance(raw_text, str):
        raise LiveUsbTrustError("bad_log", "raw_text must be a string")

    counts: dict[str, int] = {}
    text = raw_text

    def _sub(label: str, pattern: re.Pattern[str], repl: Any) -> None:
        nonlocal text
        text, n = pattern.subn(repl, text)
        if n:
            counts[label] = counts.get(label, 0) + n

    _sub("private_key", _PEM_PRIVATE_KEY_RE, "[REDACTED:PRIVATE_KEY]")
    _sub("url_userinfo", _URL_USERINFO_RE, r"\1[REDACTED_CREDENTIALS]@")
    _sub("token", _TOKEN_PREFIX_RE, "[REDACTED:TOKEN]")
    _sub("auth_header", _AUTH_HEADER_RE, r"\1[REDACTED:TOKEN]")
    _sub("secret_kv", _SECRET_KV_RE, r"\1\2[REDACTED:SECRET]")
    _sub("email", _EMAIL_RE, "[REDACTED:EMAIL]")
    _sub("mac", _MAC_RE, "[REDACTED:MAC]")
    _sub("unix_home", _UNIX_HOME_RE, r"\1[REDACTED:USER]")
    _sub("win_home", _WIN_HOME_RE, r"\1[REDACTED:USER]")
    _sub("serial_kv", _SERIAL_KV_RE, r"\1\2[REDACTED:ID]")

    def _ipv4_repl(m: re.Match[str]) -> str:
        val = m.group(0)
        if val in _SAFE_IPV4:
            return val
        counts["ipv4"] = counts.get("ipv4", 0) + 1
        return "[REDACTED:IP]"

    text = _IPV4_RE.sub(_ipv4_repl, text)

    def _ipv6_repl(m: re.Match[str]) -> str:
        val = m.group(0)
        if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", val) or val in ("::1", "::"):
            return val
        try:
            ipaddress.IPv6Address(val.split("%", 1)[0])
        except ValueError:
            return val
        counts["ipv6"] = counts.get("ipv6", 0) + 1
        return "[REDACTED:IP]"

    text = _IPV6_RE.sub(_ipv6_repl, text)

    for lit in extra_redact_literals:
        if not isinstance(lit, str):
            raise LiveUsbTrustError("bad_log", "extra_redact_literals must contain strings")
        cleaned = lit.strip()
        if len(cleaned) < 2:
            continue
        pat = re.compile(re.escape(cleaned), re.IGNORECASE)
        text, n = pat.subn("[REDACTED:LOCAL]", text)
        if n:
            counts["extra_literal"] = counts.get("extra_literal", 0) + n

    return text, counts


def audit_redacted_log(
    text: str,
    *,
    extra_redact_literals: list[str] | tuple[str, ...] = (),
) -> None:
    """Fail-closed audit verifying zero PII/secret patterns remain in a USB log."""
    findings: list[str] = []
    if _PEM_PRIVATE_KEY_RE.search(text):
        findings.append("private_key")
    if _URL_USERINFO_RE.search(text):
        findings.append("url_userinfo")
    if _TOKEN_PREFIX_RE.search(text):
        findings.append("token")
    for m in _AUTH_HEADER_RE.finditer(text):
        if m.group(2) != "[REDACTED:TOKEN]":
            findings.append("auth_header")
            break
    for m in _SECRET_KV_RE.finditer(text):
        if m.group(3) != "[REDACTED:SECRET]":
            findings.append("secret_kv")
            break
    if _EMAIL_RE.search(text):
        findings.append("email")
    if _MAC_RE.search(text):
        findings.append("mac")
    for m in _IPV4_RE.finditer(text):
        if m.group(0) not in _SAFE_IPV4:
            findings.append("ipv4")
            break
    for m in _IPV6_RE.finditer(text):
        val = m.group(0)
        if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", val) or val in ("::1", "::"):
            continue
        try:
            ipaddress.IPv6Address(val.split("%", 1)[0])
        except ValueError:
            continue
        findings.append("ipv6")
        break
    for m in _UNIX_HOME_RE.finditer(text):
        if m.group(2) not in ("[REDACTED:USER]", "<user>", "<redacted>"):
            findings.append("unix_home")
            break
    for m in _WIN_HOME_RE.finditer(text):
        if m.group(2) not in ("[REDACTED:USER]", "<user>", "<redacted>"):
            findings.append("win_home")
            break
    for m in _SERIAL_KV_RE.finditer(text):
        if m.group(3) not in ("[REDACTED:ID]", "<redacted>"):
            findings.append("serial_kv")
            break
    for lit in extra_redact_literals:
        cleaned = lit.strip()
        if len(cleaned) >= 2 and re.search(re.escape(cleaned), text, re.IGNORECASE):
            findings.append("extra_literal")
            break

    if findings:
        raise LiveUsbTrustError(
            "redaction_leak",
            f"unredacted sensitive data detected in USB log: {', '.join(sorted(set(findings)))}",
        )


def save_redacted_log_to_usb(
    raw_log: str,
    usb_dir: str,
    *,
    filename: str = "wcos-install-error.log",
    extra_redact_literals: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Redact, fail-closed audit, and atomically save an installer error log to a USB directory."""
    _reject_forbidden_system_path(usb_dir)
    if os.path.islink(usb_dir):
        raise LiveUsbTrustError("io", f"usb_dir must not be a symlink: {_scrub_user_path(usb_dir)}")
    if not os.path.isdir(usb_dir):
        raise LiveUsbTrustError("io", f"usb_dir is not an existing directory: {_scrub_user_path(usb_dir)}")
    if (
        not isinstance(filename, str)
        or not filename.strip()
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in filename)
    ):
        raise LiveUsbTrustError("io", f"unsafe log filename: {filename!r}")
    if len(raw_log.encode("utf-8")) > MAX_USB_LOG_BYTES:
        raise LiveUsbTrustError("bad_log", f"raw log exceeds cap ({MAX_USB_LOG_BYTES} bytes)")

    dest = os.path.join(usb_dir, filename)
    try:
        dst_st = os.lstat(dest)
    except FileNotFoundError:
        dst_st = None
    except OSError as exc:
        raise LiveUsbTrustError("io", f"cannot inspect destination log path: {_scrub_user_path(exc)}") from None
    if dst_st is not None:
        if stat.S_ISLNK(dst_st.st_mode):
            raise LiveUsbTrustError("io", f"destination log path must not be a symlink: {_scrub_user_path(dest)}")
        if stat.S_ISDIR(dst_st.st_mode):
            raise LiveUsbTrustError("io", f"destination log path must not be a directory: {_scrub_user_path(dest)}")
        if not stat.S_ISREG(dst_st.st_mode):
            raise LiveUsbTrustError("io", f"destination log path must be a regular file: {_scrub_user_path(dest)}")

    scrubbed, counts = redact_usb_log_text(raw_log, extra_redact_literals=extra_redact_literals)
    audit_redacted_log(scrubbed, extra_redact_literals=extra_redact_literals)

    header = (
        "# WCOS Installer Diagnostic Log (Saved Locally to USB — Zero Network Upload)\n"
        f"# Redacted fields: {json.dumps(counts, sort_keys=True)}\n"
    )
    final_text = header + scrubbed + ("" if scrubbed.endswith("\n") else "\n")
    audit_redacted_log(final_text, extra_redact_literals=extra_redact_literals)

    _assert_writable_dir(usb_dir, "usb_dir")
    payload = final_text.encode("utf-8")
    try:
        fd, tmp = tempfile.mkstemp(prefix=".wcos-usb-log-", suffix=".tmp", dir=usb_dir)
    except OSError as exc:
        raise LiveUsbTrustError("io", f"cannot create temp log in usb_dir (read-only or unwritable): {_scrub_user_path(exc)}") from None
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        _best_effort_chmod(tmp, 0o644)
        os.replace(tmp, dest)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise LiveUsbTrustError("io", f"cannot write redacted log to usb_dir: {_scrub_user_path(exc)}") from None
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    return {
        "status": "ok",
        "dest": dest,
        "bytes_written": len(payload),
        "redactions": counts,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="live_usb_trust.py",
        description="Phase 5 Secure Boot / live-USB artifact verifier and USB log redaction gate.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_v = sub.add_parser("verify-usb", help="Verify Ed25519-signed live-USB tree and Secure Boot metadata")
    p_v.add_argument("--usb-root", required=True)
    p_v.add_argument("--keys", required=True)

    p_r = sub.add_parser("redact-log", help="Redact an installer error log and save it to a USB directory")
    p_r.add_argument("--in-log", required=True)
    p_r.add_argument("--usb-dir", required=True)
    p_r.add_argument("--filename", default="wcos-install-error.log")
    p_r.add_argument("--redact-literal", action="append", default=[])

    p_a = sub.add_parser("audit-log", help="Fail-closed audit of an already-redacted USB log file")
    p_a.add_argument("--log", required=True)
    p_a.add_argument("--redact-literal", action="append", default=[])

    os.umask(0o077)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "verify-usb":
            doc = verify_live_usb_tree(args.usb_root, args.keys)
            print(json.dumps({
                "status": "ok",
                "release_version": doc["release_version"],
                "security_epoch": doc["security_epoch"],
                "artifacts": len(doc["artifacts"]),
                "signing_scheme": doc["secure_boot"]["signing_scheme"],
            }))
            return 0
        if args.cmd == "redact-log":
            raw = _read_regular_text_nofollow(args.in_log, "input log", MAX_USB_LOG_BYTES)
            res = save_redacted_log_to_usb(
                raw,
                args.usb_dir,
                filename=args.filename,
                extra_redact_literals=args.redact_literal,
            )
            print(json.dumps(res))
            return 0
        if args.cmd == "audit-log":
            text = _read_regular_text_nofollow(args.log, "log file", MAX_USB_LOG_BYTES)
            audit_redacted_log(text, extra_redact_literals=args.redact_literal)
            print(json.dumps({"status": "ok", "clean": True}))
            return 0
    except LiveUsbTrustError as e:
        print(json.dumps({"status": "rejected", "code": e.code, "detail": _scrub_user_path(e.detail)}), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
