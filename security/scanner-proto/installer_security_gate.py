#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 installer security & encryption policy gate.

Standalone, host-only, fail-closed security gate with zero network imports.
Validates four Phase 5 installer security requirements:

  1. LUKS2 encryption-on-by-default with optional TPM2 auto-unlock and
     local recovery-key export (mode 0600, atomic write, secret-free logs
     and receipts).
  2. ``updates_enabled=true`` default with explicit opt-out required to
     disable anonymous update checks (ADR-0005 item 7).
  3. Zero telemetry, zero bloat, and zero online-account flags (ADR-0005
     items 1-6, 8; Installer M1 criteria 11-14).
  4. Signed live-USB-to-installed-root trust handoff tying together:
       - ``live_usb_trust.verify_live_usb_tree()`` (Secure Boot + PE/COFF +
         Ed25519 ``WCOS-LIVE-USB-v1\\0``),
       - ``installer_image_verify.verify_and_open_verified_image()``
         (Ed25519 ``WCOS-INSTALLER-IMAGE-v1\\0`` + ADR-0005 + TOCTOU-safe FD),
       - cryptographic digest binding between live-USB ``installer_image``,
         signed installer bundle, and installed root image / A/B slot state
         (``ab_slot_policy.validate_state()``).

Never opens raw block devices under ``/dev``, ``/proc``, or ``/sys``.
Exit status is 0 on verified pass and 2 on any fail-closed rejection.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import ab_slot_policy as ab_policy  # noqa: E402
import definitions as defs  # noqa: E402
import installer_image_verify as img_verify  # noqa: E402
import live_usb_trust as usb_trust  # noqa: E402

POLICY_SCHEMA = "wcos-installer-security-policy-v1"
HANDOFF_RECEIPT_SCHEMA = "wcos-installer-trust-handoff-v1"
RECOVERY_KEY_FP_DOMAIN = b"WCOS-RECOVERY-KEY-FP-v1\x00"

MAX_POLICY_BYTES = 64 * 1024        # 64 KiB
MAX_LOG_BYTES = 2 << 20             # 2 MiB
HASH_CHUNK_BYTES = 1 << 20          # 1 MiB

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")

ALLOWED_POLICY_TOP_KEYS = frozenset({
    "schema",
    "encryption",
    "updates",
    "privacy",
    "account",
})

ALLOWED_ENCRYPTION_KEYS = frozenset({
    "enabled",
    "format",
    "cipher",
    "key_size_bits",
    "kdf",
    "target_partitions",
    "tpm2_auto_unlock",
    "tpm2_pcrs",
    "passphrase_configured",
    "recovery_key_export",
    "explicit_unencrypted_opt_out",
    "opt_out_reason",
})

ALLOWED_CIPHERS = frozenset({
    "aes-xts-plain64",
    "xchacha12,aes-adiantum-plain64",
})

ALLOWED_KEY_SIZES = frozenset({256, 512})
ALLOWED_KDFS = frozenset({"argon2id"})
FORBIDDEN_ENCRYPT_PARTITIONS = frozenset({
    "WCOS-ESP",
    "WCOS-LIVE-ESP",
    "WCOS-LIVE-LOGS",
})
VALID_PARTITION_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,35}$")

ALLOWED_UPDATES_KEYS = frozenset({
    "updates_enabled",
    "anonymous_only",
    "explicit_opt_out",
    "opt_out_reason",
    "update_server_url",
})

REQUIRED_PRIVACY_EXACT: dict[str, Any] = {
    "telemetry_enabled": False,
    "diagnostics_local_only": True,
    "diagnostic_reports": False,
    "ads_and_promotions": False,
    "bundled_third_party_apps": False,
    "security_cloud_lookups": False,
    "security_sample_upload": False,
    "location_services": False,
    "default_search_engine": None,
    "installer_network_egress": "none",
}

ALLOWED_ACCOUNT_KEYS = frozenset({
    "account_type",
    "online_account_required",
    "online_account_prompted",
    "email_requested",
    "username",
})

RESERVED_USERNAMES = frozenset({
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody",
    "systemd-network", "systemd-resolve", "wcos-app",
})
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# Keys that must NEVER appear anywhere inside policy JSON or handoff receipts.
FORBIDDEN_SECRET_KEYS = frozenset({
    "passphrase",
    "password",
    "pin",
    "recovery_key",
    "luks_key",
    "master_key",
    "volume_key",
    "tpm_secret",
    "private_key",
    "secret",
    "api_key",
    "token",
    "email",
    "account_email",
})

# Matches formatted WCOS recovery keys (8 groups of 4 uppercase hex chars).
RECOVERY_KEY_RE = re.compile(
    r"\b[0-9A-F]{4}(?:-[0-9A-F]{4}){7}\b"
)
# Matches common LUKS/passphrase leak lines in logs.
LUKS_SECRET_LINE_RE = re.compile(
    r"(?i)\b(?:luks[_ -]?(?:passphrase|key|secret)|recovery[_ -]?key|"
    r"volume[_ -]?key|master[_ -]?key)\s*[:=]\s*(?!\[REDACTED\])(\S+)"
)


class InstallerSecurityGateError(RuntimeError):
    """Fail-closed error raised on any policy, secret-audit, or trust violation."""

    def __init__(self, reason: str, message: str):
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.message = message


def _is_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _is_plain_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


_USER_PATH_RE = re.compile(r"(?:(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+|/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(lambda m: (m.group(1) + "<redacted>") if m.group(1) else "/<user-dir>", str(text))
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


def _assert_writable_dir(dir_path: str, label: str = "output directory") -> None:
    cur = os.path.abspath(dir_path)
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
        raise InstallerSecurityGateError("io_error", f"{label} ancestor is not a real directory: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise InstallerSecurityGateError("io_error", f"{label} is read-only: {_scrub_user_path(cur)}")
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
            raise InstallerSecurityGateError("io_error", f"{label} is on a read-only filesystem: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise InstallerSecurityGateError("io_error", f"{label} is not writable: {_scrub_user_path(cur)}")


def _assert_safe_path(path: str, *, label: str = "path") -> str:
    if (
        not isinstance(path, str)
        or not path.strip()
        or "\x00" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
    ):
        raise InstallerSecurityGateError(
            "invalid_path",
            f"invalid {label}: empty, NUL, or control character",
        )
    if ".." in path.replace("\\", "/").split("/"):
        raise InstallerSecurityGateError(
            "invalid_path",
            f"refusing '..' traversal in {label}: {_scrub_user_path(path)}",
        )
    raw_norm = path.replace("\\", "/")
    slash_norm = re.sub(r"^/+", "/", raw_norm) if raw_norm.startswith("/") else raw_norm
    for cand in (slash_norm, os.path.normpath(os.path.abspath(path)), os.path.realpath(path)):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise InstallerSecurityGateError(
                    "forbidden_path",
                    f"refusing to access system path in {label}: {_scrub_user_path(path)}",
                )
    abs_path = os.path.abspath(path)
    parts = [part for part in abs_path.split(os.path.sep) if part]
    cur = os.path.sep
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        if stat.S_ISLNK(st.st_mode):
            raise InstallerSecurityGateError(
                "io_error",
                f"refusing symlink component in {label}: {_scrub_user_path(cur)}",
            )
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise InstallerSecurityGateError(
                "io_error",
                f"refusing special file component in {label}: {_scrub_user_path(cur)}",
            )
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise InstallerSecurityGateError(
                "io_error",
                f"refusing non-directory ancestor in {label}: {_scrub_user_path(cur)}",
            )
    return abs_path


def _reject_forbidden_system_path(path: str) -> None:
    _assert_safe_path(path, label="path")


def _open_dir_nofollow(path: str) -> int:
    _reject_forbidden_system_path(path)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW | _CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise InstallerSecurityGateError(
            "io_error", f"cannot open directory safely: {_scrub_user_path(path)}: {_scrub_user_path(exc)}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise InstallerSecurityGateError(
                "not_a_directory", f"path is not a directory: {_scrub_user_path(path)}"
            )
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_regular_file_nofollow(path: str, max_bytes: int) -> bytes:
    _reject_forbidden_system_path(path)
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    name = os.path.basename(abs_path)
    if not name or name in (".", ".."):
        raise InstallerSecurityGateError("invalid_path", f"invalid file path: {_scrub_user_path(path)}")
    dfd = _open_dir_nofollow(parent)
    try:
        flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY
        try:
            fd = os.open(name, flags, dir_fd=dfd)
        except OSError as exc:
            raise InstallerSecurityGateError(
                "io_error", f"cannot open file safely: {_scrub_user_path(path)}: {_scrub_user_path(exc)}"
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InstallerSecurityGateError(
                    "not_regular_file", f"not a regular file: {_scrub_user_path(path)}"
                )
            if (st.st_mode & 0o444) == 0:
                raise InstallerSecurityGateError(
                    "io_error", f"file is unreadable (mode 0000): {_scrub_user_path(path)}"
                )
            if st.st_size > max_bytes:
                raise InstallerSecurityGateError(
                    "file_too_large",
                    f"file exceeds {max_bytes} byte cap: {_scrub_user_path(path)}",
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise InstallerSecurityGateError(
                        "file_too_large",
                        f"file exceeds {max_bytes} byte cap while reading: {_scrub_user_path(path)}",
                    )
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _atomic_write_nofollow(
    parent_dir: str,
    name: str,
    payload: bytes,
    mode: int = 0o600,
) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name)
    ):
        raise InstallerSecurityGateError(
            "invalid_filename", f"unsafe output filename: {name!r}"
        )
    _reject_forbidden_system_path(parent_dir)
    _assert_writable_dir(parent_dir, "output directory")
    dfd = _open_dir_nofollow(parent_dir)
    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | _NOFOLLOW
            | _CLOEXEC
            | _NOCTTY
        )
        try:
            fd = os.open(tmp_name, flags, mode, dir_fd=dfd)
        except OSError as exc:
            raise InstallerSecurityGateError(
                "io_error", f"cannot create {name} in read-only or unwritable directory: {exc}"
            ) from None
        try:
            try:
                os.fchmod(fd, mode)
            except OSError as chmod_err:
                if chmod_err.errno not in (
                    errno.EPERM,
                    errno.EOPNOTSUPP,
                    getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                    errno.EINVAL,
                ):
                    raise
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise InstallerSecurityGateError(
                        "io_error", f"short write for {name}"
                    )
                written += n
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
            raise
        os.close(fd)
        try:
            os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
            raise
        try:
            os.fsync(dfd)
        except OSError:
            pass
    finally:
        os.close(dfd)
    return os.path.join(os.path.abspath(parent_dir), name)


def _scan_dict_for_forbidden_secret_keys(obj: Any, path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in FORBIDDEN_SECRET_KEYS:
                raise InstallerSecurityGateError(
                    "secret_in_policy",
                    f"forbidden secret key {k!r} at {path}",
                )
            _scan_dict_for_forbidden_secret_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _scan_dict_for_forbidden_secret_keys(item, f"{path}[{i}]")


def default_installer_security_policy() -> dict[str, Any]:
    """Return the canonical Phase 5 secure-by-default installer policy."""
    return {
        "schema": POLICY_SCHEMA,
        "encryption": {
            "enabled": True,
            "format": "luks2",
            "cipher": "aes-xts-plain64",
            "key_size_bits": 512,
            "kdf": "argon2id",
            "target_partitions": ["wcos-data"],
            "tpm2_auto_unlock": False,
            "tpm2_pcrs": [],
            "passphrase_configured": True,
            "recovery_key_export": True,
            "explicit_unencrypted_opt_out": False,
            "opt_out_reason": "",
        },
        "updates": {
            "updates_enabled": True,
            "anonymous_only": True,
            "explicit_opt_out": False,
            "opt_out_reason": "",
            "update_server_url": "",
        },
        "privacy": dict(REQUIRED_PRIVACY_EXACT),
        "account": {
            "account_type": "local",
            "online_account_required": False,
            "online_account_prompted": False,
            "email_requested": False,
        },
    }


def validate_encryption_policy(enc: Any) -> dict[str, Any]:
    """Validate LUKS2 encryption-on-by-default + optional TPM2/recovery-key policy."""
    if not isinstance(enc, dict):
        raise InstallerSecurityGateError(
            "encryption_invalid", "encryption section must be a JSON object"
        )
    _scan_dict_for_forbidden_secret_keys(enc, "$.encryption")
    unknown = set(enc.keys()) - ALLOWED_ENCRYPTION_KEYS
    if unknown:
        raise InstallerSecurityGateError(
            "encryption_unknown_keys",
            f"unknown encryption keys: {sorted(unknown)}",
        )

    if "enabled" not in enc or not _is_bool(enc["enabled"]):
        raise InstallerSecurityGateError(
            "encryption_enabled_invalid",
            "encryption.enabled must be an explicit boolean (default true)",
        )
    enabled = enc["enabled"]
    explicit_opt_out = enc.get("explicit_unencrypted_opt_out", False)
    if not _is_bool(explicit_opt_out):
        raise InstallerSecurityGateError(
            "encryption_opt_out_invalid",
            "encryption.explicit_unencrypted_opt_out must be a boolean",
        )
    opt_out_reason = enc.get("opt_out_reason", "")
    if not isinstance(opt_out_reason, str) or len(opt_out_reason) > 200:
        raise InstallerSecurityGateError(
            "encryption_opt_out_invalid",
            "encryption.opt_out_reason must be a string <= 200 chars",
        )

    tpm2 = enc.get("tpm2_auto_unlock", False)
    if not _is_bool(tpm2):
        raise InstallerSecurityGateError(
            "encryption_tpm2_invalid",
            "encryption.tpm2_auto_unlock must be a boolean",
        )
    recovery_export = enc.get("recovery_key_export", enabled)
    if not _is_bool(recovery_export):
        raise InstallerSecurityGateError(
            "encryption_recovery_invalid",
            "encryption.recovery_key_export must be a boolean",
        )
    passphrase_configured = enc.get("passphrase_configured", enabled)
    if not _is_bool(passphrase_configured):
        raise InstallerSecurityGateError(
            "encryption_passphrase_flag_invalid",
            "encryption.passphrase_configured must be a boolean",
        )

    if not enabled:
        if not explicit_opt_out or not opt_out_reason.strip():
            raise InstallerSecurityGateError(
                "encryption_disabled_without_opt_out",
                "LUKS2 encryption is on by default; disabling requires "
                "explicit_unencrypted_opt_out=true and a non-empty opt_out_reason",
            )
        if tpm2 or recovery_export:
            raise InstallerSecurityGateError(
                "encryption_inconsistent",
                "tpm2_auto_unlock and recovery_key_export cannot be true when encryption is disabled",
            )
        return {
            "enabled": False,
            "format": "none",
            "cipher": None,
            "key_size_bits": 0,
            "kdf": None,
            "target_partitions": [],
            "tpm2_auto_unlock": False,
            "tpm2_pcrs": [],
            "passphrase_configured": False,
            "recovery_key_export": False,
            "explicit_unencrypted_opt_out": True,
            "opt_out_reason": opt_out_reason.strip(),
        }

    # enabled == True path
    if explicit_opt_out:
        raise InstallerSecurityGateError(
            "encryption_inconsistent",
            "explicit_unencrypted_opt_out must be false when encryption.enabled is true",
        )
    fmt = enc.get("format")
    if fmt != "luks2":
        raise InstallerSecurityGateError(
            "encryption_format_invalid",
            f"encryption.format must be 'luks2', got {fmt!r}",
        )
    cipher = enc.get("cipher")
    if cipher not in ALLOWED_CIPHERS:
        raise InstallerSecurityGateError(
            "encryption_cipher_invalid",
            f"unsupported LUKS2 cipher: {cipher!r}",
        )
    key_bits = enc.get("key_size_bits")
    if not _is_plain_int(key_bits) or key_bits not in ALLOWED_KEY_SIZES:
        raise InstallerSecurityGateError(
            "encryption_key_size_invalid",
            f"encryption.key_size_bits must be one of {sorted(ALLOWED_KEY_SIZES)}, got {key_bits!r}",
        )
    if cipher == "aes-xts-plain64" and key_bits != 512:
        raise InstallerSecurityGateError(
            "encryption_key_size_invalid",
            "aes-xts-plain64 requires key_size_bits=512 (AES-256-XTS)",
        )
    kdf = enc.get("kdf")
    if kdf not in ALLOWED_KDFS:
        raise InstallerSecurityGateError(
            "encryption_kdf_invalid",
            f"encryption.kdf must be one of {sorted(ALLOWED_KDFS)}, got {kdf!r}",
        )

    targets = enc.get("target_partitions")
    if not isinstance(targets, list) or not targets:
        raise InstallerSecurityGateError(
            "encryption_targets_invalid",
            "encryption.target_partitions must be a non-empty list of partition labels",
        )
    norm_targets: list[str] = []
    seen_targets: set[str] = set()
    for lbl in targets:
        if not isinstance(lbl, str) or not VALID_PARTITION_LABEL_RE.match(lbl):
            raise InstallerSecurityGateError(
                "encryption_targets_invalid",
                f"invalid partition label in target_partitions: {lbl!r}",
            )
        if lbl in FORBIDDEN_ENCRYPT_PARTITIONS:
            raise InstallerSecurityGateError(
                "encryption_target_forbidden",
                f"cannot LUKS2-encrypt firmware/live partition: {lbl!r}",
            )
        if lbl in seen_targets:
            raise InstallerSecurityGateError(
                "encryption_targets_duplicate",
                f"duplicate partition label in target_partitions: {lbl!r}",
            )
        seen_targets.add(lbl)
        norm_targets.append(lbl)
    if "wcos-data" not in seen_targets:
        raise InstallerSecurityGateError(
            "encryption_missing_data_partition",
            "encryption.target_partitions must include 'wcos-data'",
        )

    if not passphrase_configured and not recovery_export:
        raise InstallerSecurityGateError(
            "encryption_no_unlock_fallback",
            "encrypted install requires passphrase_configured=true or recovery_key_export=true",
        )

    tpm2_pcrs_raw = enc.get("tpm2_pcrs", [])
    if not isinstance(tpm2_pcrs_raw, list):
        raise InstallerSecurityGateError(
            "encryption_tpm2_pcrs_invalid",
            "encryption.tpm2_pcrs must be a list of PCR indices",
        )
    norm_pcrs: list[int] = []
    seen_pcrs: set[int] = set()
    for pcr in tpm2_pcrs_raw:
        if not _is_plain_int(pcr) or pcr < 0 or pcr > 15:
            raise InstallerSecurityGateError(
                "encryption_tpm2_pcrs_invalid",
                f"TPM2 PCR index must be an integer in 0..15, got {pcr!r}",
            )
        if pcr in seen_pcrs:
            raise InstallerSecurityGateError(
                "encryption_tpm2_pcrs_invalid",
                f"duplicate TPM2 PCR index: {pcr}",
            )
        seen_pcrs.add(pcr)
        norm_pcrs.append(pcr)

    if tpm2:
        if 7 not in seen_pcrs:
            raise InstallerSecurityGateError(
                "encryption_tpm2_missing_pcr7",
                "tpm2_auto_unlock=true must bind PCR 7 (Secure Boot state)",
            )
    elif norm_pcrs:
        raise InstallerSecurityGateError(
            "encryption_tpm2_inconsistent",
            "tpm2_pcrs must be empty when tpm2_auto_unlock is false",
        )

    return {
        "enabled": True,
        "format": fmt,
        "cipher": cipher,
        "key_size_bits": key_bits,
        "kdf": kdf,
        "target_partitions": norm_targets,
        "tpm2_auto_unlock": tpm2,
        "tpm2_pcrs": sorted(norm_pcrs),
        "passphrase_configured": passphrase_configured,
        "recovery_key_export": recovery_export,
        "explicit_unencrypted_opt_out": False,
        "opt_out_reason": "",
    }


def validate_updates_policy(updates: Any) -> dict[str, Any]:
    """Validate updates_enabled=true default with explicit opt-out (ADR-0005 #7)."""
    if not isinstance(updates, dict):
        raise InstallerSecurityGateError(
            "updates_invalid", "updates section must be a JSON object"
        )
    _scan_dict_for_forbidden_secret_keys(updates, "$.updates")
    unknown = set(updates.keys()) - ALLOWED_UPDATES_KEYS
    if unknown:
        raise InstallerSecurityGateError(
            "updates_unknown_keys", f"unknown updates keys: {sorted(unknown)}"
        )

    if "updates_enabled" not in updates or not _is_bool(updates["updates_enabled"]):
        raise InstallerSecurityGateError(
            "updates_enabled_invalid",
            "updates.updates_enabled must be an explicit boolean (default true)",
        )
    enabled = updates["updates_enabled"]

    anonymous_only = updates.get("anonymous_only")
    if anonymous_only is not True:
        raise InstallerSecurityGateError(
            "updates_not_anonymous",
            "updates.anonymous_only must be true (ADR-0005 item 7)",
        )

    explicit_opt_out = updates.get("explicit_opt_out", False)
    if not _is_bool(explicit_opt_out):
        raise InstallerSecurityGateError(
            "updates_opt_out_invalid",
            "updates.explicit_opt_out must be a boolean",
        )

    opt_out_reason = updates.get("opt_out_reason", "")
    if not isinstance(opt_out_reason, str) or len(opt_out_reason) > 200:
        raise InstallerSecurityGateError(
            "updates_opt_out_invalid",
            "updates.opt_out_reason must be a string <= 200 chars",
        )

    server_url = updates.get("update_server_url", "")
    if server_url is not None and server_url != "":
        raise InstallerSecurityGateError(
            "updates_server_url_forbidden",
            "updates.update_server_url must remain empty during offline install",
        )

    if enabled:
        if explicit_opt_out:
            raise InstallerSecurityGateError(
                "updates_inconsistent",
                "updates.explicit_opt_out must be false when updates_enabled is true",
            )
    else:
        if not explicit_opt_out:
            raise InstallerSecurityGateError(
                "updates_disabled_without_opt_out",
                "updates_enabled=false requires explicit_opt_out=true",
            )

    return {
        "updates_enabled": enabled,
        "anonymous_only": True,
        "explicit_opt_out": explicit_opt_out,
        "opt_out_reason": opt_out_reason.strip(),
        "update_server_url": "",
    }


def validate_privacy_policy(privacy: Any) -> dict[str, Any]:
    """Validate zero-telemetry / zero-bloat / offline-install flags (ADR-0005)."""
    if not isinstance(privacy, dict):
        raise InstallerSecurityGateError(
            "privacy_invalid", "privacy section must be a JSON object"
        )
    _scan_dict_for_forbidden_secret_keys(privacy, "$.privacy")
    required = set(REQUIRED_PRIVACY_EXACT.keys())
    unknown = set(privacy.keys()) - required
    if unknown:
        raise InstallerSecurityGateError(
            "privacy_unknown_keys", f"unknown privacy keys: {sorted(unknown)}"
        )
    missing = required - set(privacy.keys())
    if missing:
        raise InstallerSecurityGateError(
            "privacy_missing_keys", f"missing privacy keys: {sorted(missing)}"
        )
    for k, expected in REQUIRED_PRIVACY_EXACT.items():
        actual = privacy[k]
        if actual != expected or type(actual) is not type(expected):
            raise InstallerSecurityGateError(
                "privacy_violation",
                f"privacy.{k} must be {expected!r}, got {actual!r}",
            )
    return dict(REQUIRED_PRIVACY_EXACT)


def validate_account_policy(account: Any) -> dict[str, Any]:
    """Validate local-only account policy with zero online-account flags."""
    if not isinstance(account, dict):
        raise InstallerSecurityGateError(
            "account_invalid", "account section must be a JSON object"
        )
    _scan_dict_for_forbidden_secret_keys(account, "$.account")
    unknown = set(account.keys()) - ALLOWED_ACCOUNT_KEYS
    if unknown:
        raise InstallerSecurityGateError(
            "account_unknown_keys", f"unknown account keys: {sorted(unknown)}"
        )

    if account.get("account_type") != "local":
        raise InstallerSecurityGateError(
            "account_type_forbidden",
            f"account.account_type must be 'local', got {account.get('account_type')!r}",
        )
    for flag in ("online_account_required", "online_account_prompted", "email_requested"):
        if account.get(flag) is not False:
            raise InstallerSecurityGateError(
                "online_account_flag_forbidden",
                f"account.{flag} must be false (ADR-0005 item 5)",
            )

    out: dict[str, Any] = {
        "account_type": "local",
        "online_account_required": False,
        "online_account_prompted": False,
        "email_requested": False,
    }
    if "username" in account and account["username"] is not None:
        uname = account["username"]
        if (
            not isinstance(uname, str)
            or not USERNAME_RE.match(uname)
            or uname in RESERVED_USERNAMES
        ):
            raise InstallerSecurityGateError(
                "account_username_invalid",
                f"invalid or reserved local username: {uname!r}",
            )
        out["username"] = uname
    return out


def validate_installer_security_policy(policy: Any) -> dict[str, Any]:
    """Validate the full Phase 5 installer security policy fail-closed."""
    if not isinstance(policy, dict):
        raise InstallerSecurityGateError(
            "policy_invalid", "policy must be a JSON object"
        )
    _scan_dict_for_forbidden_secret_keys(policy, "$")
    unknown = set(policy.keys()) - ALLOWED_POLICY_TOP_KEYS
    if unknown:
        raise InstallerSecurityGateError(
            "policy_unknown_keys", f"unknown top-level keys: {sorted(unknown)}"
        )
    missing = ALLOWED_POLICY_TOP_KEYS - set(policy.keys())
    if missing:
        raise InstallerSecurityGateError(
            "policy_missing_keys", f"missing top-level keys: {sorted(missing)}"
        )
    if policy["schema"] != POLICY_SCHEMA:
        raise InstallerSecurityGateError(
            "policy_schema_invalid",
            f"schema must be {POLICY_SCHEMA!r}, got {policy['schema']!r}",
        )

    return {
        "schema": POLICY_SCHEMA,
        "encryption": validate_encryption_policy(policy["encryption"]),
        "updates": validate_updates_policy(policy["updates"]),
        "privacy": validate_privacy_policy(policy["privacy"]),
        "account": validate_account_policy(policy["account"]),
    }


def load_and_validate_policy_file(path: str) -> dict[str, Any]:
    """Read and validate a policy JSON file using O_NOFOLLOW and duplicate-key rejection."""
    raw = _read_regular_file_nofollow(path, MAX_POLICY_BYTES)
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise InstallerSecurityGateError(
            "policy_json_invalid", f"invalid policy JSON: {exc}"
        ) from exc
    return validate_installer_security_policy(parsed)


def format_recovery_key(raw_bytes: bytes) -> str:
    """Format 16 random bytes (128 bits) as 8 groups of 4 uppercase hex chars."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) != 16:
        raise InstallerSecurityGateError(
            "recovery_key_invalid",
            "recovery key material must be exactly 16 bytes (128 bits)",
        )
    hex_str = bytes(raw_bytes).hex().upper()
    return "-".join(hex_str[i:i + 4] for i in range(0, 32, 4))


def recovery_key_fingerprint(recovery_key_text: str) -> str:
    """Return a non-reversible domain-separated SHA-256 fingerprint for logs/receipts."""
    if not isinstance(recovery_key_text, str) or not RECOVERY_KEY_RE.fullmatch(recovery_key_text):
        raise InstallerSecurityGateError(
            "recovery_key_invalid", "invalid WCOS recovery key format"
        )
    return hashlib.sha256(
        RECOVERY_KEY_FP_DOMAIN + recovery_key_text.encode("ascii")
    ).hexdigest()


def audit_installer_log_no_secrets(
    text: str,
    *,
    forbidden_secrets: list[str] | None = None,
) -> list[str]:
    """Return a list of secret/PII leak findings in installer logs or receipts.

    Combines ``live_usb_trust.audit_redacted_log()`` with LUKS2/recovery-key
    checks and exact literal checks for any caller-provided secret material.
    """
    if not isinstance(text, str):
        raise InstallerSecurityGateError("invalid_log", "log text must be a string")

    findings: list[str] = []
    try:
        usb_trust.audit_redacted_log(text)
    except usb_trust.LiveUsbTrustError as exc:
        findings.append(getattr(exc, "code", str(exc)))
    if RECOVERY_KEY_RE.search(text):
        findings.append("recovery_key_literal")
    if LUKS_SECRET_LINE_RE.search(text):
        findings.append("luks_secret_kv")
    if forbidden_secrets:
        for secret_val in forbidden_secrets:
            if secret_val and secret_val in text and "caller_literal" not in findings:
                findings.append("caller_literal")
    return findings


def export_recovery_key(
    out_dir: str,
    *,
    filename: str = "wcos-luks2-recovery-key.txt",
    volume_label: str = "wcos-data",
    key_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Export a LUKS2 recovery key atomically (0600) and return a secret-free receipt.

    The returned dictionary NEVER includes the raw recovery key so callers can
    safely log or persist the receipt.
    """
    if not isinstance(volume_label, str) or not VALID_PARTITION_LABEL_RE.match(volume_label):
        raise InstallerSecurityGateError(
            "invalid_volume_label", f"invalid volume label: {volume_label!r}"
        )
    raw = secrets.token_bytes(16) if key_bytes is None else key_bytes
    formatted = format_recovery_key(raw)
    fp = recovery_key_fingerprint(formatted)

    file_body = (
        "# WCOS LUKS2 Recovery Key — keep offline in a safe place.\n"
        "# Never share or upload this file.\n"
        f"volume_label={volume_label}\n"
        f"fingerprint_sha256={fp}\n"
        f"recovery_key={formatted}\n"
    ).encode("utf-8")

    exported_path = _atomic_write_nofollow(out_dir, filename, file_body, mode=0o600)

    receipt = {
        "exported_path": exported_path,
        "volume_label": volume_label,
        "key_fingerprint_sha256": fp,
        "mode": "0600",
        "secret_logged": False,
    }
    receipt_json = json.dumps(receipt, sort_keys=True, allow_nan=False)
    leaks = audit_installer_log_no_secrets(receipt_json, forbidden_secrets=[formatted])
    if leaks:
        raise InstallerSecurityGateError(
            "secret_leak_detected",
            f"recovery key receipt failed secret audit: {leaks}",
        )
    return receipt


def _hash_regular_file_nofollow(path: str) -> tuple[str, int]:
    _reject_forbidden_system_path(path)
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    name = os.path.basename(abs_path)
    if not name or name in (".", ".."):
        raise InstallerSecurityGateError("invalid_path", f"invalid file path: {path}")
    dfd = _open_dir_nofollow(parent)
    try:
        flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY
        try:
            fd = os.open(name, flags, dir_fd=dfd)
        except OSError as exc:
            raise InstallerSecurityGateError(
                "io_error", f"cannot open installed root safely: {path}: {exc}"
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InstallerSecurityGateError(
                    "not_regular_file", f"installed root is not a regular file: {path}"
                )
            h = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(fd, HASH_CHUNK_BYTES)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
            return h.hexdigest(), total
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def verify_live_usb_to_root_handoff(
    usb_root: str,
    bundle_dir: str,
    keys: dict[str, bytes],
    policy: dict[str, Any],
    *,
    installed_root_path: str,
    slot_state: dict[str, Any] | None = None,
    recovery_key_fingerprint_sha256: str | None = None,
    out_receipt_path: str | None = None,
) -> dict[str, Any]:
    """Verify the full signed live-USB -> installer bundle -> installed root trust chain."""
    _assert_safe_path(usb_root, label="usb_root")
    _assert_safe_path(bundle_dir, label="bundle_dir")
    _assert_safe_path(installed_root_path, label="installed_root_path")
    if out_receipt_path is not None:
        _assert_safe_path(out_receipt_path, label="out_receipt_path")
    validated_policy = validate_installer_security_policy(policy)

    if recovery_key_fingerprint_sha256 is not None:
        if (
            not isinstance(recovery_key_fingerprint_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", recovery_key_fingerprint_sha256)
        ):
            raise InstallerSecurityGateError(
                "fingerprint_invalid",
                "recovery_key_fingerprint_sha256 must be 64 lowercase hex chars",
            )

    # 1. Verify signed live-USB tree (Secure Boot + PE/COFF + Ed25519 + ADR-0005).
    try:
        usb_manifest = usb_trust.verify_live_usb_tree(usb_root, keys)
    except usb_trust.LiveUsbTrustError as exc:
        raise InstallerSecurityGateError(
            "live_usb_untrusted", f"live-USB verification failed: {exc}"
        ) from exc

    # Locate installer_image artifact on the verified live USB.
    usb_installer_artifacts = [
        a for a in usb_manifest["artifacts"] if a["role"] == "installer_image"
    ]
    if len(usb_installer_artifacts) != 1:
        raise InstallerSecurityGateError(
            "live_usb_missing_installer_image",
            f"live-USB manifest must declare exactly one installer_image artifact, "
            f"found {len(usb_installer_artifacts)}",
        )
    usb_img = usb_installer_artifacts[0]

    # 2. Verify signed installer bundle (Ed25519 + ADR-0005 + TOCTOU-safe FD).
    try:
        img_fd, img_manifest = img_verify.verify_and_open_verified_image(
            bundle_dir, keys
        )
    except img_verify.InstallerTrustError as exc:
        raise InstallerSecurityGateError(
            "installer_bundle_untrusted",
            f"installer bundle verification failed: {exc}",
        ) from exc
    os.close(img_fd)

    # Require positive security_epoch on Phase 5 installed images.
    epoch = img_manifest.get("security_epoch")
    if not _is_plain_int(epoch) or epoch < 1:
        raise InstallerSecurityGateError(
            "missing_security_epoch",
            "installer image manifest must include a positive integer security_epoch",
        )

    # 3. Cryptographically bind live-USB installer_image to signed installer bundle.
    if not hmac.compare_digest(usb_img["sha256"], img_manifest["image_sha256"]):
        raise InstallerSecurityGateError(
            "live_usb_bundle_digest_mismatch",
            "live-USB installer_image SHA-256 does not match signed installer bundle",
        )
    if usb_img["size_bytes"] != img_manifest["image_size_bytes"]:
        raise InstallerSecurityGateError(
            "live_usb_bundle_size_mismatch",
            "live-USB installer_image size does not match signed installer bundle",
        )

    # 4. Verify installed root image matches signed installer bundle byte-for-byte.
    root_sha256, root_size = _hash_regular_file_nofollow(installed_root_path)
    if not hmac.compare_digest(root_sha256, img_manifest["image_sha256"]):
        raise InstallerSecurityGateError(
            "installed_root_digest_mismatch",
            "installed root image SHA-256 does not match signed installer bundle",
        )
    if root_size != img_manifest["image_size_bytes"]:
        raise InstallerSecurityGateError(
            "installed_root_size_mismatch",
            "installed root image size does not match signed installer bundle",
        )

    # 5. Optional A/B slot state binding via ab_slot_policy.
    target_slot = "a"
    if slot_state is not None:
        try:
            validated_slots = ab_policy.validate_ab_state(slot_state)
        except ab_policy.ABSlotPolicyError as exc:
            raise InstallerSecurityGateError(
                "slot_state_invalid", f"A/B slot state invalid: {exc}"
            ) from exc
        target_slot = validated_slots["boot_slot"]
        active_slot = validated_slots["slots"][target_slot]
        if not hmac.compare_digest(
            active_slot["image_sha256"], img_manifest["image_sha256"]
        ):
            raise InstallerSecurityGateError(
                "slot_digest_mismatch",
                f"active slot {target_slot!r} image_sha256 does not match installed root",
            )
        if active_slot["image_version"] != img_manifest["image_version"]:
            raise InstallerSecurityGateError(
                "slot_version_mismatch",
                f"active slot {target_slot!r} image_version does not match bundle",
            )
        if active_slot["security_epoch"] != epoch:
            raise InstallerSecurityGateError(
                "slot_epoch_mismatch",
                f"active slot {target_slot!r} security_epoch does not match bundle",
            )

    # 6. Build secret-free handoff receipt.
    enc = validated_policy["encryption"]
    upd = validated_policy["updates"]
    receipt: dict[str, Any] = {
        "schema": HANDOFF_RECEIPT_SCHEMA,
        "live_usb_version": usb_manifest["release_version"],
        "live_usb_key_id": usb_manifest["signing_key_id"],
        "secure_boot_scheme": usb_manifest["secure_boot"]["signing_scheme"],
        "secure_boot_db_cert_sha256": usb_manifest["secure_boot"]["db_cert_sha256"],
        "image_version": img_manifest["image_version"],
        "image_sha256": img_manifest["image_sha256"],
        "image_size_bytes": img_manifest["image_size_bytes"],
        "image_key_id": img_manifest["signing_key_id"],
        "security_epoch": epoch,
        "target_slot": target_slot,
        "encryption": {
            "enabled": enc["enabled"],
            "format": enc["format"],
            "cipher": enc["cipher"],
            "kdf": enc["kdf"],
            "target_partitions": enc["target_partitions"],
            "tpm2_auto_unlock": enc["tpm2_auto_unlock"],
            "tpm2_pcrs": enc["tpm2_pcrs"],
            "recovery_key_export": enc["recovery_key_export"],
            "recovery_key_fingerprint_sha256": recovery_key_fingerprint_sha256,
        },
        "updates": {
            "updates_enabled": upd["updates_enabled"],
            "anonymous_only": upd["anonymous_only"],
            "explicit_opt_out": upd["explicit_opt_out"],
        },
        "privacy_verified": True,
        "local_account_only": True,
    }

    receipt_bytes = (json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    leaks = audit_installer_log_no_secrets(receipt_bytes.decode("utf-8"))
    if leaks:
        raise InstallerSecurityGateError(
            "secret_leak_detected",
            f"trust handoff receipt failed secret audit: {leaks}",
        )

    if out_receipt_path is not None:
        abs_out = _assert_safe_path(out_receipt_path, label="out_receipt_path")
        _atomic_write_nofollow(
            os.path.dirname(abs_out),
            os.path.basename(abs_out),
            receipt_bytes,
            mode=0o600,
        )

    return receipt


def _cmd_validate_policy(args: argparse.Namespace) -> int:
    validated = load_and_validate_policy_file(args.policy)
    if args.json:
        print(json.dumps(validated, indent=2, sort_keys=True, allow_nan=False))
    else:
        enc = validated["encryption"]
        upd = validated["updates"]
        print(
            f"INSTALLER-SECURITY-POLICY: PASS "
            f"(luks2={enc['enabled']}, tpm2={enc['tpm2_auto_unlock']}, "
            f"updates={upd['updates_enabled']}, local_account=True)"
        )
    return 0


def _cmd_export_recovery_key(args: argparse.Namespace) -> int:
    receipt = export_recovery_key(
        args.out_dir,
        filename=args.filename,
        volume_label=args.volume_label,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(
            f"RECOVERY-KEY-EXPORT: PASS "
            f"(fingerprint={receipt['key_fingerprint_sha256'][:16]}..., mode={receipt['mode']})"
        )
    return 0


def _cmd_audit_log(args: argparse.Namespace) -> int:
    raw = _read_regular_file_nofollow(args.log, MAX_LOG_BYTES)
    text = raw.decode("utf-8", errors="replace")
    findings = audit_installer_log_no_secrets(text)
    if findings:
        raise InstallerSecurityGateError(
            "secret_leak_detected",
            f"installer log contains unredacted secrets/PII: {', '.join(findings)}",
        )
    print("INSTALLER-LOG-AUDIT: PASS (leaks=0)")
    return 0


def _cmd_verify_handoff(args: argparse.Namespace) -> int:
    _assert_safe_path(args.keys, label="keys")
    _assert_safe_path(args.policy, label="policy")
    _assert_safe_path(args.usb_root, label="usb_root")
    _assert_safe_path(args.bundle, label="bundle")
    _assert_safe_path(args.installed_root, label="installed_root")
    if args.slot_state is not None:
        _assert_safe_path(args.slot_state, label="slot_state")
    if args.out_receipt is not None:
        _assert_safe_path(args.out_receipt, label="out_receipt")
    keys = defs.load_keys(args.keys)
    policy = load_and_validate_policy_file(args.policy)
    slot_state = None
    if args.slot_state:
        raw_slot = _read_regular_file_nofollow(args.slot_state, MAX_POLICY_BYTES)
        try:
            slot_state = json.loads(raw_slot.decode("utf-8"), object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise InstallerSecurityGateError(
                "slot_state_json_invalid", f"invalid slot state JSON: {exc}"
            ) from exc

    receipt = verify_live_usb_to_root_handoff(
        args.usb_root,
        args.bundle,
        keys,
        policy,
        installed_root_path=args.installed_root,
        slot_state=slot_state,
        recovery_key_fingerprint_sha256=args.recovery_key_fingerprint,
        out_receipt_path=args.out_receipt,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(
            f"LIVE-USB-TRUST-HANDOFF: PASS "
            f"(version={receipt['image_version']}, epoch={receipt['security_epoch']}, "
            f"slot={receipt['target_slot']})"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WCOS Phase 5 installer security & encryption policy gate"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pol = sub.add_parser("validate-policy", help="Validate installer security policy JSON")
    p_pol.add_argument("--policy", required=True, help="Path to policy JSON")
    p_pol.add_argument("--json", action="store_true", help="Emit normalized JSON")
    p_pol.set_defaults(func=_cmd_validate_policy)

    p_rk = sub.add_parser("export-recovery-key", help="Export a 0600 LUKS2 recovery key")
    p_rk.add_argument("--out-dir", required=True, help="Local destination directory")
    p_rk.add_argument("--filename", default="wcos-luks2-recovery-key.txt")
    p_rk.add_argument("--volume-label", default="wcos-data")
    p_rk.add_argument("--json", action="store_true")
    p_rk.set_defaults(func=_cmd_export_recovery_key)

    p_log = sub.add_parser("audit-log", help="Fail-closed audit that an installer log has zero secrets")
    p_log.add_argument("--log", required=True, help="Path to log file")
    p_log.set_defaults(func=_cmd_audit_log)

    p_ho = sub.add_parser(
        "verify-handoff",
        help="Verify signed live-USB -> installer bundle -> installed root trust handoff",
    )
    p_ho.add_argument("--usb-root", required=True)
    p_ho.add_argument("--bundle", required=True)
    p_ho.add_argument("--keys", required=True)
    p_ho.add_argument("--policy", required=True)
    p_ho.add_argument("--installed-root", required=True)
    p_ho.add_argument("--slot-state", default=None)
    p_ho.add_argument("--recovery-key-fingerprint", default=None)
    p_ho.add_argument("--out-receipt", default=None)
    p_ho.add_argument("--json", action="store_true")
    p_ho.set_defaults(func=_cmd_verify_handoff)

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except InstallerSecurityGateError as exc:
        msg = _scrub_user_path(exc)
        print(f"INSTALLER-SECURITY-GATE: FAIL ({msg})", file=sys.stderr)
        return 2
    except Exception as exc:
        msg = _scrub_user_path(exc)
        print(f"INSTALLER-SECURITY-GATE: FAIL (unexpected: {msg})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
