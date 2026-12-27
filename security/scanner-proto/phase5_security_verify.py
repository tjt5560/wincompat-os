#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 end-to-end security chain verifier & sign-off receipt emitter.

Standalone, host-only, fail-closed verifier with zero network imports.
Wires together:
  - ``live_usb_trust.py`` (Secure Boot + PE/COFF + Ed25519 ``WCOS-LIVE-USB-v1\\0``
    + USB error-log PII/secret redaction gate),
  - ``installer_security_gate.py`` (LUKS2 encryption-on-by-default + optional
    TPM2 PCR 7 / atomic 0600 recovery-key export + ``updates_enabled=true``
    default with explicit opt-out + ADR-0005 zero telemetry / local-only
    account + signed live-USB-to-installed-root trust handoff),
  - ``ab_slot_policy.py`` (Slot A -> Slot B signed epoch ``N+1`` staging via
    TOCTOU-safe FD handoff, healthy commit epoch ratchet, anti-downgrade
    rejection, early-boot failure rollback, and exhausted boot-counter
    rollback).

Emits a deterministic, secret-free ``wcos-phase5-security-signoff-v1`` JSON
receipt audited fail-closed by ``audit_installer_log_no_secrets()``.
Never opens raw block devices under ``/dev``, ``/proc``, or ``/sys``.
Exit status is 0 on pass and 2 on any fail-closed rejection.
"""

from __future__ import annotations

import argparse
import errno
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import ab_slot_policy as abp  # noqa: E402
import definitions as defs  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import installer_security_gate as gate  # noqa: E402
import live_usb_trust as lut  # noqa: E402

SIGNOFF_RECEIPT_SCHEMA = "wcos-phase5-security-signoff-v1"
LIVE_ISO_RECEIPT_SCHEMA = "wcos-phase5-live-iso-receipt-v1"
LIVE_ISO_SIG_MAGIC = "wcos-live-iso-sig-v1"
LIVE_ISO_SIG_PAYLOAD_SCHEMA = "wcos-live-iso-sig-payload-v1"
LIVE_ISO_SIG_DOMAIN = b"WCOS-LIVE-ISO-v1\x00"
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_NET_BOOT_RE = re.compile(
    r"(?i)(?:https?://|ftp://|tftp://|\bnfsroot=|\bip=dhcp\b|\brd\.neednet\b|\bnetboot\b)"
)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOCTTY = getattr(os, "O_NOCTTY", 0)
_FORBIDDEN_ROOTS = ("/dev", "/proc", "/sys")
_ISO_SECTOR_BYTES = 2048
_HASH_CHUNK_BYTES = 1 << 20
_MAX_TEXT_AUDIT_BYTES = 1 << 20
_MAX_SIG_BYTES = 16384
_MAX_SIDECAR_BYTES = 4096


class Phase5SecurityVerifyError(RuntimeError):
    """Fail-closed error raised if any link in the Phase 5 security chain fails."""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage
        self.message = message


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {tok!r}")


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _verify_policy_opt_out_gates(policy: dict[str, Any]) -> dict[str, bool]:
    """Verify LUKS2 default, explicit opt-out semantics, and silent-disable rejection."""
    # 1. Validate caller policy fail-closed.
    try:
        validated = gate.validate_installer_security_policy(policy)
    except gate.InstallerSecurityGateError as exc:
        raise Phase5SecurityVerifyError("policy", str(exc)) from exc

    # 2. Prove silent disabling of updates is rejected, while explicit opt-out passes.
    silent_upd = copy.deepcopy(validated)
    silent_upd["updates"]["updates_enabled"] = False
    silent_upd["updates"]["explicit_opt_out"] = False
    try:
        gate.validate_installer_security_policy(silent_upd)
    except gate.InstallerSecurityGateError as exc:
        if exc.reason != "updates_disabled_without_opt_out":
            raise Phase5SecurityVerifyError(
                "policy_opt_out", f"unexpected updates rejection: {exc}"
            ) from exc
    else:
        raise Phase5SecurityVerifyError(
            "policy_opt_out", "silent updates_enabled=false was not rejected"
        )

    explicit_upd = copy.deepcopy(validated)
    explicit_upd["updates"]["updates_enabled"] = False
    explicit_upd["updates"]["explicit_opt_out"] = True
    explicit_upd["updates"]["opt_out_reason"] = "user opted out during install"
    try:
        gate.validate_installer_security_policy(explicit_upd)
    except gate.InstallerSecurityGateError as exc:
        raise Phase5SecurityVerifyError(
            "policy_opt_out", f"explicit updates opt-out failed: {exc}"
        ) from exc

    # 3. Prove silent disabling of LUKS2 encryption is rejected.
    silent_enc = copy.deepcopy(validated)
    silent_enc["encryption"]["enabled"] = False
    silent_enc["encryption"]["explicit_unencrypted_opt_out"] = False
    silent_enc["encryption"]["tpm2_auto_unlock"] = False
    silent_enc["encryption"]["recovery_key_export"] = False
    try:
        gate.validate_installer_security_policy(silent_enc)
    except gate.InstallerSecurityGateError as exc:
        if exc.reason != "encryption_disabled_without_opt_out":
            raise Phase5SecurityVerifyError(
                "policy_opt_out", f"unexpected encryption rejection: {exc}"
            ) from exc
    else:
        raise Phase5SecurityVerifyError(
            "policy_opt_out", "silent encryption.enabled=false was not rejected"
        )

    return {
        "luks2_default_enforced": bool(validated["encryption"]["enabled"]),
        "updates_default_enforced": bool(validated["updates"]["updates_enabled"]),
        "silent_updates_disable_rejected": True,
        "explicit_updates_opt_out_accepted": True,
        "silent_encryption_disable_rejected": True,
    }


def verify_phase5_security_chain(
    *,
    usb_root: str,
    bundle_a_dir: str,
    bundle_b_dir: str,
    keys: dict[str, bytes],
    policy: dict[str, Any],
    installed_root_a_path: str,
    downgrade_bundle_dir: str | None = None,
    recovery_key_fingerprint_sha256: str | None = None,
    usb_log_redaction_verified: bool = False,
    out_receipt_path: str | None = None,
) -> dict[str, Any]:
    """Run the full Phase 5 Live-USB -> LUKS2/opt-out -> Slot B rollback chain.

    Returns a deterministic, secret-free ``wcos-phase5-security-signoff-v1``
    receipt dictionary (and writes it atomically if ``out_receipt_path`` is set).
    """
    # Stage 1: Policy & opt-out invariants.
    policy_checks = _verify_policy_opt_out_gates(policy)

    # Stage 2: Load signed Slot A manifest to construct initial A/B state, then
    # run full Live-USB -> Bundle A -> Installed Root A -> Slot A trust handoff.
    try:
        fd_a, manifest_a = iiv.verify_and_open_verified_image(bundle_a_dir, keys)
    except iiv.InstallerTrustError as exc:
        raise Phase5SecurityVerifyError("bundle_a", str(exc)) from exc
    os.close(fd_a)

    try:
        slot_a_state = abp.initial_state_from_verified_manifest(manifest_a, active_slot="a")
    except abp.ABSlotPolicyError as exc:
        raise Phase5SecurityVerifyError("slot_a_init", str(exc)) from exc

    try:
        handoff_receipt = gate.verify_live_usb_to_root_handoff(
            usb_root,
            bundle_a_dir,
            keys,
            policy,
            installed_root_path=installed_root_a_path,
            slot_state=slot_a_state,
            recovery_key_fingerprint_sha256=recovery_key_fingerprint_sha256,
        )
    except gate.InstallerSecurityGateError as exc:
        raise Phase5SecurityVerifyError("live_usb_handoff", str(exc)) from exc

    epoch_a = int(handoff_receipt["security_epoch"])

    # Stage 3: Stage signed epoch N+1 update into Slot B via TOCTOU-safe FD handoff.
    try:
        staged_state, manifest_b, fd_b = abp.stage_verified_bundle(
            slot_a_state,
            bundle_b_dir,
            keys,
            trial_boots=3,
        )
    except (abp.ABSlotPolicyError, iiv.InstallerTrustError) as exc:
        raise Phase5SecurityVerifyError("slot_b_stage", str(exc)) from exc
    try:
        # Prove transition from initial Slot A -> staged Slot B trial is legal.
        abp.validate_transition(slot_a_state, staged_state)
    except abp.ABSlotPolicyError as exc:
        raise Phase5SecurityVerifyError("slot_b_transition", str(exc)) from exc
    finally:
        os.close(fd_b)

    epoch_b = int(manifest_b["security_epoch"])
    if epoch_b <= epoch_a:
        raise Phase5SecurityVerifyError(
            "slot_b_epoch",
            f"Slot B epoch ({epoch_b}) must exceed Slot A epoch ({epoch_a})",
        )

    # Stage 4a: Healthy Slot B boot -> commit_boot_healthy ratchets min_security_epoch.
    try:
        booted_ok, outcome_ok = abp.record_boot_attempt(staged_state)
        if outcome_ok != "boot_trial" or booted_ok["boot_slot"] != "b":
            raise Phase5SecurityVerifyError(
                "slot_b_healthy_boot",
                f"expected boot_trial on slot b, got {outcome_ok!r} / {booted_ok['boot_slot']!r}",
            )
        healthy_state = abp.commit_boot_healthy(booted_ok)
        abp.validate_transition(booted_ok, healthy_state)
    except abp.ABSlotPolicyError as exc:
        raise Phase5SecurityVerifyError("slot_b_commit_healthy", str(exc)) from exc

    if (
        healthy_state["boot_slot"] != "b"
        or healthy_state["slots"]["b"]["state"] != "active"
        or healthy_state["min_security_epoch"] != epoch_b
    ):
        raise Phase5SecurityVerifyError(
            "slot_b_commit_healthy",
            "healthy Slot B commit did not activate slot b or ratchet min_security_epoch",
        )

    # Stage 4b: Anti-downgrade check (reject staging Slot A or an older bundle onto healthy Slot B).
    downgrade_target = bundle_a_dir if downgrade_bundle_dir is None else downgrade_bundle_dir
    try:
        _, _, fd_dg = abp.stage_verified_bundle(healthy_state, downgrade_target, keys)
    except abp.ABSlotPolicyError as exc:
        if getattr(exc, "code", None) != "downgrade_blocked" and not str(exc).startswith("downgrade_blocked:"):
            raise Phase5SecurityVerifyError(
                "anti_downgrade", f"expected downgrade_blocked, got {exc}"
            ) from exc
    else:
        os.close(fd_dg)
        raise Phase5SecurityVerifyError(
            "anti_downgrade", "downgrade bundle was not blocked after epoch ratchet"
        )

    # Stage 5a: Early-boot failure rollback (record_boot_failure).
    try:
        rb_early, outcome_early = abp.record_boot_failure(
            staged_state, reason="early_boot_health_check_failed"
        )
        abp.validate_transition(staged_state, rb_early)
    except abp.ABSlotPolicyError as exc:
        raise Phase5SecurityVerifyError("rollback_early", str(exc)) from exc

    if (
        outcome_early != "rollback_to_fallback"
        or rb_early["boot_slot"] != "a"
        or rb_early["slots"]["a"]["state"] != "active"
        or rb_early["slots"]["b"]["state"] != "bad"
        or rb_early["min_security_epoch"] != epoch_a
    ):
        raise Phase5SecurityVerifyError(
            "rollback_early", "early-boot failure did not roll back cleanly to Slot A"
        )

    # Stage 5b: Exhausted boot-counter rollback (tries_left: 3 -> 2 -> 1 -> 0 -> rollback).
    cur = copy.deepcopy(staged_state)
    try:
        for expected_tries in (2, 1, 0):
            cur, step_outcome = abp.record_boot_attempt(cur)
            if step_outcome != "boot_trial" or cur["slots"]["b"]["tries_left"] != expected_tries:
                raise Phase5SecurityVerifyError(
                    "rollback_exhausted",
                    f"unexpected trial countdown step: {step_outcome!r}, tries_left={cur['slots']['b']['tries_left']}",
                )
        rb_exhausted, outcome_exhausted = abp.record_boot_attempt(cur)
        abp.validate_transition(cur, rb_exhausted)
    except abp.ABSlotPolicyError as exc:
        raise Phase5SecurityVerifyError("rollback_exhausted", str(exc)) from exc

    if (
        outcome_exhausted != "rollback_to_fallback"
        or rb_exhausted["boot_slot"] != "a"
        or rb_exhausted["slots"]["a"]["state"] != "active"
        or rb_exhausted["slots"]["b"]["state"] != "bad"
        or rb_exhausted["min_security_epoch"] != epoch_a
    ):
        raise Phase5SecurityVerifyError(
            "rollback_exhausted",
            "exhausted boot counter did not roll back cleanly to Slot A",
        )

    # Stage 6: Assemble deterministic, secret-free sign-off receipt.
    body: dict[str, Any] = {
        "schema": SIGNOFF_RECEIPT_SCHEMA,
        "status": "PASS",
        "live_usb": {
            "release_version": handoff_receipt["live_usb_version"],
            "signing_key_id": handoff_receipt["live_usb_key_id"],
            "secure_boot_scheme": handoff_receipt["secure_boot_scheme"],
            "secure_boot_db_cert_sha256": handoff_receipt["secure_boot_db_cert_sha256"],
            "usb_log_redaction_verified": bool(usb_log_redaction_verified),
        },
        "installer_policy": {
            "encryption": handoff_receipt["encryption"],
            "updates": handoff_receipt["updates"],
            "privacy_verified": handoff_receipt["privacy_verified"],
            "local_account_only": handoff_receipt["local_account_only"],
            "opt_out_gates": policy_checks,
        },
        "ab_chain": {
            "slot_a_version": handoff_receipt["image_version"],
            "slot_a_sha256": handoff_receipt["image_sha256"],
            "slot_a_epoch": epoch_a,
            "slot_b_version": manifest_b["image_version"],
            "slot_b_sha256": manifest_b["image_sha256"],
            "slot_b_epoch": epoch_b,
            "healthy_commit_active_slot": healthy_state["boot_slot"],
            "healthy_commit_min_epoch": healthy_state["min_security_epoch"],
            "downgrade_blocked": True,
            "early_failure_rollback_slot": rb_early["boot_slot"],
            "early_failure_slot_b_state": rb_early["slots"]["b"]["state"],
            "early_failure_min_epoch": rb_early["min_security_epoch"],
            "exhausted_counter_rollback_slot": rb_exhausted["boot_slot"],
            "exhausted_counter_slot_b_state": rb_exhausted["slots"]["b"]["state"],
            "exhausted_counter_min_epoch": rb_exhausted["min_security_epoch"],
        },
        "zero_network_egress": True,
    }

    body_sha256 = hashlib.sha256(_canonical_json_bytes(body)).hexdigest()
    receipt = dict(body)
    receipt["receipt_sha256"] = body_sha256

    receipt_bytes = _canonical_json_bytes(receipt)
    leaks = gate.audit_installer_log_no_secrets(receipt_bytes.decode("utf-8"))
    if leaks:
        raise Phase5SecurityVerifyError(
            "secret_audit", f"sign-off receipt failed secret audit: {leaks}"
        )

    if out_receipt_path is not None:
        abs_out = _reject_unsafe_path(out_receipt_path, "write_receipt")
        _assert_writable_dir(os.path.dirname(abs_out), "write_receipt")
        try:
            gate._atomic_write_nofollow(
                os.path.dirname(abs_out),
                os.path.basename(abs_out),
                receipt_bytes,
                mode=0o644,
            )
        except gate.InstallerSecurityGateError as exc:
            raise Phase5SecurityVerifyError("write_receipt", str(exc)) from exc

    return receipt



_USER_PATH_RE = re.compile(r"(/(?:home|Users|run/media|media|mnt)/)[^/\\\s'\"` :;,\)\]]+", re.IGNORECASE)
_ROOT_PATH_RE = re.compile(r"/root(?:[/\\][^/\\\s'\"` :;,\)\]]+)?(?![A-Za-z0-9_-])", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"` :;,\)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        s = _USER_PATH_RE.sub(r"\1<redacted>", str(text))
        s = _ROOT_PATH_RE.sub("/<user-dir>", s)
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


def _assert_writable_dir(dir_path: str, stage: str = "receipt") -> None:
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
        raise Phase5SecurityVerifyError(stage, f"output directory ancestor is not a real directory: {_scrub_user_path(cur)}")
    if (st.st_mode & 0o222) == 0:
        raise Phase5SecurityVerifyError(stage, f"output directory is read-only: {_scrub_user_path(cur)}")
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
            raise Phase5SecurityVerifyError(stage, f"output directory is on a read-only filesystem: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise Phase5SecurityVerifyError(stage, f"output directory is not writable: {_scrub_user_path(cur)}")


def _reject_unsafe_path(path: str, stage: str) -> str:
    if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        raise Phase5SecurityVerifyError(stage, "invalid empty, whitespace-only, or control-char path")
    if ".." in path.replace("\\", "/").split("/"):
        raise Phase5SecurityVerifyError(stage, f"refusing '..' traversal: {_scrub_user_path(path)}")
    abs_p = os.path.abspath(path)
    slash_norm = re.sub(r"^/+", "/", path) if path.startswith("/") else path
    for cand in (slash_norm, os.path.normpath(abs_p), os.path.realpath(abs_p), os.path.realpath(os.path.dirname(abs_p))):
        for root in _FORBIDDEN_ROOTS:
            if cand == root or cand.startswith(root + os.sep):
                raise Phase5SecurityVerifyError(stage, f"forbidden system path: {_scrub_user_path(cand)}")
    parts = [p for p in abs_p.split(os.sep) if p]
    cur = os.sep if abs_p.startswith(os.sep) else ""
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        leaf_stage = "iso_open" if (stage == "iso_path" and idx == len(parts) - 1) else stage
        if stat.S_ISLNK(st.st_mode):
            raise Phase5SecurityVerifyError(leaf_stage, f"refusing symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise Phase5SecurityVerifyError(leaf_stage, f"refusing special file component: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise Phase5SecurityVerifyError(stage, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
    return abs_p


def _open_regular_nofollow(path: str, stage: str) -> tuple[int, os.stat_result]:
    abs_p = _reject_unsafe_path(path, stage)
    flags = os.O_RDONLY | _NOFOLLOW | _CLOEXEC | _NONBLOCK | _NOCTTY
    try:
        fd = os.open(abs_p, flags)
    except OSError as exc:
        raise Phase5SecurityVerifyError(stage, f"cannot open {os.path.basename(abs_p)}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Phase5SecurityVerifyError(stage, f"not a regular file: {os.path.basename(abs_p)}")
        if (st.st_mode & 0o444) == 0:
            raise Phase5SecurityVerifyError(stage, f"file is unreadable (mode 0000): {os.path.basename(abs_p)}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _read_small_regular(path: str, max_bytes: int, stage: str) -> bytes:
    fd, st = _open_regular_nofollow(path, stage)
    try:
        if st.st_size > max_bytes:
            raise Phase5SecurityVerifyError(
                stage, f"{os.path.basename(path)} exceeds {max_bytes} bytes"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise Phase5SecurityVerifyError(
                    stage, f"{os.path.basename(path)} exceeded {max_bytes} bytes while reading"
                )
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _stream_sha256_fd(fd: int, size_bytes: int, stage: str) -> str:
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = size_bytes
    while remaining > 0:
        buf = os.read(fd, min(_HASH_CHUNK_BYTES, remaining))
        if not buf:
            raise Phase5SecurityVerifyError(stage, "unexpected EOF while hashing ISO")
        h.update(buf)
        remaining -= len(buf)
    if os.read(fd, 1):
        raise Phase5SecurityVerifyError(stage, "file grew while hashing ISO")
    return h.hexdigest()


def _parse_sha256_lines(text: str, stage: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise Phase5SecurityVerifyError(stage, f"malformed sha256 line: {line!r}")
        digest, rel = parts[0].lower(), parts[1].strip()
        if rel.startswith("*"):
            rel = rel[1:]
        if not _SHA256_HEX_RE.match(digest):
            raise Phase5SecurityVerifyError(stage, f"invalid sha256 hex digest: {digest!r}")
        if (
            not rel
            or rel.startswith("/")
            or "\x00" in rel
            or "\\" in rel
            or ".." in rel.split("/")
        ):
            raise Phase5SecurityVerifyError(stage, f"unsafe relative path in sha256 list: {rel!r}")
        if rel in out:
            raise Phase5SecurityVerifyError(stage, f"duplicate sha256 entry: {rel}")
        out[rel] = digest
    if not out:
        raise Phase5SecurityVerifyError(stage, "sha256 list is empty")
    return out


def _pread_exact(fd: int, offset: int, length: int, file_size: int, stage: str) -> bytes:
    if offset < 0 or length < 0 or offset + length > file_size:
        raise Phase5SecurityVerifyError(
            stage, f"out-of-bounds read offset={offset} len={length} size={file_size}"
        )
    out = bytearray()
    pos = offset
    rem = length
    while rem > 0:
        chunk = os.pread(fd, min(_HASH_CHUNK_BYTES, rem), pos)
        if not chunk:
            raise Phase5SecurityVerifyError(stage, f"truncated read at offset={pos}")
        out.extend(chunk)
        pos += len(chunk)
        rem -= len(chunk)
    return bytes(out)


def _sha256_range(fd: int, offset: int, length: int, file_size: int, stage: str) -> str:
    if offset < 0 or length < 0 or offset + length > file_size:
        raise Phase5SecurityVerifyError(
            stage, f"out-of-bounds hash range offset={offset} len={length} size={file_size}"
        )
    h = hashlib.sha256()
    pos = offset
    rem = length
    while rem > 0:
        chunk = os.pread(fd, min(_HASH_CHUNK_BYTES, rem), pos)
        if not chunk:
            raise Phase5SecurityVerifyError(stage, f"truncated read while hashing offset={pos}")
        h.update(chunk)
        pos += len(chunk)
        rem -= len(chunk)
    return h.hexdigest()


def _parse_iso9660_tree(fd: int, file_size: int) -> tuple[str, dict[str, tuple[int, int]]]:
    """Parse protective MBR, GPT header, ISO9660 PVD, El Torito BRVD, and directory tree."""
    if file_size < 18 * _ISO_SECTOR_BYTES:
        raise Phase5SecurityVerifyError("iso_format", "ISO image too small for UEFI hybrid headers")

    mbr = _pread_exact(fd, 0, 512, file_size, "iso_mbr")
    if mbr[510:512] != b"\x55\xaa":
        raise Phase5SecurityVerifyError("iso_mbr", "missing protective MBR 0x55AA signature")

    gpt_hdr = _pread_exact(fd, 512, 512, file_size, "iso_gpt")
    if gpt_hdr[0:8] != b"EFI PART":
        raise Phase5SecurityVerifyError("iso_gpt", "missing GPT 'EFI PART' signature")

    pvd = _pread_exact(fd, 16 * _ISO_SECTOR_BYTES, _ISO_SECTOR_BYTES, file_size, "iso_pvd")
    if pvd[0] != 1 or pvd[1:6] != b"CD001":
        raise Phase5SecurityVerifyError("iso_pvd", "missing ISO9660 Primary Volume Descriptor")
    vol_id = pvd[40:72].decode("ascii", "replace").strip()

    brvd = _pread_exact(fd, 17 * _ISO_SECTOR_BYTES, _ISO_SECTOR_BYTES, file_size, "iso_eltorito")
    if brvd[0] != 0 or brvd[1:6] != b"CD001" or not brvd[7:39].startswith(b"EL TORITO SPECIFICATION"):
        raise Phase5SecurityVerifyError("iso_eltorito", "missing El Torito UEFI boot record")

    root_rec = pvd[156 : 156 + 34]
    root_lba = struct.unpack_from("<I", root_rec, 2)[0]
    root_len = struct.unpack_from("<I", root_rec, 10)[0]
    if root_lba == 0 or root_len == 0 or root_len > (1 << 20):
        raise Phase5SecurityVerifyError("iso_dir", "invalid ISO9660 root directory extent")

    files: dict[str, tuple[int, int]] = {}
    visited_dirs: set[tuple[int, int]] = set()

    def _walk_dir(lba: int, length: int, prefix: str, depth: int) -> None:
        if depth > 16:
            raise Phase5SecurityVerifyError("iso_dir", "ISO9660 directory nesting too deep")
        if (lba, length) in visited_dirs:
            raise Phase5SecurityVerifyError("iso_dir", "ISO9660 directory cycle detected")
        visited_dirs.add((lba, length))
        data = _pread_exact(fd, lba * _ISO_SECTOR_BYTES, length, file_size, "iso_dir")
        pos = 0
        while pos < len(data):
            rec_len = data[pos]
            if rec_len == 0:
                pos = ((pos // _ISO_SECTOR_BYTES) + 1) * _ISO_SECTOR_BYTES
                continue
            if rec_len < 34 or pos + rec_len > len(data):
                raise Phase5SecurityVerifyError("iso_dir", "corrupt ISO9660 directory record")
            rec = data[pos : pos + rec_len]
            e_lba = struct.unpack_from("<I", rec, 2)[0]
            e_len = struct.unpack_from("<I", rec, 10)[0]
            flags = rec[25]
            name_len = rec[32]
            if 33 + name_len > len(rec):
                raise Phase5SecurityVerifyError("iso_dir", "corrupt ISO9660 filename length")
            raw_name = rec[33 : 33 + name_len]

            # Parse Rock Ridge NM entries if present.
            su_off = 33 + name_len + (1 if name_len % 2 == 0 else 0)
            rr_parts: list[bytes] = []
            sp = su_off
            while sp + 4 <= len(rec):
                sig = rec[sp : sp + 2]
                slen = rec[sp + 2]
                if slen < 4 or sp + slen > len(rec):
                    break
                if sig == b"NM" and slen >= 5:
                    rr_parts.append(rec[sp + 5 : sp + slen])
                sp += slen

            pos += rec_len
            if raw_name in (b"\x00", b"\x01"):
                continue
            if rr_parts:
                name = b"".join(rr_parts).decode("utf-8", "strict")
            else:
                name = raw_name.decode("ascii", "strict").split(";")[0]
                if name.endswith("."):
                    name = name[:-1]
            if not name or "/" in name or "\\" in name or name in (".", "..") or "\x00" in name:
                raise Phase5SecurityVerifyError("iso_dir", f"unsafe ISO9660 entry name: {name!r}")

            rel = f"{prefix}/{name}" if prefix else name
            is_dir = bool(flags & 2)
            if is_dir:
                if e_len > (1 << 20):
                    raise Phase5SecurityVerifyError("iso_dir", f"oversized directory {rel}")
                _walk_dir(e_lba, e_len, rel, depth + 1)
            else:
                byte_off = e_lba * _ISO_SECTOR_BYTES
                if byte_off + e_len > file_size:
                    raise Phase5SecurityVerifyError("iso_dir", f"extent out of bounds for {rel}")
                if rel in files:
                    raise Phase5SecurityVerifyError("iso_dir", f"duplicate ISO9660 path: {rel}")
                files[rel] = (byte_off, e_len)

    _walk_dir(root_lba, root_len, "", 0)
    return vol_id, files


def _parse_fat32_esp(
    fd: int, esp_off: int, esp_len: int, file_size: int
) -> tuple[str, dict[str, bytes]]:
    """Parse a FAT32 EFI System Partition image directly from the ISO FD."""
    if esp_len < 65536 or esp_off + esp_len > file_size:
        raise Phase5SecurityVerifyError("esp_fat32", "invalid FAT32 ESP extent")
    bpb = _pread_exact(fd, esp_off, 512, file_size, "esp_fat32")
    if bpb[510:512] != b"\x55\xaa":
        raise Phase5SecurityVerifyError("esp_fat32", "FAT32 ESP missing 0x55AA boot signature")
    bps = struct.unpack_from("<H", bpb, 11)[0]
    spc = bpb[13]
    rsvd = struct.unpack_from("<H", bpb, 14)[0]
    num_fats = bpb[16]
    fatsz32 = struct.unpack_from("<I", bpb, 36)[0]
    root_clus = struct.unpack_from("<I", bpb, 44)[0]
    vol_lbl = bpb[71:82].decode("ascii", "replace").strip()
    fs_type = bpb[82:90].decode("ascii", "replace").strip()
    if (
        bps not in (512, 1024, 2048, 4096)
        or spc == 0
        or (spc & (spc - 1)) != 0
        or num_fats < 1
        or fatsz32 == 0
        or root_clus < 2
        or not fs_type.startswith("FAT32")
    ):
        raise Phase5SecurityVerifyError("esp_fat32", f"invalid FAT32 BPB (type={fs_type!r})")

    fat_off = esp_off + rsvd * bps
    fat_bytes = fatsz32 * bps
    data_off = esp_off + (rsvd + num_fats * fatsz32) * bps
    clus_bytes = spc * bps
    if data_off >= esp_off + esp_len or fat_bytes > (16 << 20):
        raise Phase5SecurityVerifyError("esp_fat32", "FAT32 geometry out of bounds")

    fat_raw = _pread_exact(fd, fat_off, fat_bytes, file_size, "esp_fat32")
    max_clus = len(fat_raw) // 4

    def _next_clus(c: int) -> int | None:
        if c < 2 or c >= max_clus:
            raise Phase5SecurityVerifyError("esp_fat32", f"FAT32 cluster out of range: {c}")
        val = struct.unpack_from("<I", fat_raw, c * 4)[0] & 0x0FFFFFFF
        if val >= 0x0FFFFFF8:
            return None
        if val < 2:
            raise Phase5SecurityVerifyError("esp_fat32", f"corrupt FAT32 cluster link: {val}")
        return val

    def _read_chain(start: int, size_limit: int | None) -> bytes:
        if start == 0:
            return b""
        out = bytearray()
        c: int | None = start
        seen: set[int] = set()
        while c is not None:
            if c in seen:
                raise Phase5SecurityVerifyError("esp_fat32", "FAT32 cluster cycle detected")
            seen.add(c)
            off = data_off + (c - 2) * clus_bytes
            if off + clus_bytes > esp_off + esp_len:
                raise Phase5SecurityVerifyError("esp_fat32", "FAT32 cluster exceeds ESP image")
            out.extend(_pread_exact(fd, off, clus_bytes, file_size, "esp_fat32"))
            if size_limit is not None and len(out) >= size_limit:
                return bytes(out[:size_limit])
            if size_limit is None and len(out) > (4 << 20):
                raise Phase5SecurityVerifyError("esp_fat32", "FAT32 directory exceeds 4 MiB cap")
            c = _next_clus(c)
        return bytes(out[:size_limit] if size_limit is not None else out)

    esp_files: dict[str, bytes] = {}
    visited_dirs: set[int] = set()

    def _walk_fat_dir(clus: int, prefix: str, depth: int) -> None:
        if depth > 12:
            raise Phase5SecurityVerifyError("esp_fat32", "FAT32 directory nesting too deep")
        if clus in visited_dirs:
            raise Phase5SecurityVerifyError("esp_fat32", "FAT32 directory cycle detected")
        visited_dirs.add(clus)
        raw = _read_chain(clus, None)
        lfn_parts: dict[int, str] = {}
        for off in range(0, len(raw), 32):
            ent = raw[off : off + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = ent[11]
            if attr == 0x0F:
                seq = ent[0] & 0x1F
                chars = ent[1:11] + ent[14:26] + ent[28:32]
                seg = chars.decode("utf-16-le", "ignore").split("\x00")[0].rstrip("\uffff")
                lfn_parts[seq] = seg
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            if lfn_parts:
                name = "".join(lfn_parts[k] for k in sorted(lfn_parts))
                lfn_parts.clear()
            else:
                base = ent[0:8].decode("ascii", "replace").rstrip()
                ext = ent[8:11].decode("ascii", "replace").rstrip()
                name = f"{base}.{ext}" if ext else base
            if name in (".", ".."):
                continue
            if not name or "/" in name or "\\" in name or "\x00" in name:
                raise Phase5SecurityVerifyError("esp_fat32", f"unsafe FAT32 entry name: {name!r}")
            hi = struct.unpack_from("<H", ent, 20)[0]
            lo = struct.unpack_from("<H", ent, 26)[0]
            start = (hi << 16) | lo
            size = struct.unpack_from("<I", ent, 28)[0]
            rel = f"{prefix}/{name}" if prefix else name
            if attr & 0x10:
                _walk_fat_dir(start, rel, depth + 1)
            else:
                if size > (256 << 20):
                    raise Phase5SecurityVerifyError("esp_fat32", f"oversized ESP file: {rel}")
                key = rel.lower()
                if key in esp_files:
                    raise Phase5SecurityVerifyError("esp_fat32", f"duplicate ESP path: {rel}")
                esp_files[key] = _read_chain(start, size)

    _walk_fat_dir(root_clus, "", 0)
    return vol_lbl, esp_files


def _inspect_pe32plus_efi(data: bytes, rel_path: str) -> dict[str, Any]:
    """Validate PE32+ EFI binary headers and detect PE/COFF Authenticode Security Directory."""
    if len(data) < 0x100 or data[0:2] != b"MZ":
        raise Phase5SecurityVerifyError("efi_pe_header", f"{rel_path}: missing MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 + 240 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise Phase5SecurityVerifyError("efi_pe_header", f"{rel_path}: missing PE signature")
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic != 0x20B or opt_size < 144:
        raise Phase5SecurityVerifyError("efi_pe_header", f"{rel_path}: not a PE32+ (64-bit) EFI binary")
    num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
    authenticode_present = False
    if num_rvas >= 5 and opt_off + 112 + 40 <= len(data):
        sec_off, sec_sz = struct.unpack_from("<II", data, opt_off + 112 + (4 * 8))
        if sec_off > 0 and sec_sz >= 8:
            if sec_off + sec_sz > len(data):
                raise Phase5SecurityVerifyError(
                    "efi_authenticode", f"{rel_path}: Authenticode Security Directory out of bounds"
                )
            dw_len, _w_rev, w_cert_type = struct.unpack_from("<IHH", data, sec_off)
            if dw_len < 8 or dw_len > sec_sz or w_cert_type != 0x0002:
                raise Phase5SecurityVerifyError(
                    "efi_authenticode", f"{rel_path}: invalid WIN_CERTIFICATE entry"
                )
            authenticode_present = True
    return {
        "path": rel_path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "pe32plus_valid": True,
        "authenticode_present": authenticode_present,
    }


def _audit_text_no_secrets(label: str, text: str, *, allow_version_quads: bool = False) -> None:
    if allow_version_quads:
        findings: list[str] = []
        for pat_name, rx in (
            ("pem_private_key", lut._PEM_PRIVATE_KEY_RE),
            ("url_userinfo", lut._URL_USERINFO_RE),
            ("token_prefix", lut._TOKEN_PREFIX_RE),
            ("auth_header", lut._AUTH_HEADER_RE),
            ("secret_kv", lut._SECRET_KV_RE),
            ("email", lut._EMAIL_RE),
            ("unix_home", lut._UNIX_HOME_RE),
            ("win_home", lut._WIN_HOME_RE),
            ("recovery_key", gate.RECOVERY_KEY_RE),
            ("luks_secret_line", gate.LUKS_SECRET_LINE_RE),
        ):
            if rx.search(text):
                findings.append(pat_name)
        if findings:
            raise Phase5SecurityVerifyError(
                "secret_leakage", f"secret/PII pattern detected in {label}: {findings}"
            )
        return
    leaks = gate.audit_installer_log_no_secrets(text)
    if leaks:
        raise Phase5SecurityVerifyError(
            "secret_leakage", f"secret/PII pattern detected in {label}: {leaks}"
        )


def _live_iso_sig_payload_from_receipt(receipt_body: dict[str, Any]) -> dict[str, Any]:
    arts = receipt_body["boot_artifacts"]
    return {
        "schema": LIVE_ISO_SIG_PAYLOAD_SCHEMA,
        "iso_name": receipt_body["iso_name"],
        "iso_sha256": receipt_body["iso_sha256"],
        "iso_size_bytes": receipt_body["iso_size_bytes"],
        "manifest_sha256": receipt_body["manifest_sha256"],
        "efi_loader_sha256": arts["efi_loader"]["sha256"],
        "kernel_sha256": arts["kernel"]["sha256"],
        "initramfs_sha256": arts["initramfs"]["sha256"],
    }


def sign_live_iso_artifact(
    iso_path: str,
    *,
    key_id: str,
    sign_fn: Any,
    sha256_path: str | None = None,
    out_sig_path: str | None = None,
    require_authenticode: bool = False,
) -> dict[str, Any]:
    """Verify a Live ISO and emit a deterministic Ed25519 signature pinning its digests."""
    receipt = verify_live_iso_artifact(
        iso_path,
        sha256_path=sha256_path,
        require_authenticode=require_authenticode,
    )
    payload = _live_iso_sig_payload_from_receipt(receipt)
    sig_bytes = sign_fn(LIVE_ISO_SIG_DOMAIN + _canonical_json_bytes(payload))
    if not isinstance(sig_bytes, (bytes, bytearray)) or len(sig_bytes) != 64:
        raise Phase5SecurityVerifyError("iso_sign", "sign_fn must return a 64-byte Ed25519 signature")
    sig_doc: dict[str, Any] = {
        "format": 1,
        "magic": LIVE_ISO_SIG_MAGIC,
        "key_id": key_id,
        "payload": payload,
        "sig_b64": base64.b64encode(bytes(sig_bytes)).decode("ascii"),
    }
    if out_sig_path is not None:
        abs_out = _reject_unsafe_path(out_sig_path, "iso_sign")
        try:
            gate._atomic_write_nofollow(
                os.path.dirname(abs_out),
                os.path.basename(abs_out),
                _canonical_json_bytes(sig_doc),
                mode=0o644,
            )
        except gate.InstallerSecurityGateError as exc:
            raise Phase5SecurityVerifyError("iso_sign", str(exc)) from exc
    return sig_doc


def verify_live_iso_artifact(
    iso_path: str,
    *,
    sha256_path: str | None = None,
    sig_path: str | None = None,
    keys: dict[str, bytes] | None = None,
    require_signature: bool = False,
    require_authenticode: bool = False,
    out_receipt_path: str | None = None,
) -> dict[str, Any]:
    """Verify a built WCOS Live ISO + .sha256 sidecar + FAT32 ESP EFI hashes end-to-end.

    Fail-closed, host-only, zero network imports, zero external tool subprocesses.
    """
    abs_iso = _reject_unsafe_path(iso_path, "iso_path")
    iso_name = os.path.basename(abs_iso)
    sidecar = sha256_path if sha256_path is not None else f"{abs_iso}.sha256"

    # 1. Read & validate .sha256 sidecar before trusting the ISO.
    sidecar_text = _read_small_regular(sidecar, _MAX_SIDECAR_BYTES, "iso_sha256_sidecar").decode(
        "utf-8", "strict"
    )
    _audit_text_no_secrets("iso_sha256_sidecar", sidecar_text)
    sidecar_map = _parse_sha256_lines(sidecar_text, "iso_sha256_sidecar")
    if len(sidecar_map) != 1 or iso_name not in sidecar_map:
        raise Phase5SecurityVerifyError(
            "iso_sha256_sidecar",
            f"sidecar must pin exactly {iso_name!r}, got {sorted(sidecar_map)}",
        )
    expected_iso_sha = sidecar_map[iso_name]

    # 2. Open ISO with O_NOFOLLOW, verify exact SHA-256 against sidecar, parse ISO9660 + ESP.
    fd, st = _open_regular_nofollow(abs_iso, "iso_open")
    try:
        iso_size = st.st_size
        actual_iso_sha = _stream_sha256_fd(fd, iso_size, "iso_sha256")
        if not hmac.compare_digest(actual_iso_sha, expected_iso_sha):
            raise Phase5SecurityVerifyError(
                "iso_sha256",
                f"ISO digest mismatch: expected {expected_iso_sha}, got {actual_iso_sha}",
            )

        vol_id, iso_files = _parse_iso9660_tree(fd, iso_size)
        if vol_id != "WCOS_LIVE":
            raise Phase5SecurityVerifyError("iso_pvd", f"unexpected ISO volume_id: {vol_id!r}")

        # 3. Read & validate live/WCOS_LIVE_MANIFEST.json.
        if "live/WCOS_LIVE_MANIFEST.json" not in iso_files:
            raise Phase5SecurityVerifyError("iso_manifest", "missing live/WCOS_LIVE_MANIFEST.json")
        m_off, m_len = iso_files["live/WCOS_LIVE_MANIFEST.json"]
        if m_len > _MAX_TEXT_AUDIT_BYTES:
            raise Phase5SecurityVerifyError("iso_manifest", "WCOS_LIVE_MANIFEST.json exceeds 1 MiB")
        manifest_raw = _pread_exact(fd, m_off, m_len, iso_size, "iso_manifest")
        manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
        manifest_text = manifest_raw.decode("utf-8", "strict")
        _audit_text_no_secrets("live/WCOS_LIVE_MANIFEST.json", manifest_text)
        try:
            manifest = json.loads(manifest_text, object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
        except (ValueError, json.JSONDecodeError) as exc:
            raise Phase5SecurityVerifyError("iso_manifest", f"invalid manifest JSON: {exc}") from exc
        if not isinstance(manifest, dict):
            raise Phase5SecurityVerifyError("iso_manifest", "manifest root must be a JSON object")
        if manifest.get("schema") != "wcos-live-iso-manifest-v1":
            raise Phase5SecurityVerifyError(
                "iso_manifest", f"unexpected manifest schema: {manifest.get('schema')!r}"
            )
        if manifest.get("offline_only") is not True:
            raise Phase5SecurityVerifyError("iso_offline", "manifest offline_only must be true")
        if manifest.get("hybrid_gpt_uefi") is not True:
            raise Phase5SecurityVerifyError("iso_manifest", "manifest hybrid_gpt_uefi must be true")
        if manifest.get("volume_id") != "WCOS_LIVE":
            raise Phase5SecurityVerifyError("iso_manifest", "manifest volume_id mismatch")
        if manifest.get("iso_name") != iso_name:
            raise Phase5SecurityVerifyError(
                "iso_manifest",
                f"manifest iso_name {manifest.get('iso_name')!r} != {iso_name!r}",
            )

        # Verify manifest boot_entries enforce offline-only & zero network boot flags.
        boot_entries = manifest.get("boot_entries")
        if not isinstance(boot_entries, list) or len(boot_entries) < 2:
            raise Phase5SecurityVerifyError("iso_boot_entries", "manifest boot_entries missing")
        for ent in boot_entries:
            if not isinstance(ent, dict):
                raise Phase5SecurityVerifyError("iso_boot_entries", "boot entry must be an object")
            opts = ent.get("options", "")
            if not isinstance(opts, str) or "wcos.offline=1" not in opts.split():
                raise Phase5SecurityVerifyError(
                    "iso_offline", f"boot entry {ent.get('id')!r} missing wcos.offline=1"
                )
            if _FORBIDDEN_NET_BOOT_RE.search(opts):
                raise Phase5SecurityVerifyError(
                    "iso_offline", f"boot entry {ent.get('id')!r} contains forbidden network flag"
                )

        # 4. Verify live/SHA256SUMS covers every file under EFI/ and live/ with exact SHA-256.
        if "live/SHA256SUMS" not in iso_files:
            raise Phase5SecurityVerifyError("iso_sha256sums", "missing live/SHA256SUMS")
        s_off, s_len = iso_files["live/SHA256SUMS"]
        if s_len > _MAX_TEXT_AUDIT_BYTES:
            raise Phase5SecurityVerifyError("iso_sha256sums", "live/SHA256SUMS exceeds 1 MiB")
        sums_text = _pread_exact(fd, s_off, s_len, iso_size, "iso_sha256sums").decode(
            "utf-8", "strict"
        )
        _audit_text_no_secrets("live/SHA256SUMS", sums_text)
        sums_map = _parse_sha256_lines(sums_text, "iso_sha256sums")

        expected_iso_entries = sorted(
            p for p in iso_files
            if (p.startswith("EFI/") or p.startswith("live/")) and p != "live/SHA256SUMS"
        )
        if sorted(sums_map.keys()) != expected_iso_entries:
            raise Phase5SecurityVerifyError(
                "iso_sha256sums",
                f"live/SHA256SUMS file set mismatch: listed={sorted(sums_map)} actual={expected_iso_entries}",
            )
        for rel, expected_dig in sums_map.items():
            f_off, f_len = iso_files[rel]
            got_dig = _sha256_range(fd, f_off, f_len, iso_size, "iso_sha256sums")
            if not hmac.compare_digest(got_dig, expected_dig):
                raise Phase5SecurityVerifyError(
                    "iso_sha256sums", f"digest mismatch for {rel}: expected {expected_dig}, got {got_dig}"
                )

        # Verify embedded tester-bundle MANIFEST.sha256 & secret-audit text files if present.
        tb_manifest_path = "live/tester-bundle/MANIFEST.sha256"
        if tb_manifest_path in iso_files:
            tb_off, tb_len = iso_files[tb_manifest_path]
            tb_text = _pread_exact(fd, tb_off, tb_len, iso_size, "tester_bundle").decode(
                "utf-8", "strict"
            )
            _audit_text_no_secrets(tb_manifest_path, tb_text)
            tb_map = _parse_sha256_lines(tb_text, "tester_bundle")
            for tb_rel, tb_dig in tb_map.items():
                full_tb = f"live/tester-bundle/{tb_rel}"
                if full_tb not in iso_files:
                    raise Phase5SecurityVerifyError(
                        "tester_bundle", f"missing tester-bundle file {full_tb}"
                    )
                fo, fl = iso_files[full_tb]
                got_tb = _sha256_range(fd, fo, fl, iso_size, "tester_bundle")
                if not hmac.compare_digest(got_tb, tb_dig):
                    raise Phase5SecurityVerifyError(
                        "tester_bundle", f"tester-bundle digest mismatch for {full_tb}"
                    )
                if fl <= _MAX_TEXT_AUDIT_BYTES and full_tb.endswith((".json", ".md", ".txt", ".sha256")):
                    _audit_text_no_secrets(
                        full_tb,
                        _pread_exact(fd, fo, fl, iso_size, "tester_bundle").decode("utf-8", "strict"),
                        allow_version_quads=True,
                    )

        # 5. Parse FAT32 ESP inside EFI/wcos/efiboot.img and verify EFI + kernel + initramfs + loader configs.
        if "EFI/wcos/efiboot.img" not in iso_files:
            raise Phase5SecurityVerifyError("esp_fat32", "missing EFI/wcos/efiboot.img in ISO")
        esp_off, esp_len = iso_files["EFI/wcos/efiboot.img"]
        esp_label, esp_files = _parse_fat32_esp(fd, esp_off, esp_len, iso_size)

        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, dict):
            raise Phase5SecurityVerifyError("iso_manifest", "manifest artifacts must be an object")
        verified_boot_artifacts: dict[str, dict[str, Any]] = {}
        for role in ("efi_loader", "kernel", "initramfs"):
            spec = artifacts.get(role)
            if not isinstance(spec, dict):
                raise Phase5SecurityVerifyError("iso_manifest", f"missing artifact spec for {role}")
            rel = spec.get("rel_path")
            exp_sha = spec.get("sha256")
            exp_sz = spec.get("size_bytes")
            if (
                not isinstance(rel, str)
                or not isinstance(exp_sha, str)
                or not _SHA256_HEX_RE.match(exp_sha)
                or not isinstance(exp_sz, int)
                or isinstance(exp_sz, bool)
                or exp_sz <= 0
            ):
                raise Phase5SecurityVerifyError("iso_manifest", f"invalid artifact spec for {role}")
            esp_key = rel.lower()
            if esp_key not in esp_files:
                raise Phase5SecurityVerifyError("esp_artifact", f"missing {rel} inside FAT32 ESP")
            blob = esp_files[esp_key]
            if len(blob) != exp_sz:
                raise Phase5SecurityVerifyError(
                    "esp_artifact", f"{rel}: size mismatch expected={exp_sz} got={len(blob)}"
                )
            got_sha = hashlib.sha256(blob).hexdigest()
            if not hmac.compare_digest(got_sha, exp_sha):
                raise Phase5SecurityVerifyError(
                    "esp_artifact", f"{rel}: sha256 mismatch expected={exp_sha} got={got_sha}"
                )
            verified_boot_artifacts[role] = {
                "rel_path": rel,
                "sha256": got_sha,
                "size_bytes": len(blob),
            }

        # Optional rootfs_squashfs in ISO root.
        if "rootfs_squashfs" in artifacts:
            sq = artifacts["rootfs_squashfs"]
            if not isinstance(sq, dict) or not isinstance(sq.get("rel_path"), str):
                raise Phase5SecurityVerifyError("iso_manifest", "invalid rootfs_squashfs spec")
            sq_rel = sq["rel_path"]
            if sq_rel not in iso_files:
                raise Phase5SecurityVerifyError("iso_artifact", f"missing {sq_rel} in ISO")
            sq_off, sq_len = iso_files[sq_rel]
            if sq_len != sq.get("size_bytes"):
                raise Phase5SecurityVerifyError("iso_artifact", f"{sq_rel}: size mismatch")
            sq_sha = _sha256_range(fd, sq_off, sq_len, iso_size, "iso_artifact")
            if not hmac.compare_digest(sq_sha, str(sq.get("sha256", ""))):
                raise Phase5SecurityVerifyError("iso_artifact", f"{sq_rel}: sha256 mismatch")
            verified_boot_artifacts["rootfs_squashfs"] = {
                "rel_path": sq_rel,
                "sha256": sq_sha,
                "size_bytes": sq_len,
            }

        # 6. Secure Boot EFI binary checks across every .efi file in the ESP.
        allowed_efi_paths = {
            verified_boot_artifacts["efi_loader"]["rel_path"].lower(),
            "efi/systemd/systemd-bootx64.efi",
        }
        efi_loader_sha = verified_boot_artifacts["efi_loader"]["sha256"]
        efi_binaries: list[dict[str, Any]] = []
        for esp_key in sorted(esp_files):
            if not esp_key.endswith(".efi"):
                continue
            if esp_key not in allowed_efi_paths:
                raise Phase5SecurityVerifyError(
                    "unlisted_efi_binary", f"unlisted .efi binary in ESP: {esp_key}"
                )
            efi_info = _inspect_pe32plus_efi(esp_files[esp_key], esp_key)
            if not hmac.compare_digest(efi_info["sha256"], efi_loader_sha):
                raise Phase5SecurityVerifyError(
                    "efi_hash_mismatch",
                    f"{esp_key}: sha256 {efi_info['sha256']} != pinned efi_loader {efi_loader_sha}",
                )
            if require_authenticode and not efi_info["authenticode_present"]:
                raise Phase5SecurityVerifyError(
                    "efi_authenticode_missing",
                    f"{esp_key}: PE/COFF Authenticode Security Directory missing",
                )
            efi_binaries.append(efi_info)
        if not efi_binaries:
            raise Phase5SecurityVerifyError("efi_missing", "no .efi binaries found in FAT32 ESP")

        # 7. Verify ESP loader.conf & boot entry configs enforce editor no, wcos.offline=1, zero secrets.
        if "loader/loader.conf" not in esp_files:
            raise Phase5SecurityVerifyError("esp_loader_conf", "missing loader/loader.conf in ESP")
        loader_conf = esp_files["loader/loader.conf"].decode("utf-8", "strict")
        _audit_text_no_secrets("esp:loader/loader.conf", loader_conf)
        loader_lines = [" ".join(ln.strip().split()) for ln in loader_conf.splitlines() if ln.strip()]
        if "editor no" not in loader_lines or "editor yes" in loader_lines:
            raise Phase5SecurityVerifyError(
                "esp_loader_conf", "loader/loader.conf must set 'editor no'"
            )

        for entry_key in ("loader/entries/wcos-try.conf", "loader/entries/wcos-install.conf"):
            if entry_key not in esp_files:
                raise Phase5SecurityVerifyError("esp_boot_entry", f"missing {entry_key} in ESP")
            entry_text = esp_files[entry_key].decode("utf-8", "strict")
            _audit_text_no_secrets(f"esp:{entry_key}", entry_text)
            opt_lines = [
                ln.strip().split(None, 1)[1]
                for ln in entry_text.splitlines()
                if ln.strip().startswith("options ")
            ]
            if len(opt_lines) != 1 or "wcos.offline=1" not in opt_lines[0].split():
                raise Phase5SecurityVerifyError(
                    "esp_offline", f"{entry_key} must specify wcos.offline=1 in options"
                )
            if _FORBIDDEN_NET_BOOT_RE.search(opt_lines[0]):
                raise Phase5SecurityVerifyError(
                    "esp_offline", f"{entry_key} contains forbidden network boot flag"
                )

        # 8. Assemble receipt body and verify optional Ed25519 detached signature pinning.
        body: dict[str, Any] = {
            "schema": LIVE_ISO_RECEIPT_SCHEMA,
            "status": "PASS",
            "iso_name": iso_name,
            "iso_sha256": actual_iso_sha,
            "iso_size_bytes": iso_size,
            "sha256_sidecar_verified": True,
            "hybrid_uefi_gpt_verified": True,
            "volume_id": vol_id,
            "esp_volume_label": esp_label,
            "manifest_version": str(manifest.get("version", "")),
            "manifest_sha256": manifest_sha,
            "iso_sha256sums_verified": True,
            "esp_verified": True,
            "efi_binaries": efi_binaries,
            "all_efi_authenticode_present": all(b["authenticode_present"] for b in efi_binaries),
            "boot_artifacts": verified_boot_artifacts,
            "offline_boot_verified": True,
            "editor_disabled": True,
            "zero_network_egress": True,
            "zero_secret_leakage_verified": True,
            "signature_verified": False,
            "signing_key_id": None,
        }

        if sig_path is not None or require_signature:
            if sig_path is None or keys is None:
                raise Phase5SecurityVerifyError(
                    "signature_required", "Ed25519 signature path and trusted keys are required"
                )
            sig_raw = _read_small_regular(sig_path, _MAX_SIG_BYTES, "iso_signature").decode(
                "utf-8", "strict"
            )
            _audit_text_no_secrets("iso_signature", sig_raw)
            try:
                sig_doc = json.loads(sig_raw, object_pairs_hook=defs._no_dups, parse_constant=_reject_constant)
            except (ValueError, json.JSONDecodeError) as exc:
                raise Phase5SecurityVerifyError("iso_signature", f"invalid signature JSON: {exc}") from exc
            if (
                not isinstance(sig_doc, dict)
                or sig_doc.get("format") != 1
                or sig_doc.get("magic") != LIVE_ISO_SIG_MAGIC
            ):
                raise Phase5SecurityVerifyError("iso_signature", "invalid Live ISO signature envelope")
            kid = sig_doc.get("key_id")
            if not isinstance(kid, str) or kid not in keys:
                raise Phase5SecurityVerifyError("iso_signature", f"untrusted signing key_id: {kid!r}")
            expected_payload = _live_iso_sig_payload_from_receipt(body)
            if sig_doc.get("payload") != expected_payload:
                raise Phase5SecurityVerifyError(
                    "iso_signature", "signed payload digests do not match verified Live ISO"
                )
            try:
                sig_bytes = base64.b64decode(sig_doc.get("sig_b64", ""), validate=True)
            except Exception as exc:
                raise Phase5SecurityVerifyError("iso_signature", f"invalid base64 signature: {exc}") from exc
            if len(sig_bytes) != 64:
                raise Phase5SecurityVerifyError("iso_signature", "Ed25519 signature must be 64 bytes")
            msg = LIVE_ISO_SIG_DOMAIN + _canonical_json_bytes(expected_payload)
            if not defs.ed25519_verify(keys[kid], sig_bytes, msg):
                raise Phase5SecurityVerifyError("iso_signature", "Ed25519 signature verification failed")
            body["signature_verified"] = True
            body["signing_key_id"] = kid

        body_sha256 = hashlib.sha256(_canonical_json_bytes(body)).hexdigest()
        receipt = dict(body)
        receipt["receipt_sha256"] = body_sha256

        receipt_bytes = _canonical_json_bytes(receipt)
        _audit_text_no_secrets("live_iso_receipt", receipt_bytes.decode("utf-8"))

        if out_receipt_path is not None:
            abs_out = _reject_unsafe_path(out_receipt_path, "write_receipt")
            try:
                gate._atomic_write_nofollow(
                    os.path.dirname(abs_out),
                    os.path.basename(abs_out),
                    receipt_bytes,
                    mode=0o600,
                )
            except gate.InstallerSecurityGateError as exc:
                raise Phase5SecurityVerifyError("write_receipt", str(exc)) from exc

        return receipt
    finally:
        os.close(fd)


def _make_synthetic_pe32plus() -> bytes:
    pe_off = 0x80
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 20, 240)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    buf[0x1D0:0x1D8] = b"WCOS-EFI"
    cert_off = len(buf)
    cert_payload = b"SYNTHETIC-PKCS7-BLOB" * 4
    cert_blob = struct.pack("<IHH", 8 + len(cert_payload), 0x0200, 0x0002) + cert_payload
    struct.pack_into("<II", buf, opt_off + 112 + (4 * 8), cert_off, len(cert_blob))
    buf.extend(cert_blob)
    return bytes(buf)


def _generate_temp_ed25519_key(work_dir: str) -> tuple[str, bytes, Any]:
    """Generate an ephemeral Ed25519 keypair via openssl for offline self-check."""
    priv_pem = os.path.join(work_dir, "ephemeral.pem")
    pub_der = os.path.join(work_dir, "ephemeral.pub.der")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv_pem],
        check=True, capture_output=True,
    )
    try:
        os.chmod(priv_pem, 0o600)
    except OSError as chmod_err:
        if chmod_err.errno not in (errno.EPERM, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
            raise
    subprocess.run(
        ["openssl", "pkey", "-in", priv_pem, "-pubout", "-outform", "DER", "-out", pub_der],
        check=True, capture_output=True,
    )
    with open(pub_der, "rb") as f:
        spki = f.read()
    if not spki.startswith(_ED25519_SPKI_PREFIX) or len(spki) != len(_ED25519_SPKI_PREFIX) + 32:
        raise Phase5SecurityVerifyError("self_check_key", "unexpected Ed25519 SPKI DER output")
    pub_raw = spki[len(_ED25519_SPKI_PREFIX):]
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]

    def sign_fn(msg: bytes) -> bytes:
        msg_path = os.path.join(work_dir, f"msg-{secrets.token_hex(4)}.bin")
        sig_path = msg_path + ".sig"
        try:
            with open(msg_path, "wb") as mf:
                mf.write(msg)
            subprocess.run(
                [
                    "openssl", "pkeyutl", "-sign", "-inkey", priv_pem,
                    "-rawin", "-in", msg_path, "-out", sig_path,
                ],
                check=True, capture_output=True,
            )
            with open(sig_path, "rb") as sf:
                return sf.read()
        finally:
            for p in (msg_path, sig_path):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    return key_id, pub_raw, sign_fn


def run_self_check(*, out_receipt_path: str | None = None) -> dict[str, Any]:
    """Run an isolated, host-only end-to-end verification using synthetic fixtures."""
    with tempfile.TemporaryDirectory(prefix="wcos-p5-sec-check-") as td:
        key_id, pub_raw, sign_fn = _generate_temp_ed25519_key(td)
        keys_dir = os.path.join(td, "keys")
        os.makedirs(keys_dir, exist_ok=True)
        with open(os.path.join(keys_dir, f"{key_id}.pub"), "w", encoding="utf-8") as kf:
            kf.write("ed25519 " + base64.b64encode(pub_raw).decode("ascii") + "\n")
        keys = defs.load_keys(keys_dir)

        db_cert_sha = hashlib.sha256(b"wcos-phase5-self-check-uefi-db").hexdigest()
        img_a_bytes = b"WCOS-SLOT-A-ROOTFS-EPOCH-10" * 128
        img_b_bytes = b"WCOS-SLOT-B-ROOTFS-EPOCH-11" * 128

        usb_root = os.path.join(td, "usb")
        os.makedirs(os.path.join(usb_root, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "payload"), exist_ok=True)
        with open(os.path.join(usb_root, "EFI", "BOOT", "BOOTX64.EFI"), "wb") as f:
            f.write(_make_synthetic_pe32plus())
        with open(os.path.join(usb_root, "payload", "wcos-root.img"), "wb") as f:
            f.write(img_a_bytes)

        lut.build_signed_live_usb_manifest(
            usb_root,
            release_version="0.2.0-live",
            security_epoch=10,
            key_id=key_id,
            sign_fn=sign_fn,
            db_cert_sha256=db_cert_sha,
            artifacts_spec=[
                {"role": "efi_bootloader", "rel_path": "EFI/BOOT/BOOTX64.EFI", "pe_signed": True},
                {"role": "installer_image", "rel_path": "payload/wcos-root.img", "pe_signed": False},
            ],
        )

        # Exercise USB error-log PII/secret redaction gate.
        usb_logs_dir = os.path.join(td, "usb-logs")
        os.makedirs(usb_logs_dir, exist_ok=True)
        sample_raw_log = (
            "installer failed on /home/alice/image.img\n"
            "contact=alice@example.com wifi_psk=SecretWifi99 ip=192.168.1.44\n"
        )
        log_res = lut.save_redacted_log_to_usb(
            sample_raw_log, usb_logs_dir, filename="install-error.log"
        )
        with open(log_res["dest"], "r", encoding="utf-8") as lf:
            redacted_text = lf.read()
        if gate.audit_installer_log_no_secrets(redacted_text):
            raise Phase5SecurityVerifyError("usb_log_redaction", "redacted USB log failed audit")

        # Exercise 0600 recovery-key export (fixed deterministic test material).
        rk_dir = os.path.join(td, "recovery-export")
        os.makedirs(rk_dir, exist_ok=True)
        rk_receipt = gate.export_recovery_key(rk_dir, key_bytes=bytes(range(16)))

        # Build signed Slot A (epoch 10) and Slot B (epoch 11) bundles.
        bundle_a = os.path.join(td, "bundle-a")
        bundle_b = os.path.join(td, "bundle-b")
        os.makedirs(bundle_a, exist_ok=True)
        os.makedirs(bundle_b, exist_ok=True)
        with open(os.path.join(bundle_a, "wcos-root.img"), "wb") as f:
            f.write(img_a_bytes)
        with open(os.path.join(bundle_b, "wcos-root.img"), "wb") as f:
            f.write(img_b_bytes)

        iiv.build_signed_image_manifest(
            bundle_a, "wcos-root.img",
            image_version="0.2.0", key_id=key_id, sign_fn=sign_fn, security_epoch=10,
        )
        iiv.build_signed_image_manifest(
            bundle_b, "wcos-root.img",
            image_version="0.2.1", key_id=key_id, sign_fn=sign_fn, security_epoch=11,
        )

        installed_root_a = os.path.join(td, "installed-slot-a.img")
        with open(installed_root_a, "wb") as f:
            f.write(img_a_bytes)

        policy = gate.default_installer_security_policy()
        return verify_phase5_security_chain(
            usb_root=usb_root,
            bundle_a_dir=bundle_a,
            bundle_b_dir=bundle_b,
            keys=keys,
            policy=policy,
            installed_root_a_path=installed_root_a,
            recovery_key_fingerprint_sha256=rk_receipt["key_fingerprint_sha256"],
            usb_log_redaction_verified=True,
            out_receipt_path=out_receipt_path,
        )


def _cmd_verify(args: argparse.Namespace) -> int:
    keys = defs.load_keys(args.keys)
    policy = gate.load_and_validate_policy_file(args.policy)
    receipt = verify_phase5_security_chain(
        usb_root=args.usb_root,
        bundle_a_dir=args.bundle_a,
        bundle_b_dir=args.bundle_b,
        keys=keys,
        policy=policy,
        installed_root_a_path=args.installed_root_a,
        downgrade_bundle_dir=args.downgrade_bundle,
        recovery_key_fingerprint_sha256=args.recovery_key_fingerprint,
        usb_log_redaction_verified=args.usb_log_redaction_verified,
        out_receipt_path=args.out_receipt,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        ab = receipt["ab_chain"]
        print(
            f"PHASE5-SECURITY-CHAIN: PASS "
            f"(epoch={ab['slot_a_epoch']}->{ab['slot_b_epoch']}, "
            f"rollback=slot-{ab['exhausted_counter_rollback_slot']}, "
            f"receipt={receipt['receipt_sha256'][:16]}...)"
        )
    return 0


def _load_ed25519_pem_signer(privkey_pem_path: str) -> tuple[str, Any]:
    """Load an Ed25519 private key PEM via openssl (offline, O_NOFOLLOW) and return (key_id, sign_fn)."""
    fd, _st = _open_regular_nofollow(privkey_pem_path, "iso_sign_key")
    os.close(fd)
    abs_pem = os.path.abspath(privkey_pem_path)
    pub_res = subprocess.run(
        ["openssl", "pkey", "-in", abs_pem, "-pubout", "-outform", "DER"],
        capture_output=True,
        check=False,
    )
    if pub_res.returncode != 0:
        raise Phase5SecurityVerifyError("iso_sign_key", "failed to derive Ed25519 public key from PEM")
    spki = pub_res.stdout
    if not spki.startswith(_ED25519_SPKI_PREFIX) or len(spki) != len(_ED25519_SPKI_PREFIX) + 32:
        raise Phase5SecurityVerifyError("iso_sign_key", "PEM is not an Ed25519 private key")
    pub_raw = spki[len(_ED25519_SPKI_PREFIX) :]
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]

    def sign_fn(msg: bytes) -> bytes:
        with tempfile.TemporaryDirectory(prefix="wcos-iso-sign-") as td:
            msg_p = os.path.join(td, "msg.bin")
            sig_p = os.path.join(td, "msg.sig")
            with open(msg_p, "wb") as mf:
                mf.write(msg)
            res = subprocess.run(
                [
                    "openssl", "pkeyutl", "-sign", "-inkey", abs_pem,
                    "-rawin", "-in", msg_p, "-out", sig_p,
                ],
                capture_output=True,
                check=False,
            )
            if res.returncode != 0:
                raise Phase5SecurityVerifyError("iso_sign", "openssl Ed25519 signing failed")
            with open(sig_p, "rb") as sf:
                return sf.read()

    return key_id, sign_fn


def _cmd_sign_iso(args: argparse.Namespace) -> int:
    derived_key_id, sign_fn = _load_ed25519_pem_signer(args.privkey_pem)
    key_id = args.key_id or derived_key_id
    sig_doc = sign_live_iso_artifact(
        args.iso,
        key_id=key_id,
        sign_fn=sign_fn,
        sha256_path=args.sha256,
        out_sig_path=args.out_sig,
        require_authenticode=args.require_authenticode,
    )
    if args.json:
        print(json.dumps(sig_doc, indent=2, sort_keys=True, allow_nan=False))
    else:
        pl = sig_doc["payload"]
        print(
            f"PHASE5-LIVE-ISO-SIGNED: OK "
            f"(iso={pl['iso_name']}, sha256={pl['iso_sha256'][:16]}..., "
            f"key_id={sig_doc['key_id']}, out={args.out_sig})"
        )
    return 0


def _cmd_verify_iso(args: argparse.Namespace) -> int:
    keys = defs.load_keys(args.keys) if args.keys else None
    receipt = verify_live_iso_artifact(
        args.iso,
        sha256_path=args.sha256,
        sig_path=args.sig,
        keys=keys,
        require_signature=args.require_signature,
        require_authenticode=args.require_authenticode,
        out_receipt_path=args.out_receipt,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(
            f"PHASE5-LIVE-ISO-SECURITY: PASS "
            f"(iso={receipt['iso_name']}, sha256={receipt['iso_sha256'][:16]}..., "
            f"efi={len(receipt['efi_binaries'])}, "
            f"authenticode={receipt['all_efi_authenticode_present']}, "
            f"sig={receipt['signature_verified']}, "
            f"receipt={receipt['receipt_sha256'][:16]}...)"
        )
    return 0


def _cmd_self_check(args: argparse.Namespace) -> int:
    receipt = run_self_check(out_receipt_path=args.out_receipt)
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))
    else:
        ab = receipt["ab_chain"]
        print(
            f"PHASE5-SECURITY-CHAIN: PASS "
            f"(self-check, epoch={ab['slot_a_epoch']}->{ab['slot_b_epoch']}, "
            f"rollback=slot-{ab['exhausted_counter_rollback_slot']}, "
            f"receipt={receipt['receipt_sha256'][:16]}...)"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WCOS Phase 5 end-to-end security chain verifier & sign-off receipt emitter"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify explicit Live-USB -> LUKS2 -> Slot B rollback fixtures")
    p_ver.add_argument("--usb-root", required=True)
    p_ver.add_argument("--bundle-a", required=True)
    p_ver.add_argument("--bundle-b", required=True)
    p_ver.add_argument("--keys", required=True)
    p_ver.add_argument("--policy", required=True)
    p_ver.add_argument("--installed-root-a", required=True)
    p_ver.add_argument("--downgrade-bundle", default=None)
    p_ver.add_argument("--recovery-key-fingerprint", default=None)
    p_ver.add_argument("--usb-log-redaction-verified", action="store_true")
    p_ver.add_argument("--out-receipt", default=None)
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_sc = sub.add_parser("self-check", help="Run isolated host-only end-to-end self-check")
    p_sc.add_argument("--out-receipt", default=None)
    p_sc.add_argument("--json", action="store_true")
    p_sc.set_defaults(func=_cmd_self_check)

    p_iso = sub.add_parser(
        "verify-iso",
        help="Verify a built WCOS Live ISO + .sha256 sidecar + FAT32 ESP EFI hashes end-to-end",
    )
    p_iso.add_argument("--iso", required=True, help="Path to built wcos-live-x86_64.iso")
    p_iso.add_argument("--sha256", default=None, help="Path to .sha256 sidecar (default: <iso>.sha256)")
    p_iso.add_argument("--sig", default=None, help="Optional detached Ed25519 signature JSON")
    p_iso.add_argument("--keys", default=None, help="Trusted Ed25519 public keys directory")
    p_iso.add_argument("--require-signature", action="store_true")
    p_iso.add_argument("--require-authenticode", action="store_true")
    p_iso.add_argument("--out-receipt", default=None)
    p_iso.add_argument("--json", action="store_true")
    p_iso.set_defaults(func=_cmd_verify_iso)

    p_sign = sub.add_parser(
        "sign-iso",
        help="Verify a built WCOS Live ISO and emit a detached Ed25519 signature JSON",
    )
    p_sign.add_argument("--iso", required=True, help="Path to built wcos-live-x86_64.iso")
    p_sign.add_argument("--sha256", default=None, help="Path to .sha256 sidecar (default: <iso>.sha256)")
    p_sign.add_argument("--privkey-pem", required=True, help="Ed25519 private key PEM file")
    p_sign.add_argument("--key-id", default=None, help="Optional key_id override (defaults to SHA-256[:16] of pubkey)")
    p_sign.add_argument("--out-sig", required=True, help="Output detached signature JSON path")
    p_sign.add_argument("--require-authenticode", action="store_true")
    p_sign.add_argument("--json", action="store_true")
    p_sign.set_defaults(func=_cmd_sign_iso)

    os.umask(0o077)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Phase5SecurityVerifyError as exc:
        print(f"PHASE5-SECURITY-CHAIN: FAIL ({_scrub_user_path(exc)})", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"PHASE5-SECURITY-CHAIN: FAIL (unexpected: {_scrub_user_path(exc)})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
