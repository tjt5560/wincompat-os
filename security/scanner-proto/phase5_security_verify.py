#!/usr/bin/env python3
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
import base64
import copy
import hashlib
import json
import os
import secrets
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
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Phase5SecurityVerifyError(RuntimeError):
    """Fail-closed error raised if any link in the Phase 5 security chain fails."""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage
        self.message = message


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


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
        abs_out = os.path.abspath(out_receipt_path)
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
    os.chmod(priv_pem, 0o600)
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
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        ab = receipt["ab_chain"]
        print(
            f"PHASE5-SECURITY-CHAIN: PASS "
            f"(epoch={ab['slot_a_epoch']}->{ab['slot_b_epoch']}, "
            f"rollback=slot-{ab['exhausted_counter_rollback_slot']}, "
            f"receipt={receipt['receipt_sha256'][:16]}...)"
        )
    return 0


def _cmd_self_check(args: argparse.Namespace) -> int:
    receipt = run_self_check(out_receipt_path=args.out_receipt)
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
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

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Phase5SecurityVerifyError as exc:
        print(f"PHASE5-SECURITY-CHAIN: FAIL ({exc})", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"PHASE5-SECURITY-CHAIN: FAIL (unexpected: {exc})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
