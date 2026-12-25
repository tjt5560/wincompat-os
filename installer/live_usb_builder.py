#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 offline Live-USB builder, unattended install & A/B rollback verifier.

Wires together:
  - installer/install_plan.py (dual-boot/BitLocker preflight + sparse A/B install)
  - installer/recovery_verify.py (3-partition UEFI GPT Live-USB layout + recovery)
  - security/scanner-proto/live_usb_trust.py (Secure Boot / live-USB Ed25519 tree
    verification & PII-redacted "save log to USB")
  - security/scanner-proto/ab_slot_policy.py (monotonic security_epoch anti-downgrade,
    TOCTOU-safe stage_verified_bundle() FD handoff, healthy commit & auto-rollback)

Safety invariants:
  - Zero network imports.
  - Hard-refuses /dev, /proc, /sys, block/char devices, FIFOs, and symlinks.
  - Executes only against sparse temporary regular files and metadata directories.
  - Closes verified image FDs in try/finally on every success or error path.

Exit codes (per docs/ARCHITECTURE.md):
  0 - Build, unattended install, or A/B update/rollback verification passed.
  1 - Policy, preflight, budget, or layout validation failed.
  2 - Trust verification, safety-guard, or I/O error.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import math
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
SECURITY_PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"

for _p in (str(INSTALLER_DIR), str(SECURITY_PROTO_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ab_slot_policy as asp  # noqa: E402
import answer_file as af  # noqa: E402
import definitions as sec_defs  # noqa: E402
import install_plan as ip  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import live_usb_trust as lut  # noqa: E402
import recovery_verify as rcv  # noqa: E402
import repart_validate as rv  # noqa: E402

MAX_INSTALL_BUDGET_SECONDS = 900.0  # Phase 5 Exit 1: <= 15 minutes


class InstallBudgetExceededError(ip.InstallPlanError):
    """Raised when unattended install duration exceeds the Phase 5 timed budget."""

    def __init__(self, elapsed: float, budget: float) -> None:
        super().__init__(
            "budget_exceeded",
            f"install took {elapsed:.3f}s, exceeding budget of {budget:.3f}s",
        )


def _assert_safe_usb_path(path: Path, label: str = "path") -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        raise rv.UnsafeTargetError(f"{label} is empty or contains NUL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise rv.UnsafeTargetError(f"{label} contains control characters")
    if ".." in path.parts:
        raise rv.UnsafeTargetError(f"path traversal refused for {label}: {raw}")
    if path.is_symlink():
        raise rv.UnsafeTargetError(f"{label} must not be a symlink")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise rv.UnsafeTargetError(f"symlinked ancestor refused for {label}: {ancestor}")
    for candidate in (raw, str(path.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise rv.UnsafeTargetError(f"refusing system path for {label}: {raw}")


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


def _sha256_file_range(path: Path, offset: int, length: int) -> str:
    _assert_safe_usb_path(path, "hash_target")
    if offset < 0 or length < 0 or length > (1 << 30):
        raise rv.UnsafeTargetError(f"invalid hash range: offset={offset} length={length}")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise rv.UnsafeTargetError(f"hash target is not a regular file: {path}")
        h = hashlib.sha256()
        remaining = length
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            fh.seek(offset)
            while remaining > 0:
                chunk = fh.read(min(1 << 20, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


WCOS_PERSIST_PARTUUID = "0fc63daf-0000-4000-8000-000000009e51"
WCOS_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"


def build_live_usb_dry_run_plan(
    *,
    output_image: Path,
    manifest_out: Optional[Path] = None,
    usb_size_bytes: int = rcv.DEFAULT_LIVE_USB_BYTES,
) -> Dict[str, Any]:
    """Validate target safety and return a deterministic Live-USB dry-run plan with zero writes."""
    _assert_safe_usb_path(output_image, "output_image")
    rv.assert_safe_temp_image_path(output_image)
    if manifest_out is not None:
        _assert_safe_usb_path(manifest_out, "manifest_out")
        rv.assert_safe_temp_image_path(manifest_out)

    plan = rcv.plan_live_usb_layout(usb_size_bytes)
    return {
        "schema": "wcos-live-usb-build-v1",
        "ok": True,
        "dry_run": True,
        "usb_size_bytes": usb_size_bytes,
        "pinned_partuuids": {
            "wcos-data": WCOS_DATA_PARTUUID,
            "wcos-persist": WCOS_PERSIST_PARTUUID,
        },
        "partitions": [dataclasses.asdict(part) for part in plan.partitions],
    }


def verify_and_build_live_usb(
    *,
    usb_tree_dir: Path,
    keys_dir: Path,
    output_image: Path,
    manifest_out: Optional[Path] = None,
    usb_size_bytes: int = rcv.DEFAULT_LIVE_USB_BYTES,
) -> Dict[str, Any]:
    """Verify signed Live-USB tree fail-closed, then materialize & verify sparse UEFI GPT USB image."""
    _assert_safe_usb_path(output_image, "output_image")
    rv.assert_safe_temp_image_path(output_image)
    if manifest_out is not None:
        _assert_safe_usb_path(manifest_out, "manifest_out")
        rv.assert_safe_temp_image_path(manifest_out)

    trust_doc = lut.verify_live_usb_tree(
        str(usb_tree_dir),
        str(keys_dir),
        verify_pe_cert_table=True,
    )
    layout_doc = rcv.materialize_live_usb_image(
        output_image,
        usb_size_bytes=usb_size_bytes,
        manifest_out=None,
    )
    combined = {
        "schema": "wcos-live-usb-build-v1",
        "ok": True,
        "release_version": trust_doc["release_version"],
        "security_epoch": trust_doc["security_epoch"],
        "secure_boot_required": trust_doc["secure_boot"]["required"],
        "artifact_count": len(trust_doc["artifacts"]),
        "usb_layout": layout_doc,
    }
    if manifest_out is not None:
        ip._atomic_write_json(manifest_out.parent, manifest_out.name, combined)
    return combined


def export_install_error_log(
    raw_log: str,
    usb_logs_dir: Path,
    *,
    filename: str = "wcos-install-error.log",
    extra_redact_literals: Sequence[str] = (),
) -> Dict[str, Any]:
    """Write a PII/secret-redacted diagnostic log to the Live-USB logs directory (Criterion 7)."""
    _assert_safe_usb_path(usb_logs_dir, "usb_logs_dir")
    rv.assert_safe_temp_image_path(usb_logs_dir)
    usb_logs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(usb_logs_dir, 0o700)
    return lut.save_redacted_log_to_usb(
        raw_log,
        str(usb_logs_dir),
        filename=filename,
        extra_redact_literals=tuple(extra_redact_literals),
    )


def run_unattended_live_install(
    *,
    usb_tree_dir: Path,
    answer_path: Path,
    repart_dir: Path,
    allowlist_path: Path,
    installed_packages: Sequence[str],
    bundle_dir: Path,
    keys_dir: Path,
    disk_fixture: ip.DiskFixture,
    target_image: Path,
    metadata_dir: Path,
    max_budget_seconds: float = MAX_INSTALL_BUDGET_SECONDS,
    simulated_elapsed_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """End-to-end offline unattended install from verified Live-USB tree with timed budget & A/B state init."""
    t0 = time.monotonic()

    # 1) Fail-closed Secure Boot / Live-USB tree verification before touching target disk
    usb_trust = lut.verify_live_usb_tree(
        str(usb_tree_dir),
        str(keys_dir),
        verify_pe_cert_table=True,
    )
    keys = sec_defs.load_keys(str(keys_dir))

    # 2) Execute full fail-closed sparse dry-run install pipeline
    install_res = ip.run_dry_run_install(
        answer_path=answer_path,
        repart_dir=repart_dir,
        allowlist_path=allowlist_path,
        installed_packages=installed_packages,
        bundle_dir=bundle_dir,
        keys=keys,
        disk_fixture=disk_fixture,
        target_image=target_image,
        metadata_dir=metadata_dir,
    )

    # 3) Initialize signed A/B slot state from the verified manifest
    verified_manifest = iiv.verify_image_for_install(str(bundle_dir), keys)
    ab_state = asp.initial_state_from_verified_manifest(verified_manifest, active_slot="a")
    ab_state_path = metadata_dir / "ab_slot_state.json"
    asp.save_state_file(str(ab_state_path), ab_state)

    elapsed = (
        simulated_elapsed_seconds
        if simulated_elapsed_seconds is not None
        else (time.monotonic() - t0)
    )
    if elapsed > max_budget_seconds:
        raise InstallBudgetExceededError(elapsed, max_budget_seconds)

    return {
        "schema": "wcos-unattended-live-install-v1",
        "ok": True,
        "usb_release_version": usb_trust["release_version"],
        "usb_security_epoch": usb_trust["security_epoch"],
        "elapsed_seconds": round(elapsed, 4),
        "budget_seconds": max_budget_seconds,
        "within_budget": True,
        "ab_state_path": str(ab_state_path),
        "ab_active_slot": ab_state["boot_slot"],
        "ab_min_security_epoch": ab_state["min_security_epoch"],
        "install_result": install_res,
    }


def run_offline_ab_update_and_rollback_check(
    *,
    repart_dir: Path,
    target_image: Path,
    metadata_dir: Path,
    update_bundle_dir: Path,
    keys_dir: Path,
    mode: str = "commit_healthy",
) -> Dict[str, Any]:
    """Stage a signed update into Slot B via ab_slot_policy (TOCTOU-safe FD) and verify commit or rollback.

    Modes:
      - "commit_healthy": write Slot B, verify readback + untouched Slot A, commit_boot_healthy() -> epoch N+1
      - "fail_early": write Slot B, record_boot_failure() -> rollback to Slot A, Slot B bad, epoch held at N
      - "exhaust_tries": write Slot B, exhaust tries_left 3->0 via record_boot_attempt() -> rollback to Slot A
    """
    if mode not in ("commit_healthy", "fail_early", "exhaust_tries"):
        raise ValueError(f"unsupported mode: {mode}")

    rv.assert_safe_temp_image_path(target_image)
    rv.assert_safe_temp_image_path(metadata_dir / "ab_slot_state.json")
    rv.assert_safe_temp_image_path(metadata_dir / "boot_entries.json")

    ab_state_path = metadata_dir / "ab_slot_state.json"
    state = asp.load_state_file(str(ab_state_path))
    prior_active = state["boot_slot"]
    prior_epoch = int(state["min_security_epoch"])
    target_slot = asp.other_slot(prior_active)

    specs, load_errors = rv.load_repart_dir(repart_dir)
    invariants = list(load_errors) + list(rv.validate_wcos_ab_invariants(specs))
    if invariants:
        raise ip.PreflightBlockedError("repart_layout", "; ".join(invariants))

    disk_size = target_image.stat().st_size
    plan = rv.plan_layout(specs, disk_size)
    slot_parts = {
        "a": next(p for p in plan.partitions if p.label == "wcos-root-a"),
        "b": next(p for p in plan.partitions if p.label == "wcos-root-b"),
    }
    active_part = slot_parts[prior_active]
    inactive_part = slot_parts[target_slot]

    # Snapshot active slot SHA-256 over first 64 KiB before writing inactive slot
    active_before_sha = _sha256_file_range(target_image, active_part.first_lba * rv.SECTOR_SIZE, 65536)

    # TOCTOU-safe signed bundle verification & anti-downgrade gate
    staged_state, manifest, img_fd = asp.stage_verified_bundle(
        state,
        str(update_bundle_dir),
        str(keys_dir),
    )
    expected_size = int(manifest["image_size_bytes"])
    expected_sha = str(manifest["image_sha256"])

    try:
        os.lseek(img_fd, 0, os.SEEK_SET)
        written = 0
        with target_image.open("r+b") as out_fh:
            out_fh.seek(inactive_part.first_lba * rv.SECTOR_SIZE)
            while written < expected_size:
                chunk = os.read(img_fd, min(ip.COPY_CHUNK_BYTES, expected_size - written))
                if not chunk:
                    break
                out_fh.write(chunk)
                written += len(chunk)
            out_fh.flush()
    finally:
        try:
            os.close(img_fd)
        except OSError:
            pass

    if written != expected_size:
        raise ip.InstallPlanError("short_write", f"wrote {written} of {expected_size} bytes to slot {target_slot}")

    # Verify inactive slot readback SHA-256 and untouched active slot
    inactive_sha = _sha256_file_range(target_image, inactive_part.first_lba * rv.SECTOR_SIZE, expected_size)
    if not hmac.compare_digest(inactive_sha, expected_sha):
        raise ip.InstallPlanError("slot_verify_failed", f"slot {target_slot} readback SHA-256 mismatch")

    active_after_sha = _sha256_file_range(target_image, active_part.first_lba * rv.SECTOR_SIZE, 65536)
    active_untouched = hmac.compare_digest(active_before_sha, active_after_sha)
    if not active_untouched:
        raise ip.InstallPlanError("active_slot_clobbered", f"active slot {prior_active} was modified during staging")

    asp.save_state_file(str(ab_state_path), staged_state)

    # Execute requested boot outcome
    outcome = ""
    if mode == "commit_healthy":
        final_state = asp.commit_boot_healthy(staged_state)
        outcome = "committed_healthy"
    elif mode == "fail_early":
        final_state, outcome = asp.record_boot_failure(staged_state, reason="early_boot_health_failed")
    else:
        cur = staged_state
        attempts = 0
        while True:
            cur, outcome = asp.record_boot_attempt(cur)
            attempts += 1
            if outcome == "rollback_to_fallback" or attempts > 10:
                break
        final_state = cur

    asp.save_state_file(str(ab_state_path), final_state)

    # Sync boot_entries.json atomically to match final A/B policy state
    boot_entries_path = metadata_dir / "boot_entries.json"
    _assert_safe_usb_path(boot_entries_path, "boot_entries.json")
    raw_boot, boot_err = rcv._read_bounded_regular_file(boot_entries_path, rcv.MAX_BOOT_META_BYTES)
    if boot_err is not None or raw_boot is None:
        raise ValueError(f"cannot read boot_entries.json: {boot_err}")
    boot_doc = _strict_json_loads(raw_boot.decode("utf-8"), "boot_entries.json")
    boot_doc["active_slot"] = final_state["boot_slot"]
    boot_doc["security_epoch"] = int(final_state["min_security_epoch"])
    ip._atomic_write_json(metadata_dir, "boot_entries.json", boot_doc)

    return {
        "schema": "wcos-ab-update-verify-v1",
        "ok": True,
        "mode": mode,
        "outcome": outcome,
        "prior_active_slot": prior_active,
        "prior_min_security_epoch": prior_epoch,
        "final_active_slot": final_state["boot_slot"],
        "final_min_security_epoch": int(final_state["min_security_epoch"]),
        "target_slot_state": final_state["slots"][target_slot]["state"],
        "active_slot_untouched": active_untouched,
        "target_slot_sha256_verified": True,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="WCOS Phase 5 Live-USB builder & offline A/B verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build-usb", help="Verify signed Live-USB tree and materialize sparse GPT USB image")
    b.add_argument("--usb-tree", type=Path, default=None)
    b.add_argument("--keys-dir", type=Path, default=None)
    b.add_argument("--output-image", type=Path, required=True)
    b.add_argument("--manifest-out", type=Path, default=None)
    b.add_argument("--size-mib", type=int, default=4096)
    b.add_argument("--dry-run", action="store_true")
    b.add_argument("--json", action="store_true", dest="as_json")

    u = sub.add_parser("unattended-install", help="Run verified offline unattended install with timed budget")
    u.add_argument("--usb-tree", type=Path, required=True)
    u.add_argument("--answer", type=Path, required=True)
    u.add_argument("--fixture", type=Path, required=True)
    u.add_argument("--bundle-dir", type=Path, required=True)
    u.add_argument("--keys-dir", type=Path, required=True)
    u.add_argument("--target-image", type=Path, required=True)
    u.add_argument("--metadata-dir", type=Path, required=True)
    u.add_argument("--repart-dir", type=Path, default=INSTALLER_DIR / "repart.d")
    u.add_argument("--allowlist", type=Path, default=INSTALLER_DIR / "package_allowlist.toml")
    u.add_argument("--budget-seconds", type=float, default=MAX_INSTALL_BUDGET_SECONDS)
    u.add_argument("--json", action="store_true", dest="as_json")

    a = sub.add_parser("verify-ab-update", help="Stage signed A/B update and verify commit or rollback")
    a.add_argument("--target-image", type=Path, required=True)
    a.add_argument("--metadata-dir", type=Path, required=True)
    a.add_argument("--update-bundle-dir", type=Path, required=True)
    a.add_argument("--keys-dir", type=Path, required=True)
    a.add_argument("--repart-dir", type=Path, default=INSTALLER_DIR / "repart.d")
    a.add_argument("--mode", choices=("commit_healthy", "fail_early", "exhaust_tries"), default="commit_healthy")
    a.add_argument("--json", action="store_true", dest="as_json")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "build-usb":
            if args.size_mib < 64 or args.size_mib > (1 << 20):
                raise rv.UnsafeTargetError(f"--size-mib out of range (64..1048576): {args.size_mib}")
            size_bytes = args.size_mib * 1024 * 1024
            if args.dry_run:
                res = build_live_usb_dry_run_plan(
                    output_image=args.output_image,
                    manifest_out=args.manifest_out,
                    usb_size_bytes=size_bytes,
                )
            else:
                if args.usb_tree is None or args.keys_dir is None:
                    raise ValueError("--usb-tree and --keys-dir are required unless --dry-run is set")
                res = verify_and_build_live_usb(
                    usb_tree_dir=args.usb_tree,
                    keys_dir=args.keys_dir,
                    output_image=args.output_image,
                    manifest_out=args.manifest_out,
                    usb_size_bytes=size_bytes,
                )
        elif args.cmd == "unattended-install":
            if not math.isfinite(args.budget_seconds) or args.budget_seconds <= 0 or args.budget_seconds > 86400:
                raise rv.UnsafeTargetError(f"--budget-seconds out of range: {args.budget_seconds}")
            fixture = ip.load_disk_fixture_json(args.fixture)
            pkgs = af.extract_build_image_packages(
                REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
                REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
            )
            res = run_unattended_live_install(
                usb_tree_dir=args.usb_tree,
                answer_path=args.answer,
                repart_dir=args.repart_dir,
                allowlist_path=args.allowlist,
                installed_packages=pkgs,
                bundle_dir=args.bundle_dir,
                keys_dir=args.keys_dir,
                disk_fixture=fixture,
                target_image=args.target_image,
                metadata_dir=args.metadata_dir,
                max_budget_seconds=args.budget_seconds,
            )
        else:
            res = run_offline_ab_update_and_rollback_check(
                repart_dir=args.repart_dir,
                target_image=args.target_image,
                metadata_dir=args.metadata_dir,
                update_bundle_dir=args.update_bundle_dir,
                keys_dir=args.keys_dir,
                mode=args.mode,
            )
        if args.as_json:
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(f"{args.cmd.upper()}: PASS")
        return 0
    except (rv.UnsafeTargetError, iiv.InstallerTrustError, lut.LiveUsbTrustError, ip.InstallPlanError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (ip.PreflightBlockedError, InstallBudgetExceededError, asp.ABSlotPolicyError, af.AnswerFileError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
