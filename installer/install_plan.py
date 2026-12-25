#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS Phase 5 fail-closed dry-run installer pipeline and dual-boot preflight.

Wires together:
  - installer/repart_validate.py (clean-room systemd-repart A/B GPT layout)
  - installer/answer_file.py (unattended answer-file + package allow-list gate)
  - security/scanner-proto/installer_image_verify.py (Ed25519 + ADR-0005 +
    TOCTOU-safe verify_and_open_verified_image() FD handoff)

Safety invariants:
  - Zero network imports.
  - Hard-refuses /dev, /proc, /sys, block/char devices, FIFOs, and symlinks.
  - Executes only against a sparse temporary regular file + metadata directory.
  - Refuses unsafe dual-boot resize/erase when BitLocker is detected or
    explicit confirmation is missing.

Exit codes (per docs/ARCHITECTURE.md):
  0 - Dry-run install pipeline completed and verified.
  1 - Preflight, answer-file, allow-list, or layout validation failed.
  2 - Trust verification, safety-guard, or I/O error.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
SECURITY_PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"

for _p in (str(INSTALLER_DIR), str(SECURITY_PROTO_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import answer_file as af  # noqa: E402
import definitions as sec_defs  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import repart_validate as rv  # noqa: E402

NTFS_OEM_ID = b"NTFS    "
BITLOCKER_OEM_ID = b"-FVE-FS-"
COPY_CHUNK_BYTES = 1 << 20  # 1 MiB


class InstallPlanError(Exception):
    """Base error for Phase 5 dry-run installer pipeline."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


class PreflightBlockedError(InstallPlanError):
    """Raised when dual-boot, BitLocker, answer-file, allow-list, or layout preflight blocks install."""


@dataclasses.dataclass(frozen=True)
class DiskPartitionFixture:
    name: str
    fs_type: str
    size_bytes: int
    bitlocker: bool = False
    windows_boot: bool = False
    shrinkable_bytes: int = 0


@dataclasses.dataclass(frozen=True)
class DiskFixture:
    total_bytes: int
    free_bytes: int
    partitions: Tuple[DiskPartitionFixture, ...]


@dataclasses.dataclass(frozen=True)
class PreflightResult:
    ok: bool
    windows_detected: bool
    bitlocker_detected: bool
    windows_boot_preserved: bool
    available_wcos_bytes: int
    findings: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _strict_json_loads(raw_text: str, label: str = "json") -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-standard JSON constant {tok!r} in {label}")

    return json.loads(raw_text, object_pairs_hook=_no_dup, parse_constant=_reject_const)


def _assert_safe_dir_or_file_path(path: Path, label: str) -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw:
        raise InstallPlanError("io", f"{label}: empty or NUL path refused")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise InstallPlanError("io", f"{label}: control character in path refused")
    if ".." in path.parts:
        raise InstallPlanError("io", f"{label}: path traversal refused: {path}")
    if path.is_symlink():
        raise InstallPlanError("io", f"{label}: symlink refused: {path}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise InstallPlanError("io", f"{label}: symlinked ancestor refused: {ancestor}")
    for candidate in (raw, str(path.resolve(strict=False))):
        for forbidden in ("/dev", "/proc", "/sys"):
            if candidate == forbidden or candidate.startswith(forbidden + "/"):
                raise InstallPlanError("io", f"refusing system {label}: {path}")


def load_disk_fixture_json(path: Path) -> DiskFixture:
    """Load a dual-boot disk fixture JSON safely (O_NOFOLLOW, S_ISREG, size cap, strict JSON)."""
    rv.assert_safe_temp_image_path(path)
    try:
        text = af.read_safe_regular_text(path)
        raw = _strict_json_loads(text, str(path))
    except (af.AnswerFileError, ValueError) as exc:
        raise InstallPlanError("bad_fixture", f"cannot load disk fixture {path}: {exc}") from None

    if not isinstance(raw, dict):
        raise InstallPlanError("bad_fixture", "disk fixture root must be a JSON object")
    total_bytes = raw.get("total_bytes")
    free_bytes = raw.get("free_bytes", 0)
    parts_raw = raw.get("partitions", [])
    if type(total_bytes) is not int or total_bytes <= 0:
        raise InstallPlanError("bad_fixture", "disk fixture total_bytes must be a positive int")
    if type(free_bytes) is not int or free_bytes < 0 or free_bytes > total_bytes:
        raise InstallPlanError("bad_fixture", "disk fixture free_bytes out of range")
    if not isinstance(parts_raw, list):
        raise InstallPlanError("bad_fixture", "disk fixture partitions must be a list")

    parts: List[DiskPartitionFixture] = []
    for i, entry in enumerate(parts_raw):
        if not isinstance(entry, dict):
            raise InstallPlanError("bad_fixture", f"partition[{i}] must be an object")
        name = str(entry.get("name", f"part{i + 1}"))
        fs_type = str(entry.get("fs_type", "unknown")).lower()
        size_b = entry.get("size_bytes", 0)
        if type(size_b) is not int or size_b < 0:
            raise InstallPlanError("bad_fixture", f"partition[{i}].size_bytes must be non-negative int")
        bitlocker = bool(entry.get("bitlocker", False))
        windows_boot = bool(entry.get("windows_boot", False))
        shrinkable = entry.get("shrinkable_bytes", 0)
        if type(shrinkable) is not int or shrinkable < 0 or shrinkable > size_b:
            raise InstallPlanError("bad_fixture", f"partition[{i}].shrinkable_bytes out of range")
        parts.append(
            DiskPartitionFixture(
                name=name,
                fs_type=fs_type,
                size_bytes=size_b,
                bitlocker=bitlocker,
                windows_boot=windows_boot,
                shrinkable_bytes=shrinkable,
            )
        )
    return DiskFixture(total_bytes=total_bytes, free_bytes=free_bytes, partitions=tuple(parts))


def probe_boot_sector_signatures(image_path: Path, offsets: Sequence[int]) -> Dict[int, str]:
    """Inspect partition boot sectors inside a safe regular file for NTFS or BitLocker OEM IDs."""
    safe_path = rv.assert_safe_temp_image_path(image_path)
    if not safe_path.is_file():
        raise InstallPlanError("io", f"probe image does not exist: {safe_path}")
    size = safe_path.stat().st_size
    detected: Dict[int, str] = {}
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(safe_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallPlanError("io", f"probe image is not a regular file: {safe_path}")
        size = st.st_size
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            for off in offsets:
                if off < 0 or off + 16 > size:
                    detected[off] = "out_of_range"
                    continue
                fh.seek(off)
                header = fh.read(16)
                oem = header[3:11]
                if oem == BITLOCKER_OEM_ID:
                    detected[off] = "bitlocker"
                elif oem == NTFS_OEM_ID:
                    detected[off] = "ntfs"
                else:
                    detected[off] = "unknown"
    finally:
        if fd >= 0:
            os.close(fd)
    return detected


def evaluate_dual_boot_preflight(
    fixture: DiskFixture,
    answer: af.AnswerConfig,
    required_wcos_bytes: int,
    *,
    allow_bitlocker_erase: bool = False,
) -> PreflightResult:
    """Evaluate Windows/NTFS/BitLocker dual-boot safety rules fail-closed."""
    findings: List[str] = []
    windows_detected = any(
        p.fs_type in {"ntfs", "bitlocker"} or p.windows_boot for p in fixture.partitions
    )
    bitlocker_detected = any(
        p.bitlocker or p.fs_type == "bitlocker" for p in fixture.partitions
    )

    if answer.install_type == "alongside":
        windows_boot_preserved = windows_detected
        if bitlocker_detected:
            findings.append(
                "BitLocker encryption detected: disable BitLocker in Windows before "
                "installing alongside Windows (refusing unsafe resize)"
            )
        shrinkable_ntfs = sum(
            p.shrinkable_bytes
            for p in fixture.partitions
            if p.fs_type == "ntfs" and not p.bitlocker
        )
        available = fixture.free_bytes + (0 if bitlocker_detected else shrinkable_ntfs)
        if available < required_wcos_bytes:
            findings.append(
                f"insufficient free space for alongside install: need >= {required_wcos_bytes} bytes, "
                f"available {available} bytes"
            )
    elif answer.install_type == "replace_disk":
        windows_boot_preserved = False
        available = fixture.total_bytes
        if not answer.confirm_erase_disk:
            findings.append("replace_disk requires confirm_erase_disk=true")
        if bitlocker_detected and not allow_bitlocker_erase:
            findings.append(
                "BitLocker-encrypted Windows volume detected: refusing replace_disk without "
                "explicit allow_bitlocker_erase acknowledgement"
            )
        if fixture.total_bytes < required_wcos_bytes:
            findings.append(
                f"target disk too small: need >= {required_wcos_bytes} bytes, "
                f"disk is {fixture.total_bytes} bytes"
            )
    else:  # custom
        windows_boot_preserved = windows_detected
        available = fixture.free_bytes
        if bitlocker_detected:
            findings.append("BitLocker detected: custom layout requires unlocking/disabling BitLocker first")
        if available < required_wcos_bytes:
            findings.append(
                f"insufficient free space for custom layout: need >= {required_wcos_bytes} bytes, "
                f"available {available} bytes"
            )

    return PreflightResult(
        ok=not findings,
        windows_detected=windows_detected,
        bitlocker_detected=bitlocker_detected,
        windows_boot_preserved=windows_boot_preserved,
        available_wcos_bytes=available,
        findings=tuple(findings),
    )


def _atomic_write_json(parent_dir: Path, filename: str, payload: Dict[str, Any]) -> Path:
    if not filename or "/" in filename or "\\" in filename or filename in (".", "..") or "\x00" in filename:
        raise InstallPlanError("io", f"invalid metadata filename: {filename!r}")
    _assert_safe_dir_or_file_path(parent_dir, "metadata directory")
    parent_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(parent_dir, 0o700)
    target = parent_dir / filename
    if target.is_symlink():
        raise InstallPlanError("io", f"refusing to overwrite symlink: {target}")
    if target.exists() and target.is_dir():
        raise InstallPlanError("io", f"refusing to overwrite directory: {target}")
    data = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{filename}.", dir=str(parent_dir))
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise InstallPlanError("io", f"short write to {filename}")
            written += n
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_name, target)
    return target


def _stream_fd_into_slot(src_fd: int, target_image: Path, slot_start_byte: int, expected_size: int) -> str:
    """Copy verified image bytes directly from rewound src_fd into Slot A without re-opening by path."""
    h = hashlib.sha256()
    total = 0
    with target_image.open("r+b") as dst:
        dst.seek(slot_start_byte)
        while True:
            chunk = os.read(src_fd, COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > expected_size:
                raise InstallPlanError("io", "verified image stream exceeded manifest image_size_bytes")
            dst.write(chunk)
            h.update(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    if total != expected_size:
        raise InstallPlanError(
            "io", f"verified image short copy: wrote {total}, expected {expected_size}"
        )
    return h.hexdigest()


def _verify_slot_readback(
    target_image: Path,
    slot_a: rv.PlannedPartition,
    slot_b: rv.PlannedPartition,
    data_part: rv.PlannedPartition,
    image_size_bytes: int,
    expected_sha256: str,
) -> None:
    """Verify Slot A SHA-256 matches manifest and Slot B + data partition remain untouched."""
    h = hashlib.sha256()
    remaining = image_size_bytes
    with target_image.open("rb") as fh:
        fh.seek(slot_a.start_byte)
        while remaining > 0:
            buf = fh.read(min(COPY_CHUNK_BYTES, remaining))
            if not buf:
                raise InstallPlanError("verify", "unexpected EOF while reading back Slot A")
            h.update(buf)
            remaining -= len(buf)

        got_sha = h.hexdigest()
        if not hmac.compare_digest(got_sha, expected_sha256):
            raise InstallPlanError(
                "verify", f"Slot A readback SHA-256 mismatch: got {got_sha}, expected {expected_sha256}"
            )

        # Verify Slot B and persistent data partition head & tail sectors are untouched zeros.
        for label, part in (("Slot B", slot_b), ("wcos-data", data_part)):
            fh.seek(part.start_byte)
            head = fh.read(4096)
            fh.seek(part.end_byte_exclusive - 4096)
            tail = fh.read(4096)
            if any(head) or any(tail):
                raise InstallPlanError("verify", f"{label} was modified unexpectedly during Slot A install")


def run_dry_run_install(
    *,
    answer_path: Path,
    repart_dir: Path,
    allowlist_path: Path,
    installed_packages: Sequence[str],
    bundle_dir: Path,
    keys: Dict[str, bytes],
    disk_fixture: DiskFixture,
    target_image: Path,
    metadata_dir: Path,
    allow_bitlocker_erase: bool = False,
    expected_build_manifest_sha256: Optional[str] = None,
    backend: Any = None,
) -> Dict[str, Any]:
    """Execute the full fail-closed Phase 5 dry-run installer pipeline on a sparse regular file."""
    # Gate 0: Hard-refuse unsafe target paths before touching anything.
    safe_target = rv.assert_safe_temp_image_path(target_image)
    _assert_safe_dir_or_file_path(metadata_dir, "metadata_dir")

    # Gate 1: Validate unattended answer file with strict ADR-0005 privacy defaults.
    try:
        answer_cfg, ans_findings = af.load_answer_file(
            answer_path, require_privacy_defaults=True
        )
    except af.AnswerFileError as exc:
        raise PreflightBlockedError("answer_file", str(exc)) from None
    if ans_findings or answer_cfg is None:
        raise PreflightBlockedError("answer_file", "; ".join(ans_findings))

    # Gate 2: Validate installed package list against WCOS allow-list.
    try:
        allowlist = af.load_package_allowlist(allowlist_path)
    except af.AllowlistError as exc:
        raise InstallPlanError("allowlist", str(exc)) from None
    pkg_res = af.check_package_allowlist(installed_packages, allowlist)
    if not pkg_res["ok"]:
        raise PreflightBlockedError(
            "package_allowlist",
            f"unexpected={pkg_res['unexpected']} forbidden={pkg_res['forbidden']}",
        )

    # Gate 3: Validate systemd-repart A/B definitions and compute minimum required size.
    defs, repart_findings = rv.load_repart_dir(repart_dir)
    if not repart_findings:
        repart_findings.extend(rv.validate_wcos_ab_invariants(defs))
    if repart_findings:
        raise PreflightBlockedError("repart_layout", "; ".join(repart_findings))

    min_wcos_bytes = sum(d.size_min_bytes or rv.ALIGN_BYTES for d in defs) + 2 * rv.ALIGN_BYTES

    # Gate 4: Dual-boot / Windows / BitLocker preflight.
    preflight = evaluate_dual_boot_preflight(
        disk_fixture,
        answer_cfg,
        min_wcos_bytes,
        allow_bitlocker_erase=allow_bitlocker_erase,
    )
    if not preflight.ok:
        raise PreflightBlockedError("dual_boot_preflight", "; ".join(preflight.findings))

    # Plan virtual target disk layout sized for the WCOS region.
    target_disk_size = (
        disk_fixture.total_bytes
        if answer_cfg.install_type == "replace_disk"
        else preflight.available_wcos_bytes
    )
    # Round down to 1 MiB alignment for sparse GPT target.
    target_disk_size = (target_disk_size // rv.ALIGN_BYTES) * rv.ALIGN_BYTES
    plan = rv.plan_layout(defs, target_disk_size)

    slot_a = next(p for p in plan.partitions if p.label == "wcos-root-a")
    slot_b = next(p for p in plan.partitions if p.label == "wcos-root-b")
    esp_part = next(p for p in plan.partitions if p.part_type == "esp")
    data_part = next(p for p in plan.partitions if p.part_type in {"linux-generic", "home", "var"})

    # Gate 5: Verify Ed25519-signed image manifest, ADR-0005 privacy defaults, and streaming SHA-256
    # via Security's TOCTOU-safe FD handoff. No target bytes have been written yet.
    img_fd, manifest_doc = iiv.verify_and_open_verified_image(
        str(bundle_dir),
        keys,
        expected_build_manifest_sha256=expected_build_manifest_sha256,
        backend=backend,
    )
    try:
        image_size = int(manifest_doc["image_size_bytes"])
        if image_size > slot_a.size_bytes:
            raise PreflightBlockedError(
                "slot_overflow",
                f"verified image ({image_size} B) exceeds Slot A size ({slot_a.size_bytes} B)",
            )

        # Execution phase (sparse regular file only):
        # 1) Write UEFI A/B GPT.
        rv.write_dry_run_gpt(plan, safe_target)
        # 2) Stream verified image directly from rewound FD into Slot A.
        written_sha = _stream_fd_into_slot(img_fd, safe_target, slot_a.start_byte, image_size)
    finally:
        os.close(img_fd)

    if not hmac.compare_digest(written_sha, manifest_doc["image_sha256"]):
        raise InstallPlanError("verify", "streamed Slot A SHA-256 mismatch")

    # 3) Write initial A/B boot-entry metadata + first-boot OOBE handoff flag atomically.
    boot_meta = {
        "schema_version": 1,
        "active_slot": "a",
        "tries_left": 3,
        "esp_uuid": esp_part.part_uuid,
        "slot_a_uuid": slot_a.part_uuid,
        "slot_b_uuid": slot_b.part_uuid,
        "data_uuid": data_part.part_uuid,
        "image_version": manifest_doc["image_version"],
        "image_sha256": manifest_doc["image_sha256"],
        "security_epoch": manifest_doc.get("security_epoch"),
        "windows_boot_preserved": preflight.windows_boot_preserved,
    }
    oobe_flag = {
        "schema_version": 1,
        "oobe_pending": True,
        "offline_mode": answer_cfg.offline_mode,
        "account_type": answer_cfg.account_type,
        "username": answer_cfg.username,
        "theme": answer_cfg.theme,
        "privacy": {
            "diagnostic_reports": answer_cfg.diagnostic_reports,
            "security_cloud_lookups": answer_cfg.security_cloud_lookups,
            "security_sample_upload": answer_cfg.security_sample_upload,
            "location_services": answer_cfg.location_services,
            "ads_and_promotions": False,
            "bundled_third_party_apps": False,
            "anonymous_update_checks": answer_cfg.anonymous_update_checks,
        },
        "search": {
            "choice": answer_cfg.search_choice,
            "custom_url": answer_cfg.search_custom_url,
        },
    }
    boot_meta_path = _atomic_write_json(metadata_dir, "boot_entries.json", boot_meta)
    oobe_flag_path = _atomic_write_json(metadata_dir, "firstboot_oobe.json", oobe_flag)

    # 4) Post-write verification: GPT headers/CRCs + Slot A readback SHA-256 + untouched Slot B/data.
    rv.verify_gpt_image(safe_target, expected_plan=plan)
    _verify_slot_readback(
        safe_target, slot_a, slot_b, data_part, image_size, manifest_doc["image_sha256"]
    )

    return {
        "ok": True,
        "target_image": str(safe_target),
        "boot_entries_path": str(boot_meta_path),
        "firstboot_oobe_path": str(oobe_flag_path),
        "preflight": preflight.to_dict(),
        "package_gate": pkg_res,
        "image_version": manifest_doc["image_version"],
        "image_sha256": manifest_doc["image_sha256"],
        "slot_a_verified": True,
        "slot_b_untouched": True,
        "gpt_verified": True,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="WCOS Phase 5 fail-closed dry-run installer pipeline (sparse file only)."
    )
    parser.add_argument("--answer", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--keys-dir", type=Path, required=True)
    parser.add_argument("--target-image", type=Path, required=True)
    parser.add_argument("--metadata-dir", type=Path, required=True)
    parser.add_argument("--repart-dir", type=Path, default=INSTALLER_DIR / "repart.d")
    parser.add_argument("--allowlist", type=Path, default=INSTALLER_DIR / "package_allowlist.toml")
    parser.add_argument("--package-list", type=Path, default=None)
    parser.add_argument("--allow-bitlocker-erase", action="store_true")
    parser.add_argument("--json", action="store_true", dest="json_out")
    args = parser.parse_args(argv)

    try:
        _assert_safe_dir_or_file_path(args.keys_dir, "keys_dir")
        fixture = load_disk_fixture_json(args.fixture)
        keys = sec_defs.load_keys(str(args.keys_dir))
        if args.package_list is not None:
            pkgs = af.parse_package_list_text(
                af.read_safe_regular_text(args.package_list, max_bytes=512 * 1024)
            )
        else:
            pkgs = af.extract_build_image_packages(
                REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
                REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
            )
        result = run_dry_run_install(
            answer_path=args.answer,
            repart_dir=args.repart_dir,
            allowlist_path=args.allowlist,
            installed_packages=pkgs,
            bundle_dir=args.bundle_dir,
            keys=keys,
            disk_fixture=fixture,
            target_image=args.target_image,
            metadata_dir=args.metadata_dir,
            allow_bitlocker_erase=args.allow_bitlocker_erase,
        )
    except PreflightBlockedError as exc:
        if args.json_out:
            print(json.dumps({"ok": False, "code": exc.code, "detail": exc.detail}, indent=2, allow_nan=False))
        else:
            print(f"BLOCKED ({exc.code}): {exc.detail}", file=sys.stderr)
        return 1
    except (InstallPlanError, iiv.InstallerTrustError, rv.RepartError) as exc:
        if args.json_out:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, allow_nan=False))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json_out:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        print(
            f"OK: dry-run install verified (version={result['image_version']}, "
            f"windows_boot_preserved={result['preflight']['windows_boot_preserved']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
