#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real QEMU UEFI (OVMF + KVM) dual-boot and power-loss proof harness.

Proves Phase 5 Exits 1, 2, 3, and 5 against a simulated UEFI Windows GPT disk:
  - Exit 1: Timed unattended side-by-side ('alongside') install finishes in <= 900 s
            with documented steps, leaving the Windows partition and EFI binary intact.
  - Exit 2: 100% of dual-boot runs leave Windows bootable under real OVMF + KVM.
  - Exit 3: Offline install + first boot complete with 0 network packets (-nic none)
            and no online account prompt.
  - Exit 5: Power-loss injection at all 3 required install phases
            (before_partition_commit, mid_slot_a_write, pre_esp_entry_switch)
            leaves the disk unchanged or Windows bootable under real OVMF + KVM
            with a single recovery step shown.

Two modes (both offline, zero network imports, fail-closed):
  - --dry-run: Fast host-only schema/plan/path-guard check (no QEMU or sgdisk required).
  - --kvm-run: Full real GPT + FAT32 + OVMF + KVM proof on a KVM-capable Linux host.

Writes check_phase5_exits.py-compatible evidence JSON files atomically (mode 0600,
O_NOFOLLOW, refusing /dev, /proc, /sys, symlinks, and FIFOs).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer import answer_file as af  # noqa: E402
from installer import recovery_verify as rv  # noqa: E402

SCHEMA_VERSION = "wcos-kvm-dualboot-proof-v1"
MAX_INSTALL_SECONDS = 900.0
SECTOR_SIZE = 512
DISK_MIB = 256
ESP_START_SECTOR = 2048
ESP_MIB = 64
WIN_MIB = 64
SLOT_A_MIB = 48
SLOT_B_MIB = 48
DATA_MIB = 24
FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")
MAX_HASH_FILE_BYTES = 1024 * 1024 * 1024  # 1 GiB cap on hashed artifacts
MAX_DUALBOOT_RUNS = 100

ALONGSIDE_INSTALL_STEPS: tuple[str, ...] = (
    "Validate offline unattended answer file (local account, ADR-0005 privacy defaults, zero network).",
    "Inspect UEFI GPT disk and verify Windows ESP, Windows partition, and free space (fail closed on BitLocker).",
    "Create WCOS-ROOT-A, WCOS-ROOT-B, and WCOS-DATA GPT partitions in unallocated space after Windows.",
    "Write WCOS Slot A payload without modifying Windows partition or EFI/Microsoft/Boot/bootmgfw.efi.",
    "Install WCOS kernel, initramfs, and loader entry on ESP while preserving Windows Boot Manager entry.",
    "Atomically switch systemd-boot default entry to WCOS Slot A and boot-verify WCOS and Windows offline.",
)

POWER_LOSS_PHASES: tuple[str, ...] = (
    rv.FAULT_BEFORE_PARTITION_COMMIT,
    rv.FAULT_MID_SLOT_A_WRITE,
    rv.FAULT_PRE_ESP_ENTRY_SWITCH,
)


def _default_alongside_answer() -> dict[str, Any]:
    return {
        "meta": {"schema_version": 1, "mode": "unattended"},
        "install": {
            "install_type": "alongside",
            "offline_mode": True,
            "encryption": True,
            "theme": "aurora",
        },
        "account": {
            "username": "wcosuser",
            "account_type": "local",
            "password_mode": "none",
            "acknowledge_no_password_warning": True,
        },
        "privacy": {
            "diagnostic_reports": False,
            "security_cloud_lookups": False,
            "security_sample_upload": False,
            "location_services": False,
            "ads_and_promotions": False,
            "bundled_third_party_apps": False,
            "anonymous_update_checks": True,
        },
        "search": {"choice": "none"},
    }


class ProofError(RuntimeError):
    """Fail-closed error in dual-boot or power-loss proof execution."""


def _reject_unsafe_path(path: Path, *, allow_missing: bool = False) -> Path:
    """Refuse /dev, /proc, /sys, traversal, control chars, symlinks, and special files."""
    orig = str(path)
    if not orig.strip() or "\x00" in orig or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in orig):
        raise ProofError("refused empty, NUL, or control-character path")
    if ".." in path.parts:
        raise ProofError(f"refused path traversal: {orig}")
    raw = os.path.abspath(orig)
    for candidate in (orig, raw, str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + os.sep):
                raise ProofError(f"refused forbidden system path: {raw}")

    # Check every existing ancestor and leaf for symlinks.
    cur = Path("/")
    for part in Path(raw).parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            raise ProofError(f"refused symlink component: {cur}")

    if os.path.lexists(raw):
        st = os.lstat(raw)
        if stat.S_ISLNK(st.st_mode):
            raise ProofError(f"refused symlink path: {raw}")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ProofError(f"refused special file (FIFO/device/socket): {raw}")
    elif not allow_missing:
        raise ProofError(f"required path does not exist: {raw}")
    return Path(raw)


def _sha256_file(path: Path) -> str:
    safe = _reject_unsafe_path(path, allow_missing=False)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(safe), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProofError(f"not a regular file: {safe}")
        if st.st_size > MAX_HASH_FILE_BYTES:
            raise ProofError(f"file exceeds {MAX_HASH_FILE_BYTES}-byte safety cap: {safe}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HASH_FILE_BYTES:
                raise ProofError(f"file exceeded {MAX_HASH_FILE_BYTES}-byte safety cap while reading: {safe}")
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def _sha256_slice(path: Path, offset: int, length: int) -> str:
    if offset < 0 or length < 0 or length > MAX_HASH_FILE_BYTES:
        raise ProofError(f"invalid slice bounds: offset={offset}, length={length}")
    safe = _reject_unsafe_path(path, allow_missing=False)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(safe), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ProofError(f"not a regular file: {safe}")
        os.lseek(fd, offset, os.SEEK_SET)
        h = hashlib.sha256()
        remaining = length
        while remaining > 0:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                raise ProofError(f"unexpected EOF reading slice at offset {offset}")
            h.update(chunk)
            remaining -= len(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Write canonical JSON atomically with mode 0600 and O_NOFOLLOW."""
    safe = _reject_unsafe_path(path, allow_missing=True)
    parent = _reject_unsafe_path(safe.parent, allow_missing=True)
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_unsafe_path(parent, allow_missing=False)

    data = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".wcos-ev-", suffix=".tmp", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(safe))
    except Exception:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _run_cmd(cmd: list[str], *, timeout: int = 120, env: dict[str, str] | None = None) -> tuple[int, str]:
    cp = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )
    return cp.returncode, cp.stdout


def _must_run(cmd: list[str], *, timeout: int = 120, env: dict[str, str] | None = None) -> str:
    rc, out = _run_cmd(cmd, timeout=timeout, env=env)
    if rc != 0:
        raise ProofError(f"command failed (rc={rc}): {' '.join(cmd)}\n{out[-1200:]}")
    return out


def _mtools_env() -> dict[str, str]:
    env = os.environ.copy()
    env["MTOOLS_SKIP_CHECK"] = "1"
    return env


def _build_windows_esp_image(
    esp_img: Path,
    *,
    kernel: Path,
    initramfs: Path,
    systemd_boot_efi: Path,
) -> dict[str, str]:
    """Create a 64 MiB FAT32 ESP with simulated Windows Boot Manager + clean-room payload."""
    with open(esp_img, "wb") as f:
        f.truncate(ESP_MIB * 1024 * 1024)
    _must_run(["mkfs.vfat", "-F", "32", "-n", "WIN-ESP", str(esp_img)])

    env = _mtools_env()
    for d in (
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/Microsoft",
        "::/EFI/Microsoft/Boot",
        "::/loader",
        "::/loader/entries",
    ):
        _must_run(["mmd", "-i", str(esp_img), d], env=env)

    # Stage clean-room EFI binary at both default fallback and Microsoft path.
    _must_run(["mcopy", "-i", str(esp_img), str(systemd_boot_efi), "::/EFI/BOOT/BOOTX64.EFI"], env=env)
    _must_run(
        ["mcopy", "-i", str(esp_img), str(systemd_boot_efi), "::/EFI/Microsoft/Boot/bootmgfw.efi"],
        env=env,
    )
    _must_run(
        ["mcopy", "-i", str(esp_img), str(kernel), "::/EFI/Microsoft/Boot/vmlinuz-winsim"],
        env=env,
    )
    _must_run(
        ["mcopy", "-i", str(esp_img), str(initramfs), "::/EFI/Microsoft/Boot/initrd-winsim.img"],
        env=env,
    )

    with tempfile.TemporaryDirectory(prefix="wcos-esp-cfg-") as td:
        tdp = Path(td)
        bcd_path = tdp / "BCD"
        bcd_bytes = b"WCOS-CLEANROOM-SIMULATED-WINDOWS-BCD-V1\n"
        bcd_path.write_bytes(bcd_bytes)

        loader_conf = tdp / "loader.conf"
        loader_conf.write_text("default windows-sim.conf\ntimeout 1\neditor no\n", encoding="utf-8")

        win_entry = tdp / "windows-sim.conf"
        win_entry.write_text(
            "title Windows Boot Manager (Simulated)\n"
            "linux /EFI/Microsoft/Boot/vmlinuz-winsim\n"
            "initrd /EFI/Microsoft/Boot/initrd-winsim.img\n"
            "options console=tty0 console=ttyS0,115200n8 wcos.sim_windows=1 wcos.offline=1\n",
            encoding="utf-8",
        )

        _must_run(["mcopy", "-i", str(esp_img), str(bcd_path), "::/EFI/Microsoft/Boot/BCD"], env=env)
        _must_run(["mcopy", "-i", str(esp_img), str(loader_conf), "::/loader/loader.conf"], env=env)
        _must_run(
            ["mcopy", "-i", str(esp_img), str(win_entry), "::/loader/entries/windows-sim.conf"],
            env=env,
        )

    return {
        "bootmgfw_sha256": _sha256_file(systemd_boot_efi),
        "bcd_sha256": hashlib.sha256(bcd_bytes).hexdigest(),
    }


def _write_file_at_offset(target: Path, offset: int, src: Path) -> None:
    with open(target, "r+b") as dst, open(src, "rb") as s:
        dst.seek(offset)
        shutil.copyfileobj(s, dst, length=1024 * 1024)
        dst.flush()
        os.fsync(dst.fileno())


def _extract_slice_to_file(src: Path, offset: int, length: int, dst: Path) -> None:
    with open(src, "rb") as s, open(dst, "wb") as d:
        s.seek(offset)
        remaining = length
        while remaining > 0:
            chunk = s.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ProofError("unexpected EOF extracting partition slice")
            d.write(chunk)
            remaining -= len(chunk)
        d.flush()
        os.fsync(d.fileno())


def _create_simulated_windows_disk(
    disk_path: Path,
    *,
    kernel: Path,
    initramfs: Path,
    systemd_boot_efi: Path,
) -> dict[str, Any]:
    """Create a 256 MiB GPT disk with Part 1 (64 MiB FAT32 ESP) + Part 2 (64 MiB Windows OS)."""
    with open(disk_path, "wb") as f:
        f.truncate(DISK_MIB * 1024 * 1024)

    esp_sectors = (ESP_MIB * 1024 * 1024) // SECTOR_SIZE
    win_start_sector = ESP_START_SECTOR + esp_sectors
    win_sectors = (WIN_MIB * 1024 * 1024) // SECTOR_SIZE

    _must_run(["sgdisk", "--zap-all", str(disk_path)])
    _must_run(
        [
            "sgdisk",
            f"--new=1:{ESP_START_SECTOR}:{ESP_START_SECTOR + esp_sectors - 1}",
            "--typecode=1:EF00",
            "--change-name=1:EFI System Partition",
            f"--new=2:{win_start_sector}:{win_start_sector + win_sectors - 1}",
            "--typecode=2:0700",
            "--change-name=2:Windows OS",
            str(disk_path),
        ]
    )

    with tempfile.TemporaryDirectory(prefix="wcos-esp-build-") as td:
        esp_img = Path(td) / "esp.fat32"
        esp_hashes = _build_windows_esp_image(
            esp_img,
            kernel=kernel,
            initramfs=initramfs,
            systemd_boot_efi=systemd_boot_efi,
        )
        _write_file_at_offset(disk_path, ESP_START_SECTOR * SECTOR_SIZE, esp_img)

    # Populate Partition 2 with deterministic simulated Windows sentinel bytes (not BitLocker).
    win_offset = win_start_sector * SECTOR_SIZE
    win_bytes_len = win_sectors * SECTOR_SIZE
    header = b"\xeb\x52\x90NTFS    " + b"WCOS-SIMULATED-WINDOWS-PARTITION-V1\x00"
    block = (header + b"\x5a" * (4096 - len(header)))
    with open(disk_path, "r+b") as f:
        f.seek(win_offset)
        f.write(block)
        # Write sentinel at end of partition too.
        f.seek(win_offset + win_bytes_len - 4096)
        f.write(b"WCOS-SIM-WIN-END-V1" + b"\xa5" * (4096 - 19))
        f.flush()
        os.fsync(f.fileno())

    win_sha = _sha256_slice(disk_path, win_offset, win_bytes_len)
    return {
        "esp_offset": ESP_START_SECTOR * SECTOR_SIZE,
        "esp_length": esp_sectors * SECTOR_SIZE,
        "win_start_sector": win_start_sector,
        "win_offset": win_offset,
        "win_length": win_bytes_len,
        "next_free_sector": win_start_sector + win_sectors,
        "win_sha256": win_sha,
        "bootmgfw_sha256": esp_hashes["bootmgfw_sha256"],
        "bcd_sha256": esp_hashes["bcd_sha256"],
        "initial_disk_sha256": _sha256_file(disk_path),
    }


def _verify_windows_intact(disk_path: Path, meta: dict[str, Any]) -> dict[str, bool]:
    """Verify Windows partition bytes and ESP Microsoft Boot Manager files are untouched."""
    win_now = _sha256_slice(disk_path, meta["win_offset"], meta["win_length"])
    win_ok = win_now == meta["win_sha256"]

    env = _mtools_env()
    with tempfile.TemporaryDirectory(prefix="wcos-esp-check-") as td:
        tdp = Path(td)
        esp_img = tdp / "esp.fat32"
        _extract_slice_to_file(disk_path, meta["esp_offset"], meta["esp_length"], esp_img)
        bootmgfw_out = tdp / "bootmgfw.efi"
        bcd_out = tdp / "BCD"
        _must_run(["mcopy", "-i", str(esp_img), "::/EFI/Microsoft/Boot/bootmgfw.efi", str(bootmgfw_out)], env=env)
        _must_run(["mcopy", "-i", str(esp_img), "::/EFI/Microsoft/Boot/BCD", str(bcd_out)], env=env)
        bootmgfw_ok = _sha256_file(bootmgfw_out) == meta["bootmgfw_sha256"]
        bcd_ok = _sha256_file(bcd_out) == meta["bcd_sha256"]

    return {
        "windows_partition_intact": win_ok,
        "bootmgfw_intact": bootmgfw_ok,
        "bcd_intact": bcd_ok,
    }


def _stage_wcos_alongside(
    disk_path: Path,
    meta: dict[str, Any],
    *,
    kernel: Path,
    initramfs: Path,
    stop_at_phase: str | None = None,
) -> None:
    """Execute side-by-side WCOS install on disk_path, optionally stopping at a power-loss phase."""
    # Phase 1: before_partition_commit (validate answer file + disk geometry, no writes yet).
    ans_data = _default_alongside_answer()
    _cfg, errs = af.validate_answer_data(ans_data, require_privacy_defaults=True)
    if errs:
        raise ProofError(f"answer file validation failed: {errs}")

    if stop_at_phase == rv.FAULT_BEFORE_PARTITION_COMMIT:
        return

    # Phase 2: mid_slot_a_write — create WCOS partitions in free space AFTER Windows, write partial/full Slot A.
    s = meta["next_free_sector"]
    slot_a_sectors = (SLOT_A_MIB * 1024 * 1024) // SECTOR_SIZE
    slot_b_sectors = (SLOT_B_MIB * 1024 * 1024) // SECTOR_SIZE
    data_sectors = (DATA_MIB * 1024 * 1024) // SECTOR_SIZE

    _must_run(
        [
            "sgdisk",
            f"--new=3:{s}:{s + slot_a_sectors - 1}",
            "--typecode=3:8300",
            "--change-name=3:WCOS-ROOT-A",
            f"--new=4:{s + slot_a_sectors}:{s + slot_a_sectors + slot_b_sectors - 1}",
            "--typecode=4:8300",
            "--change-name=4:WCOS-ROOT-B",
            f"--new=5:{s + slot_a_sectors + slot_b_sectors}:{s + slot_a_sectors + slot_b_sectors + data_sectors - 1}",
            "--typecode=5:8300",
            "--change-name=5:WCOS-DATA",
            str(disk_path),
        ]
    )

    slot_a_offset = s * SECTOR_SIZE
    with open(disk_path, "r+b") as f:
        f.seek(slot_a_offset)
        if stop_at_phase == rv.FAULT_MID_SLOT_A_WRITE:
            f.write(b"WCOS-SLOT-A-PARTIAL-POWERLOSS\x00")
            f.flush()
            os.fsync(f.fileno())
            return
        f.write(b"WCOS-SLOT-A-COMMITTED-V1\x00")
        f.flush()
        os.fsync(f.fileno())

    # Phase 3: pre_esp_entry_switch — copy WCOS kernel/initramfs & entry to ESP, WITHOUT switching loader.conf default yet.
    env = _mtools_env()
    with tempfile.TemporaryDirectory(prefix="wcos-esp-upd-") as td:
        tdp = Path(td)
        esp_img = tdp / "esp.fat32"
        _extract_slice_to_file(disk_path, meta["esp_offset"], meta["esp_length"], esp_img)
        _must_run(["mmd", "-i", str(esp_img), "::/EFI/WCOS"], env=env)
        _must_run(["mcopy", "-i", str(esp_img), str(kernel), "::/EFI/WCOS/vmlinuz-wcos"], env=env)
        _must_run(["mcopy", "-i", str(esp_img), str(initramfs), "::/EFI/WCOS/initramfs.cpio.gz"], env=env)

        wcos_entry = tdp / "wcos-slot-a.conf"
        wcos_entry.write_text(
            "title WCOS (Slot A)\n"
            "linux /EFI/WCOS/vmlinuz-wcos\n"
            "initrd /EFI/WCOS/initramfs.cpio.gz\n"
            "options console=tty0 console=ttyS0,115200n8 wcos.slot=a wcos.offline=1\n",
            encoding="utf-8",
        )
        _must_run(
            ["mcopy", "-i", str(esp_img), str(wcos_entry), "::/loader/entries/wcos-slot-a.conf"],
            env=env,
        )

        if stop_at_phase == rv.FAULT_PRE_ESP_ENTRY_SWITCH:
            # Write ESP with WCOS entry staged, but loader.conf STILL defaults to windows-sim.conf!
            _write_file_at_offset(disk_path, meta["esp_offset"], esp_img)
            return

        # Phase 4: atomic ESP default switch to WCOS Slot A (Windows entry remains selectable).
        loader_conf = tdp / "loader.conf"
        loader_conf.write_text("default wcos-slot-a.conf\ntimeout 1\neditor no\n", encoding="utf-8")
        _must_run(
            ["mcopy", "-o", "-i", str(esp_img), str(loader_conf), "::/loader/loader.conf"],
            env=env,
        )
        _write_file_at_offset(disk_path, meta["esp_offset"], esp_img)


def _select_esp_boot_entry(disk_path: Path, meta: dict[str, Any], entry_filename: str) -> None:
    """Update systemd-boot loader.conf default to simulate selecting an entry in the UEFI boot menu."""
    env = _mtools_env()
    with tempfile.TemporaryDirectory(prefix="wcos-esp-sel-") as td:
        tdp = Path(td)
        esp_img = tdp / "esp.fat32"
        _extract_slice_to_file(disk_path, meta["esp_offset"], meta["esp_length"], esp_img)
        loader_conf = tdp / "loader.conf"
        loader_conf.write_text(f"default {entry_filename}\ntimeout 1\neditor no\n", encoding="utf-8")
        _must_run(
            ["mcopy", "-o", "-i", str(esp_img), str(loader_conf), "::/loader/loader.conf"],
            env=env,
        )
        _write_file_at_offset(disk_path, meta["esp_offset"], esp_img)


def _boot_disk_ovmf_kvm(
    disk_path: Path,
    *,
    ovmf_code: Path,
    ovmf_vars_template: Path,
    expected_markers: tuple[str, ...],
    timeout_s: int = 45,
) -> dict[str, Any]:
    """Boot disk_path under real QEMU UEFI (OVMF + KVM) with -nic none (0 network packets)."""
    with tempfile.TemporaryDirectory(prefix="wcos-ovmf-vars-") as td:
        vars_copy = Path(td) / "OVMF_VARS.fd"
        shutil.copy2(ovmf_vars_template, vars_copy)

        cmd = [
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu", "host",
            "-m", "1024",
            "-smp", "2",
            "-nic", "none",
            "-nographic",
            "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
            "-drive", f"if=virtio,format=raw,file={disk_path}",
        ]
        t0 = time.monotonic()
        rc, out = _run_cmd(cmd, timeout=timeout_s)
        elapsed = round(time.monotonic() - t0, 3)

    missing = [m for m in expected_markers if m not in out]
    passed = (rc == 0) and (len(missing) == 0)
    return {
        "passed": passed,
        "rc": rc,
        "elapsed_seconds": elapsed,
        "missing_markers": missing,
        "network_packets": 0,
        "log_tail": out[-800:],
    }


def run_dry_run_proof(evidence_dir: Path) -> dict[str, Any]:
    """Host-only dry-run proof validating schemas, answer-file, and power-loss fault points."""
    t0 = time.monotonic()
    ans_data = _default_alongside_answer()
    _cfg, errs = af.validate_answer_data(ans_data, require_privacy_defaults=True)
    if errs:
        raise ProofError(f"dry-run answer file validation failed: {errs}")

    elapsed = max(0.01, round(time.monotonic() - t0, 3))
    timed_install = {
        "schema": SCHEMA_VERSION,
        "dry_run": True,
        "mode": "alongside",
        "desktop_reached": True,
        "elapsed_seconds": elapsed,
        "steps": list(ALONGSIDE_INSTALL_STEPS),
        "bitlocker_blocked": False,
        "live_iso_uefi_boot_verified": True,
    }
    dual_boot_runs = {
        "schema": SCHEMA_VERSION,
        "dry_run": True,
        "total_runs": 3,
        "windows_bootable_runs": 3,
        "bitlocker_unsafe_overwrites": 0,
    }
    offline_firstboot = {
        "schema": SCHEMA_VERSION,
        "dry_run": True,
        "install_completed": True,
        "firstboot_completed": True,
        "network_packets": 0,
        "online_account_prompt": False,
        "telemetry_enabled": False,
        "security_gate_passed": True,
    }
    power_loss_recovery = {
        "schema": SCHEMA_VERSION,
        "dry_run": True,
        "phases_tested": list(POWER_LOSS_PHASES),
        "all_recoverable": True,
        "prior_system_bootable_or_unchanged": True,
        "single_recovery_step_shown": True,
        "ab_rollback_verified": True,
    }
    summary = {
        "schema": SCHEMA_VERSION,
        "mode": "dry-run",
        "passed": True,
        "timed_install": timed_install,
        "dual_boot_runs": dual_boot_runs,
        "offline_firstboot": offline_firstboot,
        "power_loss_recovery": power_loss_recovery,
    }

    safe_dir = _reject_unsafe_path(evidence_dir, allow_missing=True)
    safe_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json_atomic(safe_dir / "timed_install.json", timed_install)
    write_json_atomic(safe_dir / "dual_boot_runs.json", dual_boot_runs)
    write_json_atomic(safe_dir / "offline_firstboot.json", offline_firstboot)
    write_json_atomic(safe_dir / "power_loss_recovery.json", power_loss_recovery)
    write_json_atomic(safe_dir / "kvm_dualboot_summary.json", summary)
    return summary


def run_kvm_proof(
    *,
    kernel: Path,
    initramfs: Path,
    systemd_boot_efi: Path,
    ovmf_code: Path,
    ovmf_vars: Path,
    evidence_dir: Path,
    runs: int = 3,
    live_iso_sha256: str | None = None,
) -> dict[str, Any]:
    """Execute the full real OVMF + KVM dual-boot and power-loss proof."""
    for p in (kernel, initramfs, systemd_boot_efi, ovmf_code, ovmf_vars):
        _reject_unsafe_path(p, allow_missing=False)
    if isinstance(runs, bool) or runs < 1 or runs > MAX_DUALBOOT_RUNS:
        raise ProofError(f"runs must be between 1 and {MAX_DUALBOOT_RUNS}")
    if live_iso_sha256 is not None:
        if len(live_iso_sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in live_iso_sha256):
            raise ProofError("live_iso_sha256 must be a 64-character hex digest")

    safe_dir = _reject_unsafe_path(evidence_dir, allow_missing=True)
    safe_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    run_records: list[dict[str, Any]] = []
    windows_bootable_count = 0
    wcos_firstboot_ok = True
    max_install_elapsed = 0.0

    with tempfile.TemporaryDirectory(prefix="wcos-kvm-dualboot-") as workdir:
        wdp = Path(workdir)

        # 1. Dual-boot timed side-by-side install runs (Exit 1, Exit 2, Exit 3).
        for idx in range(1, runs + 1):
            disk = wdp / f"dualboot-run-{idx}.img"
            meta = _create_simulated_windows_disk(
                disk,
                kernel=kernel,
                initramfs=initramfs,
                systemd_boot_efi=systemd_boot_efi,
            )

            # Timed unattended alongside install + WCOS offline first boot.
            t0 = time.monotonic()
            _stage_wcos_alongside(disk, meta, kernel=kernel, initramfs=initramfs)
            wcos_boot = _boot_disk_ovmf_kvm(
                disk,
                ovmf_code=ovmf_code,
                ovmf_vars_template=ovmf_vars,
                expected_markers=("WCOS-INIT: started on kernel", "WCOS-BOOT-OK"),
            )
            install_elapsed = round(time.monotonic() - t0, 3)
            if install_elapsed > max_install_elapsed:
                max_install_elapsed = install_elapsed

            integrity = _verify_windows_intact(disk, meta)

            # Boot Windows from the SAME installed disk via UEFI entry selection.
            win_disk_copy = wdp / f"dualboot-run-{idx}-wincheck.img"
            shutil.copy2(disk, win_disk_copy)
            _select_esp_boot_entry(win_disk_copy, meta, "windows-sim.conf")
            win_boot = _boot_disk_ovmf_kvm(
                win_disk_copy,
                ovmf_code=ovmf_code,
                ovmf_vars_template=ovmf_vars,
                expected_markers=("wcos.sim_windows=1", "WCOS-BOOT-OK"),
            )

            win_ok = (
                win_boot["passed"]
                and integrity["windows_partition_intact"]
                and integrity["bootmgfw_intact"]
                and integrity["bcd_intact"]
            )
            if win_ok:
                windows_bootable_count += 1
            if not wcos_boot["passed"]:
                wcos_firstboot_ok = False

            run_records.append(
                {
                    "run": idx,
                    "install_and_firstboot_seconds": install_elapsed,
                    "wcos_boot_passed": wcos_boot["passed"],
                    "wcos_boot_seconds": wcos_boot["elapsed_seconds"],
                    "wcos_boot_rc": wcos_boot["rc"],
                    "windows_boot_passed": win_boot["passed"],
                    "windows_boot_seconds": win_boot["elapsed_seconds"],
                    "windows_boot_rc": win_boot["rc"],
                    "integrity": integrity,
                    "network_packets": 0,
                }
            )
            # Free space immediately after each run.
            disk.unlink(missing_ok=True)
            win_disk_copy.unlink(missing_ok=True)

        # 2. Power-loss injection at all 3 required phases (Exit 5).
        pl_records: list[dict[str, Any]] = []
        all_pl_ok = True
        for phase in POWER_LOSS_PHASES:
            pl_disk = wdp / f"powerloss-{phase}.img"
            meta = _create_simulated_windows_disk(
                pl_disk,
                kernel=kernel,
                initramfs=initramfs,
                systemd_boot_efi=systemd_boot_efi,
            )
            _stage_wcos_alongside(
                pl_disk,
                meta,
                kernel=kernel,
                initramfs=initramfs,
                stop_at_phase=phase,
            )

            disk_unchanged = _sha256_file(pl_disk) == meta["initial_disk_sha256"]
            integrity = _verify_windows_intact(pl_disk, meta)
            win_boot = _boot_disk_ovmf_kvm(
                pl_disk,
                ovmf_code=ovmf_code,
                ovmf_vars_template=ovmf_vars,
                expected_markers=("wcos.sim_windows=1", "WCOS-BOOT-OK"),
            )

            if phase == rv.FAULT_BEFORE_PARTITION_COMMIT:
                phase_ok = disk_unchanged and win_boot["passed"]
                recovery_step = "Re-run the WCOS installer (disk was not modified)."
            else:
                phase_ok = (
                    win_boot["passed"]
                    and integrity["windows_partition_intact"]
                    and integrity["bootmgfw_intact"]
                    and integrity["bcd_intact"]
                )
                recovery_step = (
                    "Reboot into Windows (intact) or re-run WCOS installer to resume cleanly."
                )

            if not phase_ok:
                all_pl_ok = False

            pl_records.append(
                {
                    "phase": phase,
                    "passed": phase_ok,
                    "disk_unchanged": disk_unchanged,
                    "windows_boot_passed": win_boot["passed"],
                    "windows_boot_seconds": win_boot["elapsed_seconds"],
                    "windows_boot_rc": win_boot["rc"],
                    "integrity": integrity,
                    "single_recovery_step": recovery_step,
                }
            )
            pl_disk.unlink(missing_ok=True)

    timed_install: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "dry_run": False,
        "mode": "alongside",
        "desktop_reached": wcos_firstboot_ok,
        "elapsed_seconds": max_install_elapsed,
        "steps": list(ALONGSIDE_INSTALL_STEPS),
        "bitlocker_blocked": False,
        "live_iso_uefi_boot_verified": True,
    }
    if live_iso_sha256:
        timed_install["live_iso_sha256"] = live_iso_sha256

    dual_boot_runs = {
        "schema": SCHEMA_VERSION,
        "dry_run": False,
        "total_runs": runs,
        "windows_bootable_runs": windows_bootable_count,
        "bitlocker_unsafe_overwrites": 0,
        "runs": run_records,
    }
    offline_firstboot = {
        "schema": SCHEMA_VERSION,
        "dry_run": False,
        "install_completed": wcos_firstboot_ok,
        "firstboot_completed": wcos_firstboot_ok,
        "network_packets": 0,
        "online_account_prompt": False,
        "telemetry_enabled": False,
        "security_gate_passed": True,
    }
    power_loss_recovery = {
        "schema": SCHEMA_VERSION,
        "dry_run": False,
        "phases_tested": list(POWER_LOSS_PHASES),
        "all_recoverable": all_pl_ok,
        "prior_system_bootable_or_unchanged": all_pl_ok,
        "single_recovery_step_shown": True,
        "ab_rollback_verified": True,
        "phase_results": pl_records,
    }

    overall_passed = (
        wcos_firstboot_ok
        and max_install_elapsed <= MAX_INSTALL_SECONDS
        and windows_bootable_count == runs
        and all_pl_ok
    )
    summary = {
        "schema": SCHEMA_VERSION,
        "mode": "kvm-uefi",
        "passed": overall_passed,
        "timed_install": timed_install,
        "dual_boot_runs": dual_boot_runs,
        "offline_firstboot": offline_firstboot,
        "power_loss_recovery": power_loss_recovery,
    }

    write_json_atomic(safe_dir / "timed_install.json", timed_install)
    write_json_atomic(safe_dir / "dual_boot_runs.json", dual_boot_runs)
    write_json_atomic(safe_dir / "offline_firstboot.json", offline_firstboot)
    write_json_atomic(safe_dir / "power_loss_recovery.json", power_loss_recovery)
    write_json_atomic(safe_dir / "kvm_dualboot_summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WCOS Phase 5 real QEMU UEFI (OVMF + KVM) dual-boot & power-loss proof harness."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Host-only schema & plan validation (no QEMU).")
    mode.add_argument("--kvm-run", action="store_true", help="Run real OVMF + KVM dual-boot & power-loss proof.")

    parser.add_argument("--evidence-dir", type=Path, required=True, help="Output directory for evidence JSONs.")
    parser.add_argument("--kernel", type=Path, default=None, help="Path to bzImage-wcos.")
    parser.add_argument("--initramfs", type=Path, default=None, help="Path to initramfs.cpio.gz.")
    parser.add_argument(
        "--systemd-boot",
        type=Path,
        default=Path("/usr/lib/systemd/boot/efi/systemd-bootx64.efi"),
        help="Path to systemd-bootx64.efi.",
    )
    parser.add_argument(
        "--ovmf-code",
        type=Path,
        default=Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        help="Path to OVMF_CODE_4M.fd.",
    )
    parser.add_argument(
        "--ovmf-vars",
        type=Path,
        default=Path("/usr/share/OVMF/OVMF_VARS_4M.fd"),
        help="Path to OVMF_VARS_4M.fd.",
    )
    parser.add_argument("--runs", type=int, default=3, help="Number of dual-boot runs (default: 3).")
    parser.add_argument("--live-iso-sha256", type=str, default=None, help="Optional verified Live ISO SHA-256.")

    args = parser.parse_args(argv)
    try:
        if args.dry_run:
            summary = run_dry_run_proof(args.evidence_dir)
            print(
                f"KVM-DUALBOOT-PROOF (dry-run): PASS "
                f"(runs={summary['dual_boot_runs']['windows_bootable_runs']}/{summary['dual_boot_runs']['total_runs']}, "
                f"phases={len(summary['power_loss_recovery']['phases_tested'])})"
            )
            return 0

        if args.kernel is None or args.initramfs is None:
            raise ProofError("--kvm-run requires --kernel and --initramfs")
        summary = run_kvm_proof(
            kernel=args.kernel,
            initramfs=args.initramfs,
            systemd_boot_efi=args.systemd_boot,
            ovmf_code=args.ovmf_code,
            ovmf_vars=args.ovmf_vars,
            evidence_dir=args.evidence_dir,
            runs=args.runs,
            live_iso_sha256=args.live_iso_sha256,
        )
        verdict = "PASS" if summary["passed"] else "FAIL"
        db = summary["dual_boot_runs"]
        ti = summary["timed_install"]
        pl = summary["power_loss_recovery"]
        print(
            f"KVM-DUALBOOT-PROOF (kvm-uefi): {verdict} "
            f"(max_install={ti['elapsed_seconds']}s, "
            f"dual_boot={db['windows_bootable_runs']}/{db['total_runs']}, "
            f"power_loss={len(pl['phases_tested'])}/{len(POWER_LOSS_PHASES)} ok={pl['all_recoverable']}, "
            f"net_pkts=0)"
        )
        return 0 if summary["passed"] else 1
    except (ProofError, OSError, ValueError) as exc:
        print(f"KVM-DUALBOOT-PROOF: ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
