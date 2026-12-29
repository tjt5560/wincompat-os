#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""WCOS hardware preflight & GPU-tier classifier.

Inspects CPU baseline (x86-64-v2 flags), RAM, disk, UEFI/Secure Boot, TPM2,
evdev input, and PCI GPU vendor/device classes, mapping detected GPUs to the
driver policy and tiers in docs/kernel/GPU_DRIVER_PACKAGING.md.

Supports synthetic /sys, /proc, and /dev roots for deterministic offline unit
testing (--sysfs, --proc, --dev, --disk-total-gib, --disk-free-gib) and both
human-readable and --json output.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

# x86-64-v2 required /proc/cpuinfo flags (pni is Linux's flag name for SSE3).
X86_64_V2_FLAGS = ("lm", "cx16", "lahf_lm", "popcnt", "pni", "ssse3", "sse4_1", "sse4_2")

EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

# Tier ranking for selecting the best GPU on multi-GPU systems (e.g. hybrid laptops).
TIER_RANK = {
    "Full": 4,
    "virtual-kms": 3,
    "Desktop-only": 2,
    "virtual-basic": 1,
    "Unsupported": 0,
}

# Intel Arc / Xe2+ (xe driver) PCI device ID upper-byte prefixes.
INTEL_XE_PREFIXES = (0x56, 0x64, 0xE2)


MAX_SYSFS_BYTES = 1 * 1024 * 1024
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


def _redact_user_path(text: Any) -> str:
    _repl = lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]"
    raw = str(text)
    if "%" in raw or "&" in raw:
        dec = _decode_pct_ascii(raw)
        if dec != raw:
            dec_out = USER_PATH_PII_RE.sub(_repl, dec)
            if dec_out != dec:
                return dec_out
    out = USER_PATH_PII_RE.sub(_repl, raw)
    return out


def _read_bytes(path: Path, max_bytes: int = MAX_SYSFS_BYTES) -> bytes | None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = -1
    try:
        fd = os.open(str(path), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            return None
        if st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _read_text(path: Path, max_bytes: int = MAX_SYSFS_BYTES) -> str | None:
    data = _read_bytes(path, max_bytes=max_bytes)
    if data is None:
        return None
    return data.decode("utf-8", errors="replace").strip()


def _parse_hex_id(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        return int(raw.strip(), 16)
    except ValueError:
        return None


def inspect_cpu(proc_dir: Path) -> dict[str, Any]:
    text = _read_text(proc_dir / "cpuinfo") or ""
    logical_cpus = 0
    flags: set[str] = set()
    for line in text.splitlines():
        if line.startswith("processor"):
            logical_cpus += 1
        elif line.startswith("flags"):
            _, _, rhs = line.partition(":")
            flags.update(rhs.split())

    has_lm = "lm" in flags
    missing_v2 = [f for f in X86_64_V2_FLAGS if f not in flags]
    is_v2 = len(missing_v2) == 0 and logical_cpus > 0
    has_avx2 = "avx2" in flags
    virt_ext = "vmx" if "vmx" in flags else ("svm" if "svm" in flags else None)

    if is_v2:
        status = "pass"
    elif has_lm and logical_cpus > 0:
        status = "warn"
    else:
        status = "fail"

    return {
        "logical_cpus": logical_cpus,
        "x86_64": has_lm,
        "x86_64_v2": is_v2,
        "missing_v2_flags": missing_v2,
        "avx2": has_avx2,
        "virt_ext": virt_ext,
        "status": status,
    }


def inspect_memory(proc_dir: Path, min_ram_mib: int, rec_ram_mib: int = 7680) -> dict[str, Any]:
    text = _read_text(proc_dir / "meminfo") or ""
    total_kib = 0
    for line in text.splitlines():
        m = re.match(r"^MemTotal:\s+(\d+)\s+kB", line)
        if m:
            total_kib = int(m.group(1))
            break
    total_mib = total_kib // 1024
    meets_min = total_mib >= min_ram_mib
    meets_recommended = total_mib >= rec_ram_mib
    return {
        "total_mib": total_mib,
        "min_ram_mib": min_ram_mib,
        "meets_min": meets_min,
        "meets_recommended": meets_recommended,
        "meets_baremetal_min": total_mib >= 3584,
        "status": "pass" if meets_min else "fail",
    }


def inspect_disk(
    disk_path: Path,
    min_disk_gib: float,
    override_total_gib: float | None = None,
    override_free_gib: float | None = None,
) -> dict[str, Any]:
    # JSON carries whole MiB only: the shell's strict JSON reader refuses fractions.
    # Sizes round down and the minimum rounds up, so rounding never turns a fail into a pass.
    mib = 1024 * 1024
    if override_total_gib is not None:
        total_bytes = float(override_total_gib) * 1024**3
        free_src = override_free_gib if override_free_gib is not None else override_total_gib
        free_bytes = float(free_src) * 1024**3
    else:
        try:
            st = os.statvfs(str(disk_path))
            total_bytes = st.f_frsize * st.f_blocks
            free_bytes = st.f_frsize * st.f_bavail
        except OSError:
            total_bytes = 0
            free_bytes = 0
    total_mib = int(total_bytes // mib)
    free_mib = int(free_bytes // mib)
    min_disk_mib = int(math.ceil(float(min_disk_gib) * 1024))

    meets_min = total_mib >= min_disk_mib
    return {
        "path": str(disk_path),
        "total_mib": total_mib,
        "free_mib": free_mib,
        "min_disk_mib": min_disk_mib,
        "meets_min": meets_min,
        "meets_baremetal_min": total_mib >= 60 * 1024,
        "status": "pass" if meets_min else "fail",
    }


def inspect_firmware(sysfs_dir: Path) -> dict[str, Any]:
    efi_dir = sysfs_dir / "firmware" / "efi"
    is_uefi = efi_dir.is_dir()
    if not is_uefi:
        return {
            "mode": "bios",
            "secure_boot": "not_applicable",
            "status": "pass",
        }

    sb_state = "unknown"
    sb_var = efi_dir / "efivars" / f"SecureBoot-{EFI_GLOBAL_GUID}"
    data = _read_bytes(sb_var, max_bytes=4096)
    # EFI efivarfs format: 4-byte attributes header + 1-byte value (0 or 1).
    if data is not None and len(data) >= 5:
        sb_state = "enabled" if data[4] == 1 else "disabled"

    return {
        "mode": "uefi",
        "secure_boot": sb_state,
        "status": "pass",
    }


def inspect_tpm(sysfs_dir: Path, dev_dir: Path) -> dict[str, Any]:
    tpmrm = dev_dir / "tpmrm0"
    tpm_ver = _read_text(sysfs_dir / "class" / "tpm" / "tpm0" / "tpm_version_major")
    dev_present = tpmrm.exists()
    tpm2_present = tpm_ver == "2" or dev_present
    version = "2.0" if tpm_ver == "2" else ("1.2" if tpm_ver == "1" else ("2.0" if dev_present else "none"))
    return {
        "tpmrm0_present": dev_present,
        "version": version,
        "tpm2_ready": tpm2_present,
        "status": "pass" if tpm2_present else "info",
    }


def inspect_evdev(sysfs_dir: Path, dev_dir: Path) -> dict[str, Any]:
    input_dev_dir = dev_dir / "input"
    event_nodes = 0
    if input_dev_dir.is_dir():
        for entry in sorted(input_dev_dir.iterdir()):
            if not entry.name.startswith("event"):
                continue
            try:
                st = entry.stat()
                # Accept real char devices (major 13) or regular files in synthetic fixtures.
                if stat.S_ISCHR(st.st_mode):
                    if os.major(st.st_rdev) == 13:
                        event_nodes += 1
                elif stat.S_ISREG(st.st_mode):
                    event_nodes += 1
            except OSError:
                continue

    virtio_inputs = 0
    sys_input = sysfs_dir / "class" / "input"
    if sys_input.is_dir():
        for evdir in sorted(sys_input.glob("event*")):
            name = _read_text(evdir / "device" / "name") or ""
            if "virtio" in name.lower():
                virtio_inputs += 1

    return {
        "event_nodes": event_nodes,
        "virtio_inputs": virtio_inputs,
        "status": "pass" if event_nodes > 0 else "warn",
    }


def classify_pci_gpu(vendor_id: int, device_id: int, driver: str | None) -> dict[str, Any]:
    """Map a PCI display device to docs/kernel/GPU_DRIVER_PACKAGING.md tiers."""
    # Red Hat / Qumranet Virtio GPU
    if vendor_id == 0x1AF4 and (device_id in (0x1050, 0x1040) or (driver or "").startswith("virtio")):
        return {
            "vendor_name": "Virtio",
            "family": "virtio-gpu",
            "driver_default": "virtio-gpu",
            "optional_package": None,
            "tier": "virtual-kms",
            "notes": "QEMU/VM virtio-gpu KMS/DRM; built into 7.3.9-wcos",
        }

    # QEMU Bochs standard VGA
    if vendor_id == 0x1234 and device_id == 0x1111:
        return {
            "vendor_name": "QEMU",
            "family": "bochs",
            "driver_default": "bochs-drm",
            "optional_package": None,
            "tier": "virtual-basic",
            "notes": "Basic QEMU stdvga fallback; use virtio-gpu-pci for Phase 3 Wayland/KMS",
        }

    # Intel (i915 vs Xe)
    if vendor_id == 0x8086:
        hi = (device_id >> 8) & 0xFF
        if hi in INTEL_XE_PREFIXES:
            return {
                "vendor_name": "Intel",
                "family": "intel-xe",
                "driver_default": "xe",
                "optional_package": None,
                "tier": "Full",
                "notes": "Modern Intel Arc/Xe GPU; requires CONFIG_DRM_XE=m + linux-firmware",
            }
        return {
            "vendor_name": "Intel",
            "family": "intel-i915",
            "driver_default": "i915",
            "optional_package": None,
            "tier": "Full",
            "notes": "Intel Gen9-Gen12/Xe-LP GPU; in-tree i915 + Mesa Vulkan/OpenGL",
        }

    # AMD (amdgpu vs legacy radeon)
    if vendor_id == 0x1002:
        # Modern GCN/Vega/RDNA APUs (0x1300-0x16FF, 0x9830-0x98E4) and devices
        # already bound to amdgpu use amdgpu; older pre-GCN families (< 0x6600
        # outside those APU ranges, or 0x94xx-0x96xx) use legacy radeon.
        is_modern_apu = (0x1300 <= device_id <= 0x16FF) or (0x9830 <= device_id <= 0x98E4)
        if driver != "amdgpu" and not is_modern_apu and (device_id < 0x6600 or (0x9400 <= device_id <= 0x96FF)):
            return {
                "vendor_name": "AMD",
                "family": "amd-radeon",
                "driver_default": "radeon",
                "optional_package": None,
                "tier": "Desktop-only",
                "notes": "Pre-GCN AMD/ATI GPU; OpenGL desktop only (no Vulkan/DXVK)",
            }
        return {
            "vendor_name": "AMD",
            "family": "amd-amdgpu",
            "driver_default": "amdgpu",
            "optional_package": None,
            "tier": "Full",
            "notes": "AMD GCN/RDNA/RDNA3 GPU; requires CONFIG_DRM_AMDGPU=m + linux-firmware",
        }

    # NVIDIA (nouveau fallback + optional nvidia-open-wcos / nvidia-580-wcos; no 340.xx)
    if vendor_id == 0x10DE:
        if 0x1E00 <= device_id <= 0x2FFF:
            return {
                "vendor_name": "NVIDIA",
                "family": "nvidia-turing-plus",
                "driver_default": "nouveau",
                "optional_package": "nvidia-open-wcos",
                "tier": "Full",
                "notes": "Turing+ GPU; nouveau fallback out of box, optional NVIDIA Open GPU Kernel Modules for Full DXVK",
            }
        if 0x1340 <= device_id <= 0x1DFF:
            return {
                "vendor_name": "NVIDIA",
                "family": "nvidia-maxwell-pascal-volta",
                "driver_default": "nouveau",
                "optional_package": "nvidia-580-wcos",
                "tier": "Full",
                "notes": "Maxwell/Pascal/Volta GPU; nouveau fallback out of box, optional 580.xx legacy package for Full DXVK",
            }
        if 0x0DC0 <= device_id <= 0x133F:
            return {
                "vendor_name": "NVIDIA",
                "family": "nvidia-fermi-kepler",
                "driver_default": "nouveau",
                "optional_package": None,
                "tier": "Desktop-only",
                "notes": "Fermi/Kepler GPU; nouveau fallback (470.xx EOL; Kepler NVK Vulkan TBD on hardware)",
            }
        if 0x0190 <= device_id <= 0x0DBF:
            return {
                "vendor_name": "NVIDIA",
                "family": "nvidia-tesla",
                "driver_default": "nouveau",
                "optional_package": None,
                "tier": "Desktop-only",
                "notes": "Tesla-era GPU; 340.xx is unsupported, stays on nouveau OpenGL/WineD3D",
            }
        return {
            "vendor_name": "NVIDIA",
            "family": "nvidia-unknown",
            "driver_default": "nouveau",
            "optional_package": None,
            "tier": "Desktop-only",
            "notes": "Unclassified NVIDIA PCI ID; nouveau fallback",
        }

    return {
        "vendor_name": "Unknown",
        "family": "unknown",
        "driver_default": "simpledrm",
        "optional_package": None,
        "tier": "Unsupported",
        "notes": "Unrecognized display controller PCI vendor/device",
    }


def inspect_gpus(sysfs_dir: Path) -> dict[str, Any]:
    pci_dir = sysfs_dir / "bus" / "pci" / "devices"
    gpus: list[dict[str, Any]] = []

    pci_entries: list[Path] = []
    pci_unreadable = False
    if pci_dir.is_dir():
        try:
            pci_entries = sorted(pci_dir.iterdir())
        except OSError:
            pci_unreadable = True
        for dev_path in pci_entries:
            cls_raw = _read_text(dev_path / "class")
            cls_val = _parse_hex_id(cls_raw)
            if cls_val is None or ((cls_val >> 16) & 0xFF) != 0x03:
                continue
            ven_val = _parse_hex_id(_read_text(dev_path / "vendor"))
            dev_val = _parse_hex_id(_read_text(dev_path / "device"))
            if ven_val is None or dev_val is None:
                continue

            driver: str | None = None
            drv_link = dev_path / "driver"
            if drv_link.is_symlink():
                driver = Path(os.readlink(drv_link)).name
            elif (dev_path / "uevent").is_file():
                uev = _read_text(dev_path / "uevent") or ""
                for ln in uev.splitlines():
                    if ln.startswith("DRIVER="):
                        driver = ln.split("=", 1)[1].strip()
                        break

            info = classify_pci_gpu(ven_val, dev_val, driver)
            gpus.append(
                {
                    "pci_slot": dev_path.name,
                    "pci_class": f"0x{cls_val:06x}",
                    "vendor_id": f"0x{ven_val:04x}",
                    "device_id": f"0x{dev_val:04x}",
                    "bound_driver": driver,
                    **info,
                }
            )

    drm_cards: list[str] = []
    render_nodes: list[str] = []
    drm_dir = sysfs_dir / "class" / "drm"
    if drm_dir.is_dir():
        for entry in drm_dir.iterdir():
            if re.fullmatch(r"card\d+", entry.name):
                drm_cards.append(entry.name)
            elif re.fullmatch(r"renderD\d+", entry.name):
                render_nodes.append(entry.name)
    drm_cards.sort(key=lambda name: int(name[4:]))
    render_nodes.sort(key=lambda name: int(name[7:]))

    if not gpus:
        best_tier = "none"
        status = "warn"
    else:
        best_gpu = max(gpus, key=lambda g: TIER_RANK.get(g["tier"], -1))
        best_tier = best_gpu["tier"]
        status = "fail" if best_tier == "Unsupported" else "pass"

    result = {
        "count": len(gpus),
        "drm_cards": drm_cards,
        "render_nodes": render_nodes,
        "hybrid_gpu": len(gpus) >= 2,
        "simpledrm_fallback": bool(drm_cards) and not render_nodes,
        "best_tier": best_tier,
        "devices": gpus,
        "status": status,
    }
    if pci_unreadable:
        result["pci_directory_status"] = "unreadable"
        result["best_tier"] = "unknown"
        result["status"] = "warn"
    return result


def _assert_safe_probe_root(path: Path, label: str, *, require_dir_if_exists: bool = False) -> None:
    raw = str(path)
    safe_raw = _redact_user_path(raw)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label} is empty or contains NUL/control characters: {safe_raw!r}")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal: {safe_raw}")
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {safe_raw}")
    for ancestor in path.parents:
        if ancestor == Path("/") or str(ancestor) in ("", "."):
            continue
        if ancestor.is_symlink():
            raise ValueError(f"{label} must not have a symlinked ancestor: {_redact_user_path(ancestor)}")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(f"{label}: non-directory ancestor refused: {_redact_user_path(ancestor)}")
    if os.path.lexists(raw):
        st = os.lstat(raw)
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label} must not be a special file: {safe_raw}")
        if require_dir_if_exists and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label} must be a directory: {safe_raw}")
        if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label} directory is unreadable (0o000): {safe_raw}")


def run_preflight(
    sysfs_dir: Path,
    proc_dir: Path,
    dev_dir: Path,
    disk_path: Path,
    min_ram_mib: int,
    min_disk_gib: float,
    disk_total_gib: float | None = None,
    disk_free_gib: float | None = None,
) -> dict[str, Any]:
    _assert_safe_probe_root(sysfs_dir, "sysfs", require_dir_if_exists=True)
    _assert_safe_probe_root(proc_dir, "proc", require_dir_if_exists=True)
    _assert_safe_probe_root(dev_dir, "dev", require_dir_if_exists=True)
    _assert_safe_probe_root(disk_path, "disk_path")
    if isinstance(min_ram_mib, bool) or min_ram_mib < 0:
        raise ValueError("min_ram_mib must be >= 0")
    if not math.isfinite(min_disk_gib) or min_disk_gib < 0:
        raise ValueError("min_disk_gib must be a finite number >= 0")
    if disk_total_gib is not None and (not math.isfinite(disk_total_gib) or disk_total_gib < 0):
        raise ValueError("disk_total_gib must be a finite number >= 0")
    if disk_free_gib is not None and (not math.isfinite(disk_free_gib) or disk_free_gib < 0):
        raise ValueError("disk_free_gib must be a finite number >= 0")
    cpu = inspect_cpu(proc_dir)
    memory = inspect_memory(proc_dir, min_ram_mib=min_ram_mib)
    disk = inspect_disk(
        disk_path,
        min_disk_gib=min_disk_gib,
        override_total_gib=disk_total_gib,
        override_free_gib=disk_free_gib,
    )
    firmware = inspect_firmware(sysfs_dir)
    tpm = inspect_tpm(sysfs_dir, dev_dir)
    evdev = inspect_evdev(sysfs_dir, dev_dir)
    gpus = inspect_gpus(sysfs_dir)

    statuses = [cpu["status"], memory["status"], disk["status"], gpus["status"], evdev["status"]]
    if "fail" in statuses:
        overall = "fail"
    elif "warn" in statuses:
        overall = "warn"
    else:
        overall = "pass"

    return {
        "schema_version": 1,
        "preflight_status": overall,
        "cpu": cpu,
        "memory": memory,
        "disk": disk,
        "firmware": firmware,
        "tpm": tpm,
        "evdev": evdev,
        "gpus": gpus,
    }


def format_human(report: dict[str, Any]) -> str:
    cpu = report["cpu"]
    mem = report["memory"]
    disk = report["disk"]
    fw = report["firmware"]
    tpm = report["tpm"]
    ev = report["evdev"]
    gpus = report["gpus"]

    lines = [
        f"WCOS-HWCHECK: status={report['preflight_status'].upper()}",
        (
            f"  CPU:      {cpu['status'].upper()}  "
            f"cpus={cpu['logical_cpus']} x86_64_v2={'yes' if cpu['x86_64_v2'] else 'no'} "
            f"avx2={'yes' if cpu['avx2'] else 'no'} virt={cpu['virt_ext'] or 'none'}"
            + (f" missing={','.join(cpu['missing_v2_flags'])}" if cpu["missing_v2_flags"] else "")
        ),
        (
            f"  Memory:   {mem['status'].upper()}  "
            f"total={mem['total_mib']} MiB ({mem['total_mib'] / 1024:.2f} GiB, min={mem['min_ram_mib']} MiB)"
        ),
        (
            f"  Disk:     {disk['status'].upper()}  "
            f"path={disk['path']} total={disk['total_mib'] / 1024:.2f} GiB free={disk['free_mib'] / 1024:.2f} GiB "
            f"(min={disk['min_disk_mib'] / 1024:.2f} GiB)"
        ),
        f"  Firmware: {fw['status'].upper()}  mode={fw['mode']} secure_boot={fw['secure_boot']}",
        f"  TPM:      {tpm['status'].upper()}  version={tpm['version']} tpmrm0={'yes' if tpm['tpmrm0_present'] else 'no'}",
        f"  Input:    {ev['status'].upper()}  evdev_nodes={ev['event_nodes']} virtio_inputs={ev['virtio_inputs']}",
        f"  GPUs:     {gpus['status'].upper()}  count={gpus['count']} best_tier={gpus['best_tier']} drm_cards={','.join(gpus['drm_cards']) or 'none'}",
    ]
    if gpus.get("pci_directory_status") == "unreadable":
        lines[-1] = "  GPUs:     WARN  PCI directory unreadable"
    for g in gpus["devices"]:
        opt = f" optional={g['optional_package']}" if g["optional_package"] else ""
        lines.append(
            f"    - {g['pci_slot']} {g['vendor_id']}:{g['device_id']} "
            f"family={g['family']} tier={g['tier']} default={g['driver_default']}"
            f"{opt} bound={g['bound_driver'] or 'none'}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="WCOS hardware preflight & GPU-tier classifier")
    ap.add_argument("--sysfs", type=str, default="/sys", help="sysfs root (default: /sys)")
    ap.add_argument("--proc", type=str, default="/proc", help="procfs root (default: /proc)")
    ap.add_argument("--dev", type=str, default="/dev", help="devfs root (default: /dev)")
    ap.add_argument("--disk-path", type=str, default="/", help="path for disk capacity check (default: /)")
    ap.add_argument("--min-ram-mib", type=int, default=3584, help="minimum RAM in MiB (default: 3584 for 4 GB target)")
    ap.add_argument("--min-disk-gib", type=float, default=64.0, help="minimum disk size in GiB (default: 64.0)")
    ap.add_argument("--vm-mode", action="store_true", help="use VM test thresholds (1536 MiB RAM, 1 GiB disk)")
    ap.add_argument("--disk-total-gib", type=float, default=None, help="synthetic disk total GiB (testing)")
    ap.add_argument("--disk-free-gib", type=float, default=None, help="synthetic disk free GiB (testing)")
    ap.add_argument("--json", action="store_true", help="emit JSON output")
    ap.add_argument("--strict", action="store_true", help="exit 1 if preflight_status is fail")
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {"--sysfs", "--proc", "--dev", "--disk-path"}
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"WCOS-HWCHECK: ERROR: empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"WCOS-HWCHECK: ERROR: empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = ap.parse_args(argv)
    for _lbl, _raw in (
        ("--sysfs", args.sysfs),
        ("--proc", args.proc),
        ("--dev", args.dev),
        ("--disk-path", args.disk_path),
    ):
        if not isinstance(_raw, str) or not _raw.strip():
            print(f"WCOS-HWCHECK: ERROR: empty path argument refused for {_lbl}", file=sys.stderr)
            return 2
    args.sysfs = Path(args.sysfs)
    args.proc = Path(args.proc)
    args.dev = Path(args.dev)
    args.disk_path = Path(args.disk_path)

    min_ram = 1536 if args.vm_mode else args.min_ram_mib
    min_disk = 1.0 if args.vm_mode else args.min_disk_gib

    try:
        report = run_preflight(
            sysfs_dir=args.sysfs,
            proc_dir=args.proc,
            dev_dir=args.dev,
            disk_path=args.disk_path,
            min_ram_mib=min_ram,
            min_disk_gib=min_disk,
            disk_total_gib=args.disk_total_gib,
            disk_free_gib=args.disk_free_gib,
        )
    except (ValueError, OSError) as exc:
        safe_err = _redact_user_path(exc)
        if args.json:
            print(json.dumps({"schema_version": 1, "ok": False, "error": safe_err}, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(f"WCOS-HWCHECK: ERROR - {safe_err}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(format_human(report))

    if args.strict and report["preflight_status"] == "fail":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
