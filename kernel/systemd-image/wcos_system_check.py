#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline, PII-scrubbed WCOS System Check diagnostic runner & USB bundle writer.

Runs wcos-hw-report, wcos-hwcheck, wcos_display_caps, wcos_sleep_check,
inspects loaded vs. missing PCI/USB kernel modules, firmware, and dmesg errors
(GPU, Wi-Fi/Ethernet, Bluetooth, audio, USB/controllers), and invokes optional
Compat (compat_system_check) and Security (security_system_check) hooks when
present.

Writes one self-contained, PII-scrubbed bundle directory:
  wcos-system-check-<utc-ts>/
    summary.txt   (mode 0600, atomic)
    report.json   (mode 0600, atomic)

Destination preference:
  1. Explicit --out-dir
  2. First writable USB report/persistence mount (/run/wcos/usb-reports, /mnt/wcos-persist)
  3. ~/Desktop (if present and writable)
  4. /tmp

Zero network, zero telemetry, zero shell=True.
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "wcos-system-check-v1"
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent if (HERE.parent.parent / "kernel").is_dir() else HERE.parent
UNSAFE_PREFIXES = ("/dev", "/proc", "/sys")
DEFAULT_USB_MOUNTS = ("/run/wcos/usb-reports", "/mnt/wcos-persist")
DEFAULT_MEDIA_ROOTS = ("/run/media", "/media")
_NON_POSIX_CHMOD_ERRNOS = frozenset({errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS})
TIMESTAMP_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
MAX_DMESG_BYTES = 2 * 1024 * 1024
MAX_DMESG_LINES = 80

SENSITIVE_KEY_TOKENS = (
    "serial",
    "asset_tag",
    "machine_id",
    "product_uuid",
    "board_uuid",
    "hostname",
    "host_name",
    "username",
    "user_name",
    "mac_address",
    "hwaddr",
    "email",
    "ip_address",
    "ipv4",
    "ipv6",
    "bssid",
    "ssid",
    "essid",
    "partuuid",
    "fs_uuid",
    "disk_uuid",
    "wwid",
    "eui64",
)

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"
    r"(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?|"
    r"::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?"
    r")(?:%[A-Za-z0-9_.-]+)?(?![0-9a-fA-F:])"
)
SERIAL_KV_RE = re.compile(r"(?i)\b(serial(?:[_\s-]*number)?|s/n)\s*([:=])\s*[A-Za-z0-9._-]+")
HOST_KV_RE = re.compile(r"(?i)\b(hostname|host_name|user|username)\s*([:=])\s*[A-Za-z0-9._-]+")
SSID_KV_RE = re.compile(r'(?i)\b(e?ssid)\s*([:=])\s*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)')
LINUX_HOME_RE = re.compile(r"(?i)[/\\](?:var[/\\])?home[/\\][^/\\\s\"']+")
MEDIA_USER_RE = re.compile(r"(?i)[/\\](?:(?:run[/\\])?media|mnt)[/\\][^/\\\s\"']+")
MACOS_HOME_RE = re.compile(r"(?i)[/\\]Users[/\\][^/\\\s\"']+")
ROOT_SUBPATH_RE = re.compile(r"(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root[/\\][^/\\\s\"']+")
ROOT_HOME_RE = re.compile(r"""(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?![A-Za-z0-9_-])""")
WIN_HOME_RE = re.compile(r"(?i)([A-Z]:[/\\]+Users[/\\]+)[^/\\\s\"']+")
SAFE_GENERIC_TOKENS = frozenset({"root", "wcos", "live", "user", "localhost", "linux", "box"})

PCI_CLASS_SUBSYSTEMS = {
    "0x01": "storage",
    "0x03": "gpu",
    "0x02": "network",
    "0x04": "audio",
    "0x0d": "bluetooth",
}


def _pci_subsystem(cls_raw: str) -> str | None:
    cls = cls_raw.lower()
    # PCI base class 0x0c contains several serial bus types; only 0x0c03 is USB.
    if re.fullmatch(r"0x0c03(?:[0-9a-f]{2})?", cls):
        return "usb"
    return PCI_CLASS_SUBSYSTEMS.get(cls[:4]) if len(cls) >= 4 else None

DMESG_SUBSYSTEM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("gpu", re.compile(r"(?i)\b(drm|amdgpu|i915|xe|nouveau|nvidia|radeon|virtio[-_]gpu|gpu)\b")),
    ("network", re.compile(r"(?i)\b(iwlwifi|rtw89|rtw88|ath11k|ath12k|mt7921|brcmfmac|r8169|e1000e|igc|igb|wlan\d+|eth\d+|enp\w+|wlp\w+|wifi|ethernet|rfkill)\b")),
    ("bluetooth", re.compile(r"(?i)\b(bluetooth|btusb|btintel|btrtl|hci\d+)\b")),
    ("audio", re.compile(r"(?i)\b(snd[-_]|sof[-_]|hda[-_]|alsa|pipewire|audio)\b")),
    ("usb", re.compile(r"(?i)\b(xhci|ehci|ohci|uhci|usb\s+\d|hid[-_]|xpad|dualsense|gamepad|controller)\b")),
    ("power_thermal", re.compile(r"(?i)\b(thermal_zone\d+|thermal|acpi\s+thermal|power_supply|overheat|throttl)\b")),
    ("storage", re.compile(
        r"(?ixs)"
        # Anchor each alternative so long log lines are scanned a bounded number of times.
        r"\A(?:"
        # Block-layer and buffer I/O errors.
        r"(?=.*\b(?:i/o|io)\s+error\b)(?=.*\bdev(?:ice)?\b)"
        r"|(?=.*\b(?:critical\s+(?:target|medium)|medium)\s+error\b)"
        r"|(?=.*\b(?:blk_update_request|end_request)\b)(?=.*\b(?:error|fail(?:ed|ure)?)\b)"
        # Disk, NVMe, SATA, MMC and virtio block errors.
        r"|(?=.*\b(?:sd[a-z]+[0-9]*|hd[a-z][0-9]*|vd[a-z]+[0-9]*|xvd[a-z]+[0-9]*"
        r"|nvme(?:[0-9]+(?:c[0-9]+)?(?:n[0-9]+)?(?:p[0-9]+)?)?|ata[0-9]+(?:\.[0-9]+)*"
        r"|ahci|sata|libata|mmcblk[0-9]+(?:p[0-9]+)?|mmc[0-9]+|virtio[-_]blk|usb-storage|uas)\b)"
        r"(?=.*\b(?:errors?|failed|failure|fail|timeout|timed\s+out|aborted|aborting"
        r"|not\s+ready|down|unc|uncorrectable|serror|hard\s+resetting|soft\s+resetting"
        r"|resetting\s+controller|reset\s+controller|can.t\s+change\s+power\s+state)\b)"
        # Filesystem corruption, I/O errors and forced read-only remounts.
        r"|(?=.*\b(?:file\s*system|fs)\b)(?=.*\b(?:remount(?:ing|ed)?|forcing|forced)\b)"
        r"(?=.*\bread[- ]only\b)"
        r"|(?=.*\b(?:ext[234]-fs|xfs|btrfs|f2fs-fs|fat-fs|exfat-fs|ntfs(?:3|-fs)?|jbd2"
        r"|squashfs|erofs|overlayfs|udf-fs|isofs)\b)"
        r"(?=.*\b(?:errors?|failed|failure|corrupt(?:ed|ion)?"
        r"|shut\s*down|shutting\s+down|abort(?:ed|ing)?|unable\s+to\s+read|bad\s+superblock)\b)"
        r"|(?=.*\baborting\s+journal\b)"
        r")"
    )),
    ("firmware", re.compile(r"(?i)\b(direct firmware load|failed to load firmware|firmware: failed|missing firmware)\b")),
)


class SystemCheckError(RuntimeError):
    """Fail-closed error raised on unsafe paths or invalid system-check inputs."""


def _assert_no_traversal_or_symlink(path: Path, label: str, *, allow_virtual: bool = False) -> None:
    raw = str(path)
    if not raw.strip() or "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise SystemCheckError(f"empty, NUL, or control-character path refused for {label}: {scrub_text(raw)!r}")
    norm_raw = raw.replace("\\", "/")
    if ".." in path.parts or ".." in norm_raw.split("/"):
        raise SystemCheckError(f"path traversal refused for {label}: {scrub_text(raw)}")
    if not allow_virtual:
        for cand in (norm_raw, os.path.normpath(norm_raw), str(path.resolve(strict=False))):
            c = cand
            while c.startswith("//"):
                c = c[1:]
            for pref in UNSAFE_PREFIXES:
                if c == pref or c.startswith(pref + "/"):
                    raise SystemCheckError(f"virtual/system path refused for {label}: {scrub_text(raw)}")
    if path.is_symlink():
        raise SystemCheckError(f"symlink refused for {label}: {scrub_text(raw)}")
    cur = path.parent
    while True:
        if cur.is_symlink():
            raise SystemCheckError(f"symlinked parent refused for {label}: {scrub_text(str(cur))}")
        if cur.exists() and not cur.is_dir():
            raise SystemCheckError(f"non-directory ancestor refused for {label}: {scrub_text(str(cur))}")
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
            raise SystemCheckError(f"special file refused for {label}: {scrub_text(str(path))}")


def _strict_json_loads(raw: str) -> Any:
    def _reject_const(val: str) -> None:
        raise ValueError(f"non-finite JSON constant not allowed: {val}")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(raw, parse_constant=_reject_const, object_pairs_hook=_no_dups)


def _load_python_module(path: Path, mod_name: str) -> Any:
    _assert_no_traversal_or_symlink(path, f"module {mod_name}")
    if not path.is_file():
        raise SystemCheckError(f"module not found: {path}")
    if (stat.S_IMODE(os.lstat(path).st_mode) & 0o444) == 0:
        raise SystemCheckError(f"unreadable module refused: {path}")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise SystemCheckError(f"cannot load module spec: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _locate_sibling(filename: str) -> Path | None:
    for cand in (
        HERE / filename,
        HERE.parent / "libexec" / "wcos" / filename,
        Path("/usr/libexec/wcos") / filename,
    ):
        if cand.is_file() and not cand.is_symlink():
            return cand
    return None


def _runtime_pii_tokens() -> tuple[str, ...]:
    tokens: list[str] = []
    try:
        host = os.uname().nodename
        if host and host.lower() not in SAFE_GENERIC_TOKENS and len(host) >= 3:
            tokens.append(host)
    except Exception:
        pass
    for env_key in ("USER", "LOGNAME", "USERNAME"):
        val = os.environ.get(env_key, "").strip()
        if val and val.lower() not in SAFE_GENERIC_TOKENS and len(val) >= 3:
            tokens.append(val)
    return tuple(dict.fromkeys(tokens))


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    if low in ("mac", "uuid", "partuuid", "hostname", "username", "serial", "ip"):
        return True
    return any(tok in low for tok in SENSITIVE_KEY_TOKENS)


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


def scrub_text(text: str, *, extra_tokens: tuple[str, ...] = ()) -> str:
    out = UUID_RE.sub("<uuid>", text)
    out = MAC_RE.sub("<mac>", out)
    out = EMAIL_RE.sub("<email>", out)
    out = IPV4_RE.sub("<ip>", out)
    out = IPV6_RE.sub("<ipv6>", out)
    out = SERIAL_KV_RE.sub(r"\1\2[REDACTED:ID]", out)
    out = HOST_KV_RE.sub(r"\1\2<redacted>", out)
    out = SSID_KV_RE.sub(r"\1\2<redacted>", out)
    def _scrub_paths(s: str) -> str:
        s = LINUX_HOME_RE.sub("/home/[REDACTED:USER]", s)
        s = MEDIA_USER_RE.sub("/media/[REDACTED:USER]", s)
        s = MACOS_HOME_RE.sub("/Users/[REDACTED:USER]", s)
        s = ROOT_SUBPATH_RE.sub("/root/[REDACTED:USER]", s)
        s = ROOT_HOME_RE.sub("/<user-dir>", s)
        return WIN_HOME_RE.sub(r"\1[REDACTED:USER]", s)

    if "%" in out or "&" in out:
        dec = _decode_pct_ascii(out)
        if dec != out:
            dec_out = _scrub_paths(dec)
            if dec_out != dec:
                out = dec_out
            else:
                out = _scrub_paths(out)
        else:
            out = _scrub_paths(out)
    else:
        out = _scrub_paths(out)
    for tok in extra_tokens:
        cleaned = tok.strip()
        if len(cleaned) >= 3 and cleaned.lower() not in SAFE_GENERIC_TOKENS:
            out = re.sub(rf"(?i)\b{re.escape(cleaned)}\b", "<redacted>", out)
    return out


def scrub_obj(obj: Any, *, extra_tokens: tuple[str, ...] = ()) -> Any:
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                cleaned[key_str] = "<redacted>"
            else:
                cleaned[key_str] = scrub_obj(v, extra_tokens=extra_tokens)
        return cleaned
    if isinstance(obj, list):
        return [scrub_obj(item, extra_tokens=extra_tokens) for item in obj]
    if isinstance(obj, str):
        return scrub_text(obj, extra_tokens=extra_tokens)
    return obj


def _is_readonly_target(directory: Path) -> bool:
    cur = directory
    while not cur.exists() and not cur.is_symlink() and cur != cur.parent:
        cur = cur.parent
    try:
        st = os.lstat(str(cur))
        if stat.S_ISLNK(st.st_mode):
            return False
        if stat.S_ISDIR(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o222) == 0:
            return True
    except OSError:
        pass
    try:
        st_vfs = os.statvfs(str(cur))
    except OSError:
        return False
    fl = getattr(st_vfs, "f_flag", None)
    return isinstance(fl, int) and bool(fl & getattr(os, "ST_RDONLY", 1))


def _read_small_text(path: Path, max_bytes: int = 65536) -> str:
    if path.is_symlink():
        return ""
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            return ""
        if st.st_size > max_bytes:
            return ""
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return ""
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    finally:
        if fd >= 0:
            os.close(fd)


def _inspect_usb_interface_drivers(usb_dir: Path) -> dict[str, Any]:
    """Record informational USB interface bindings without reading device strings."""
    interfaces: list[dict[str, Any]] = []
    available = True
    try:
        if usb_dir.is_symlink() or not usb_dir.is_dir():
            return {"available": False, "informational": True, "interfaces": [], "unbound_interfaces": []}
        entries = {p.name: p for p in usb_dir.iterdir()}
    except OSError:
        return {"available": False, "informational": True, "interfaces": [], "unbound_interfaces": []}

    for name, dev in sorted(entries.items()):
        if ":" in name or re.fullmatch(r"usb[0-9]+", name):
            continue
        vendor = _read_small_text(dev / "idVendor").lower()
        product = _read_small_text(dev / "idProduct").lower()
        if not vendor or not product or vendor == "1d6b":
            continue
        prefix = name + ":"
        children = {n: p for n, p in entries.items() if n.startswith(prefix)}
        try:
            for child in dev.iterdir():
                if child.name.startswith(prefix):
                    children[child.name] = child
        except OSError:
            available = False
        for child_name, child in sorted(children.items()):
            try:
                if not child.is_dir():
                    continue
                link = child / "driver"
                driver = None
                try:
                    mode = os.lstat(link).st_mode
                except FileNotFoundError:
                    mode = None
                if mode is not None:
                    if stat.S_ISLNK(mode):
                        driver = Path(os.readlink(link)).name or None
                        if driver is None:
                            available = False
                            continue
                    elif stat.S_ISDIR(mode):
                        driver = link.name
                    else:
                        available = False
                        continue
                suffix = child_name[len(prefix):]
                interface = suffix if re.fullmatch(r"[0-9]+\.[0-9]+", suffix) else "unknown"
                raw_class = _read_small_text(child / "bInterfaceClass").lower()
                interface_class = raw_class if re.fullmatch(r"[0-9a-f]{1,2}", raw_class) else "unknown"
                interfaces.append({
                    "vendor": vendor if re.fullmatch(r"[0-9a-f]{4}", vendor) else "unknown",
                    "product": product if re.fullmatch(r"[0-9a-f]{4}", product) else "unknown",
                    "interface": interface,
                    "interface_class": interface_class,
                    "driver": driver,
                    "bound": driver is not None,
                })
            except OSError:
                available = False
    interfaces.sort(key=lambda item: (
        item["vendor"], item["product"], item["interface"],
        item["interface_class"], item["driver"] or "",
    ))
    return {
        "available": available,
        "informational": True,
        "interfaces": interfaces,
        "unbound_interfaces": [dict(item) for item in interfaces if not item["bound"]],
    }


def _inspect_other_pci_devices(pci_dir: Path) -> dict[str, Any]:
    """Record PCI devices outside the known classes without collecting device identifiers."""
    def result(status: str, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"status": status, "informational": True, "devices": devices or []}

    try:
        mode = os.lstat(pci_dir).st_mode
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")
    if not stat.S_ISDIR(mode):
        return result("unavailable")
    try:
        names = sorted(os.listdir(pci_dir))
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")

    devices: list[dict[str, Any]] = []
    incomplete = False
    for name in names:
        dev = pci_dir / name
        try:
            if not stat.S_ISDIR(os.stat(dev).st_mode):
                raise OSError("PCI device is not a directory")
        except OSError:
            incomplete = True
            devices.append({
                "class": "unknown", "vendor": "unknown", "device": "unknown",
                "driver": None, "bound": None,
            })
            continue

        cls_raw = _read_small_text(dev / "class")
        if _pci_subsystem(cls_raw) is not None:
            continue

        cls = cls_raw.lower()
        vendor = _read_small_text(dev / "vendor").lower()
        device_id = _read_small_text(dev / "device").lower()
        if not re.fullmatch(r"0x(?:[0-9a-f]{2}|[0-9a-f]{4}|[0-9a-f]{6})", cls):
            cls = "unknown"
        if not re.fullmatch(r"0x[0-9a-f]{4}", vendor):
            vendor = "unknown"
        if not re.fullmatch(r"0x[0-9a-f]{4}", device_id):
            device_id = "unknown"
        if "unknown" in (cls, vendor, device_id):
            incomplete = True

        driver: str | None = None
        bound: bool | None = False
        link = dev / "driver"
        try:
            link_mode = os.lstat(link).st_mode
            if stat.S_ISLNK(link_mode):
                driver = Path(os.readlink(link)).name or None
            elif stat.S_ISDIR(link_mode):
                driver = link.name
            if driver:
                bound = True
            else:
                bound = None
                incomplete = True
        except FileNotFoundError:
            pass
        except OSError:
            driver = None
            bound = None
            incomplete = True

        devices.append({
            "class": cls,
            "vendor": vendor,
            "device": device_id,
            "driver": driver,
            "bound": bound,
        })

    devices.sort(key=lambda d: (
        d["class"], d["vendor"], d["device"], d["driver"] or "",
        -1 if d["bound"] is None else int(d["bound"]),
    ))
    if incomplete:
        return result("unreadable", devices)
    return result("detected" if devices else "none_detected", devices)


def inspect_modules_and_firmware(
    *,
    sysfs_root: Path,
    proc_root: Path,
    firmware_root: Path | None = None,
) -> dict[str, Any]:
    """Inspect loaded kernel modules, PCI/USB driver bindings, and staged firmware."""
    loaded_modules: list[str] = []
    proc_modules = proc_root / "modules"
    raw_mods = _read_small_text(proc_modules, max_bytes=512 * 1024)
    for line in raw_mods.splitlines():
        parts = line.split()
        if parts:
            loaded_modules.append(parts[0])
    loaded_modules = sorted(set(loaded_modules))

    pci_devices: list[dict[str, Any]] = []
    unbound_pci: list[dict[str, Any]] = []
    pci_dir = sysfs_root / "bus" / "pci" / "devices"
    if pci_dir.is_dir() and not pci_dir.is_symlink():
        try:
            pci_entries = sorted(pci_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            pci_entries = []
        for dev in pci_entries:
            cls_raw = _read_small_text(dev / "class")
            subsystem = _pci_subsystem(cls_raw)
            if subsystem is None:
                continue
            vendor = _read_small_text(dev / "vendor")
            device_id = _read_small_text(dev / "device")
            drv_link = dev / "driver"
            driver_name = ""
            if drv_link.is_symlink():
                try:
                    driver_name = Path(os.readlink(drv_link)).name
                except OSError:
                    driver_name = ""
            elif drv_link.is_dir():
                driver_name = drv_link.name
            entry = {
                "subsystem": subsystem,
                "vendor": vendor,
                "device": device_id,
                "driver": driver_name or None,
                "bound": bool(driver_name),
            }
            pci_devices.append(entry)
            if not driver_name:
                unbound_pci.append(entry)

    usb_devices: list[dict[str, Any]] = []
    usb_dir = sysfs_root / "bus" / "usb" / "devices"
    if usb_dir.is_dir() and not usb_dir.is_symlink():
        try:
            usb_entries = sorted(usb_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            usb_entries = []
        for dev in usb_entries:
            id_vendor = _read_small_text(dev / "idVendor")
            id_product = _read_small_text(dev / "idProduct")
            if not id_vendor or not id_product:
                continue
            dev_class = _read_small_text(dev / "bDeviceClass")
            iface_classes: set[str] = set()
            prefix = f"{dev.name}:"
            try:
                for child in dev.iterdir():
                    if child.name.startswith(prefix) and child.is_dir():
                        ic = _read_small_text(child / "bInterfaceClass")
                        if ic:
                            iface_classes.add(ic.lower())
            except OSError:
                pass
            usb_devices.append(
                {
                    "vendor": id_vendor.lower(),
                    "product": id_product.lower(),
                    "device_class": dev_class.lower(),
                    "interface_classes": sorted(iface_classes)[:16],
                    "is_root_hub": id_vendor.lower() == "1d6b",
                }
            )

    fw_dirs = (
        [firmware_root]
        if firmware_root is not None
        else [Path("/usr/lib/firmware"), Path("/lib/firmware")]
    )
    fw_file_count = 0
    fw_root_used: str | None = None
    fw_inventory_status = "missing"
    fw_unreadable = 0
    fw_capped = False

    def fw_walk_error(_error: OSError) -> None:
        nonlocal fw_unreadable
        fw_unreadable += 1

    for cand in fw_dirs:
        if cand is not None and cand.is_dir() and not cand.is_symlink():
            fw_root_used = str(cand)
            try:
                for _root_walk, _dirs, files in os.walk(cand, onerror=fw_walk_error, followlinks=False):
                    fw_file_count += len(files)
                    if fw_file_count >= 50000:
                        fw_capped = True
                        break
            except OSError as error:
                fw_walk_error(error)
            fw_inventory_status = (
                "unreadable" if fw_unreadable else "capped" if fw_capped else "complete"
            )
            break

    if fw_root_used is None:
        # Classify unused roots without following symbolic links.
        for cand in fw_dirs:
            if cand is None:
                continue
            try:
                cand.lstat()
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                    fw_walk_error(error)
            else:
                fw_inventory_status = "skipped"
        if fw_unreadable:
            fw_inventory_status = "unreadable"

    status = "pass"
    if unbound_pci:
        status = "warn"

    return {
        "status": status,
        "loaded_module_count": len(loaded_modules),
        "loaded_modules_sample": loaded_modules[:64],
        "pci_devices": pci_devices,
        "unbound_pci_devices": unbound_pci,
        "other_pci_devices": _inspect_other_pci_devices(pci_dir),
        "usb_device_count": len(usb_devices),
        "external_usb_device_count": sum(1 for d in usb_devices if not d.get("is_root_hub")),
        "usb_devices": usb_devices[:32],
        "usb_interface_drivers": _inspect_usb_interface_drivers(usb_dir),
        "firmware_root": fw_root_used,
        "firmware_file_count": fw_file_count,
        "firmware_inventory": {
            "status": fw_inventory_status,
            "informational": True,
            "unreadable_directory_count": fw_unreadable,
            "capped": fw_capped,
        },
    }



def _numeric_suffix_key(name: str, prefix: str) -> tuple[int, str]:
    rest = name[len(prefix):] if name.startswith(prefix) else ""
    if rest.isdigit():
        return (int(rest), name)
    return (10**9, name)


def _inspect_class_drivers(sysfs_root: Path, class_name: str, prefix: str,
                           *, prefer_direct: bool = False) -> dict[str, Any]:
    """Read device driver links without opening devices or reading device attributes."""
    def result(status: str, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"status": status, "informational": True, "devices": devices or []}

    root = sysfs_root / "class" / class_name
    try:
        mode = os.lstat(root).st_mode
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")
    if not stat.S_ISDIR(mode):
        return result("unavailable")
    try:
        names = [name for name in os.listdir(root) if re.fullmatch(prefix + r"[0-9]+", name)]
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")

    devices: list[dict[str, Any]] = []
    try:
        for name in sorted(names, key=lambda n: (len(n), n)):
            node = root / name
            if not stat.S_ISDIR(os.stat(node).st_mode):
                return result("unreadable")
            links: list[Path] = []
            if prefer_direct:
                links.append(node / "driver")
                try:
                    os.lstat(node / "driver")
                except FileNotFoundError:
                    links.clear()

            if not links:
                parent = node / "device"
                try:
                    parent_mode = os.stat(parent).st_mode
                except FileNotFoundError:
                    if os.path.lexists(parent):
                        return result("unreadable")
                else:
                    if not stat.S_ISDIR(parent_mode):
                        return result("unreadable")
                    links.append(parent / "driver")
                if not prefer_direct:
                    links.append(node / "driver")
            driver = None
            for link in links:
                try:
                    link_mode = os.lstat(link).st_mode
                except FileNotFoundError:
                    continue
                if not stat.S_ISLNK(link_mode):
                    return result("unreadable")
                driver = Path(os.readlink(link)).name
                if not driver:
                    return result("unreadable")
                break
            devices.append({prefix: name, "driver": driver, "bound": driver is not None})
    except OSError:
        return result("unreadable")
    return result("detected" if devices else "none_detected", devices)


def _inspect_webcams(sysfs_root: Path) -> dict[str, Any]:
    """Read video device driver links without opening cameras or reading device attributes."""
    return _inspect_class_drivers(sysfs_root, "video4linux", "video")


def _inspect_display_connectors(sysfs_root: Path) -> dict[str, Any]:
    """Read only DRM connector status and enabled attributes."""
    def result(status: str, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"status": status, "informational": True, "devices": devices or []}

    root = sysfs_root / "class" / "drm"
    try:
        mode = os.lstat(root).st_mode
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")
    if not stat.S_ISDIR(mode):
        return result("unavailable")
    try:
        names = [
            name for name in os.listdir(root)
            if re.fullmatch(r"card[0-9]+-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-[0-9]+", name)
        ]
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")

    def sort_key(name: str):
        return [(0, int(part), "") if part.isdigit() else (1, 0, part)
                for part in re.split(r"([0-9]+)", name)]

    devices: list[dict[str, Any]] = []
    for name in sorted(names, key=sort_key):
        node = root / name
        status = _read_small_text(node / "status", max_bytes=64)
        enabled = _read_small_text(node / "enabled", max_bytes=64)
        if status not in ("connected", "disconnected", "unknown") or enabled not in ("enabled", "disabled"):
            devices.append({"connector": name, "status": "unknown", "enabled": None})
        else:
            devices.append({"connector": name, "status": status, "enabled": enabled == "enabled"})
    return result("detected" if devices else "none_detected", devices)


def _inspect_network_interfaces(sysfs_root: Path) -> dict[str, Any]:
    """Read hardware network interface driver links without reading network attributes."""
    def result(status: str, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"status": status, "informational": True, "devices": devices or []}

    root = sysfs_root / "class" / "net"
    try:
        mode = os.lstat(root).st_mode
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")
    if not stat.S_ISDIR(mode):
        return result("unavailable")
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")

    devices: list[dict[str, Any]] = []
    try:
        for name in sorted(names, key=lambda n: (len(n), n)):
            if name == "lo" or name.startswith(("docker", "veth", "br-", "virbr")):
                continue
            node = root / name
            resolved = node.resolve(strict=True)
            if not stat.S_ISDIR(os.stat(resolved).st_mode):
                return result("unreadable")
            parts = resolved.parts
            if any(parts[i:i + 2] == ("devices", "virtual") for i in range(len(parts) - 1)):
                continue

            parent = node / "device"
            links: list[Path] = []
            try:
                parent_mode = os.stat(parent).st_mode
            except FileNotFoundError:
                if os.path.lexists(parent):
                    return result("unreadable")
                # Interfaces without a hardware parent, such as VLANs, are virtual.
                continue
            if not stat.S_ISDIR(parent_mode):
                return result("unreadable")
            links.extend((parent / "driver", node / "driver"))

            try:
                encoded_name = name.encode("utf-8")
            except UnicodeEncodeError:
                return result("unreadable")
            if (not name or len(encoded_name) > 15 or name in (".", "..")
                    or any(c in "/:" or c.isspace() or ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)):
                return result("unreadable")

            driver = None
            for link in links:
                try:
                    link_mode = os.lstat(link).st_mode
                except FileNotFoundError:
                    continue
                if not stat.S_ISLNK(link_mode):
                    return result("unreadable")
                driver = Path(os.readlink(link)).name
                if not driver:
                    return result("unreadable")
                break
            devices.append({"interface": name, "driver": driver, "bound": driver is not None})
    except (OSError, RuntimeError):
        return result("unreadable")
    return result("detected" if devices else "none_detected", devices)


def _inspect_storage_devices(sysfs_root: Path) -> dict[str, Any]:
    """Read hardware disk and controller links without opening device or sysfs files."""
    def result(status: str, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {"status": status, "informational": True, "devices": devices or []}

    root = sysfs_root / "block"
    try:
        mode = os.lstat(root).st_mode
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")
    if not stat.S_ISDIR(mode):
        return result("unavailable")
    try:
        names = os.listdir(root)
    except FileNotFoundError:
        return result("unavailable")
    except OSError:
        return result("unreadable")

    def exists(path: Path) -> bool:
        try:
            os.lstat(path)
        except FileNotFoundError:
            return False
        return True

    def link_name(path: Path) -> str | None:
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return None
        if not stat.S_ISLNK(mode):
            raise OSError("expected a sysfs link")
        value = Path(os.readlink(path)).name
        if not value or value in (".", ".."):
            raise OSError("invalid sysfs link")
        return value

    devices_root = sysfs_root.resolve() / "devices"

    def ancestors(node: Path) -> list[Path]:
        chain = []
        for parent in node.parents:
            if devices_root not in parent.parents:
                break
            chain.append(parent)
        return chain

    controller_buses = {
        "pci", "virtio", "platform", "acpi", "vmbus", "xen", "xen-backend",
        "amba", "usb", "firewire", "sdio", "spi", "i2c", "fsl-mc",
    }
    disk_buses = {"scsi", "mmc", "nvme", "nvme-subsystem", "block"}

    def controller_driver(node: Path) -> str | None:
        chain = ancestors(node)
        for parent in chain:
            bus = link_name(parent / "subsystem")
            if bus not in controller_buses:
                continue
            # USB devices use the generic usb driver; the interface identifies storage.
            if bus == "usb" and ":" not in parent.name:
                continue
            return link_name(parent / "driver")
        # Other buses: use the nearest driver above the disk itself.
        direct = link_name(node / "driver")
        if direct is not None:
            return direct
        for parent in chain:
            bus = link_name(parent / "subsystem")
            if bus in disk_buses:
                continue
            driver = link_name(parent / "driver")
            if driver is not None:
                return driver
        return None

    virtual_name = re.compile(
        r"(?:loop|ram|zram|nbd|rbd|zd|nullb|brd|pktcdvd|md|rnbd|ublkb)[0-9]+(?:.*)"
        r"|(?:dm-|md_d|ubiblock|drbd|aoe|etherd).*|md[0-9]+"
    )
    devices: list[dict[str, Any]] = []
    try:
        for name in sorted(names, key=lambda n: (len(n), n)):
            if virtual_name.fullmatch(name) or re.fullmatch(r"mmcblk[0-9]+(?:boot[0-9]+|rpmb)", name):
                continue
            resolved = (root / name).resolve(strict=True)
            if not stat.S_ISDIR(os.stat(resolved).st_mode):
                return result("unreadable")
            if devices_root not in resolved.parents:
                return result("unreadable")
            relative = resolved.relative_to(devices_root).parts
            chain = ancestors(resolved)

            # Partitions have a partition attribute and sit below their parent disk.
            if exists(resolved / "partition"):
                continue
            if any(parent.parent.name == "block" for parent in chain[:-1]):
                continue

            multipath = relative[:2] == ("virtual", "nvme-subsystem")
            if relative[:1] == ("virtual",) and not multipath:
                continue

            try:
                encoded_name = name.encode("utf-8")
            except UnicodeEncodeError:
                return result("unreadable")
            if (not name or len(encoded_name) > 64 or name in (".", "..")
                    or not re.fullmatch(r"[A-Za-z0-9_.!+-]+", name)):
                return result("unreadable")

            if multipath:
                paths_dir = resolved / "multipath"
                if not exists(paths_dir):
                    return result("unreadable")
                drivers = []
                for entry in sorted(os.listdir(paths_dir)):
                    path = (paths_dir / entry).resolve(strict=True)
                    if devices_root not in path.parents:
                        return result("unreadable")
                    path_relative = path.relative_to(devices_root).parts
                    if path_relative[:1] == ("virtual",):
                        continue
                    drivers.append(controller_driver(path))
                if not drivers:
                    return result("unreadable")
                driver = next((d for d in drivers if d is not None), None)
            else:
                # Block devices without a hardware parent are virtual.
                if not chain or (not exists(resolved / "device")
                                 and not any(exists(parent / "subsystem") for parent in chain)):
                    continue
                device_link = resolved / "device"
                if exists(device_link):
                    device = device_link.resolve(strict=True)
                    if not stat.S_ISDIR(os.stat(device).st_mode) or devices_root not in device.parents:
                        return result("unreadable")
                driver = controller_driver(resolved)

            devices.append({"disk": name, "driver": driver, "bound": driver is not None})
    except (OSError, RuntimeError):
        return result("unreadable")
    return result("detected" if devices else "none_detected", devices)


def inspect_peripherals(*, sysfs_root: Path, dev_root: Path) -> dict[str, Any]:
    """Inspect bare-metal audio, rfkill radios, thermal zones, and power supplies safely.

    Tolerates missing sysfs/dev nodes on headless, desktop, or minimal hardware and
    never reads serial numbers, hostnames, MAC addresses, or manufacturer strings.
    """
    # 1. Audio (ALSA / PipeWire hardware nodes)
    audio_cards: list[dict[str, Any]] = []
    sound_dir = sysfs_root / "class" / "sound"
    if sound_dir.is_dir() and not sound_dir.is_symlink():
        try:
            sound_entries = sorted(
                (p for p in sound_dir.iterdir() if re.fullmatch(r"card[0-9]+", p.name)),
                key=lambda p: _numeric_suffix_key(p.name, "card"),
            )
        except OSError:
            sound_entries = []
        for card in sound_entries[:32]:
            card_id = _read_small_text(card / "id")
            drv_link = card / "device" / "driver"
            driver_name = ""
            if drv_link.is_symlink():
                try:
                    driver_name = Path(os.readlink(drv_link)).name
                except OSError:
                    driver_name = ""
            audio_cards.append(
                {
                    "card": card.name,
                    "id": card_id or None,
                    "driver": driver_name or None,
                }
            )

    dev_snd = dev_root / "snd"
    dev_snd_present = False
    control_count = 0
    pcm_count = 0
    if dev_snd.is_dir() and not dev_snd.is_symlink():
        dev_snd_present = True
        try:
            for entry in dev_snd.iterdir():
                if entry.name.startswith("controlC"):
                    control_count += 1
                elif entry.name.startswith("pcmC"):
                    pcm_count += 1
        except OSError:
            pass

    audio_info = {
        "present": bool(audio_cards or dev_snd_present),
        "card_count": len(audio_cards),
        "cards": audio_cards,
        "dev_snd_present": dev_snd_present,
        "control_count": control_count,
        "pcm_count": pcm_count,
    }

    # 2. Wi-Fi / Bluetooth rfkill switches
    radios: list[dict[str, Any]] = []
    rfkill_dir = sysfs_root / "class" / "rfkill"
    if rfkill_dir.is_dir() and not rfkill_dir.is_symlink():
        try:
            rf_entries = sorted(
                (p for p in rfkill_dir.iterdir() if re.fullmatch(r"rfkill[0-9]+", p.name)),
                key=lambda p: _numeric_suffix_key(p.name, "rfkill"),
            )
        except OSError:
            rf_entries = []
        for rf in rf_entries[:32]:
            rf_type = (_read_small_text(rf / "type") or "unknown").lower()
            soft_raw = _read_small_text(rf / "soft")
            hard_raw = _read_small_text(rf / "hard")
            radios.append(
                {
                    "index": rf.name,
                    "type": rf_type,
                    "soft_blocked": soft_raw == "1",
                    "hard_blocked": hard_raw == "1",
                }
            )

    rfkill_info = {
        "present": bool(radios),
        "radio_count": len(radios),
        "hard_blocked_count": sum(1 for r in radios if r["hard_blocked"]),
        "soft_blocked_count": sum(1 for r in radios if r["soft_blocked"]),
        "radios": radios,
    }

    # 3. Thermal zones
    thermal_zones: list[dict[str, Any]] = []
    thermal_dir = sysfs_root / "class" / "thermal"
    if thermal_dir.is_dir() and not thermal_dir.is_symlink():
        try:
            tz_entries = sorted(
                (p for p in thermal_dir.iterdir() if re.fullmatch(r"thermal_zone[0-9]+", p.name)),
                key=lambda p: _numeric_suffix_key(p.name, "thermal_zone"),
            )
        except OSError:
            tz_entries = []
        for tz in tz_entries[:32]:
            tz_type = _read_small_text(tz / "type") or "unknown"
            temp_raw = _read_small_text(tz / "temp")
            temp_c: float | None = None
            if temp_raw:
                try:
                    temp_c = round(int(temp_raw) / 1000.0, 1)
                except ValueError:
                    temp_c = None
            thermal_zones.append(
                {
                    "zone": tz.name,
                    "type": tz_type,
                    "temp_c": temp_c,
                }
            )

    thermal_info = {
        "present": bool(thermal_zones),
        "zone_count": len(thermal_zones),
        "zones": thermal_zones,
    }

    # 4. Power supplies (desktops without batteries return has_battery=False cleanly)
    supplies: list[dict[str, Any]] = []
    ps_dir = sysfs_root / "class" / "power_supply"
    ac_online: bool | None = None
    battery_count = 0
    if ps_dir.is_dir() and not ps_dir.is_symlink():
        try:
            ps_entries = sorted(ps_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            ps_entries = []
        for ps in ps_entries[:32]:
            if not ps.is_dir():
                continue
            ps_type = (_read_small_text(ps / "type") or "unknown").lower()
            ps_status = (_read_small_text(ps / "status") or "").lower() or None
            online_raw = _read_small_text(ps / "online")
            online_val: bool | None = True if online_raw == "1" else (False if online_raw == "0" else None)
            if ps_type == "battery":
                battery_count += 1
            elif ps_type in ("mains", "usb", "usb_pd", "usb_c") and online_val is not None:
                ac_online = True if (ac_online is True or online_val) else False
            supplies.append(
                {
                    "name": ps.name,
                    "type": ps_type,
                    "status": ps_status,
                    "online": online_val,
                }
            )

    power_supply_info = {
        "present": bool(supplies),
        "has_battery": battery_count > 0,
        "battery_count": battery_count,
        "ac_online": ac_online,
        "supplies": supplies,
    }

    return {
        "audio": audio_info,
        "rfkill": rfkill_info,
        "thermal": thermal_info,
        "power_supply": power_supply_info,
        "webcams": _inspect_webcams(sysfs_root),
        "input_devices": _inspect_class_drivers(sysfs_root, "input", "input"),
        "display_connectors": _inspect_display_connectors(sysfs_root),
        "bluetooth": _inspect_class_drivers(sysfs_root, "bluetooth", "hci", prefer_direct=True),
        "network_interfaces": _inspect_network_interfaces(sysfs_root),
        "storage_devices": _inspect_storage_devices(sysfs_root),
        "hid_devices": _inspect_class_drivers(sysfs_root, "hidraw", "hidraw"),
    }

def inspect_dmesg_errors(
    *,
    dmesg_file: Path | None = None,
    allow_live_dmesg: bool = True,
    extra_tokens: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Read and categorize dmesg errors across GPU, network, BT, audio, USB, and firmware."""
    raw = ""
    source = "none"
    if dmesg_file is not None:
        _assert_no_traversal_or_symlink(dmesg_file, "dmesg file")
        if not dmesg_file.is_file():
            raise SystemCheckError(f"dmesg file not found: {scrub_text(str(dmesg_file))}")
        fd = os.open(dmesg_file, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        owned_fd = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SystemCheckError(f"dmesg file must be a regular file: {scrub_text(str(dmesg_file))}")
            if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
                raise SystemCheckError(f"dmesg file is unreadable: {scrub_text(str(dmesg_file))}")
            if st.st_size > MAX_DMESG_BYTES:
                raise SystemCheckError(f"dmesg file exceeds size cap ({MAX_DMESG_BYTES} bytes)")
            owned_fd = False
            with os.fdopen(fd, "rb") as fh:
                raw = fh.read(MAX_DMESG_BYTES).decode("utf-8", errors="replace")
        except Exception:
            if owned_fd:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        source = "file"
    elif allow_live_dmesg:
        try:
            proc = subprocess.run(
                ["dmesg", "--level=err,crit,alert,emerg"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            if proc.returncode == 0:
                raw = proc.stdout
                source = "dmesg"
            else:
                source = "unavailable"
        except (OSError, subprocess.SubprocessError):
            source = "unavailable"

    by_subsystem: dict[str, list[str]] = {name: [] for name, _ in DMESG_SUBSYSTEM_PATTERNS}
    other_errors: list[str] = []
    omitted_by_category: dict[str, int] = {}
    omitted_lines = 0
    total_lines = 0
    lines = iter(raw.splitlines())
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        total_lines += 1
        scrubbed = scrub_text(stripped, extra_tokens=extra_tokens)
        matched = False
        for name, pattern in DMESG_SUBSYSTEM_PATTERNS:
            if pattern.search(scrubbed):
                if len(by_subsystem[name]) < 20:
                    by_subsystem[name].append(scrubbed)
                else:
                    omitted_by_category[name] = omitted_by_category.get(name, 0) + 1
                matched = True
        if not matched:
            if len(other_errors) < 20:
                other_errors.append(scrubbed)
            else:
                omitted_by_category["other_errors"] = omitted_by_category.get("other_errors", 0) + 1
        if total_lines >= MAX_DMESG_LINES:
            omitted_lines = sum(1 for remaining in lines if remaining.strip())
            break

    missing_fw_errors = by_subsystem["firmware"]
    status = "pass"
    collection = "collected"
    truncation: dict[str, Any] | None = {
        "truncated": bool(omitted_lines or omitted_by_category),
        "line_limit_exceeded": bool(omitted_lines),
        "omitted_line_count": omitted_lines,
        "category_limit_exceeded": bool(omitted_by_category),
        "omitted_by_category": omitted_by_category,
    }
    if source in ("unavailable", "none"):
        # The desktop accepts skip, but not unknown, for checklist entries.
        status = "skip"
        collection = "unavailable" if source == "unavailable" else "disabled"
        truncation = None
    elif missing_fw_errors or any(by_subsystem[k] for k in ("gpu", "network", "bluetooth", "audio", "usb", "power_thermal", "storage")):
        status = "warn"

    return {
        "status": status,
        "source": source,
        "collection": collection,
        "error_line_count": total_lines,
        "by_subsystem": by_subsystem,
        "other_errors": other_errors,
        "truncation": truncation,
    }


def _dmesg_check_summary(info: dict[str, Any]) -> str:
    summary = f"source={info['source']}, error_lines={info['error_line_count']}"
    collection = info.get("collection")
    if collection == "unavailable":
        return summary + ", kernel log unavailable or unreadable"
    if collection == "disabled":
        return summary + ", live kernel log disabled with --no-live-dmesg"
    truncation = info.get("truncation")
    if isinstance(truncation, dict) and truncation.get("truncated"):
        if truncation.get("line_limit_exceeded"):
            summary += f", truncated: {truncation['omitted_line_count']} line(s) beyond the {MAX_DMESG_LINES}-line limit"
        if truncation.get("category_limit_exceeded"):
            omitted = truncation["omitted_by_category"]
            counts = ", ".join(f"{name}={count}" for name, count in omitted.items())
            summary += f", truncated by 20-line category limit: {counts}"
    return summary


def _run_optional_hook(
    *,
    name: str,
    explicit_path: Path | None,
    default_candidates: tuple[Path, ...],
    extra_tokens: tuple[str, ...],
) -> dict[str, Any]:
    hook_path: Path | None = None
    if explicit_path is not None:
        _assert_no_traversal_or_symlink(explicit_path, f"{name} hook")
        if not explicit_path.is_file():
            raise SystemCheckError(f"{name} hook not found: {scrub_text(str(explicit_path))}")
        hook_path = explicit_path
    else:
        for cand in default_candidates:
            if cand.is_file() and not cand.is_symlink():
                hook_path = cand
                break

    if hook_path is None:
        return {"status": "not_installed", "present": False, "summary": f"{name} hook not installed yet"}

    try:
        proc = subprocess.run(
            [sys.executable, str(hook_path), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "status": "fail",
            "present": True,
            "error": scrub_text(str(exc), extra_tokens=extra_tokens),
        }

    stdout = proc.stdout.strip()
    if not stdout:
        return {
            "status": "fail" if proc.returncode != 0 else "warn",
            "present": True,
            "returncode": proc.returncode,
            "error": scrub_text(proc.stderr.strip() or "empty hook output", extra_tokens=extra_tokens),
        }

    try:
        payload = _strict_json_loads(stdout)
    except json.JSONDecodeError as exc:
        return {
            "status": "fail",
            "present": True,
            "returncode": proc.returncode,
            "error": f"invalid JSON from {name} hook: {exc}",
        }

    if not isinstance(payload, dict):
        return {
            "status": "fail",
            "present": True,
            "returncode": proc.returncode,
            "error": f"{name} hook JSON must be an object",
        }

    scrubbed = scrub_obj(payload, extra_tokens=extra_tokens)
    hook_status = str(scrubbed.get("status", "pass" if proc.returncode == 0 else "fail")).lower()
    if hook_status not in ("pass", "warn", "fail", "skip", "not_installed"):
        hook_status = "pass" if proc.returncode == 0 else "fail"
    return {
        "status": hook_status,
        "present": True,
        "returncode": proc.returncode,
        "data": scrubbed,
    }


def _is_writable_safe_dir(path: Path) -> bool:
    try:
        _assert_no_traversal_or_symlink(path, "output candidate")
    except SystemCheckError:
        return False
    if not path.is_dir() or not os.access(path, os.W_OK | os.X_OK):
        return False
    probe = path / f".wcos-syscheck-probe-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(probe, flags, 0o600)
    except OSError:
        return False
    try:
        os.close(fd)
    finally:
        try:
            os.unlink(probe)
        except OSError:
            pass
    return True


def discover_usb_mounts(
    explicit_mounts: tuple[Path, ...],
    media_roots: tuple[Path, ...] = (),
) -> tuple[Path, ...]:
    """Return ordered, deduplicated USB mount candidates across explicit mounts and removable media roots.

    Safely skips missing, unmounted, permission-denied, non-directory, or symlinked entries
    under `/run/media` and `/media` (including mount labels containing spaces).
    """
    candidates: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    for m in explicit_mounts:
        _add(m)

    for root in media_roots:
        try:
            _assert_no_traversal_or_symlink(root, "media root")
            if not root.is_dir():
                continue
            level1 = sorted(root.iterdir(), key=lambda x: x.name)
        except (SystemCheckError, OSError):
            continue

        for entry in level1:
            try:
                if entry.is_symlink() or not entry.is_dir():
                    continue
            except OSError:
                continue
            # Check depth-2 mounts first (/run/media/<user>/<label> or /media/<user>/<label>)
            sub_dirs: list[Path] = []
            try:
                for sub in sorted(entry.iterdir(), key=lambda x: x.name):
                    try:
                        if not sub.is_symlink() and sub.is_dir():
                            sub_dirs.append(sub)
                    except OSError:
                        continue
            except OSError:
                # Permission-denied or unmounted intermediate directory: skip safely
                continue
            for sub in sub_dirs:
                _add(sub)
            _add(entry)

    return tuple(candidates)


def choose_output_base(
    *,
    out_dir: Path | None,
    usb_mounts: tuple[Path, ...],
    desktop_dir: Path | None,
    tmp_dir: Path,
) -> tuple[Path, str]:
    """Select the bundle parent directory: explicit > USB mount > Desktop > /tmp."""
    if out_dir is not None:
        _assert_no_traversal_or_symlink(out_dir, "out_dir")
        if out_dir.exists() and not out_dir.is_dir():
            raise SystemCheckError(f"out_dir is not a directory: {scrub_text(str(out_dir))}")
        if _is_readonly_target(out_dir):
            raise SystemCheckError(f"out_dir is read-only: {scrub_text(str(out_dir))}")
        out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if _is_readonly_target(out_dir):
            raise SystemCheckError(f"out_dir is read-only: {scrub_text(str(out_dir))}")
        return out_dir, "explicit"

    for mount in usb_mounts:
        if _is_writable_safe_dir(mount):
            return mount, "usb"

    if desktop_dir is not None and _is_writable_safe_dir(desktop_dir):
        return desktop_dir, "desktop"

    _assert_no_traversal_or_symlink(tmp_dir, "tmp_dir")
    if _is_readonly_target(tmp_dir):
        raise SystemCheckError(f"tmp_dir is read-only: {scrub_text(str(tmp_dir))}")
    tmp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return tmp_dir, "tmp"


def _atomic_write_text(path: Path, text: str, mode: int = 0o600, *, allow_non_posix_chmod: bool = False) -> None:
    _assert_no_traversal_or_symlink(path, f"output file {path.name}")
    parent = path.parent
    if _is_readonly_target(parent):
        raise PermissionError(errno.EROFS, "read-only output directory", str(parent))
    tmp_path = parent / f".wcos-syscheck-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fchmod(fh.fileno(), mode)
            except OSError as exc:
                if not (allow_non_posix_chmod and exc.errno in _NON_POSIX_CHMOD_ERRNOS):
                    raise
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def inspect_ab_driver_readiness(
    *,
    proc_root: Path = Path("/proc"),
    esp_dir: Path | None = None,
    active_slot: str | None = None,
    active_extension: Path | None = None,
    active_driver: str | None = None,
    new_kernel_release: str | None = None,
    driver_extension: Path | None = None,
    driver_sha256: str | None = None,
    new_kernel_abi_sha256: str | None = None,
) -> dict[str, Any]:
    """Read-only check of the NVIDIA driver for the inactive A/B slot."""
    candidate = any(
        v is not None
        for v in (new_kernel_release, driver_extension, driver_sha256, new_kernel_abi_sha256)
    )
    result: dict[str, Any] = {
        "status": "warn",
        "readiness": "blocked",
        "mode": "candidate" if candidate else "staged",
        "active_slot": None,
        "inactive_slot": None,
        "active_driver": None,
        "inactive_driver": None,
        "kernel_release": None,
        "extension": None,
        "verified": False,
        "summary": "",
        "remediation": None,
    }

    def finish(status: str, readiness: str, summary: str, remediation: str | None = None) -> dict[str, Any]:
        result.update(status=status, readiness=readiness, summary=summary, remediation=remediation)
        return result

    driver_hint = (
        "Stay on the current system and wait for a driver update, or install a verified NVIDIA driver "
        "extension that matches the inactive slot's kernel and your current NVIDIA driver branch. "
        "You can also switch back to the built-in nouveau driver and upgrade now."
    )
    boot_hint = (
        "Stay on the current system. Check that the boot partition is available and that both boot slots "
        "have valid entries, then run System Check again."
    )

    live = Path(proc_root) == Path("/proc")
    auto = esp_dir is None
    requested = not auto or candidate or any(v is not None for v in (active_slot, active_extension, active_driver))
    cmdline_path = Path(proc_root) / "cmdline"
    cmdline = _read_small_text(cmdline_path)

    boot_permission_denied = False
    if auto and live:
        for cand in (Path("/efi"), Path("/boot/efi")):
            try:
                os.lstat(cand / "loader")
            except PermissionError:
                esp_dir = cand
                boot_permission_denied = True
                break
            except OSError:
                # Preserve the previous discovery behavior for other errors.
                if os.path.lexists(cand / "loader"):
                    esp_dir = cand
                    break
            else:
                esp_dir = cand
                break

    if boot_permission_denied:
        return finish(
            "warn", "unknown",
            "Boot information is unknown because the current user does not have permission to read the boot partition.",
            None,
        )

    if esp_dir is None:
        nvidia_running = any(
            token in cmdline.split()
            for token in ("nvidia_drm.modeset=1", "nvidia_drm.fbdev=1", "wcos.gpu_driver=nvidia-open", "wcos.gpu_driver=nvidia-580")
        ) or any(
            token.startswith("wcos.gpu_extension")
            or (
                token.startswith(("modprobe.blacklist=", "module_blacklist="))
                and "nouveau" in token.split("=", 1)[1].split(",")
            )
            for token in cmdline.split()
        )
        if requested or nvidia_running:
            return finish(
                "warn", "unavailable",
                "The boot partition is unavailable, so the inactive slot's driver could not be checked.",
                "Stay on the current system and run System Check again with the boot partition available.",
            )
        return finish(
            "skip", "unavailable",
            "No A/B boot partition was found; the inactive slot's driver was not checked.",
        )

    stage = "boot"
    try:
        esp = Path(esp_dir)
        _assert_no_traversal_or_symlink(esp, "esp_dir")
        if not esp.is_dir():
            raise SystemCheckError("boot partition is missing")
        module_path = _locate_sibling("wcos_ab_rollback.py")
        if module_path is None:
            raise SystemCheckError("A/B checker is missing")
        previous_bytecode = sys.dont_write_bytecode
        try:
            sys.dont_write_bytecode = True
            ab = _load_python_module(module_path, "wcos_ab_rollback_syscheck")
        finally:
            sys.dont_write_bytecode = previous_bytecode

        if os.path.lexists(cmdline_path):
            if cmdline_path.is_symlink() or not cmdline_path.is_file():
                raise ValueError("unsafe command line")
            with cmdline_path.open("rb") as fh:
                raw_cmdline = fh.read(65537)
            if len(raw_cmdline) > 65536:
                raise ValueError("command line is too large")
            cmdline = raw_cmdline.decode("utf-8", errors="strict").strip()

        slots, _ = ab.scan_slots(esp)
        detected = ab._gpu_cmdline_slot(cmdline)
        if active_slot is not None and active_slot not in ("a", "b"):
            raise ValueError("invalid active slot")
        if active_slot and detected and active_slot != detected:
            return finish(
                "warn", "unknown",
                "The selected active slot does not match the slot that is currently running.",
                "Run System Check again without selecting a different active slot.",
            )
        active = active_slot or detected
        if active is None:
            return finish(
                "warn", "unknown",
                "System Check could not tell which boot slot is currently running.",
                "Stay on the current system and run System Check again, specifying whether slot A or slot B is running.",
            )
        target = "b" if active == "a" else "a"
        result["active_slot"] = active
        result["inactive_slot"] = target

        entries = esp / "loader" / "entries"
        ab._assert_safe_path(entries, "boot entries")
        if not entries.is_dir():
            raise ValueError("boot entries are missing")
        for slot in ("a", "b"):
            matches = [
                entry for entry in entries.iterdir()
                if (m := ab.ENTRY_NAME_RE.match(entry.name)) and m.group(1) == slot
            ]
            if len(matches) != 1 or matches[0].is_symlink() or not matches[0].is_file():
                raise ValueError("ambiguous boot entry")
        if active not in slots or target not in slots:
            raise ValueError("both slots are required")
        current, inactive = slots[active], slots[target]

        stage = "active"
        branches: set[str] = set()
        nvidia = False
        option_sets = [current.options]
        if detected == active and cmdline:
            option_sets.append(cmdline)
        for options in option_sets:
            nvidia = nvidia or ab._gpu_has_nvidia_flags(options)
            for value in ab._gpu_values(options, "wcos.gpu_driver"):
                if value in ab.GPU_BRANCHES:
                    nvidia = True
                    branches.add(value)
                elif value != "nouveau":
                    raise ValueError("unknown GPU driver")
            if ab._gpu_values(options, "wcos.gpu_extension"):
                nvidia = True

        current_record = ab._gpu_read_record(esp, active)
        protected: list[Path] = []
        if current_record is not None:
            recorded = current_record["driver"]
            if (
                ab._gpu_values(current.options, "wcos.gpu_driver") != [recorded]
                or ab._gpu_values(current.options, "wcos.kernel_release") != [current_record.get("kernel_release")]
            ):
                raise ValueError("active driver record disagrees with boot entry")
            if recorded in ab.GPU_BRANCHES:
                nvidia = True
                branches.add(recorded)
                active_artifact = ab._gpu_recorded_artifact(esp, active, current_record)
                if ab._gpu_values(current.options, "wcos.gpu_extension") != [active_artifact.name]:
                    raise ValueError("active driver extension disagrees with boot entry")
                protected.append(active_artifact)
        elif ab._gpu_values(current.options, "wcos.gpu_extension"):
            raise ValueError("active driver record is missing")

        active_paths: list[tuple[Path, bool]] = []
        if active_extension is not None:
            active_paths.append((Path(active_extension), False))
        if auto and live:
            for directory in (Path("/var/lib/extensions"), Path("/etc/extensions")):
                if os.path.lexists(directory):
                    ab._assert_safe_path(directory, "active extensions directory")
                    active_paths.extend((entry, True) for entry in sorted(directory.iterdir()))
        for path, ignore in active_paths:
            branch = ab._gpu_active_extension_branch(path, ignore_unrelated=ignore)
            if branch is not None:
                nvidia = True
                branches.add(branch)
                protected.append(path)
        if active_driver is not None:
            if active_driver not in ab.GPU_BRANCHES:
                raise ValueError("invalid active driver")
            nvidia = True
            branches.add(active_driver)
        if len(branches) > 1:
            raise ValueError("conflicting active drivers")
        branch = next(iter(branches), None)
        result["active_driver"] = (branch or "nvidia-unknown") if nvidia else "nouveau"

        if nvidia and branch is None:
            return finish(
                "warn", "blocked",
                "An NVIDIA driver is active, but System Check could not identify which NVIDIA driver branch it uses.",
                "Stay on the current system. Run System Check again and specify the active NVIDIA driver branch "
                "or provide the active driver extension.",
            )

        if candidate:
            stage = "candidate"
            if new_kernel_release is None:
                return finish(
                    "warn", "blocked",
                    "The kernel version for the proposed update was not provided.",
                    "Run System Check again and provide the new kernel version along with its driver extension "
                    "and expected checksum.",
                )
            prepared, context = ab._prepare_update(
                esp,
                new_kernel_release=new_kernel_release,
                cmdline=cmdline,
                explicit_slot=active,
                active_extension=Path(active_extension) if active_extension is not None else None,
                active_extensions_dir=None,
                active_driver=branch,
                driver_extension=Path(driver_extension) if driver_extension is not None else None,
                driver_sha256=driver_sha256,
                new_kernel_abi_sha256=new_kernel_abi_sha256,
                driver_store=None,
                choice=None,
            )
            result["kernel_release"] = new_kernel_release if ab.GPU_TOKEN_RE.fullmatch(new_kernel_release) else None
            if not prepared["ok"]:
                return finish(
                    "warn", "blocked",
                    f"The proposed update for inactive slot {target.upper()} has no verified NVIDIA driver "
                    f"extension matching kernel {result['kernel_release']}.",
                    driver_hint,
                )
            verified = context.get("verified")
            if verified is None:
                result["inactive_driver"] = "nouveau"
                return finish(
                    "pass", "not_required",
                    "The current system uses the built-in nouveau driver, so the proposed update does not need an NVIDIA driver extension.",
                )
            for path in protected:
                if ab._gpu_overlap(path, context["store"] / target):
                    raise ValueError("driver stores overlap")
            result.update(
                inactive_driver=prepared["driver"],
                extension=verified["extension"],
                verified=True,
            )
            return finish(
                "pass", "verified",
                f"The proposed driver extension for inactive slot {target.upper()} is verified and matches "
                f"kernel {new_kernel_release}.",
            )

        stage = "boot"
        if not inactive.bootable:
            return finish(
                "warn", "blocked",
                f"Inactive slot {target.upper()} is not bootable.",
                boot_hint,
            )
        entry_text = ab._read_regular_text(entries / inactive.entry_file, "bls_entry")
        fields = [line.strip().split(None, 1)[0] for line in entry_text.splitlines()
                  if line.strip() and not line.strip().startswith("#")]
        if any(fields.count(field) > 1 for field in ("options", "version", "linux")):
            raise ValueError("duplicate boot entry fields")
        if ab._gpu_values(inactive.options, "root") != [f"PARTUUID={ab.SLOT_PARTUUIDS[target]}"]:
            raise ValueError("ambiguous root partition")
        linux = Path(inactive.linux_path.lstrip("/"))
        ab._assert_safe_path(esp / linux, "inactive kernel")
        if inactive.linux_path == current.linux_path:
            raise ValueError("shared kernel image")

        stage = "inactive"
        driver = ab._gpu_slot_driver(esp, inactive)
        if driver is None:
            drivers = ab._gpu_values(inactive.options, "wcos.gpu_driver")
            if (
                nvidia
                or ab._gpu_has_nvidia_flags(inactive.options)
                or any(value != "nouveau" for value in drivers)
                or len(drivers) > 1
            ):
                return finish(
                    "warn", "blocked",
                    f"Inactive slot {target.upper()} has no verified matching NVIDIA driver extension.",
                    driver_hint,
                )
            result["inactive_driver"] = "nouveau"
            return finish(
                "pass", "not_required",
                f"Both the current system and inactive slot {target.upper()} use the built-in nouveau driver.",
            )

        result["kernel_release"] = driver["kernel_release"]
        if driver["driver"] == "nouveau":
            if nvidia:
                return finish(
                    "warn", "blocked",
                    f"The current system uses NVIDIA, but inactive slot {target.upper()} has no verified NVIDIA driver extension.",
                    driver_hint,
                )
            result["inactive_driver"] = "nouveau"
            return finish(
                "pass", "not_required",
                f"Both the current system and inactive slot {target.upper()} use the built-in nouveau driver.",
            )

        if nvidia and driver["driver"] != branch:
            return finish(
                "warn", "blocked",
                f"Inactive slot {target.upper()} has a different NVIDIA driver branch from the current system.",
                driver_hint,
            )
        if not ab._gpu_has_nvidia_flags(inactive.options):
            return finish(
                "warn", "blocked",
                f"Inactive slot {target.upper()} has an NVIDIA driver, but its boot entry does not enable that driver.",
                driver_hint,
            )
        if not all(token in inactive.options.split() for token in ab.GPU_NVIDIA_OPTIONS):
            return finish(
                "warn", "blocked",
                f"Inactive slot {target.upper()} is missing boot options required by its NVIDIA driver.",
                driver_hint,
            )
        target_record = ab._gpu_read_record(esp, target)
        if target_record is None:
            raise ValueError("inactive driver record disappeared")
        target_artifact = ab._gpu_recorded_artifact(esp, target, target_record)
        if any(ab._gpu_overlap(path, target_artifact) for path in protected):
            return finish(
                "warn", "blocked",
                f"Inactive slot {target.upper()} shares driver files with the current system.",
                driver_hint,
            )
        result.update(inactive_driver=driver["driver"], extension=driver["extension"], verified=True)
        return finish(
            "pass", "verified",
            f"Inactive slot {target.upper()} has a verified NVIDIA driver extension matching "
            f"kernel {driver['kernel_release']}.",
        )
    except (SystemCheckError, ValueError, OSError, RuntimeError, ImportError, SyntaxError, KeyError, TypeError, AttributeError) as exc:
        denied: BaseException | None = exc
        seen: set[int] = set()
        while denied is not None and id(denied) not in seen:
            seen.add(id(denied))
            if isinstance(denied, PermissionError) or (
                isinstance(denied, OSError) and denied.errno in (errno.EACCES, errno.EPERM)
            ):
                filename = denied.filename
                if filename is not None:
                    denied_path = Path(os.path.abspath(os.fsdecode(filename)))
                    boot_path = Path(os.path.abspath(esp_dir))
                    related = denied_path == boot_path or boot_path in denied_path.parents
                else:
                    related = str(denied).startswith("refusing unreadable ") and stage in ("boot", "active", "inactive")
                    if related:
                        related = str(Path(esp_dir)) + os.sep in str(denied)
                if related:
                    result["reason"] = "permission_denied"
                    return finish(
                        "warn", "unknown",
                        "Boot information is unknown because the current user does not have permission to read the boot partition.",
                        None,
                    )
                break
            denied = denied.__cause__
        if stage in ("inactive", "candidate"):
            return finish(
                "warn", "blocked",
                "The inactive slot's driver could not be verified. Its files or driver record may be missing, changed, or incompatible.",
                driver_hint,
            )
        if stage == "active":
            return finish(
                "warn", "unknown",
                "The current system's graphics driver could not be identified safely.",
                "Stay on the current system and check its graphics driver settings, then run System Check again.",
            )
        return finish(
            "warn", "unknown",
            "The A/B boot information could not be read safely, so the inactive slot's driver was not verified.",
            boot_hint,
        )


def _derive_overall_status(checks: dict[str, dict[str, Any]]) -> str:
    statuses = [str(v.get("status", "pass")).lower() for v in checks.values()]
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


def _derive_report_overall_status(
    checks: dict[str, dict[str, Any]], dmesg_info: dict[str, Any]
) -> str:
    overall = _derive_overall_status(checks)
    if overall == "pass" and dmesg_info.get("collection") == "unavailable":
        return "warn"
    return overall


def build_remediation_hints(
    *,
    hw_report: dict[str, Any],
    mod_fw: dict[str, Any],
    peripherals: dict[str, Any],
    dmesg_info: dict[str, Any],
) -> list[dict[str, str]]:
    """Return deterministic, plain-language remediation hints for bare-metal issues."""
    hints: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(subsystem: str, severity: str, hint: str) -> None:
        key = (subsystem, hint)
        if key not in seen:
            seen.add(key)
            hints.append({"subsystem": subsystem, "severity": severity, "hint": hint})

    hw_sections = hw_report.get("sections") if isinstance(hw_report.get("sections"), dict) else hw_report
    hwcheck = hw_sections.get("hwcheck", {}) if isinstance(hw_sections.get("hwcheck"), dict) else {}
    gpus = hwcheck.get("gpus", {}) if isinstance(hwcheck.get("gpus"), dict) else {}
    gpu_devices = gpus.get("devices", []) if isinstance(gpus.get("devices"), list) else []

    if gpus.get("simpledrm_fallback"):
        _add(
            "gpu",
            "warn",
            "Display is running on basic simpledrm fallback without a hardware render node; "
            "verify that GPU kernel modules (amdgpu, i915, xe, or nouveau) and offline linux-firmware files are staged.",
        )

    for dev in gpu_devices:
        if not isinstance(dev, dict):
            continue
        opt_pkg = dev.get("optional_package")
        bound = dev.get("bound_driver") or ""
        tier = dev.get("tier") or ""
        vendor = dev.get("vendor_name") or "GPU"
        if opt_pkg and (not bound or bound == "nouveau"):
            _add(
                "gpu",
                "info",
                f"{vendor} GPU is using the built-in nouveau fallback driver; "
                f"install the optional {opt_pkg} sysext if you need full Vulkan/DXVK gaming performance.",
            )
        elif tier == "Desktop-only":
            _add(
                "gpu",
                "info",
                f"{vendor} GPU ({dev.get('family', 'legacy')}) is classified Desktop-only; "
                "desktop OpenGL and Wayland work out of the box, while Vulkan/DXVK gaming is not supported on this generation.",
            )
        elif tier == "Unsupported":
            _add(
                "gpu",
                "fail",
                f"Unrecognized display controller ({dev.get('vendor_id', 'unknown')}:{dev.get('device_id', 'unknown')}); "
                "share this scrubbed System Check bundle so support can be evaluated.",
            )

    cpu = hwcheck.get("cpu", {}) if isinstance(hwcheck.get("cpu"), dict) else {}
    if cpu.get("status") in ("warn", "fail"):
        missing = cpu.get("missing_v2_flags") or []
        detail = f" (missing flags: {', '.join(str(x) for x in missing)})" if missing else ""
        _add(
            "cpu",
            str(cpu.get("status")),
            f"CPU does not advertise the full x86-64-v2 baseline{detail}; "
            "some modern Windows apps and Wine builds may run slower or refuse to start.",
        )

    mem = hwcheck.get("memory", {}) if isinstance(hwcheck.get("memory"), dict) else {}
    if mem.get("status") == "fail":
        _add(
            "memory",
            "fail",
            f"Detected RAM ({mem.get('total_mib', 0)} MiB) is below the minimum target ({mem.get('min_ram_mib', 3584)} MiB); "
            "close extra apps or test on a machine with at least 4 GiB RAM.",
        )

    for unbound in mod_fw.get("unbound_pci_devices", []) or []:
        if not isinstance(unbound, dict):
            continue
        sub = str(unbound.get("subsystem", "hardware"))
        ven = str(unbound.get("vendor", "unknown"))
        dev_id = str(unbound.get("device", "unknown"))
        if sub == "network":
            _add(
                "network",
                "warn",
                f"Network adapter ({ven}:{dev_id}) has no bound kernel driver; "
                "verify Wi-Fi/Ethernet modules (iwlwifi, rtw88/rtw89, mt7921, r8169, e1000e, igc) and firmware, or try a USB Ethernet adapter.",
            )
        elif sub == "audio":
            _add(
                "audio",
                "warn",
                f"Audio controller ({ven}:{dev_id}) has no bound kernel driver; "
                "verify HDA/SOF modules (snd_hda_intel, snd_sof_pci, snd_soc_amd_acp) and SOF topology firmware.",
            )
        elif sub == "storage":
            _add(
                "storage",
                "warn",
                f"Storage controller ({ven}:{dev_id}) has no bound kernel driver; "
                "check BIOS/UEFI storage mode (AHCI/NVMe vs RAID) and verify nvme/ahci/vmd drivers.",
            )
        else:
            _add(
                sub,
                "warn",
                f"{sub.upper()} PCI device ({ven}:{dev_id}) has no bound kernel driver; "
                "check that the matching hardware module and firmware are present in this image.",
            )

    dmesg_by_sub = dmesg_info.get("by_subsystem", {}) if isinstance(dmesg_info.get("by_subsystem"), dict) else {}
    if dmesg_by_sub.get("firmware"):
        _add(
            "firmware",
            "warn",
            "Kernel log reported missing or failed firmware loads; "
            "verify that compressed linux-firmware blobs for your GPU, Wi-Fi, Bluetooth, or audio chipset are staged.",
        )

    if dmesg_by_sub.get("storage"):
        _add(
            "storage",
            "warn",
            "Kernel log reported disk, storage controller, or filesystem errors; "
            "back up important files, review the saved kernel log entries, and check drive health "
            "and connections without changing or repairing the disk before the backup is complete.",
        )

    rfkill = peripherals.get("rfkill", {}) if isinstance(peripherals.get("rfkill"), dict) else {}
    if rfkill.get("hard_blocked_count", 0) or rfkill.get("soft_blocked_count", 0):
        _add(
            "network",
            "warn",
            "One or more wireless radios are blocked by rfkill; "
            "toggle the laptop hardware Wi-Fi switch or Airplane Mode hotkey and re-run System Check.",
        )

    sleep_section = hw_sections.get("sleep", {}) if isinstance(hw_sections.get("sleep"), dict) else {}
    if sleep_section and sleep_section.get("status") != "ready":
        _add(
            "acpi",
            "warn",
            "ACPI sleep/suspend is not fully ready on this machine; "
            "check BIOS/UEFI power settings (S3 or Modern Standby / s2idle).",
        )

    return hints


def _render_peripheral_summary(details: Any) -> list[str]:
    """Summarize peripheral counts without including device or driver identifiers."""
    peripherals = details.get("peripherals") if isinstance(details, dict) else None

    def describe(key: str) -> str:
        if not isinstance(peripherals, dict) or key not in peripherals:
            if isinstance(peripherals, dict):
                parent = peripherals.get("status")
                if parent == "unavailable" or parent == "not_installed":
                    return "unavailable"
                if parent == "unreadable":
                    return "unreadable"
            return "missing"
        if isinstance(peripherals.get("status"), str) and peripherals.get("status") in (
            "skip", "not_installed", "unknown", "unavailable", "unreadable"
        ):
            parent = peripherals["status"]
            return {"skip": "skipped", "not_installed": "unavailable"}.get(parent, parent)
        data = peripherals[key]
        if data is None:
            return "missing"
        if not isinstance(data, dict):
            return "unknown"
        status = data.get("status")
        if not isinstance(status, str):
            return "unknown"
        states = {
            "unavailable": "unavailable",
            "not_installed": "unavailable",
            "unreadable": "unreadable",
            "unknown": "unknown",
            "skip": "skipped",
        }
        if status in states:
            return states[status]
        devices = data.get("devices")
        if not isinstance(devices, list) or any(not isinstance(d, dict) for d in devices):
            return "unknown"
        if status == "none_detected" and not devices:
            return "none detected"
        if status != "detected" or not devices:
            return "unknown"

        if key == "display_connectors":
            connected = sum(d.get("status") == "connected" for d in devices)
            disconnected = sum(d.get("status") == "disconnected" for d in devices)
            unknown = len(devices) - connected - disconnected
            return f"{connected} connected, {disconnected} disconnected, {unknown} unknown"

        unbound = 0
        unknown = 0
        for device in devices:
            driver = device.get("driver")
            bound = device.get("bound")
            if "driver" not in device:
                unknown += 1
            elif driver is None and ("bound" not in device or bound is False):
                unbound += 1
            elif isinstance(driver, str) and driver and ("bound" not in device or bound is True):
                continue
            else:
                unknown += 1
        text = f"{len(devices)} detected, {unbound} without a bound driver"
        if unknown:
            text += f", {unknown} with unknown driver"
        return text

    categories = (
        ("webcams", "Webcams"),
        ("input_devices", "Input devices"),
        ("bluetooth", "Bluetooth adapters"),
        ("network_interfaces", "Network interfaces"),
        ("storage_devices", "Storage devices"),
        ("hid_devices", "HID devices"),
        ("display_connectors", "Display connectors"),
    )
    lines = ["Peripherals (informational):"]
    lines.extend(f"  - {label}: {describe(key)}" for key, label in categories)
    return scrub_text("\n".join(lines), extra_tokens=_runtime_pii_tokens()).split("\n")


def _render_firmware_inventory_summary(details: Any) -> list[str]:
    """Render only fixed inventory descriptions, never firmware paths or errors."""
    modules = details.get("modules_and_firmware") if isinstance(details, dict) else None
    if not isinstance(modules, dict) or "firmware_inventory" not in modules:
        return []
    inventory = modules["firmware_inventory"]
    descriptions = {
        "complete": "complete",
        "missing": "missing (firmware directory not found)",
        "unreadable": "unreadable (one or more firmware directories could not be read)",
        "capped": "capped (counting stopped at the 50000-file limit)",
        "skipped": "skipped (firmware path is a symbolic link or not a directory)",
    }
    status = inventory.get("status") if isinstance(inventory, dict) else None
    description = descriptions.get(status, "unknown") if isinstance(status, str) else "unknown"
    if status == "unreadable" and isinstance(inventory, dict) and inventory.get("capped") is True:
        description += "; capped (counting stopped at the 50000-file limit)"
    count = modules.get("firmware_file_count")
    if type(count) is int and count >= 0:
        description = f"{count} file(s) counted, {description}"
    return ["Firmware inventory (informational):", f"  - {description}", ""]


_HARDWARE_VALUES = {
    "address_space_randomization": {"disabled": "warn", "partial": "warn", "full": "pass"},
    "kernel_pointer_restriction": {"unrestricted": "warn", "restricted": "pass", "hidden": "pass"},
    "ptrace_restriction": {"classic": "warn", "restricted": "pass", "admin_only": "pass", "no_attach": "pass"},
    "kernel_lockdown": {"none": "warn", "integrity": "pass", "confidentiality": "pass"},
    "cpu_vulnerabilities": {"vulnerable": "warn", "mitigated": "pass", "not_affected": "pass"},
}
_HARDWARE_CPU_NAMES = frozenset({
    "gather_data_sampling", "ghostwrite", "indirect_target_selection", "itlb_multihit",
    "l1tf", "mds", "meltdown", "mmio_stale_data", "old_microcode",
    "reg_file_data_sampling", "retbleed", "spec_rstack_overflow", "spec_store_bypass",
    "spectre_v1", "spectre_v2", "spectre_v2_user", "srbds", "tsa",
    "tsx_async_abort", "vmscape",
})
_HARDWARE_REASONS = frozenset({
    "missing", "unreadable", "invalid", "incomplete", "too_many_entries", "unavailable",
})


def normalize_hardware_diagnostics(data: Any, *, reason: str = "missing") -> dict[str, Any]:
    """Return only known diagnostic categories; missing or invalid data is unknown."""
    found: dict[str, list[dict[str, Any]]] = {}
    if isinstance(data, dict) and data.get("schema") == "wcos.security_hardware_diagnostics.v1":
        entries = data.get("checks")
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    key = entry.get("id")
                    if isinstance(key, str) and key in _HARDWARE_VALUES:
                        found.setdefault(key, []).append(entry)
        else:
            reason = "invalid"
    elif data is not None:
        reason = "invalid"

    def unknown_reason(item: dict[str, Any]) -> str:
        value = item.get("reason")
        return value if isinstance(value, str) and value in _HARDWARE_REASONS else "invalid"

    checks: list[dict[str, Any]] = []
    for key, values in _HARDWARE_VALUES.items():
        matches = found.get(key, [])
        item: dict[str, Any] = {"id": key, "status": "unknown", "value": "unknown", "reason": reason}
        if len(matches) > 1:
            item["reason"] = "invalid"
        elif matches:
            source = matches[0]
            value = source.get("value")
            status = source.get("status")
            if isinstance(value, str) and value in values and status == values[value]:
                item = {"id": key, "status": status, "value": value}
            elif value == "unknown" and status == "unknown":
                item["reason"] = unknown_reason(source)
            else:
                item["reason"] = "invalid"
            if key == "cpu_vulnerabilities":
                vulns = source.get("vulnerabilities", [])
                unrecognized = source.get("unrecognized_count", 0)
                cleaned: list[dict[str, Any]] = []
                invalid = not isinstance(vulns, list) or type(unrecognized) is not int or not 0 <= unrecognized <= 128
                seen: set[str] = set()
                if isinstance(vulns, list):
                    if len(vulns) > len(_HARDWARE_CPU_NAMES):
                        invalid = True
                    for entry in vulns[:len(_HARDWARE_CPU_NAMES)]:
                        name = entry.get("name") if isinstance(entry, dict) else None
                        if not isinstance(name, str) or name not in _HARDWARE_CPU_NAMES or name in seen:
                            invalid = True
                            continue
                        seen.add(name)
                        state = entry.get("state")
                        if isinstance(state, str) and state in ("not_affected", "mitigated", "vulnerable"):
                            cleaned.append({"name": name, "state": state})
                        else:
                            cleaned.append({"name": name, "state": "unknown", "reason": unknown_reason(entry)})
                if "vulnerabilities" in source or "unrecognized_count" in source:
                    item["vulnerabilities"] = sorted(cleaned, key=lambda e: e["name"])
                    item["unrecognized_count"] = unrecognized if type(unrecognized) is int and 0 <= unrecognized <= 128 else 0
                states = {entry["state"] for entry in cleaned}
                if item["status"] != "unknown":
                    inconsistent = invalid
                    if item["status"] == "pass":
                        inconsistent = inconsistent or not cleaned or bool(item.get("unrecognized_count")) or bool(
                            states & {"unknown", "vulnerable"}
                        )
                        if item["value"] == "not_affected" and "mitigated" in states:
                            inconsistent = True
                    elif item["value"] == "vulnerable" and "vulnerable" not in states:
                        inconsistent = True
                    if inconsistent:
                        item.update(status="unknown", value="unknown", reason="invalid")
        checks.append(item)
    counts = {status: sum(1 for check in checks if check["status"] == status)
              for status in ("pass", "warn", "unknown")}
    status = "warn" if counts["warn"] else "unknown" if counts["unknown"] else "pass"
    return {
        "schema": "wcos.security_hardware_diagnostics.v1",
        "status": status,
        "checks": checks,
        "counts": counts,
    }


_HARDWARE_READER = """
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("wcos_hardware_security", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
check = getattr(module, "check_hardware_diagnostics", None)
print(json.dumps(check(sys.argv[2] if len(sys.argv) > 2 else None) if callable(check) else None))
"""


def _collect_hardware_diagnostics(
    security_hook: Path | None,
    sysfs_root: Path,
    proc_root: Path,
    hardware_root: Path | None,
) -> dict[str, Any]:
    hook = security_hook
    if hook is None:
        for candidate in (
            REPO_ROOT / "security" / "scanner-proto" / "security_system_check.py",
            Path("/usr/libexec/wcos/security_system_check.py"),
        ):
            if candidate.is_file() and not candidate.is_symlink():
                hook = candidate
                break
    if hook is None:
        return normalize_hardware_diagnostics(None, reason="unavailable")

    root = hardware_root
    if root is None:
        sysfs, proc = Path(sysfs_root), Path(proc_root)
        if sysfs == Path("/sys") and proc == Path("/proc"):
            root = None
        elif sysfs.name == "sys" and proc.name == "proc" and sysfs.parent == proc.parent:
            root = sysfs.parent
        else:
            # Never substitute live host data for an unmatched offline fixture.
            return normalize_hardware_diagnostics(None, reason="unavailable")

    command = [sys.executable, "-B", "-c", _HARDWARE_READER, str(Path(hook).absolute())]
    if root is not None:
        command.append(str(Path(root).absolute()))
    try:
        proc_result = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            check=False, timeout=10,
        )
        if proc_result.returncode != 0:
            return normalize_hardware_diagnostics(None, reason="unavailable")
        data = _strict_json_loads(proc_result.stdout)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return normalize_hardware_diagnostics(None, reason="unavailable")
    except (ValueError, RecursionError):
        return normalize_hardware_diagnostics(None, reason="invalid")
    if data is None:
        return normalize_hardware_diagnostics(None, reason="unavailable")
    return normalize_hardware_diagnostics(data)


def _render_hardware_diagnostics(data: Any) -> list[str]:
    hardware = normalize_hardware_diagnostics(data)
    lines = [f"Hardware Security Diagnostics: {hardware['status'].upper()}"]
    for check in hardware["checks"]:
        line = f"  - [{check['status'].upper()}] {check['id']}: {check['value']}"
        if "reason" in check:
            line += f" ({check['reason']})"
        lines.append(line)
        for entry in check.get("vulnerabilities", []):
            line = f"    - {entry['name']}: {entry['state']}"
            if "reason" in entry:
                line += f" ({entry['reason']})"
            lines.append(line)
        if check.get("unrecognized_count"):
            lines.append(f"    - unrecognized entries: {check['unrecognized_count']}")
    return lines


_FIREWALL_LIVE_REASONS = {
    "matching": {"policy_matches"},
    "fallback": {"builtin_fallback", "last_resort_fallback"},
    "missing": {"table_missing", "rules_missing"},
    "changed": {"rules_changed"},
    "unknown": {
        "permission_denied", "rules_unreadable", "rules_unrecognized",
        "policy_unavailable", "expected_rules_unavailable",
        "firewall_module_unavailable", "diagnostic_unavailable",
    },
}
_FIREWALL_LIVE_COUNTS = (
    "expected_rules", "loaded_rules", "missing_rules", "changed_rules",
    "extra_rules", "missing_chains", "changed_chains", "extra_chains",
    "extra_object_lines",
)


def normalize_firewall_live(data: Any) -> dict[str, Any]:
    """Keep only fixed firewall categories and counts; invalid data is unknown."""
    unknown = {
        "schema": "wcos.security_firewall_live.v1",
        "status": "unknown",
        "state": "unknown",
        "reason": "diagnostic_unavailable",
    }
    if not isinstance(data, dict) or data.get("schema") != unknown["schema"]:
        return unknown
    state, reason, status = data.get("state"), data.get("reason"), data.get("status")
    if not isinstance(state, str) or state not in _FIREWALL_LIVE_REASONS:
        return unknown
    if not isinstance(reason, str) or reason not in _FIREWALL_LIVE_REASONS[state]:
        return unknown
    expected = "pass" if state == "matching" else "unknown" if state == "unknown" else "warn"
    if status != expected:
        return unknown
    result: dict[str, Any] = {
        "schema": unknown["schema"],
        "status": expected,
        "state": state,
        "reason": reason,
    }
    if "counts" in data:
        counts = data["counts"]
        if not isinstance(counts, dict):
            return unknown
        cleaned = {}
        for key in _FIREWALL_LIVE_COUNTS:
            value = counts.get(key)
            if type(value) is not int or value < 0:
                return unknown
            cleaned[key] = value
        if state == "matching" and (
            any(cleaned[key] for key in _FIREWALL_LIVE_COUNTS[2:])
            or cleaned["expected_rules"] != cleaned["loaded_rules"]
        ):
            return unknown
        if state != "unknown":
            result["counts"] = cleaned
    return result


_FIREWALL_LIVE_READER = """
import importlib.util, json, sys
sys.dont_write_bytecode = True
try:
    spec = importlib.util.spec_from_file_location("wcos_firewall_security", sys.argv[1])
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    check = getattr(module, "check_firewall_live", None)
    options = json.loads(sys.argv[2])
    result = check(options["policy"], cgroup_root=options["cgroup"]) if callable(check) else None
except PermissionError:
    result = {
        "schema": "wcos.security_firewall_live.v1",
        "status": "unknown",
        "state": "unknown",
        "reason": "permission_denied",
    }
except Exception:
    result = None
print(json.dumps(result))
"""


def _collect_firewall_live(
    security_hook: Path | None,
    policy: Path | str | None,
    cgroup_root: Path | str | None,
) -> dict[str, Any]:
    hook = security_hook
    try:
        if hook is None:
            for candidate in (
                REPO_ROOT / "security" / "scanner-proto" / "security_system_check.py",
                Path("/usr/libexec/wcos/security_system_check.py"),
            ):
                if candidate.is_file() and not candidate.is_symlink():
                    hook = candidate
                    break
        if hook is None:
            return normalize_firewall_live(None)
        hook = Path(hook)
        _assert_no_traversal_or_symlink(hook, "security hook")
        if not hook.is_file():
            return normalize_firewall_live(None)
        options = {
            "policy": os.fspath(policy) if policy is not None else None,
            "cgroup": os.fspath(cgroup_root) if cgroup_root is not None else None,
        }
        result = subprocess.run(
            [sys.executable, "-B", "-c", _FIREWALL_LIVE_READER,
             str(hook.absolute()), json.dumps(options)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            check=False, timeout=45,
        )
        if result.returncode != 0:
            return normalize_firewall_live(None)
        return normalize_firewall_live(_strict_json_loads(result.stdout))
    except PermissionError:
        return normalize_firewall_live({
            "schema": "wcos.security_firewall_live.v1",
            "status": "unknown",
            "state": "unknown",
            "reason": "permission_denied",
        })
    except (SystemCheckError, OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return normalize_firewall_live(None)


def _render_firewall_live(data: Any) -> str:
    live = normalize_firewall_live(data)
    return f"Loaded firewall: {live['state']} ({live['reason']})"


def render_summary_text(report: dict[str, Any], *, bundle_dir_display: str) -> str:
    lines = [
        "WCOS System Check Summary",
        "=========================",
        f"Schema: {report['schema']}",
        f"Timestamp (UTC): {report['timestamp_utc']}",
        f"Overall Status: {report['overall_status'].upper()}",
        f"Saved Location: {bundle_dir_display} ({report['persistence']})",
        "PII Scrubbed: yes (offline only, zero telemetry)",
        "",
        "Checklist:",
    ]
    for key in sorted(report["checks"].keys()):
        item = report["checks"][key]
        st = str(item.get("status", "unknown")).upper()
        detail = str(item.get("summary", ""))
        lines.append(f"  - [{st}] {key}: {detail}")
    details = report.get("details")
    ab_driver = details.get("ab_driver_readiness") if isinstance(details, dict) else None
    if isinstance(ab_driver, dict):
        lines.append("")
        lines.append("A/B Driver Readiness:")
        lines.append(f"  {str(ab_driver.get('status', 'unknown')).upper()} - {ab_driver.get('summary', '')}")
    lines.append("")
    lines.extend(_render_peripheral_summary(details))
    firmware_lines = _render_firmware_inventory_summary(details)
    if firmware_lines:
        lines.append("")
        lines.extend(firmware_lines[:-1])
    if "hardware_diagnostics" in report:
        lines.append("")
        lines.extend(_render_hardware_diagnostics(report["hardware_diagnostics"]))
    if "firewall_live" in report:
        lines.append("")
        lines.append(_render_firewall_live(report["firewall_live"]))
    hints = report.get("remediation_hints")
    if isinstance(hints, list) and hints:
        lines.append("")
        lines.append("Remediation Hints:")
        for item in hints:
            if isinstance(item, dict):
                sev = str(item.get("severity", "info")).upper()
                sub = str(item.get("subsystem", "general"))
                hint_txt = str(item.get("hint", ""))
                lines.append(f"  - [{sev}] {sub}: {hint_txt}")
    lines.append("")
    lines.append("Files in this bundle:")
    lines.append("  - summary.txt (human-readable checklist)")
    lines.append("  - report.json (full PII-scrubbed machine-readable report)")
    return "\n".join(lines) + "\n"


def run_system_check(
    *,
    out_dir: Path | None = None,
    usb_mounts: tuple[Path, ...] | None = None,
    media_roots: tuple[Path, ...] | None = None,
    desktop_dir: Path | None = None,
    tmp_dir: Path = Path("/tmp"),
    timestamp_utc: str | None = None,
    sysfs_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    dev_root: Path = Path("/dev"),
    firmware_root: Path | None = None,
    dmesg_file: Path | None = None,
    allow_live_dmesg: bool = True,
    compat_hook: Path | None = None,
    security_hook: Path | None = None,
    esp_dir: Path | None = None,
    ab_active_slot: str | None = None,
    ab_active_extension: Path | None = None,
    ab_active_driver: str | None = None,
    ab_new_kernel_release: str | None = None,
    ab_driver_extension: Path | None = None,
    ab_driver_sha256: str | None = None,
    ab_new_kernel_abi_sha256: str | None = None,
    hardware_diagnostics: bool = False,
    hardware_root: Path | None = None,
    firewall_live: bool = False,
    firewall_policy: Path | str | None = None,
    firewall_cgroup_root: Path | str | None = None,
) -> dict[str, Any]:
    if not isinstance(firewall_live, bool):
        raise SystemCheckError("firewall_live must be a boolean")
    if not firewall_live and (firewall_policy is not None or firewall_cgroup_root is not None):
        raise SystemCheckError("--firewall-policy and --firewall-cgroup-root require --firewall-live")
    if not isinstance(hardware_diagnostics, bool):
        raise SystemCheckError("hardware_diagnostics must be a boolean")
    if hardware_root is not None:
        if not hardware_diagnostics:
            raise SystemCheckError("--hardware-root requires --hardware-diagnostics")
        hardware_root = Path(hardware_root)
        _assert_no_traversal_or_symlink(hardware_root, "hardware_root")
        if not hardware_root.is_dir():
            raise SystemCheckError("hardware_root must be an existing directory")
    _assert_no_traversal_or_symlink(sysfs_root, "sysfs_root", allow_virtual=True)
    _assert_no_traversal_or_symlink(proc_root, "proc_root", allow_virtual=True)
    _assert_no_traversal_or_symlink(dev_root, "dev_root", allow_virtual=True)
    if firmware_root is not None:
        _assert_no_traversal_or_symlink(firmware_root, "firmware_root")
    if out_dir is not None:
        _assert_no_traversal_or_symlink(out_dir, "out_dir")

    if timestamp_utc is None:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    else:
        if not TIMESTAMP_RE.match(timestamp_utc):
            raise SystemCheckError(f"invalid UTC timestamp format (expected YYYYMMDDTHHMMSSZ): {timestamp_utc!r}")
        ts = timestamp_utc

    extra_tokens = _runtime_pii_tokens()

    # 1. Unified hardware report (wcos-hwcheck + wcos_sleep_check + wcos_display_caps + wcos_ab_rollback)
    hw_report_mod_path = _locate_sibling("wcos_hw_report.py")
    if hw_report_mod_path is None:
        raise SystemCheckError("wcos_hw_report.py sibling module not found")
    hw_report_mod = _load_python_module(hw_report_mod_path, "wcos_hw_report_syscheck")
    hw_report = hw_report_mod.collect_hw_report(
        sysfs_dir=sysfs_root,
        proc_dir=proc_root,
        dev_dir=dev_root,
        allow_unreadable_esp=True,
    )

    hw_sections = hw_report.get("sections") if isinstance(hw_report.get("sections"), dict) else hw_report
    hwcheck_section = hw_sections.get("hwcheck", {}) if isinstance(hw_sections.get("hwcheck"), dict) else {}
    hw_overall = str(hwcheck_section.get("preflight_status") or hwcheck_section.get("overall") or "unknown").lower()
    hwcheck_status = "pass" if hw_overall in ("pass", "ok", "ready") else (
        "warn" if hw_overall == "warn" else "fail"
    )
    sleep_section = hw_sections.get("sleep", {}) if isinstance(hw_sections.get("sleep"), dict) else {}
    sleep_status = "pass" if sleep_section.get("status") == "ready" else "warn"
    display_section = hw_sections.get("display", {}) if isinstance(hw_sections.get("display"), dict) else {}
    display_status = "pass" if isinstance(display_section, dict) and display_section else "warn"

    # 2. PCI/USB modules & firmware + bare-metal peripherals (audio, rfkill, thermal, power)
    mod_fw = inspect_modules_and_firmware(
        sysfs_root=sysfs_root,
        proc_root=proc_root,
        firmware_root=firmware_root,
    )
    peripherals = inspect_peripherals(
        sysfs_root=sysfs_root,
        dev_root=dev_root,
    )

    # 3. dmesg errors
    dmesg_info = inspect_dmesg_errors(
        dmesg_file=dmesg_file,
        allow_live_dmesg=allow_live_dmesg,
        extra_tokens=extra_tokens,
    )

    # 4. Optional Compat & Security hooks
    compat_res = _run_optional_hook(
        name="compat",
        explicit_path=compat_hook,
        default_candidates=(
            REPO_ROOT / "compat" / "apps" / "compat_system_check.py",
            Path("/usr/libexec/wcos/compat_system_check.py"),
        ),
        extra_tokens=extra_tokens,
    )
    security_res = _run_optional_hook(
        name="security",
        explicit_path=security_hook,
        default_candidates=(
            REPO_ROOT / "security" / "scanner-proto" / "security_system_check.py",
            Path("/usr/libexec/wcos/security_system_check.py"),
        ),
        extra_tokens=extra_tokens,
    )

    checks: dict[str, dict[str, Any]] = {
        "hw_report": {
            "status": "pass",
            "summary": f"wcos-hw-report schema {hw_report.get('schema', 'unknown')} collected",
        },
        "hw_preflight": {
            "status": hwcheck_status,
            "summary": f"wcos-hwcheck overall={hw_overall}",
        },
        "display_caps": {
            "status": display_status,
            "summary": f"wcos_display_caps outputs={len(display_section.get('outputs', [])) if isinstance(display_section.get('outputs'), list) else 0}",
        },
        "sleep_check": {
            "status": sleep_status,
            "summary": str(sleep_section.get("summary", f"status={sleep_section.get('status', 'unknown')}")),
        },
        "modules_and_firmware": {
            "status": mod_fw["status"],
            "summary": (
                f"loaded_modules={mod_fw['loaded_module_count']}, "
                f"pci_devices={len(mod_fw['pci_devices'])}, "
                f"unbound_pci={len(mod_fw['unbound_pci_devices'])}, "
                f"firmware_files={mod_fw['firmware_file_count']}"
                + (
                    ", pci_directory=unreadable"
                    if isinstance(hwcheck_section.get("gpus"), dict)
                    and hwcheck_section["gpus"].get("pci_directory_status") == "unreadable"
                    else ""
                )
            ),
        },
        "dmesg_errors": {
            "status": dmesg_info["status"],
            "summary": _dmesg_check_summary(dmesg_info),
        },
        "compat_check": {
            "status": compat_res["status"],
            "summary": str(compat_res.get("summary") or f"present={compat_res['present']}, status={compat_res['status']}"),
        },
        "security_check": {
            "status": security_res["status"],
            "summary": str(security_res.get("summary") or f"present={security_res['present']}, status={security_res['status']}"),
        },
    }

    boot_section = hw_sections.get("ab_rollback", {}) if isinstance(hw_sections, dict) else {}
    boot_unreadable = isinstance(boot_section, dict) and boot_section.get("status") == "unknown" and boot_section.get("reason") == "permission_denied"

    ab_driver_readiness = inspect_ab_driver_readiness(
        proc_root=proc_root,
        esp_dir=esp_dir,
        active_slot=ab_active_slot,
        active_extension=ab_active_extension,
        active_driver=ab_active_driver,
        new_kernel_release=ab_new_kernel_release,
        driver_extension=ab_driver_extension,
        driver_sha256=ab_driver_sha256,
        new_kernel_abi_sha256=ab_new_kernel_abi_sha256,
    )

    if boot_unreadable or (
        ab_driver_readiness.get("readiness") == "unknown"
        and ab_driver_readiness.get("reason") == "permission_denied"
    ):
        # The desktop launcher accepts pass, warn and fail for checklist entries.
        checks["boot_information"] = {
            "status": "warn",
            "summary": "Boot information is unknown because the current user does not have permission to read the boot partition.",
        }

    if usb_mounts is None:
        eff_mounts = tuple(Path(p) for p in DEFAULT_USB_MOUNTS)
        eff_media = tuple(Path(p) for p in DEFAULT_MEDIA_ROOTS) if media_roots is None else media_roots
    else:
        eff_mounts = usb_mounts
        eff_media = () if media_roots is None else media_roots
    resolved_usb_mounts = discover_usb_mounts(eff_mounts, media_roots=eff_media)
    base_dir, persistence = choose_output_base(
        out_dir=out_dir,
        usb_mounts=resolved_usb_mounts,
        desktop_dir=desktop_dir if desktop_dir is not None else (Path.home() / "Desktop"),
        tmp_dir=tmp_dir,
    )
    bundle_dir = base_dir / f"wcos-system-check-{ts}"
    _assert_no_traversal_or_symlink(bundle_dir, "bundle_dir")
    protected_esps = [Path(esp_dir)] if esp_dir is not None else (
        [Path("/efi"), Path("/boot/efi")] if Path(proc_root) == Path("/proc") else []
    )
    for protected_esp in protected_esps:
        resolved_esp = protected_esp.resolve(strict=False)
        resolved_bundle = bundle_dir.resolve(strict=False)
        if resolved_bundle == resolved_esp or resolved_esp in resolved_bundle.parents:
            raise SystemCheckError("refusing to write a diagnostic bundle to the boot partition")
    if firewall_live:
        resolved_bundle = bundle_dir.resolve(strict=False)
        try:
            policy_path = Path(firewall_policy if firewall_policy is not None else "/etc/wcos/firewall.toml").resolve(strict=False)
            cgroup_path = Path(firewall_cgroup_root if firewall_cgroup_root is not None else "/sys/fs/cgroup").resolve(strict=False)
        except (OSError, ValueError, RuntimeError):
            policy_path = None
            cgroup_path = None
        if policy_path is not None and policy_path in (
            resolved_bundle, resolved_bundle / "report.json", resolved_bundle / "summary.txt"
        ):
            raise SystemCheckError("refusing to overwrite the firewall policy with a diagnostic bundle")
        if cgroup_path is not None and (resolved_bundle == cgroup_path or cgroup_path in resolved_bundle.parents):
            raise SystemCheckError("refusing to write a diagnostic bundle to the firewall cgroup root")
    bundle_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
    try:
        os.chmod(bundle_dir, 0o700)
    except OSError as exc:
        if exc.errno not in _NON_POSIX_CHMOD_ERRNOS and exc.errno != errno.ENOSYS:
            raise

    overall_status = _derive_report_overall_status(checks, dmesg_info)
    bundle_dir_display = scrub_text(str(bundle_dir), extra_tokens=extra_tokens)

    remediation_hints = build_remediation_hints(
        hw_report=hw_report,
        mod_fw=mod_fw,
        peripherals=peripherals,
        dmesg_info=dmesg_info,
    )

    if ab_driver_readiness.get("remediation"):
        remediation_hints.append(
            {
                "subsystem": "gpu",
                "severity": "warn",
                "hint": str(ab_driver_readiness["remediation"]),
            }
        )

    raw_report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "timestamp_utc": ts,
        "overall_status": overall_status,
        "persistence": persistence,
        "bundle_dir": bundle_dir_display,
        "checks": checks,
        "remediation_hints": remediation_hints,
        "details": {
            "hw_report": hw_report,
            "modules_and_firmware": mod_fw,
            "peripherals": peripherals,
            "dmesg_errors": dmesg_info,
            "compat": compat_res,
            "security": security_res,
            "ab_driver_readiness": ab_driver_readiness,
        },
    }

    if hardware_diagnostics:
        raw_report["hardware_diagnostics"] = _collect_hardware_diagnostics(
            security_hook, sysfs_root, proc_root, hardware_root
        )
    if firewall_live:
        firewall_result = _collect_firewall_live(security_hook, firewall_policy, firewall_cgroup_root)
    scrubbed_report = scrub_obj(raw_report, extra_tokens=extra_tokens)
    if firewall_live:
        scrubbed_report["firewall_live"] = firewall_result
    if hardware_diagnostics:
        scrubbed_report["hardware_diagnostics"] = normalize_hardware_diagnostics(
            scrubbed_report.get("hardware_diagnostics")
        )
    report_json = json.dumps(scrubbed_report, indent=2, sort_keys=True, allow_nan=False) + "\n"
    summary_txt = scrub_text(
        render_summary_text(scrubbed_report, bundle_dir_display=bundle_dir_display),
        extra_tokens=extra_tokens,
    )

    usb_non_posix = persistence == "usb"
    _atomic_write_text(bundle_dir / "report.json", report_json, mode=0o600, allow_non_posix_chmod=usb_non_posix)
    _atomic_write_text(bundle_dir / "summary.txt", summary_txt, mode=0o600, allow_non_posix_chmod=usb_non_posix)

    return {
        "bundle_dir": str(bundle_dir),
        "bundle_dir_scrubbed": bundle_dir_display,
        "persistence": persistence,
        "overall_status": overall_status,
        "report": scrubbed_report,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wcos-system-check",
        description="Run the offline, PII-scrubbed WCOS System Check and save a diagnostic bundle.",
    )
    p.add_argument("--out-dir", type=Path, default=None, help="Explicit output base directory.")
    p.add_argument(
        "--usb-mount",
        action="append",
        type=Path,
        default=None,
        help="USB report/persistence mount candidate (repeatable).",
    )
    p.add_argument("--desktop-dir", type=Path, default=None, help="Override ~/Desktop fallback directory.")
    p.add_argument("--tmp-dir", type=Path, default=Path("/tmp"), help="Override /tmp fallback directory.")
    p.add_argument("--timestamp", default=None, help="Deterministic UTC timestamp (YYYYMMDDTHHMMSSZ).")
    p.add_argument("--sysfs-root", type=Path, default=Path("/sys"), help="Override sysfs root for testing.")
    p.add_argument("--proc-root", type=Path, default=Path("/proc"), help="Override proc root for testing.")
    p.add_argument("--dev-root", type=Path, default=Path("/dev"), help="Override dev root for testing.")
    p.add_argument("--firmware-root", type=Path, default=None, help="Override firmware directory for testing.")
    p.add_argument("--dmesg-file", type=Path, default=None, help="Read dmesg errors from a file instead of live dmesg.")
    p.add_argument("--no-live-dmesg", action="store_true", help="Skip invoking live dmesg.")
    p.add_argument("--compat-hook", type=Path, default=None, help="Explicit compat_system_check.py path.")
    p.add_argument("--security-hook", type=Path, default=None, help="Explicit security_system_check.py path.")
    p.add_argument("--esp-dir", type=Path, default=None, help="Boot partition to inspect for A/B driver readiness.")
    p.add_argument("--ab-active-slot", choices=("a", "b"), default=None, help="Active A/B slot, if not identified by the command line.")
    p.add_argument("--ab-active-extension", type=Path, default=None, help="Currently active NVIDIA driver extension.")
    p.add_argument("--ab-active-driver", choices=("nvidia-open", "nvidia-580"), default=None, help="Currently active NVIDIA driver branch.")
    p.add_argument("--ab-new-kernel-release", default=None, help="Check a proposed update for this kernel release.")
    p.add_argument("--ab-driver-extension", type=Path, default=None, help="Candidate NVIDIA driver extension for the proposed update.")
    p.add_argument("--ab-driver-sha256", default=None, help="Expected SHA-256 of the candidate driver manifest or image.")
    p.add_argument("--ab-new-kernel-abi-sha256", default=None, help="Expected ABI SHA-256 of the proposed kernel.")
    p.add_argument("--hardware-diagnostics", action="store_true",
                   help="Add optional read-only kernel and CPU security diagnostics.")
    p.add_argument("--hardware-root", type=Path, default=None,
                   help="Read hardware diagnostics from an offline root containing proc/ and sys/.")
    p.add_argument("--firewall-live", action="store_true",
                   help="Add an optional read-only comparison of loaded firewall rules with the saved policy.")
    p.add_argument("--firewall-policy", type=str, default=None,
                   help="Saved firewall policy for --firewall-live (default: /etc/wcos/firewall.toml).")
    p.add_argument("--firewall-cgroup-root", type=str, default=None,
                   help="Cgroup root for --firewall-live (default: /sys/fs/cgroup).")
    p.add_argument("--json", action="store_true", help="Print full machine-readable JSON to stdout.")
    p.add_argument("--quiet", action="store_true", help="Suppress human-readable stdout summary.")
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {
        "--out-dir", "--usb-mount", "--desktop-dir", "--tmp-dir",
        "--sysfs-root", "--proc-root", "--dev-root", "--firmware-root",
        "--dmesg-file", "--compat-hook", "--security-hook", "--hardware-root",
        "--esp-dir", "--ab-active-extension", "--ab-driver-extension",
        "--firewall-policy", "--firewall-cgroup-root",
    }
    for idx, tok in enumerate(raw_argv):
        if tok in path_flags and idx + 1 < len(raw_argv) and not raw_argv[idx + 1].strip():
            print(f"wcos-system-check: error: empty path argument refused for {tok}", file=sys.stderr)
            return 2
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in path_flags and not val.strip():
                print(f"wcos-system-check: error: empty path argument refused for {flag}", file=sys.stderr)
                return 2
    args = _build_parser().parse_args(argv)
    usb_mounts = tuple(args.usb_mount) if args.usb_mount is not None else None
    try:
        result = run_system_check(
            out_dir=args.out_dir,
            usb_mounts=usb_mounts,
            desktop_dir=args.desktop_dir,
            tmp_dir=args.tmp_dir,
            timestamp_utc=args.timestamp,
            sysfs_root=args.sysfs_root,
            proc_root=args.proc_root,
            dev_root=args.dev_root,
            firmware_root=args.firmware_root,
            dmesg_file=args.dmesg_file,
            allow_live_dmesg=not args.no_live_dmesg,
            compat_hook=args.compat_hook,
            security_hook=args.security_hook,
            esp_dir=args.esp_dir,
            ab_active_slot=args.ab_active_slot,
            ab_active_extension=args.ab_active_extension,
            ab_active_driver=args.ab_active_driver,
            ab_new_kernel_release=args.ab_new_kernel_release,
            ab_driver_extension=args.ab_driver_extension,
            ab_driver_sha256=args.ab_driver_sha256,
            ab_new_kernel_abi_sha256=args.ab_new_kernel_abi_sha256,
            hardware_diagnostics=args.hardware_diagnostics,
            hardware_root=args.hardware_root,
            firewall_live=args.firewall_live,
            firewall_policy=args.firewall_policy,
            firewall_cgroup_root=args.firewall_cgroup_root,
        )
    except (SystemCheckError, ValueError, OSError) as exc:
        safe_err = scrub_text(str(exc), extra_tokens=_runtime_pii_tokens())
        if args.json:
            print(json.dumps({"schema": SCHEMA_VERSION, "ok": False, "error": safe_err}, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(f"wcos-system-check: error: {safe_err}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result["report"], indent=2, sort_keys=True, allow_nan=False))
    elif not args.quiet:
        print(render_summary_text(result["report"], bundle_dir_display=result["bundle_dir_scrubbed"]), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
