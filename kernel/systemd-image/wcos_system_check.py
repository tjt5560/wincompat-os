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
    "0x0c": "usb",
    "0x0d": "bluetooth",
}

DMESG_SUBSYSTEM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("gpu", re.compile(r"(?i)\b(drm|amdgpu|i915|xe|nouveau|nvidia|radeon|virtio[-_]gpu|gpu)\b")),
    ("network", re.compile(r"(?i)\b(iwlwifi|rtw89|rtw88|ath11k|ath12k|mt7921|brcmfmac|r8169|e1000e|igc|igb|wlan\d+|eth\d+|enp\w+|wlp\w+|wifi|ethernet|rfkill)\b")),
    ("bluetooth", re.compile(r"(?i)\b(bluetooth|btusb|btintel|btrtl|hci\d+)\b")),
    ("audio", re.compile(r"(?i)\b(snd[-_]|sof[-_]|hda[-_]|alsa|pipewire|audio)\b")),
    ("usb", re.compile(r"(?i)\b(xhci|ehci|ohci|uhci|usb\s+\d|hid[-_]|xpad|dualsense|gamepad|controller)\b")),
    ("power_thermal", re.compile(r"(?i)\b(thermal_zone\d+|thermal|acpi\s+thermal|power_supply|overheat|throttl)\b")),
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
            cls_prefix = cls_raw[:4].lower() if len(cls_raw) >= 4 else ""
            subsystem = PCI_CLASS_SUBSYSTEMS.get(cls_prefix)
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
    for cand in fw_dirs:
        if cand is not None and cand.is_dir() and not cand.is_symlink():
            fw_root_used = str(cand)
            try:
                for _root_walk, _dirs, files in os.walk(cand, followlinks=False):
                    fw_file_count += len(files)
                    if fw_file_count >= 50000:
                        break
            except OSError:
                pass
            break

    status = "pass"
    if unbound_pci:
        status = "warn"

    return {
        "status": status,
        "loaded_module_count": len(loaded_modules),
        "loaded_modules_sample": loaded_modules[:64],
        "pci_devices": pci_devices,
        "unbound_pci_devices": unbound_pci,
        "usb_device_count": len(usb_devices),
        "external_usb_device_count": sum(1 for d in usb_devices if not d.get("is_root_hub")),
        "usb_devices": usb_devices[:32],
        "firmware_root": fw_root_used,
        "firmware_file_count": fw_file_count,
    }



def _numeric_suffix_key(name: str, prefix: str) -> tuple[int, str]:
    rest = name[len(prefix):] if name.startswith(prefix) else ""
    if rest.isdigit():
        return (int(rest), name)
    return (10**9, name)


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
    total_lines = 0
    for line in raw.splitlines():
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
                matched = True
        if not matched and len(other_errors) < 20:
            other_errors.append(scrubbed)
        if total_lines >= MAX_DMESG_LINES:
            break

    missing_fw_errors = by_subsystem["firmware"]
    status = "pass"
    if missing_fw_errors or any(by_subsystem[k] for k in ("gpu", "network", "bluetooth", "audio", "usb", "power_thermal")):
        status = "warn"

    return {
        "status": status,
        "source": source,
        "error_line_count": total_lines,
        "by_subsystem": by_subsystem,
        "other_errors": other_errors,
    }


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


def _derive_overall_status(checks: dict[str, dict[str, Any]]) -> str:
    statuses = [str(v.get("status", "pass")).lower() for v in checks.values()]
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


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
) -> dict[str, Any]:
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
            ),
        },
        "dmesg_errors": {
            "status": dmesg_info["status"],
            "summary": f"source={dmesg_info['source']}, error_lines={dmesg_info['error_line_count']}",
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
    bundle_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
    try:
        os.chmod(bundle_dir, 0o700)
    except OSError as exc:
        if exc.errno not in _NON_POSIX_CHMOD_ERRNOS and exc.errno != errno.ENOSYS:
            raise

    overall_status = _derive_overall_status(checks)
    bundle_dir_display = scrub_text(str(bundle_dir), extra_tokens=extra_tokens)

    remediation_hints = build_remediation_hints(
        hw_report=hw_report,
        mod_fw=mod_fw,
        peripherals=peripherals,
        dmesg_info=dmesg_info,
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
        },
    }

    scrubbed_report = scrub_obj(raw_report, extra_tokens=extra_tokens)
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
    p.add_argument("--json", action="store_true", help="Print full machine-readable JSON to stdout.")
    p.add_argument("--quiet", action="store_true", help="Suppress human-readable stdout summary.")
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    path_flags = {
        "--out-dir", "--usb-mount", "--desktop-dir", "--tmp-dir",
        "--sysfs-root", "--proc-root", "--dev-root", "--firmware-root",
        "--dmesg-file", "--compat-hook", "--security-hook",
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
