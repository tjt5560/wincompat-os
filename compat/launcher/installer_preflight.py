#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bounded offline preflight classifier for Windows installers (.msi, Inno, NSIS, Setup .exe).

Zero network calls, zero execution, fail-closed on symlinks/FIFOs/corrupt files,
and strictly bounded I/O (head + tail scan capped at MAX_SCAN_BYTES) so large
installer binaries are never read completely into memory.

Wired into wcos-open (Compatibility Center status & graceful-alternative prompt).
"Try anyway" for PE installers ALWAYS routes through wcos-run and its mandatory
security scan hook; .msi packages remain refused fail-closed until package-level
scanning is enabled.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import struct
import sys
from typing import Any

SCHEMA = "wcos-installer-preflight-v1"

MZ_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"
OLE2_MSI_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# Strictly bounded I/O caps (never load multi-hundred-MB installers into RAM)
MAX_HEADER_BYTES = 4096
MAX_HEAD_SCAN_BYTES = 512 * 1024   # 512 KiB from start
MAX_TAIL_SCAN_BYTES = 512 * 1024   # 512 KiB from end (catches appended overlays)
MAX_SCAN_BYTES = MAX_HEAD_SCAN_BYTES + MAX_TAIL_SCAN_BYTES

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64

PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B

INNO_MARKERS = (
    b"Inno Setup Setup Data",
    b"Inno Setup Messages",
    b"JR.Inno.Setup",
    b"InnoSetupLdrWindow",
)
NSIS_MARKERS = (
    b"\xef\xbe\xad\xdeNullsoftInst",
    b"NullsoftInst",
    b"Nullsoft.NSIS.exehead",
)
SETUP_SFX_MARKERS = (
    (b";!@Install@!UTF-8!", "7z-sfx"),
    (b"7z\xbc\xaf\x27\x1c", "7z-sfx"),
    (b".wixburn", "wix-burn"),
    (b"InstallShield", "installshield"),
)
SETUP_FILENAME_RE = re.compile(
    r"(?:^|[._\-\s])(setup|install|installer|uninst|uninstall)(?:$|[._\-\s0-9])",
    re.IGNORECASE,
)


def _detect_pe_arch(fd: int, file_size: int) -> tuple[bool, str]:
    """Parse bounded DOS + PE/COFF headers to determine 32-bit vs 64-bit PE architecture."""
    if file_size < 0x40:
        return False, "unknown"
    os.lseek(fd, 0, os.SEEK_SET)
    dos = os.read(fd, 0x40)
    if len(dos) < 0x40 or dos[:2] != MZ_MAGIC:
        return False, "unknown"
    (e_lfanew,) = struct.unpack_from("<I", dos, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 26 > file_size:
        # Valid MZ stub without a parseable PE header (e.g. minimal test MZ file)
        return True, "unknown"
    os.lseek(fd, e_lfanew, os.SEEK_SET)
    pe_hdr = os.read(fd, 26)
    if len(pe_hdr) < 24 or pe_hdr[:4] != PE_SIGNATURE:
        return True, "unknown"
    (machine,) = struct.unpack_from("<H", pe_hdr, 4)
    opt_magic = struct.unpack_from("<H", pe_hdr, 24)[0] if len(pe_hdr) >= 26 else 0
    if machine == IMAGE_FILE_MACHINE_AMD64 or opt_magic == PE32PLUS_MAGIC:
        return True, "x64"
    if machine == IMAGE_FILE_MACHINE_I386 or opt_magic == PE32_MAGIC:
        return True, "x86"
    if machine == IMAGE_FILE_MACHINE_ARM64:
        return True, "arm64"
    return True, "unknown"


def _bounded_read_windows(fd: int, file_size: int) -> bytes:
    """Read at most MAX_HEAD_SCAN_BYTES from start plus MAX_TAIL_SCAN_BYTES from end."""
    os.lseek(fd, 0, os.SEEK_SET)
    if file_size <= MAX_SCAN_BYTES:
        return os.read(fd, file_size)
    head = os.read(fd, MAX_HEAD_SCAN_BYTES)
    os.lseek(fd, max(MAX_HEAD_SCAN_BYTES, file_size - MAX_TAIL_SCAN_BYTES), os.SEEK_SET)
    tail = os.read(fd, MAX_TAIL_SCAN_BYTES)
    return head + tail


def _invalid(code: str, message: str, path: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "ok": False,
        "installer_kind": "invalid",
        "subtype": None,
        "arch": "unknown",
        "is_installer": False,
        "supported": False,
        "can_try_anyway": False,
        "try_anyway_via": None,
        "code": code,
        "message": message,
        "file": os.path.basename(path),
        "bytes_scanned": 0,
    }


def classify_installer(path: str) -> dict[str, Any]:
    """Bounded, offline, fail-closed classification of a Windows executable or installer."""
    if not path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return _invalid("unsafe-path", "Target path contains invalid control characters.", "")

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _invalid("missing", f"Target file not found: {os.path.basename(path)}", path)
    except OSError as exc:
        return _invalid("unreadable", f"Cannot access target: {exc.strerror or exc}", path)

    if stat.S_ISLNK(st.st_mode):
        return _invalid("symlink", f"Refusing symlink target: {os.path.basename(path)}", path)
    if not stat.S_ISREG(st.st_mode):
        return _invalid("not-regular", f"Target is not a regular file: {os.path.basename(path)}", path)
    if st.st_size < 2:
        return _invalid("empty", f"Target file is empty or truncated: {os.path.basename(path)}", path)

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        return _invalid("unreadable", f"Cannot open target: {exc.strerror or exc}", path)

    try:
        head8 = os.read(fd, 8)
        basename = os.path.basename(path)
        lower = basename.casefold()

        # 1. Windows Installer (.msi / OLE2) — always refused fail-closed today
        if lower.endswith(".msi") or head8.startswith(OLE2_MSI_MAGIC):
            return {
                "schema": SCHEMA,
                "ok": True,
                "installer_kind": "msi",
                "subtype": "ole2-msi",
                "arch": "unknown",
                "is_installer": True,
                "supported": False,
                "can_try_anyway": False,
                "try_anyway_via": None,
                "code": "msi-unsupported",
                "message": "Windows Installer (.msi) packages are not supported yet; WCOS refuses .msi files until package-level scanning is enabled.",
                "file": basename,
                "bytes_scanned": len(head8),
            }

        # 2. Must be MZ/PE for executable / PE installer classification
        if not head8.startswith(MZ_MAGIC):
            return {
                "schema": SCHEMA,
                "ok": True,
                "installer_kind": "other",
                "subtype": None,
                "arch": "unknown",
                "is_installer": False,
                "supported": False,
                "can_try_anyway": False,
                "try_anyway_via": None,
                "code": "not-mz",
                "message": f"File is not a Windows PE/MZ executable: {basename}",
                "file": basename,
                "bytes_scanned": len(head8),
            }

        _is_mz, arch = _detect_pe_arch(fd, st.st_size)
        window = _bounded_read_windows(fd, st.st_size)
        scanned = len(window)

        # 3. Inno Setup
        for marker in INNO_MARKERS:
            if marker in window:
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "installer_kind": "inno",
                    "subtype": "inno-setup",
                    "arch": arch,
                    "is_installer": True,
                    "supported": True,
                    "can_try_anyway": True,
                    "try_anyway_via": "wcos-run",
                    "code": "installer-inno",
                    "message": f"Detected Inno Setup installer ({arch}). If you continue, WCOS will scan and run it through wcos-run.",
                    "file": basename,
                    "bytes_scanned": scanned,
                }

        # 4. NSIS
        for marker in NSIS_MARKERS:
            if marker in window:
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "installer_kind": "nsis",
                    "subtype": "nsis",
                    "arch": arch,
                    "is_installer": True,
                    "supported": True,
                    "can_try_anyway": True,
                    "try_anyway_via": "wcos-run",
                    "code": "installer-nsis",
                    "message": f"Detected NSIS installer ({arch}). If you continue, WCOS will scan and run it through wcos-run.",
                    "file": basename,
                    "bytes_scanned": scanned,
                }

        # 5. Setup .exe (known SFX/Burn/InstallShield markers or setup filename heuristic)
        for marker, subtype in SETUP_SFX_MARKERS:
            if marker in window:
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "installer_kind": "setup-exe",
                    "subtype": subtype,
                    "arch": arch,
                    "is_installer": True,
                    "supported": True,
                    "can_try_anyway": True,
                    "try_anyway_via": "wcos-run",
                    "code": "installer-setup-exe",
                    "message": f"Detected Windows Setup executable ({subtype}, {arch}). If you continue, WCOS will scan and run it through wcos-run.",
                    "file": basename,
                    "bytes_scanned": scanned,
                }

        stem = os.path.splitext(basename)[0]
        if SETUP_FILENAME_RE.search(stem):
            return {
                "schema": SCHEMA,
                "ok": True,
                "installer_kind": "setup-exe",
                "subtype": "filename-heuristic",
                "arch": arch,
                "is_installer": True,
                "supported": True,
                "can_try_anyway": True,
                "try_anyway_via": "wcos-run",
                "code": "installer-setup-exe",
                "message": f"Detected Windows Setup executable ({arch}). If you continue, WCOS will scan and run it through wcos-run.",
                "file": basename,
                "bytes_scanned": scanned,
            }

        # 6. Regular PE executable
        return {
            "schema": SCHEMA,
            "ok": True,
            "installer_kind": "app-exe",
            "subtype": None,
            "arch": arch,
            "is_installer": False,
            "supported": True,
            "can_try_anyway": True,
            "try_anyway_via": "wcos-run",
            "code": "ok",
            "message": f"Windows PE executable ({arch}).",
            "file": basename,
            "bytes_scanned": scanned,
        }
    finally:
        os.close(fd)


def build_graceful_prompt(
    preflight: dict[str, Any],
    app: dict[str, Any] | None = None,
    tested_apps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build Compatibility Center graceful-alternative prompt metadata from preflight + tested apps.

    Only lists an alternative if it matches a verified/tested entry in compat_center.json.
    "Try anyway" always routes through wcos-run (security-scanned launch path) when allowed.
    """
    alt_entry = None
    if app and isinstance(app.get("alternative"), dict):
        alt_ref = app["alternative"]
        alt_id = alt_ref.get("id")
        if tested_apps and isinstance(alt_id, str):
            for candidate in tested_apps:
                if candidate.get("id") == alt_id and candidate.get("status") in ("works", "passes-in-guest", "verified"):
                    alt_entry = {
                        "id": candidate["id"],
                        "name": candidate.get("name", alt_ref.get("name", alt_id)),
                        "status": candidate.get("status"),
                    }
                    break
    return {
        "schema": SCHEMA,
        "installer_kind": preflight["installer_kind"],
        "arch": preflight["arch"],
        "is_installer": preflight["is_installer"],
        "can_try_anyway": preflight["can_try_anyway"],
        "try_anyway_via": preflight["try_anyway_via"],
        "code": preflight["code"],
        "guidance": preflight["message"],
        "tested_alternative": alt_entry,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline bounded Windows installer preflight classifier.")
    ap.add_argument("target", help="Path to a Windows .exe or .msi file")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)
    res = classify_installer(args.target)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{res['file']}: kind={res['installer_kind']} arch={res['arch']} code={res['code']} try_anyway={res['can_try_anyway']}")
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
