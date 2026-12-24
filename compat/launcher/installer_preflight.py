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




# --- Bounded PE32/PE32+ import-table known-gap preflight (docs/compat/WINE_KNOWN_GAPS.md) ---
MAX_PE_SECTIONS = 96
MAX_IMPORT_DESCRIPTORS = 512
MAX_DLL_NAME_LEN = 256
MAX_PE_HEADER_OFFSET = 16 * 1024 * 1024
FORBIDDEN_GAP_PREFIXES = ("/dev", "/proc", "/sys")

KNOWN_WINE_IMPORT_GAPS: tuple[dict[str, Any], ...] = (
    {
        "gap_id": "GAP-001",
        "dlls": frozenset({"icuuc.dll", "icuin.dll", "icu.dll"}),
        "exit_codes": frozenset({53}),
        "keywords": ("qt6core.dll", "error_mod_not_found", "exit code 53", "exit 53"),
        "summary": "Missing ICU runtime DLLs in Wine 10.0 (Qt6 Windows builds)",
        "warning": (
            "Wine 10.0 on WCOS does not ship icuuc.dll, icuin.dll, or icu.dll yet (GAP-001). "
            "Qt6 Windows builds that import it exit immediately with Wine exit code 53 (ERROR_MOD_NOT_FOUND)."
        ),
        "workaround": (
            "Use a Qt5 or portable build when available (for example, KeePassXC 2.7.12 portable is "
            "verified Works in Compatibility Center) until the Wine upgrade track lands."
        ),
        "doc": "docs/compat/WINE_KNOWN_GAPS.md",
    },
)


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]], file_size: int) -> int | None:
    """Map a PE RVA to a raw file offset strictly inside file_size."""
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if span <= 0:
            continue
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= raw_size:
                return None
            off = raw_ptr + delta
            if 0 <= off < file_size:
                return off
            return None
    return None


def _pread_exact(fd: int, offset: int, size: int) -> bytes | None:
    if offset < 0 or size < 0:
        return None
    try:
        data = os.pread(fd, size, offset)
    except OSError:
        return None
    if len(data) != size:
        return None
    return data


def _read_cstring_bounded(fd: int, offset: int, file_size: int) -> str | None:
    if offset < 0 or offset >= file_size:
        return None
    to_read = min(MAX_DLL_NAME_LEN, file_size - offset)
    if to_read <= 0:
        return None
    try:
        chunk = os.pread(fd, to_read, offset)
    except OSError:
        return None
    nul = chunk.find(b"\x00")
    if nul <= 0:
        return None
    raw = chunk[:nul]
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return None
    return name


def _match_known_wine_gaps(imports: list[str]) -> list[dict[str, Any]]:
    lowered = {dll.lower(): dll for dll in imports}
    hits: list[dict[str, Any]] = []
    for gap in KNOWN_WINE_IMPORT_GAPS:
        matched = sorted(lowered[d] for d in gap["dlls"] if d in lowered)
        if matched:
            hits.append({
                "gap_id": gap["gap_id"],
                "matched_dlls": matched,
                "summary": gap["summary"],
                "warning": gap["warning"],
                "workaround": gap["workaround"],
                "doc": gap["doc"],
            })
    return hits


def match_known_gap_hints(
    *,
    dlls: list[str] | tuple[str, ...] = (),
    exit_code: int | None = None,
    note: str = "",
) -> list[dict[str, Any]]:
    """Match known Wine 10.0 gaps from DLL names, exit code, or tester symptom notes."""
    lowered_dlls = {d.strip().lower(): d.strip() for d in dlls if isinstance(d, str) and d.strip()}
    note_low = (note or "").lower()
    hits: list[dict[str, Any]] = []
    for gap in KNOWN_WINE_IMPORT_GAPS:
        matched_dlls: list[str] = []
        matched_signals: list[str] = []
        for dll in sorted(gap["dlls"]):
            if dll in lowered_dlls:
                matched_dlls.append(lowered_dlls[dll])
                matched_signals.append(f"dll:{dll}")
            elif dll in note_low:
                matched_dlls.append(dll)
                matched_signals.append(f"note:{dll}")
        if exit_code is not None and exit_code in gap.get("exit_codes", frozenset()):
            matched_signals.append(f"exit_code:{exit_code}")
        for kw in gap.get("keywords", ()):
            if kw in note_low:
                matched_signals.append(f"note:{kw}")
        if matched_signals:
            hits.append({
                "gap_id": gap["gap_id"],
                "matched_dlls": sorted(set(matched_dlls)),
                "matched_signals": sorted(set(matched_signals)),
                "summary": gap["summary"],
                "warning": gap["warning"],
                "workaround": gap["workaround"],
                "doc": gap["doc"],
            })
    return hits


def inspect_pe_known_gaps(path: str) -> dict[str, Any]:
    """Bounded, read-only (O_NOFOLLOW) PE32/PE32+ import-table check for known Wine 10.0 gaps."""
    def _fail(status: str, error: str) -> dict[str, Any]:
        return {
            "ok": False,
            "parse_status": status,
            "error": error,
            "arch": "unknown",
            "imports": [],
            "known_gaps": [],
        }

    if not path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return _fail("unsafe-path", "Target path contains invalid control characters.")
    for pref in FORBIDDEN_GAP_PREFIXES:
        if path == pref or path.startswith(pref + "/"):
            return _fail("unsafe-path", "Refusing system device path for PE import inspection.")

    try:
        st = os.lstat(path)
    except OSError:
        return _fail("unreadable", "Target file could not be accessed for PE import inspection.")
    if stat.S_ISLNK(st.st_mode):
        return _fail("unsafe-path", "Refusing symbolic link for PE import inspection.")
    if not stat.S_ISREG(st.st_mode):
        return _fail("unsafe-path", "Target is not a regular file.")
    file_size = st.st_size
    if file_size < 0x40:
        return _fail("truncated", "File is too small to contain a valid Windows PE header.")

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return _fail("unreadable", "Target file could not be opened for PE import inspection.")

    try:
        dos = _pread_exact(fd, 0, 0x40)
        if dos is None or not dos.startswith(MZ_MAGIC):
            return _fail("not-pe", "File does not begin with a valid MZ header.")

        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        if e_lfanew < 0x40 or e_lfanew > MAX_PE_HEADER_OFFSET or e_lfanew + 24 > file_size:
            return _fail("truncated", "PE header offset is out of range or truncated.")

        pe_hdr = _pread_exact(fd, e_lfanew, 24)
        if pe_hdr is None or pe_hdr[:4] != b"PE\x00\x00":
            return _fail("malformed", "Missing or corrupt PE signature.")

        machine, num_sections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from("<HHIIIHH", pe_hdr, 4)
        if num_sections == 0 or num_sections > MAX_PE_SECTIONS:
            return _fail("malformed", "PE section count is invalid or exceeds safety bounds.")
        if opt_size < 112:
            return _fail("truncated", "PE optional header is truncated.")

        opt_off = e_lfanew + 24
        sec_off = opt_off + opt_size
        if sec_off + (num_sections * 40) > file_size:
            return _fail("truncated", "PE optional header or section table extends past end of file.")

        opt_bytes = _pread_exact(fd, opt_off, min(opt_size, 256))
        if opt_bytes is None or len(opt_bytes) < 112:
            return _fail("truncated", "Could not read PE optional header.")

        magic = struct.unpack_from("<H", opt_bytes, 0)[0]
        if magic == 0x10B:  # PE32
            arch = "x86" if machine == 0x014C else "pe32"
            dd_off = 96
        elif magic == 0x20B:  # PE32+
            arch = "x64" if machine == 0x8664 else "pe32+"
            dd_off = 112
        else:
            return _fail("malformed", "Unsupported PE optional header magic.")

        if opt_size < dd_off + 16 or len(opt_bytes) < dd_off + 16:
            return _fail("truncated", "PE optional header is too short for the import directory entry.")

        num_rva = struct.unpack_from("<I", opt_bytes, dd_off - 4)[0]
        if num_rva < 2:
            return {
                "ok": True,
                "parse_status": "no-imports",
                "arch": arch,
                "imports": [],
                "known_gaps": [],
            }

        import_rva, import_size = struct.unpack_from("<II", opt_bytes, dd_off + 8)
        if import_rva == 0:
            return {
                "ok": True,
                "parse_status": "no-imports",
                "arch": arch,
                "imports": [],
                "known_gaps": [],
            }

        sec_raw = _pread_exact(fd, sec_off, num_sections * 40)
        if sec_raw is None:
            return _fail("truncated", "PE section table is truncated.")

        sections: list[tuple[int, int, int, int]] = []
        for i in range(num_sections):
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", sec_raw, i * 40 + 8)
            sections.append((vaddr, vsize, raw_ptr, raw_size))

        imp_off = _rva_to_offset(import_rva, sections, file_size)
        if imp_off is None:
            return _fail("malformed", "PE import directory RVA cannot be mapped to a valid section.")

        imports: list[str] = []
        seen: set[str] = set()
        for idx in range(MAX_IMPORT_DESCRIPTORS):
            desc_off = imp_off + (idx * 20)
            if desc_off + 20 > file_size:
                return _fail("truncated", "PE import descriptor table is truncated before terminator.")
            desc = _pread_exact(fd, desc_off, 20)
            if desc is None:
                return _fail("truncated", "Could not read PE import descriptor.")
            ilt_rva, ts, fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", desc, 0)
            if ilt_rva == 0 and ts == 0 and fwd == 0 and name_rva == 0 and iat_rva == 0:
                break
            name_off = _rva_to_offset(name_rva, sections, file_size)
            if name_off is None:
                return _fail("malformed", "PE import descriptor references an invalid DLL name RVA.")
            dll_name = _read_cstring_bounded(fd, name_off, file_size)
            if dll_name is None:
                return _fail("malformed", "PE imported DLL name is truncated or not valid ASCII.")
            low = dll_name.lower()
            if low not in seen:
                seen.add(low)
                imports.append(dll_name)

        return {
            "ok": True,
            "parse_status": "ok",
            "arch": arch,
            "imports": imports,
            "known_gaps": _match_known_wine_gaps(imports),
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
