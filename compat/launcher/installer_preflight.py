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
import pathlib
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


_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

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
        "message": _scrub_user_path(message),
        "file": _scrub_user_path(os.path.basename(path)),
        "bytes_scanned": 0,
    }


def _raw_cli_path(raw: str) -> str:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return raw


def _has_unsafe_path_boundary(path: str) -> str | None:
    if not path or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return "Refusing empty, whitespace-only, or control-character target path."
    p = pathlib.Path(path)
    if ".." in p.parts or ".." in path.replace("\\", "/").split("/"):
        return "Refusing parent traversal in target path."
    for cand in (path, os.path.abspath(path), str(p.resolve(strict=False))):
        cand_norm = re.sub(r"/+", "/", cand.replace("\\", "/"))
        for pref in ("/dev", "/proc", "/sys"):
            if cand_norm == pref or cand_norm.startswith(pref + "/"):
                return "Refusing system device path."
    cur = pathlib.Path(os.path.abspath(path))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            anc_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError:
            return "Refusing non-directory ancestor in target path."
        except OSError:
            return "Cannot inspect ancestor directory in target path."
        if stat.S_ISLNK(anc_st.st_mode):
            return "Refusing symlinked ancestor directory."
        if not stat.S_ISDIR(anc_st.st_mode):
            return "Refusing non-directory ancestor in target path."
    return None


def classify_installer(path: str) -> dict[str, Any]:
    """Bounded, offline, fail-closed classification of a Windows executable or installer."""
    if not path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return _invalid("unsafe-path", "Target path contains invalid control characters.", "")
    boundary_err = _has_unsafe_path_boundary(path)
    if boundary_err:
        return _invalid("unsafe-path", boundary_err, path)

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _invalid("missing", f"Target file not found: {os.path.basename(path)}", path)
    except OSError as exc:
        return _invalid("unreadable", f"Cannot access target: {exc.strerror or exc}", path)

    if stat.S_ISLNK(st.st_mode):
        return _invalid("symlink", f"Refusing symlink target: {os.path.basename(path)}", path)
    if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
        return _invalid("not-regular", f"Refusing special file target: {os.path.basename(path)}", path)
    if not stat.S_ISREG(st.st_mode):
        return _invalid("not-regular", f"Target is not a regular file: {os.path.basename(path)}", path)
    if (st.st_mode & 0o444) == 0:
        return _invalid("unreadable", f"Target file is unreadable (mode 0000): {os.path.basename(path)}", path)
    if st.st_size < 2:
        return _invalid("empty", f"Target file is empty or truncated: {os.path.basename(path)}", path)

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        return _invalid("unreadable", f"Cannot open target: {exc.strerror or exc}", path)

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return _invalid("not-regular", f"Target is not a regular file: {os.path.basename(path)}", path)
        if (fst.st_mode & 0o444) == 0:
            return _invalid("unreadable", f"Target file is unreadable: {os.path.basename(path)}", path)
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

IMAGE_SUBSYSTEM_NATIVE = 1
MAX_GAP_METADATA_SCAN_BYTES = 256 * 1024  # 256 KiB head cap for bounded metadata markers
MAX_GAP_METADATA_TAIL_BYTES = 64 * 1024   # 64 KiB tail cap for installer overlays

KNOWN_WINE_IMPORT_GAPS: tuple[dict[str, Any], ...] = (
    {
        "gap_id": "GAP-001",
        "severity": "blocker",
        "dlls": frozenset({"icuuc.dll", "icuin.dll", "icu.dll"}),
        "exit_codes": frozenset({53}),
        "keywords": ("qt6core.dll", "error_mod_not_found", "exit code 53", "exit 53"),
        "metadata_markers": (),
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
    {
        "gap_id": "GAP-003",
        "severity": "advisory",
        "dlls": frozenset({
            "vcruntime140.dll",
            "vcruntime140_1.dll",
            "msvcp140.dll",
            "msvcp140_1.dll",
            "msvcp140_2.dll",
            "concrt140.dll",
        }),
        "exit_codes": frozenset(),
        "keywords": ("vcruntime140", "msvcp140", "visual c++ redistributable", "vcredist"),
        "metadata_markers": (),
        "summary": "Visual C++ 2015-2022 runtime dependency (vcruntime140/msvcp140)",
        "warning": (
            "Imports Visual C++ 2015-2022 runtime DLLs (GAP-003). In a clean offline WCOS Wine prefix "
            "the app will fail to launch unless those DLLs are bundled beside the .exe."
        ),
        "workaround": (
            "Prefer a self-contained portable ZIP that includes its runtime DLLs in the same folder "
            "(WCOS stays offline and does not auto-download Microsoft redistributables)."
        ),
        "doc": "docs/compat/WINE_KNOWN_GAPS.md",
    },
    {
        "gap_id": "GAP-004",
        "severity": "blocker",
        "dlls": frozenset({"mscoree.dll", "hostfxr.dll", "hostpolicy.dll"}),
        "exit_codes": frozenset(),
        "keywords": ("mscoree.dll", "hostfxr.dll", ".net framework", ".net desktop runtime", "wine-mono"),
        "metadata_markers": (),
        "check_clr_header": True,
        "summary": ".NET Framework / .NET runtime dependency (mscoree.dll / CLR header)",
        "warning": (
            "Requires the .NET Framework or .NET runtime (GAP-004). WCOS Live USB keeps Wine offline "
            "and disables automatic Mono/.NET downloads."
        ),
        "workaround": (
            "Use a self-contained portable build that bundles its runtime, or choose a verified Works "
            "Win32 alternative in Compatibility Center."
        ),
        "doc": "docs/compat/WINE_KNOWN_GAPS.md",
    },
    {
        "gap_id": "GAP-005",
        "severity": "blocker",
        "dlls": frozenset({"webview2loader.dll"}),
        "exit_codes": frozenset(),
        "keywords": ("webview2", "webview2loader", "microsoftedgewebview2"),
        "metadata_markers": (
            b"webview2loader.dll",
            b"microsoftedgewebview2setup",
            b"ebwebview",
        ),
        "summary": "Microsoft Edge WebView2 runtime dependency",
        "warning": (
            "Depends on the Microsoft Edge WebView2 runtime (GAP-005), which is not shipped on WCOS "
            "and cannot be downloaded automatically in offline mode."
        ),
        "workaround": (
            "Use a standalone Win32/portable version that does not require WebView2, or pick a "
            "verified Works alternative in Compatibility Center."
        ),
        "doc": "docs/compat/WINE_KNOWN_GAPS.md",
    },
    {
        "gap_id": "GAP-006",
        "severity": "advisory",
        "dlls": frozenset({"d3d12.dll", "d3d12core.dll"}),
        "exit_codes": frozenset(),
        "keywords": ("d3d12.dll", "direct3d 12", "directx 12", "vkd3d"),
        "metadata_markers": (),
        "summary": "Direct3D 12 GPU requirement (d3d12.dll)",
        "warning": (
            "Imports Direct3D 12 (GAP-006). D3D12 requires Vulkan-capable GPU hardware and will not "
            "run on software or virtual-KMS displays (Desktop-only tier)."
        ),
        "workaround": (
            "Check whether the app offers a Direct3D 11, OpenGL, or software-rendering flag, or test "
            "on a Full GPU-tier machine."
        ),
        "doc": "docs/compat/WINE_KNOWN_GAPS.md",
    },
    {
        "gap_id": "GAP-007",
        "severity": "blocker",
        "dlls": frozenset({"ntoskrnl.exe", "hal.dll", "fltmgr.sys", "wdmsec.sys"}),
        "exit_codes": frozenset(),
        "keywords": ("easyanticheat", "battleye", "vanguard", "vgk.sys", "kernel anti-cheat", "kernel driver"),
        "metadata_markers": (
            b"easyanticheat",
            b"bedaisy.sys",
            b"battleye",
            b"vgk.sys",
            b"winring0",
        ),
        "check_native_subsystem": True,
        "summary": "Windows kernel-mode driver or kernel anti-cheat blocker",
        "warning": (
            "Targets a Windows kernel-mode driver or kernel-level anti-cheat (GAP-007). Windows "
            "kernel drivers (.sys) cannot load on the Linux-based WCOS kernel."
        ),
        "workaround": (
            "Kernel-mode drivers and kernel anti-cheat titles are unsupported on WCOS; use a "
            "user-mode application or verified Works alternative instead."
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


def _scan_bounded_gap_metadata(fd: int, file_size: int) -> bytes:
    """Read bounded head + tail slices for lowercase ASCII metadata marker checks."""
    head_len = min(file_size, MAX_GAP_METADATA_SCAN_BYTES)
    head = _pread_exact(fd, 0, head_len) or b""
    tail = b""
    if file_size > MAX_GAP_METADATA_SCAN_BYTES:
        tail_len = min(MAX_GAP_METADATA_TAIL_BYTES, file_size - MAX_GAP_METADATA_SCAN_BYTES)
        tail = _pread_exact(fd, file_size - tail_len, tail_len) or b""
    return (head + b"\x00" + tail).lower()


def _match_known_wine_gaps(
    imports: list[str],
    *,
    has_clr_header: bool = False,
    is_native_subsystem: bool = False,
    metadata_blob_lower: bytes = b"",
) -> tuple[list[dict[str, Any]], list[str]]:
    lowered = {dll.lower(): dll for dll in imports}
    hits: list[dict[str, Any]] = []
    all_meta_signals: list[str] = []
    for gap in KNOWN_WINE_IMPORT_GAPS:
        matched_dlls = sorted(lowered[d] for d in gap["dlls"] if d in lowered)
        meta_signals: list[str] = []
        if gap.get("check_clr_header") and has_clr_header:
            meta_signals.append("pe:clr-header")
        if gap.get("check_native_subsystem") and is_native_subsystem:
            meta_signals.append("pe:native-subsystem")
        if metadata_blob_lower:
            for marker in gap.get("metadata_markers", ()):
                if marker in metadata_blob_lower:
                    meta_signals.append(f"metadata:{marker.decode('ascii')}")
        if matched_dlls or meta_signals:
            all_meta_signals.extend(meta_signals)
            hits.append({
                "gap_id": gap["gap_id"],
                "severity": gap.get("severity", "blocker"),
                "matched_dlls": matched_dlls,
                "matched_metadata": sorted(set(meta_signals)),
                "summary": gap["summary"],
                "warning": gap["warning"],
                "workaround": gap["workaround"],
                "doc": gap["doc"],
            })
    return hits, sorted(set(all_meta_signals))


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
    boundary_err = _has_unsafe_path_boundary(path)
    if boundary_err:
        return _fail("unsafe-path", boundary_err)

    try:
        st = os.lstat(path)
    except OSError:
        return _fail("unreadable", "Target file could not be accessed for PE import inspection.")
    if stat.S_ISLNK(st.st_mode):
        return _fail("unsafe-path", "Refusing symbolic link for PE import inspection.")
    if not stat.S_ISREG(st.st_mode):
        return _fail("unsafe-path", "Target is not a regular file.")
    if (st.st_mode & 0o444) == 0:
        return _fail("unreadable", "Target file is unreadable (mode 0000).")
    file_size = st.st_size
    if file_size < 0x40:
        return _fail("truncated", "File is too small to contain a valid Windows PE header.")

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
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

        subsystem = struct.unpack_from("<H", opt_bytes, 68)[0] if len(opt_bytes) >= 70 else 0
        is_native_subsystem = subsystem == IMAGE_SUBSYSTEM_NATIVE
        num_rva = struct.unpack_from("<I", opt_bytes, dd_off - 4)[0]
        clr_rva = 0
        if num_rva > 14 and len(opt_bytes) >= dd_off + 120:
            clr_rva = struct.unpack_from("<I", opt_bytes, dd_off + 112)[0]
        has_clr_header = clr_rva != 0
        metadata_blob_lower = _scan_bounded_gap_metadata(fd, file_size)

        if num_rva < 2:
            gaps, meta_sigs = _match_known_wine_gaps(
                [],
                has_clr_header=has_clr_header,
                is_native_subsystem=is_native_subsystem,
                metadata_blob_lower=metadata_blob_lower,
            )
            return {
                "ok": True,
                "parse_status": "no-imports",
                "arch": arch,
                "imports": [],
                "metadata_signals": meta_sigs,
                "known_gaps": gaps,
            }

        import_rva, import_size = struct.unpack_from("<II", opt_bytes, dd_off + 8)
        if import_rva == 0:
            gaps, meta_sigs = _match_known_wine_gaps(
                [],
                has_clr_header=has_clr_header,
                is_native_subsystem=is_native_subsystem,
                metadata_blob_lower=metadata_blob_lower,
            )
            return {
                "ok": True,
                "parse_status": "no-imports",
                "arch": arch,
                "imports": [],
                "metadata_signals": meta_sigs,
                "known_gaps": gaps,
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

        gaps, meta_sigs = _match_known_wine_gaps(
            imports,
            has_clr_header=has_clr_header,
            is_native_subsystem=is_native_subsystem,
            metadata_blob_lower=metadata_blob_lower,
        )
        return {
            "ok": True,
            "parse_status": "ok",
            "arch": arch,
            "imports": imports,
            "metadata_signals": meta_sigs,
            "known_gaps": gaps,
        }
    finally:
        os.close(fd)



RECOVERY_SCHEMA = "wcos-launcher-recovery-v1"

# Plain-language one-action recovery catalog (FUTURE_STRUCTURE.md Areas 3 & 5).
# Zero jargon, zero network calls, strictly offline, fail-closed on blocked/unsafe files.
LAUNCHER_RECOVERY_ACTIONS: dict[str, dict[str, Any]] = {
    "unsafe-path": {
        "headline": "This file location cannot be opened",
        "explanation": "The selected path is not a safe personal or program file.",
        "action_label": "Choose a file in your folders",
        "action_step": "Open Files and choose a Windows .exe inside your Documents or Downloads folder.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "missing": {
        "headline": "File not found",
        "explanation": "WCOS could not find that file at the location you chose.",
        "action_label": "Choose another file",
        "action_step": "Check that the file was not moved or renamed, then select it again.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "unreadable": {
        "headline": "Could not read this file",
        "explanation": "WCOS does not have permission to open this file right now.",
        "action_label": "Check file permissions",
        "action_step": "Make sure the file is readable by your account and try opening it again.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "symlink": {
        "headline": "Shortcuts and links are not launched directly",
        "explanation": "For safety, WCOS only scans and runs the real program file instead of a link.",
        "action_label": "Choose the original file",
        "action_step": "Open the folder containing the real .exe file and launch it directly.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "not-regular": {
        "headline": "This item is not a Windows program",
        "explanation": "You selected a folder or system item instead of a regular program file.",
        "action_label": "Choose a .exe file",
        "action_step": "Open the folder and pick a regular Windows .exe file to launch.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "empty": {
        "headline": "This file is empty or incomplete",
        "explanation": "The file has no program data, which usually means a download was cut short.",
        "action_label": "Re-download the program",
        "action_step": "Download a fresh copy of the Windows .exe and verify its checksum before opening it.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "msi-unsupported": {
        "headline": "MSI installer packages are not supported yet",
        "explanation": "WCOS blocks .msi packages until full package scanning is available.",
        "action_label": "Choose a portable .exe",
        "action_step": "Download the portable ZIP or standalone .exe version of this app instead of the .msi installer.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "not-mz": {
        "headline": "This file is not a Windows program",
        "explanation": "The file format does not match a Windows executable.",
        "action_label": "Verify the file",
        "action_step": "Check that you selected the right .exe file and that the download finished cleanly.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "truncated": {
        "headline": "This Windows program file is incomplete",
        "explanation": "Part of the program file is missing, so WCOS cannot inspect or launch it safely.",
        "action_label": "Re-download the program",
        "action_step": "Download a fresh copy of the .exe and check its SHA-256 hash before trying again.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "not-pe": {
        "headline": "This file is not a Windows program",
        "explanation": "The file does not contain a valid Windows program header.",
        "action_label": "Choose a Windows .exe",
        "action_step": "Select a standalone Windows .exe file rather than a document or archive.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "malformed": {
        "headline": "This Windows program file appears damaged",
        "explanation": "WCOS stopped before launching because the program structure could not be verified safely.",
        "action_label": "Re-download the program",
        "action_step": "Replace the file with a clean copy from the official source before opening it again.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "scanner-blocked": {
        "headline": "Blocked by WCOS security scanner",
        "explanation": "The local security scanner blocked this file and keeps it blocked to protect your system.",
        "action_label": "Open Security Status",
        "action_step": "Open Security Status to review why the file was blocked; blocked files cannot be bypassed.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "desktop-unavailable": {
        "headline": "Desktop display is not ready",
        "explanation": "WCOS could not connect the app window to the desktop display safely.",
        "action_label": "Return to desktop and retry",
        "action_step": "Launch the program from the WCOS desktop session instead of an external terminal.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "GAP-001": {
        "headline": "Missing language runtime needed by this Qt6 app",
        "explanation": "This newer Qt6 app needs Windows language libraries that are not yet included in WCOS.",
        "action_label": "Use a portable Qt5 version",
        "action_step": "Try a Qt5 or portable build (such as KeePassXC 2.7.12 Portable in Compatibility Center).",
        "allow_try_anyway": False,
        "recommended_alt_id": "keepassxc-portable-2.7.12",
    },
    "GAP-003": {
        "headline": "Needs Visual C++ helper libraries beside the app",
        "explanation": "This app expects Visual C++ runtime files that WCOS does not download automatically offline.",
        "action_label": "Use a self-contained portable ZIP",
        "action_step": "Choose a portable ZIP that keeps its helper DLLs in the same folder as the .exe.",
        "allow_try_anyway": True,
        "recommended_alt_id": None,
    },
    "GAP-004": {
        "headline": "Requires a .NET runtime not included offline",
        "explanation": "This app depends on .NET, and WCOS keeps offline launches free of automatic runtime downloads.",
        "action_label": "Open Compatibility Center",
        "action_step": "Use a self-contained portable build or pick a verified working alternative in Compatibility Center.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "GAP-005": {
        "headline": "Requires Microsoft Edge WebView2",
        "explanation": "This app relies on WebView2, which is not included on WCOS and cannot be downloaded offline.",
        "action_label": "Open Compatibility Center",
        "action_step": "Use a standalone desktop build without WebView2 or choose a verified working alternative.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
    "GAP-006": {
        "headline": "Requires a Direct3D 12 graphics card",
        "explanation": "This app needs hardware graphics support and will not run on basic software displays.",
        "action_label": "Switch to a lower graphics mode",
        "action_step": "Use the app's Direct3D 11, OpenGL, or software-rendering option, or run on a machine with full graphics.",
        "allow_try_anyway": True,
        "recommended_alt_id": None,
    },
    "GAP-007": {
        "headline": "Windows kernel drivers and anti-cheat are not supported",
        "explanation": "Programs that install Windows system drivers or kernel anti-cheat cannot run on WCOS.",
        "action_label": "Open Compatibility Center",
        "action_step": "Choose a regular desktop app or a verified working alternative in Compatibility Center.",
        "allow_try_anyway": False,
        "recommended_alt_id": None,
    },
}


def _resolve_verified_alternative(
    tested_apps: list[dict[str, Any]] | None,
    candidate_id: str | None,
    fallback_name: str | None = None,
) -> dict[str, Any] | None:
    """Return an alternative ONLY when it is verified Works in tested_apps (compat_center.json)."""
    if not tested_apps or not isinstance(candidate_id, str) or not candidate_id:
        return None
    for candidate in tested_apps:
        if (
            isinstance(candidate, dict)
            and candidate.get("id") == candidate_id
            and candidate.get("status") in ("works", "passes-in-guest", "verified")
        ):
            return {
                "id": candidate["id"],
                "name": candidate.get("name", fallback_name or candidate_id),
                "status": candidate.get("status"),
            }
    return None


def build_recovery_guidance(
    code_or_gap_id: str,
    *,
    tested_apps: list[dict[str, Any]] | None = None,
    app: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map any launcher error code or known-gap ID to one plain-language action and verified alternative."""
    key = str(code_or_gap_id or "").strip()
    entry = LAUNCHER_RECOVERY_ACTIONS.get(key)
    if entry is None:
        entry = {
            "headline": "Could not open this Windows program",
            "explanation": "WCOS could not verify this file for launching.",
            "action_label": "Open Compatibility Center",
            "action_step": "Check the file and browse verified working apps in Compatibility Center.",
            "allow_try_anyway": False,
            "recommended_alt_id": None,
        }

    verified_alt = None
    if app and isinstance(app.get("alternative"), dict):
        alt_ref = app["alternative"]
        verified_alt = _resolve_verified_alternative(
            tested_apps,
            alt_ref.get("id") if isinstance(alt_ref.get("id"), str) else None,
            alt_ref.get("name") if isinstance(alt_ref.get("name"), str) else None,
        )
    if verified_alt is None and entry.get("recommended_alt_id"):
        verified_alt = _resolve_verified_alternative(tested_apps, entry["recommended_alt_id"])

    return {
        "schema": RECOVERY_SCHEMA,
        "code": key or "unknown",
        "headline": entry["headline"],
        "explanation": entry["explanation"],
        "action_label": entry["action_label"],
        "action_step": entry["action_step"],
        "allow_try_anyway": bool(entry["allow_try_anyway"]),
        "verified_alternative": verified_alt,
        "offline_only": True,
    }


def build_graceful_prompt(
    preflight: dict[str, Any],
    app: dict[str, Any] | None = None,
    tested_apps: list[dict[str, Any]] | None = None,
    known_gaps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build Compatibility Center graceful-alternative prompt metadata from preflight + tested apps.

    Only lists an alternative if it matches a verified/tested entry in compat_center.json.
    "Try anyway" always routes through wcos-run (security-scanned launch path) when allowed.
    """
    alt_entry = None
    if app and isinstance(app.get("alternative"), dict):
        alt_ref = app["alternative"]
        alt_entry = _resolve_verified_alternative(
            tested_apps,
            alt_ref.get("id") if isinstance(alt_ref.get("id"), str) else None,
            alt_ref.get("name") if isinstance(alt_ref.get("name"), str) else None,
        )

    recovery: dict[str, Any] | None = None
    if known_gaps:
        first_gap_id = str(known_gaps[0].get("gap_id", ""))
        if first_gap_id:
            recovery = build_recovery_guidance(first_gap_id, tested_apps=tested_apps, app=app)
    elif preflight.get("code") in LAUNCHER_RECOVERY_ACTIONS:
        recovery = build_recovery_guidance(str(preflight["code"]), tested_apps=tested_apps, app=app)

    if alt_entry is None and recovery is not None and recovery.get("verified_alternative"):
        alt_entry = recovery["verified_alternative"]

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
        "recovery": recovery,
    }

def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Offline bounded Windows installer preflight classifier.")
    ap.add_argument("target", type=_raw_cli_path, help="Path to a Windows .exe or .msi file")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)
    try:
        res = classify_installer(args.target)
    except (OSError, ValueError) as exc:
        print(f"installer-preflight: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2, allow_nan=False))
    else:
        print(f"{res['file']}: kind={res['installer_kind']} arch={res['arch']} code={res['code']} try_anyway={res['can_try_anyway']}")
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
