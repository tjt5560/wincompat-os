#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for common Windows runtime/installer blockers (GAP-003..GAP-007) in installer_preflight.py."""

from __future__ import annotations

import ast
import pathlib
import struct
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_cli  # noqa: E402
import installer_preflight as ip  # noqa: E402

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
    "subprocess",
})


def _build_pe64(
    *,
    dll_names: list[str] | None = None,
    subsystem: int = 3,
    clr_rva: int = 0,
    trailing_payload: bytes = b"",
) -> bytes:
    """Build a minimal synthetic PE32+ (x64) image with optional imports, subsystem, CLR header, and payload."""
    dlls = dll_names or []
    e_lfanew = 0x80
    opt_size = 240
    sec_raw_ptr = 0x400
    sec_vaddr = 0x2000

    desc_table_len = (len(dlls) + 1) * 20
    idata = bytearray(desc_table_len)
    names_blob = bytearray()
    for idx, dll in enumerate(dlls):
        name_rva = sec_vaddr + desc_table_len + len(names_blob)
        struct.pack_into("<IIIII", idata, idx * 20, 0, 0, 0, name_rva, 0)
        names_blob.extend(dll.encode("ascii") + b"\x00")
    idata.extend(names_blob)
    if trailing_payload:
        idata.extend(b"\x00" + trailing_payload)

    raw_size = max(0x200, ((len(idata) + 0x1FF) // 0x200) * 0x200)
    idata_padded = bytes(idata).ljust(raw_size, b"\x00")

    buf = bytearray(sec_raw_ptr)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)

    opt_off = e_lfanew + 24
    struct.pack_into("<H", buf, opt_off, 0x020B)       # PE32+
    struct.pack_into("<H", buf, opt_off + 68, subsystem)
    struct.pack_into("<I", buf, opt_off + 108, 16)     # NumberOfRvaAndSizes
    if dlls:
        struct.pack_into("<II", buf, opt_off + 112 + 8, sec_vaddr, desc_table_len)
    if clr_rva:
        struct.pack_into("<II", buf, opt_off + 112 + (14 * 8), clr_rva, 72)

    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 8] = b".idata\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, len(idata), sec_vaddr, raw_size, sec_raw_ptr)
    return bytes(buf) + idata_padded


class RuntimeBlockerPreflightTests(unittest.TestCase):
    def test_detects_msvc_dotnet_webview2_d3d12_and_kernel_blockers(self) -> None:
        cases = (
            ("msvc.exe", _build_pe64(dll_names=["KERNEL32.dll", "VCRUNTIME140.dll", "MSVCP140.dll"]), "GAP-003"),
            ("dotnet_imp.exe", _build_pe64(dll_names=["mscoree.dll"]), "GAP-004"),
            ("dotnet_clr.exe", _build_pe64(dll_names=[], clr_rva=0x2008), "GAP-004"),
            ("webview2_imp.exe", _build_pe64(dll_names=["KERNEL32.dll", "WebView2Loader.dll"]), "GAP-005"),
            (
                "webview2_meta.exe",
                _build_pe64(dll_names=["KERNEL32.dll"], trailing_payload=b"MicrosoftEdgeWebview2Setup.exe"),
                "GAP-005",
            ),
            ("d3d12.exe", _build_pe64(dll_names=["KERNEL32.dll", "d3d12.dll"]), "GAP-006"),
            ("driver_imp.sys", _build_pe64(dll_names=["ntoskrnl.exe"], subsystem=1), "GAP-007"),
            ("driver_native.sys", _build_pe64(dll_names=[], subsystem=1), "GAP-007"),
            (
                "anticheat_setup.exe",
                _build_pe64(dll_names=["KERNEL32.dll"], trailing_payload=b"Install EasyAntiCheat service"),
                "GAP-007",
            ),
        )
        with tempfile.TemporaryDirectory(prefix="wcos-blocker-") as td:
            base = pathlib.Path(td)
            for fname, blob, expected_gap in cases:
                p = base / fname
                p.write_bytes(blob)
                res = ip.inspect_pe_known_gaps(str(p))
                self.assertTrue(res["ok"], f"{fname}: {res}")
                gap_ids = [g["gap_id"] for g in res["known_gaps"]]
                self.assertIn(expected_gap, gap_ids, f"{fname}: expected {expected_gap}, got {gap_ids}")
                gap = next(g for g in res["known_gaps"] if g["gap_id"] == expected_gap)
                self.assertTrue(gap["warning"].strip())
                self.assertTrue(gap["workaround"].strip())

    def test_triage_cli_surfaces_runtime_blocker_hints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-blocker-tri-") as td:
            p = pathlib.Path(td) / "game_d3d12.exe"
            p.write_bytes(_build_pe64(dll_names=["KERNEL32.dll", "d3d12.dll", "vcruntime140.dll"]))
            res = compat_cli.triage_target(file_path=p)
            self.assertEqual(res["triage_status"], "known_gap")
            gap_ids = [g["gap_id"] for g in res["known_gaps"]]
            self.assertEqual(gap_ids, ["GAP-003", "GAP-006"])
            self.assertIn("GAP-003", res["before_filing_report"])
            self.assertIn("GAP-006", res["before_filing_report"])

        # Symptom-only triage without file
        res_ac = compat_cli.triage_target(comment="Launcher requires EasyAntiCheat kernel driver")
        self.assertEqual(res_ac["triage_status"], "known_gap")
        self.assertEqual([g["gap_id"] for g in res_ac["known_gaps"]], ["GAP-007"])

    def test_wine_known_gaps_doc_covers_all_preflight_gap_ids(self) -> None:
        doc = (REPO_ROOT / "docs" / "compat" / "WINE_KNOWN_GAPS.md").read_text(encoding="utf-8")
        for gap in ip.KNOWN_WINE_IMPORT_GAPS:
            gid = gap["gap_id"]
            self.assertIn(f"## {gid}", doc, f"missing heading for {gid} in WINE_KNOWN_GAPS.md")

    def test_zero_network_imports_ast(self) -> None:
        for rel in (
            "compat/launcher/installer_preflight.py",
            "compat/launcher/tests/test_runtime_blocker_preflight.py",
        ):
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set(), f"forbidden import in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
