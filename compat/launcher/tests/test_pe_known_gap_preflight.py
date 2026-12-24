#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for bounded PE32/PE32+ import-table known-gap preflight hints."""

from __future__ import annotations

import ast
import io
import json
import pathlib
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_cli as cli  # noqa: E402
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
})


def _build_minimal_pe(*, pe32_plus: bool, dll_names: list[str]) -> bytes:
    """Build a minimal valid PE32 or PE32+ binary with an .rdata import table in memory."""
    e_lfanew = 0x80
    opt_size = 240 if pe32_plus else 224
    sec_raw_ptr = 0x200
    sec_vaddr = 0x1000

    # Build .rdata section: (len(dll_names) + 1) * 20-byte descriptors + NUL-terminated ASCII DLL names
    desc_table_len = (len(dll_names) + 1) * 20
    names_blob = bytearray()
    descs = bytearray()
    for dll in dll_names:
        name_rva = sec_vaddr + desc_table_len + len(names_blob)
        names_blob.extend(dll.encode("ascii") + b"\x00")
        descs.extend(struct.pack("<IIIII", 0, 0, 0, name_rva, 0))
    descs.extend(b"\x00" * 20)  # all-zero terminator

    rdata = bytes(descs + names_blob)
    raw_size = max(0x200, ((len(rdata) + 0x1FF) // 0x200) * 0x200)
    rdata_padded = rdata.ljust(raw_size, b"\x00")

    # DOS header
    buf = bytearray(sec_raw_ptr)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature + COFF header
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    machine = 0x8664 if pe32_plus else 0x014C
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, machine, 1, 0, 0, 0, opt_size, 0x0002)

    # Optional header
    opt_off = e_lfanew + 24
    magic = 0x20B if pe32_plus else 0x10B
    dd_off = 112 if pe32_plus else 96
    struct.pack_into("<H", buf, opt_off, magic)
    struct.pack_into("<I", buf, opt_off + dd_off - 4, 16)  # NumberOfRvaAndSizes
    if dll_names:
        struct.pack_into("<II", buf, opt_off + dd_off + 8, sec_vaddr, desc_table_len)

    # Section header (.rdata)
    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, len(rdata), sec_vaddr, raw_size, sec_raw_ptr)

    return bytes(buf) + rdata_padded


class PeKnownGapPreflightTests(unittest.TestCase):
    def test_clean_pe32_and_pe32_plus_have_no_known_gaps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pe-clean-") as td:
            base = pathlib.Path(td)
            for name, pe32_plus, expected_arch in (
                ("clean32.exe", False, "x86"),
                ("clean64.exe", True, "x64"),
            ):
                p = base / name
                p.write_bytes(_build_minimal_pe(pe32_plus=pe32_plus, dll_names=["KERNEL32.dll", "USER32.dll"]))
                res = ip.inspect_pe_known_gaps(str(p))
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["arch"], expected_arch)
                self.assertEqual(res["imports"], ["KERNEL32.dll", "USER32.dll"])
                self.assertEqual(res["known_gaps"], [])

    def test_flags_gap001_icu_imports_and_surfaces_in_compat_cli_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pe-gap001-") as td:
            base = pathlib.Path(td)
            qt6_exe = base / "qt6_app.exe"
            qt6_exe.write_bytes(_build_minimal_pe(pe32_plus=True, dll_names=["Qt6Core.dll", "icuuc.dll", "KERNEL32.dll"]))

            res = ip.inspect_pe_known_gaps(str(qt6_exe))
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(res["known_gaps"]), 1)
            gap = res["known_gaps"][0]
            self.assertEqual(gap["gap_id"], "GAP-001")
            self.assertEqual(gap["matched_dlls"], ["icuuc.dll"])
            self.assertIn("53", gap["warning"])
            self.assertIn("KeePassXC 2.7.12", gap["workaround"])

            # Case-insensitive check for icuin.dll / ICU.DLL
            alt_exe = base / "qt6_icuin.exe"
            alt_exe.write_bytes(_build_minimal_pe(pe32_plus=False, dll_names=["ICUIN.DLL", "ICU.DLL"]))
            res2 = ip.inspect_pe_known_gaps(str(alt_exe))
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(res2["known_gaps"][0]["gap_id"], "GAP-001")
            self.assertEqual(res2["known_gaps"][0]["matched_dlls"], ["ICU.DLL", "ICUIN.DLL"])

            # End-to-end compat_cli.py check (human-readable + --json)
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                rc = cli.main(["check", str(qt6_exe)])
            self.assertEqual(rc, 0)
            txt = out_txt.getvalue()
            self.assertIn("GAP-001", txt)
            self.assertIn("icuuc.dll", txt)
            self.assertIn("Workaround:", txt)
            self.assertNotIn("Traceback", txt)

            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc2 = cli.main(["check", str(qt6_exe), "--json"])
            self.assertEqual(rc2, 0)
            payload = json.loads(out_json.getvalue())
            self.assertEqual(len(payload["known_gaps"]), 1)
            self.assertEqual(payload["known_gaps"][0]["gap_id"], "GAP-001")

    def test_malformed_truncated_and_unsafe_paths_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pe-bad-") as td:
            base = pathlib.Path(td)

            # 1. Truncated DOS header
            p_short = base / "short.exe"
            p_short.write_bytes(b"MZ\x00\x00")
            self.assertFalse(ip.inspect_pe_known_gaps(str(p_short))["ok"])

            # 2. Bad e_lfanew pointing past EOF
            bad_off = bytearray(0x80)
            bad_off[0:2] = b"MZ"
            struct.pack_into("<I", bad_off, 0x3C, 0x00FFFFFF)
            p_off = base / "bad_off.exe"
            p_off.write_bytes(bytes(bad_off))
            self.assertFalse(ip.inspect_pe_known_gaps(str(p_off))["ok"])

            # 3. Valid PE header but unmappable import RVA
            good = bytearray(_build_minimal_pe(pe32_plus=True, dll_names=["KERNEL32.dll"]))
            struct.pack_into("<II", good, 0x80 + 24 + 112 + 8, 0x99990000, 40)
            p_rva = base / "bad_rva.exe"
            p_rva.write_bytes(bytes(good))
            res_rva = ip.inspect_pe_known_gaps(str(p_rva))
            self.assertFalse(res_rva["ok"])
            self.assertEqual(res_rva["parse_status"], "malformed")

            # 4. Truncated import descriptor table (cut right after header)
            good2 = _build_minimal_pe(pe32_plus=True, dll_names=["icuuc.dll"])
            p_trunc = base / "trunc_imp.exe"
            p_trunc.write_bytes(good2[:0x208])
            res_trunc = ip.inspect_pe_known_gaps(str(p_trunc))
            self.assertFalse(res_trunc["ok"])
            self.assertEqual(res_trunc["parse_status"], "truncated")

            # 5. Symlink and /dev/null refused fail-closed
            real = base / "real.exe"
            real.write_bytes(good2)
            link = base / "link.exe"
            link.symlink_to(real)
            self.assertFalse(ip.inspect_pe_known_gaps(str(link))["ok"])
            self.assertFalse(ip.inspect_pe_known_gaps("/dev/null")["ok"])

    def test_zero_network_imports_ast(self) -> None:
        for rel in (
            "compat/launcher/installer_preflight.py",
            "compat/apps/compat_cli.py",
            "compat/launcher/tests/test_pe_known_gap_preflight.py",
        ):
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set(), f"network import in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
