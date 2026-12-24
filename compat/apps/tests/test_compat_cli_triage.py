#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat_cli.py pre-report known-gap triage and tester guide parity."""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import pathlib
import struct
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))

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


def _build_minimal_pe64(dll_names: list[str]) -> bytes:
    """Build a minimal synthetic PE32+ (x64) binary with an import directory for dll_names."""
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    opt_size = 240
    pe_hdr = bytearray(24)
    pe_hdr[0:4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe_hdr, 4, 0x8664, 1, 0, 0, 0, opt_size, 0x0022)

    idata_rva = 0x2000
    idata_raw = 0x400
    desc_table_len = (len(dll_names) + 1) * 20
    idata = bytearray(desc_table_len)
    names_blob = bytearray()
    for idx, name in enumerate(dll_names):
        name_rva = idata_rva + desc_table_len + len(names_blob)
        struct.pack_into("<IIIII", idata, idx * 20, 0, 0, 0, name_rva, 0)
        names_blob.extend(name.encode("ascii") + b"\x00")
    idata.extend(names_blob)

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x020B)
    struct.pack_into("<I", opt, 108, 16)
    if dll_names:
        struct.pack_into("<II", opt, 112 + 8, idata_rva, desc_table_len)

    sec = bytearray(40)
    sec[0:8] = b".idata\x00\x00"
    struct.pack_into("<IIII", sec, 8, len(idata), idata_rva, len(idata), idata_raw)

    img = bytearray(idata_raw)
    img[0:len(dos)] = dos
    img[e_lfanew:e_lfanew + len(pe_hdr)] = pe_hdr
    img[e_lfanew + 24:e_lfanew + 24 + len(opt)] = opt
    sec_off = e_lfanew + 24 + len(opt)
    img[sec_off:sec_off + len(sec)] = sec
    img.extend(idata)
    return bytes(img)


class CompatCliTriageTests(unittest.TestCase):
    def test_triage_file_with_gap001_icu_import_human_and_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tri-") as td:
            exe = pathlib.Path(td) / "qt6_probe.exe"
            exe.write_bytes(_build_minimal_pe64(["KERNEL32.dll", "icuuc.dll", "Qt6Core.dll"]))

            out_json = io.StringIO()
            with contextlib.redirect_stdout(out_json):
                rc = compat_cli.main(["triage", "--file", str(exe), "--query", "password manager", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["triage_status"], "known_gap")
            self.assertEqual(len(payload["known_gaps"]), 1)
            gap = payload["known_gaps"][0]
            self.assertEqual(gap["gap_id"], "GAP-001")
            self.assertIn("icuuc.dll", gap["matched_dlls"])
            self.assertIn("53", gap["warning"])
            self.assertIn("keepassxc-portable-2.7.12", [a["id"] for a in payload["alternatives"]])
            self.assertIn("GAP-001", payload["before_filing_report"])

            out_human = io.StringIO()
            with contextlib.redirect_stdout(out_human):
                rc2 = compat_cli.main(["triage", "--file", str(exe)])
            self.assertEqual(rc2, 0)
            text = out_human.getvalue()
            self.assertIn("Triage status: known_gap", text)
            self.assertIn("Known Wine gap [GAP-001]", text)
            self.assertIn("icuuc.dll", text)
            self.assertIn("Workaround:", text)
            self.assertIn("Before filing a report:", text)

    def test_triage_by_exit_code_53_dll_and_comment_without_file(self) -> None:
        res = compat_cli.triage_target(
            exit_code=53,
            dlls=["icuin.dll"],
            comment="Qt6Core.dll failed with ERROR_MOD_NOT_FOUND",
            query="password manager",
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["triage_status"], "known_gap")
        self.assertEqual(len(res["known_gaps"]), 1)
        gap = res["known_gaps"][0]
        self.assertEqual(gap["gap_id"], "GAP-001")
        self.assertIn("icuin.dll", gap["matched_dlls"])
        self.assertIn("exit_code:53", gap["matched_signals"])
        self.assertIn("note:qt6core.dll", gap["matched_signals"])
        self.assertIn("keepassxc-portable-2.7.12", [a["id"] for a in res["alternatives"]])

        # Exit code 53 alone also surfaces GAP-001 hint cleanly
        hints = ip.match_known_gap_hints(exit_code=53)
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0]["gap_id"], "GAP-001")

    def test_triage_clean_pe_and_check_before_filing_hint(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tri-clean-") as td:
            clean_exe = pathlib.Path(td) / "clean_tool.exe"
            clean_exe.write_bytes(_build_minimal_pe64(["KERNEL32.dll", "USER32.dll"]))
            res = compat_cli.triage_target(file_path=clean_exe, query="SQLite GUI")
            self.assertEqual(res["triage_status"], "no_known_gap")
            self.assertEqual(res["known_gaps"], [])
            self.assertIn("sqlite-tools-3.55.0", [a["id"] for a in res["alternatives"]])
            self.assertIn("wcos-run", res["before_filing_report"])

            gap_exe = pathlib.Path(td) / "gap_tool.exe"
            gap_exe.write_bytes(_build_minimal_pe64(["ICU.DLL"]))
            out_chk = io.StringIO()
            with contextlib.redirect_stdout(out_chk):
                rc = compat_cli.main(["check", str(gap_exe)])
            self.assertEqual(rc, 0)
            self.assertIn("Before filing a report:", out_chk.getvalue())
            self.assertIn("WINE_KNOWN_GAPS.md", out_chk.getvalue())

    def test_triage_fail_closed_on_malformed_symlink_dev_null_and_empty_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tri-bad-") as td:
            bad_pe = pathlib.Path(td) / "truncated.exe"
            bad_pe.write_bytes(b"MZ" + b"\x00" * 128)
            res = compat_cli.triage_target(file_path=bad_pe)
            self.assertEqual(res["triage_status"], "malformed_or_unsupported")
            self.assertFalse(res["import_preflight"]["ok"])
            self.assertIn("fail", res["before_filing_report"].lower())

            real_exe = pathlib.Path(td) / "real.exe"
            real_exe.write_bytes(_build_minimal_pe64(["KERNEL32.dll"]))
            sym = pathlib.Path(td) / "link.exe"
            os.symlink(real_exe, sym)

            for argv in (
                ["triage", "--file", str(sym)],
                ["triage", "--file", "/dev/null"],
                ["triage"],
            ):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = compat_cli.main(argv)
                self.assertEqual(rc, 2)
                self.assertNotIn("Traceback", err.getvalue())

    def test_how_to_report_doc_covers_triage_and_gap001(self) -> None:
        how_to = (REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
        for needle in (
            "compat_cli.py triage",
            "GAP-001",
            "icuuc.dll",
            "exit code `53`",
            "WINE_KNOWN_GAPS.md",
            "keepassxc-portable-2.7.12",
        ):
            self.assertIn(needle, how_to, f"missing {needle!r} in HOW_TO_REPORT_APP_COMPAT.md")

    def test_zero_network_imports_ast(self) -> None:
        for rel in (
            "compat/apps/compat_cli.py",
            "compat/launcher/installer_preflight.py",
            "compat/apps/tests/test_compat_cli_triage.py",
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
