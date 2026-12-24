#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 3 & 5 launcher error & runtime-blocker recovery guidance.

Verifies every launcher failure path (classify_installer errors, PE parse errors,
scanner/display blocks, and GAP-001/GAP-003..GAP-007 runtime blockers) maps to:
  - Plain-language headline, explanation, single action label, and single next step
  - Zero technical jargon or network URLs/imports
  - Fail-closed allow_try_anyway=False for scanner-blocked, MSI, kernel drivers, and malformed files
  - Verified Works-only alternatives from compat/apps/compat_center.json
"""

from __future__ import annotations

import ast
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"

sys.path.insert(0, str(LAUNCHER_DIR))
import installer_preflight as ip  # noqa: E402

FORBIDDEN_JARGON = (
    "traceback",
    "o_nofollow",
    "e_lfanew",
    "coff",
    "rva",
    "ole2",
    "errno",
    "syscall",
    "ioctl",
    "segfault",
    "nullptr",
    "http://",
    "https://",
)

FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}


def _build_minimal_pe(
    imported_dlls: list[str],
    *,
    has_clr: bool = False,
    native_subsystem: bool = False,
    tail_marker: bytes = b"",
) -> bytes:
    """Construct a minimal valid PE32+ binary for offline preflight unit tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    struct.pack_into("<H", opt, 68, 1 if native_subsystem else 3)  # IMAGE_SUBSYSTEM_NATIVE or CUI
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    rdata_rva = 0x1000
    rdata_raw = 0x200
    if imported_dlls:
        struct.pack_into("<II", opt, 112 + 8, rdata_rva, 0x200)
    if has_clr:
        struct.pack_into("<II", opt, 112 + (14 * 8), rdata_rva, 72)

    sec = bytearray(40)
    sec[0:6] = b".rdata"
    struct.pack_into("<IIII", sec, 8, 0x400, rdata_rva, 0x400, rdata_raw)

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + bytes(sec)
    headers = headers.ljust(rdata_raw, b"\x00")

    rdata = bytearray(0x400)
    if imported_dlls:
        name_cursor = (len(imported_dlls) + 1) * 20
        for idx, dll in enumerate(imported_dlls):
            encoded = dll.encode("ascii") + b"\x00"
            rdata[name_cursor : name_cursor + len(encoded)] = encoded
            struct.pack_into("<IIIII", rdata, idx * 20, 0, 0, 0, rdata_rva + name_cursor, 0)
            name_cursor += len(encoded)
    if tail_marker:
        rdata[0x300 : 0x300 + len(tail_marker)] = tail_marker

    return headers + bytes(rdata)


class LauncherRecoveryGuidanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with COMPAT_CENTER_JSON.open(encoding="utf-8") as fh:
            cls.tested_apps = json.load(fh)["apps"]

    def _assert_plain_language(self, rec: dict) -> None:
        self.assertEqual(rec["schema"], ip.RECOVERY_SCHEMA)
        self.assertTrue(rec["offline_only"])
        for field in ("headline", "explanation", "action_label", "action_step"):
            val = rec[field]
            self.assertIsInstance(val, str)
            self.assertTrue(val.strip(), f"Empty {field} for {rec['code']}")
            low = val.lower()
            for bad in FORBIDDEN_JARGON:
                self.assertNotIn(bad, low, f"Jargon {bad!r} found in {rec['code']}.{field}: {val!r}")

    def test_every_error_and_known_gap_maps_to_plain_language_one_action(self) -> None:
        required_codes = (
            "unsafe-path",
            "missing",
            "unreadable",
            "symlink",
            "not-regular",
            "empty",
            "msi-unsupported",
            "not-mz",
            "truncated",
            "not-pe",
            "malformed",
            "scanner-blocked",
            "desktop-unavailable",
            "GAP-001",
            "GAP-003",
            "GAP-004",
            "GAP-005",
            "GAP-006",
            "GAP-007",
        )
        for code in required_codes:
            self.assertIn(code, ip.LAUNCHER_RECOVERY_ACTIONS)
            rec = ip.build_recovery_guidance(code, tested_apps=self.tested_apps)
            self._assert_plain_language(rec)

        # Unknown code falls back safely without crashing or jargon
        fallback = ip.build_recovery_guidance("unexpected-code-xyz", tested_apps=self.tested_apps)
        self._assert_plain_language(fallback)
        self.assertFalse(fallback["allow_try_anyway"])

    def test_fail_closed_codes_never_allow_try_anyway(self) -> None:
        strictly_blocked = (
            "unsafe-path",
            "missing",
            "unreadable",
            "symlink",
            "not-regular",
            "empty",
            "msi-unsupported",
            "not-mz",
            "truncated",
            "not-pe",
            "malformed",
            "scanner-blocked",
            "desktop-unavailable",
            "GAP-001",
            "GAP-004",
            "GAP-005",
            "GAP-007",
        )
        for code in strictly_blocked:
            rec = ip.build_recovery_guidance(code, tested_apps=self.tested_apps)
            self.assertFalse(rec["allow_try_anyway"], f"{code} must stay fail-closed")

        # Advisory gaps (MSVC helper DLLs, D3D12) may still be attempted via wcos-run scan
        for advisory in ("GAP-003", "GAP-006"):
            rec = ip.build_recovery_guidance(advisory, tested_apps=self.tested_apps)
            self.assertTrue(rec["allow_try_anyway"], f"{advisory} is advisory and should allow wcos-run")

    def test_verified_alternative_only_uses_works_corpus_entries(self) -> None:
        # GAP-001 resolves to verified Works keepassxc-portable-2.7.12
        gap1 = ip.build_recovery_guidance("GAP-001", tested_apps=self.tested_apps)
        self.assertIsNotNone(gap1["verified_alternative"])
        self.assertEqual(gap1["verified_alternative"]["id"], "keepassxc-portable-2.7.12")
        self.assertEqual(gap1["verified_alternative"]["status"], "works")

        # Unverified / unstable app alternative is strictly rejected
        fake_app = {"id": "broken-app", "alternative": {"id": "sqlitebrowser-3.13.1-x86", "name": "DB Browser"}}
        rec = ip.build_recovery_guidance("GAP-004", tested_apps=self.tested_apps, app=fake_app)
        self.assertIsNone(rec["verified_alternative"])

        # Real tested Works alternative on an app entry is surfaced
        db_app = next(a for a in self.tested_apps if a["id"] == "sqlitebrowser-3.13.1-x86")
        rec_db = ip.build_recovery_guidance("GAP-004", tested_apps=self.tested_apps, app=db_app)
        self.assertIsNotNone(rec_db["verified_alternative"])
        self.assertEqual(rec_db["verified_alternative"]["id"], "sqlite-tools-3.55.0")
        self.assertEqual(rec_db["verified_alternative"]["status"], "works")

    def test_graceful_prompt_integrates_runtime_blockers_and_msi_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. MSI error path
            msi = tmp_dir / "installer.msi"
            msi.write_bytes(ip.OLE2_MSI_MAGIC + b"\x00" * 64)
            pf_msi = ip.classify_installer(str(msi))
            prompt_msi = ip.build_graceful_prompt(pf_msi, None, self.tested_apps)
            self.assertIsNotNone(prompt_msi["recovery"])
            self.assertEqual(prompt_msi["recovery"]["code"], "msi-unsupported")
            self.assertFalse(prompt_msi["recovery"]["allow_try_anyway"])
            self._assert_plain_language(prompt_msi["recovery"])

            # 2. GAP-003..GAP-007 synthetic PE runtime blockers
            cases = [
                ("gap3.exe", _build_minimal_pe(["vcruntime140.dll"]), "GAP-003"),
                ("gap4.exe", _build_minimal_pe(["mscoree.dll"], has_clr=True), "GAP-004"),
                ("gap5.exe", _build_minimal_pe(["WebView2Loader.dll"]), "GAP-005"),
                ("gap6.exe", _build_minimal_pe(["d3d12.dll"]), "GAP-006"),
                ("gap7.exe", _build_minimal_pe(["ntoskrnl.exe"], native_subsystem=True), "GAP-007"),
            ]
            for name, payload, expected_gap in cases:
                exe = tmp_dir / name
                exe.write_bytes(payload)
                pf = ip.classify_installer(str(exe))
                pe_res = ip.inspect_pe_known_gaps(str(exe))
                self.assertTrue(pe_res["ok"], f"{name} failed PE parse: {pe_res}")
                prompt = ip.build_graceful_prompt(pf, None, self.tested_apps, known_gaps=pe_res["known_gaps"])
                self.assertIsNotNone(prompt["recovery"], f"{name} missing recovery")
                self.assertEqual(prompt["recovery"]["code"], expected_gap)
                self._assert_plain_language(prompt["recovery"])

            # 3. wcos-open --status surfaces recovery guidance for GAP-007
            gap7_path = tmp_dir / "gap7.exe"
            env = dict(os.environ)
            env["XDG_STATE_HOME"] = str(tmp_dir / "state")
            proc = subprocess.run(
                [sys.executable, str(LAUNCHER_DIR / "wcos-open"), "status", str(gap7_path)],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            ev = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(ev["event"], "status")
            rec = ev["preflight"]["recovery"]
            self.assertEqual(rec["code"], "GAP-007")
            self.assertFalse(rec["allow_try_anyway"])
            self._assert_plain_language(rec)

    def test_zero_network_imports_ast(self) -> None:
        files = (
            LAUNCHER_DIR / "installer_preflight.py",
            LAUNCHER_DIR / "wcos-open",
            Path(__file__).resolve(),
        )
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{path}: {root}")


if __name__ == "__main__":
    unittest.main()
