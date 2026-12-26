#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline compat helpers, fixtures, guest, hung, and peloader tools/fixtures parity contract test."""

from __future__ import annotations

import json
import os
import pathlib
import py_compile
import re
import struct
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SUBDIRS = [
    "compat/apps/helpers",
    "compat/apps/fixtures",
    "compat/launcher/guest",
    "compat/launcher/hung",
    "compat/peloader/tools",
    "compat/peloader/fixtures",
]

FORBIDDEN_NET_IMPORTS = re.compile(
    r"^\s*(?:import|from)\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b",
    re.M,
)
FORBIDDEN_INET_CREATE = re.compile(r"socket\s*\(\s*(?:socket\.)?AF_INET6?")
FORBIDDEN_URL = re.compile(r"https?://")


class TestHelpersFixturesGuestHungAndPeloaderToolsParityContract(unittest.TestCase):
    def test_spdx_zero_network_and_syntax_across_six_subtrees(self) -> None:
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "--", *SUBDIRS],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertEqual(len(tracked), 30)

        py_scripts = [
            "compat/launcher/guest/child-start/guest-root/usr/local/sbin/wcos-child-start",
            "compat/launcher/guest/launch-scan-units/usr/local/sbin/wcos-launch-scan",
            "compat/launcher/guest/phase1-scopes-units/usr/local/sbin/wcos-phase1-scopes",
            "compat/launcher/guest/child-start/watch_opens.py",
            "compat/peloader/tools/corpus_coverage.py",
        ]
        sh_scripts = [
            "compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wine",
            "compat/launcher/guest/launch-scan-units/usr/libexec/wcos-launchscan/standin-wineserver",
            "compat/launcher/guest/phase1-scopes-units/usr/libexec/wcos-scopetest/standin",
        ]

        checked_spdx = 0
        for rel in tracked:
            p = REPO / rel
            if rel.endswith((".exe", ".json", ".md")):
                continue
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:400], f"{rel} missing SPDX")
            self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{rel} imports network library")
            self.assertIsNone(FORBIDDEN_INET_CREATE.search(txt), f"{rel} creates AF_INET socket")
            self.assertNotIn("curl ", txt, f"{rel} invokes curl")
            self.assertNotIn("wget ", txt, f"{rel} invokes wget")
            self.assertNotIn("/home/box", txt, f"{rel} contains /home/box host path")
            checked_spdx += 1
        self.assertEqual(checked_spdx, 23)

        with tempfile.TemporaryDirectory() as td:
            for rel in py_scripts:
                py_compile.compile(
                    str(REPO / rel),
                    cfile=str(pathlib.Path(td) / (pathlib.Path(rel).name + ".pyc")),
                    doraise=True,
                )
        for rel in sh_scripts:
            r = subprocess.run(["sh", "-n", str(REPO / rel)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"sh -n failed on {rel}: {r.stderr}")

    def test_systemd_units_and_json_pe_fixtures_integrity(self) -> None:
        units = [
            "compat/launcher/guest/child-start/guest-root/etc/systemd/system/wcos-child-start.service",
            "compat/launcher/guest/launch-scan-units/etc/systemd/system/wcos-launch-scan.service",
            "compat/launcher/guest/phase1-scopes-units/etc/systemd/system/wcos-phase1-scopes.service",
        ]
        for rel in units:
            txt = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"{rel} missing SPDX")
            self.assertIn("[Unit]", txt)
            self.assertIn("[Service]", txt)
            self.assertIn("Type=oneshot", txt)
            self.assertIn("Before=wcos-selftest.service", txt)
            self.assertRegex(txt, r"(?m)^TimeoutStartSec=\d+$")
            self.assertRegex(txt, r"(?m)^ExecStart=/usr/")
            self.assertIsNone(FORBIDDEN_URL.search(txt), f"{rel} contains URL")

        jpath = REPO / "compat/apps/fixtures/phase6_feedback_triage_dryrun.json"
        jtxt = jpath.read_text(encoding="utf-8")
        self.assertNotIn("/home/box", jtxt)
        data = json.loads(jtxt)
        self.assertTrue(data.get("synthetic_dry_run"))
        self.assertTrue(data.get("fixture"))

        pe_files = sorted((REPO / "compat/peloader/fixtures/bin").glob("*.exe"))
        self.assertEqual(len(pe_files), 5)
        for pf in pe_files:
            raw = pf.read_bytes()
            self.assertGreater(len(raw), 128, f"{pf.name} unexpectedly small")
            self.assertEqual(raw[:2], b"MZ", f"{pf.name} missing MZ magic")
            e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
            self.assertLess(e_lfanew + 4, len(raw), f"{pf.name} invalid e_lfanew")
            self.assertEqual(raw[e_lfanew : e_lfanew + 4], b"PE\x00\x00", f"{pf.name} missing PE signature")

    def test_win32_c_hygiene_and_offline_cli_parity(self) -> None:
        win32_c_files = [
            "compat/apps/helpers/wcos-wintext.c",
            "compat/launcher/hung/wcos-hung.c",
            "compat/launcher/guest/child-start/parent.c",
            "compat/launcher/guest/child-start/child.c",
            "compat/launcher/guest/child-start/childstart.c",
            "compat/peloader/fixtures/src/hello_crt.c",
            "compat/peloader/fixtures/src/hello_min.c",
            "compat/peloader/fixtures/src/msgbox.c",
            "compat/peloader/fixtures/src/unimpl.c",
        ]
        for rel in win32_c_files:
            txt = (REPO / rel).read_text(encoding="utf-8")
            low = txt.lower()
            self.assertIn("SPDX-License-Identifier:", txt[:400], f"{rel} missing SPDX")
            for forbidden in ("wininet", "winhttp", "winsock", "ws2_32", "urldownload"):
                self.assertNotIn(forbidden, low, f"{rel} references network API {forbidden}")

        # corpus_coverage.py --help works offline with HOME=/nonexistent and no PYTHONPATH
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        h = subprocess.run(
            ["python3", str(REPO / "compat/peloader/tools/corpus_coverage.py"), "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(h.returncode, 0, f"corpus_coverage.py --help failed: {h.stderr}")


if __name__ == "__main__":
    unittest.main()
