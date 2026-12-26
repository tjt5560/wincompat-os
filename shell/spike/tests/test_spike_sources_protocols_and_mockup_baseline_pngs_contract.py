#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/spike C/QML/protocols sources and mockup baseline PNGs."""

from __future__ import annotations

import re
import struct
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

FIRST_PARTY_SOURCES = (
    "shell/spike/gtk/Makefile",
    "shell/spike/gtk/spike_gtk.c",
    "shell/spike/qt/CMakeLists.txt",
    "shell/spike/qt/StartPopup.qml",
    "shell/spike/qt/Taskbar.qml",
    "shell/spike/qt/main.cpp",
    "shell/spike/qt/spike.qrc",
    "shell/spike/toplevels/Makefile",
    "shell/spike/toplevels/shared_conn.c",
    "shell/spike/toplevels/toplevels.c",
)
UPSTREAM_PROTOCOLS = (
    "shell/spike/toplevels/protocols/ext-foreign-toplevel-list-v1.xml",
    "shell/spike/toplevels/protocols/wlr-foreign-toplevel-management-unstable-v1.xml",
)
BASELINE_DIR = REPO_ROOT / "shell/mockup/baseline"
BASELINE_PNGS = (
    "screenshot-desktop.png",
    "screenshot-settings.png",
    "screenshot-start-no-recommended.png",
    "screenshot-start-open.png",
    "screenshot-taskbar-left-never-combine.png",
    "screenshot-taskbar-top.png",
)

FORBIDDEN_NET_RE = re.compile(
    r"(sys/socket\.h|netdb\.h|arpa/inet\.h|QtNetwork|QNetworkAccessManager|XMLHttpRequest|\bcurl\b|https?://)",
    re.IGNORECASE,
)


class SpikeSourcesProtocolsAndMockupBaselinePngsContractTest(unittest.TestCase):
    """Lock SPDX, XML/PNG validity, offline self-containment, and zero-PII invariants."""

    def test_first_party_sources_and_upstream_protocols_spdx_xml_and_hygiene(self) -> None:
        all_text_targets = (*FIRST_PARTY_SOURCES, *UPSTREAM_PROTOCOLS)
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *all_text_targets],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(all_text_targets))

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_win = re.compile(r"C:" + r"\\Users\\[A-Za-z][A-Za-z0-9._-]*")

        for rel in FIRST_PARTY_SOURCES:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]), f"{rel} missing SPDX")
            self.assertIsNone(FORBIDDEN_NET_RE.search(text), f"{rel} contains network/URL reference")
            for pat in (forbidden_home, forbidden_users, forbidden_win):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")
            if rel.endswith(".qrc"):
                root = ET.fromstring(text)
                self.assertEqual(root.tag, "RCC")

        for rel in UPSTREAM_PROTOCOLS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")
            root = ET.fromstring(text)
            self.assertEqual(root.tag, "protocol")
            copyright_el = root.find("copyright")
            self.assertIsNotNone(copyright_el, f"{rel} missing upstream <copyright>")
            notice = copyright_el.text or ""
            self.assertTrue("Permission to use, copy, modify" in notice or "Permission is hereby granted" in notice, f"{rel} unexpected <copyright>")
            for pat in (forbidden_home, forbidden_users, forbidden_win):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

    def test_mockup_baseline_pngs_valid_and_directory_clean(self) -> None:
        on_disk = sorted(p.name for p in BASELINE_DIR.iterdir())
        self.assertEqual(tuple(on_disk), BASELINE_PNGS)

        for name in BASELINE_PNGS:
            path = BASELINE_DIR / name
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"), f"{name} bad PNG magic")
            self.assertEqual(raw[12:16], b"IHDR", f"{name} missing IHDR")
            width, height = struct.unpack(">II", raw[16:24])
            self.assertEqual((width, height), (1366, 768), f"{name} unexpected dimensions {width}x{height}")
            self.assertIn(b"IEND", raw[-16:], f"{name} missing IEND")
            self.assertGreater(len(raw), 100_000, f"{name} unexpectedly small ({len(raw)} bytes)")

    def test_json_rs_byte_identical_and_suite_zero_pythonpath(self) -> None:
        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
