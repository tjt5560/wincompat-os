#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline compat/apps/{desktop,gate_installer,manifests} parity & manifest-integrity contract test."""

from __future__ import annotations

import os
import pathlib
import py_compile
import re
import subprocess
import tempfile
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CORPUS_TOML = REPO / "compat/apps/corpus.toml"
DESKTOP_DIR = REPO / "compat/apps/desktop"
GATE_DIR = REPO / "compat/apps/gate_installer"
MANIFESTS_DIR = REPO / "compat/apps/manifests"

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\x00\r\n]+)$")
FORBIDDEN_NET_IMPORTS = re.compile(
    r"^\s*(?:import|from)\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b",
    re.M,
)
FORBIDDEN_INET_CREATE = re.compile(r"socket\s*\(\s*(?:socket\.)?AF_INET6?")
FORBIDDEN_URL = re.compile(r"https?://")


class TestDesktopGateInstallerAndManifestsParityContract(unittest.TestCase):
    def test_manifests_sha256_format_safety_and_corpus_bundle_parity(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        bundles = corpus.get("bundle", [])
        self.assertEqual(len(bundles), 9)

        manifest_files = sorted(MANIFESTS_DIR.glob("*.sha256"))
        self.assertEqual(len(manifest_files), 9)

        referenced = set()
        total_entries = 0
        for b in bundles:
            bid = b["id"]
            mrel = b.get("files_manifest")
            self.assertIsInstance(mrel, str, f"bundle {bid} missing files_manifest")
            mp = (REPO / mrel).resolve()
            self.assertTrue(mp.is_file(), f"bundle {bid} manifest missing: {mrel}")
            referenced.add(mp)

            lines = mp.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                len(lines),
                b["files"],
                f"bundle {bid} files count ({b['files']}) != {mp.name} lines ({len(lines)})",
            )
            seen_paths = set()
            shas = set()
            for idx, ln in enumerate(lines, 1):
                m = SHA256_LINE_RE.match(ln)
                self.assertIsNotNone(m, f"{mp.name}:{idx}: invalid sha256 line")
                sha, rel = m.group(1), m.group(2)
                self.assertFalse(rel.startswith("/"), f"{mp.name}:{idx}: absolute path {rel!r}")
                self.assertNotIn("\\", rel, f"{mp.name}:{idx}: backslash in path {rel!r}")
                self.assertNotIn(
                    "..",
                    pathlib.PurePosixPath(rel).parts,
                    f"{mp.name}:{idx}: traversal in path {rel!r}",
                )
                self.assertNotIn(rel, seen_paths, f"{mp.name}:{idx}: duplicate path {rel!r}")
                seen_paths.add(rel)
                shas.add(sha)
                total_entries += 1

            self.assertIn(
                b["exe_sha256"],
                shas,
                f"bundle {bid} exe_sha256 not present in {mp.name}",
            )

        self.assertEqual(referenced, {p.resolve() for p in manifest_files})
        self.assertEqual(total_entries, 1447)

    def test_desktop_and_gate_installer_systemd_units_spdx_and_hardening(self) -> None:
        unit_files = [
            DESKTOP_DIR / "wcos-npp-check.service",
            GATE_DIR / "wcos-installer-gate.service",
        ]
        for up in unit_files:
            txt = up.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"{up.name} missing SPDX")
            self.assertIn("[Unit]", txt)
            self.assertIn("[Service]", txt)
            self.assertIn("Type=oneshot", txt)
            self.assertIn("Before=wcos-selftest.service", txt)
            self.assertRegex(txt, r"^TimeoutStartSec=\d+$" if False else r"(?m)^TimeoutStartSec=\d+$")
            self.assertRegex(txt, r"(?m)^ExecStart=/usr/bin/python3\b")
            self.assertIsNone(FORBIDDEN_URL.search(txt), f"{up.name} contains URL")
            self.assertNotIn("/home/", txt, f"{up.name} contains personal /home/ path")

        # gate_installer unit isolates Python (-I -B) and depends on security broker + dbus
        gate_txt = (GATE_DIR / "wcos-installer-gate.service").read_text(encoding="utf-8")
        self.assertIn("python3 -u -I -B", gate_txt)
        self.assertIn("wcos-security-broker.service", gate_txt)

    def test_desktop_and_gate_installer_python_spdx_zero_network_and_safe_paths(self) -> None:
        py_files = [
            DESKTOP_DIR / "guest_npp.py",
            DESKTOP_DIR / "npp_desktop_test.py",
            GATE_DIR / "guest_installer_gate.py",
            GATE_DIR / "installer_gate_test.py",
        ]
        with tempfile.TemporaryDirectory() as td:
            for p in py_files:
                txt = p.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier:", txt[:300], f"{p.name} missing SPDX")
                self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{p.name} imports network library")
                self.assertIsNone(FORBIDDEN_INET_CREATE.search(txt), f"{p.name} creates AF_INET socket")
                self.assertNotIn("curl ", txt, f"{p.name} invokes curl")
                self.assertNotIn("wget ", txt, f"{p.name} invokes wget")
                py_compile.compile(str(p), cfile=str(pathlib.Path(td) / (p.stem + ".pyc")), doraise=True)

        # Verify guest_npp.py only creates AF_UNIX sockets
        npp_txt = (DESKTOP_DIR / "guest_npp.py").read_text(encoding="utf-8")
        self.assertIn("socket.AF_UNIX", npp_txt)

        # Verify all tracked non-manifest files in both subtrees carry strict SPDX
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat/apps/desktop", "compat/apps/gate_installer"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertEqual(len(tracked), 6)
        for rel in tracked:
            head = (REPO / rel).read_text(encoding="utf-8", errors="replace")[:300]
            self.assertIn("SPDX-License-Identifier:", head, f"{rel} missing SPDX")


if __name__ == "__main__":
    unittest.main()
