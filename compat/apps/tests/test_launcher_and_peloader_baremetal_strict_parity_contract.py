#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
compat/launcher/{firstboot_migrate,installer_preflight,live_compat_check,
phase5_compat_preflight,profile_bridge,wcos_d3d,wcos_firstboot}.py and
compat/peloader/tools/corpus_coverage.py.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO / "compat" / "launcher"

TARGET_MODULES = [
    "compat/launcher/firstboot_migrate.py",
    "compat/launcher/installer_preflight.py",
    "compat/launcher/live_compat_check.py",
    "compat/launcher/phase5_compat_preflight.py",
    "compat/launcher/profile_bridge.py",
    "compat/launcher/wcos_d3d.py",
    "compat/launcher/wcos_firstboot.py",
    "compat/peloader/tools/corpus_coverage.py",
]

WRITER_MODULES = {
    "compat/launcher/firstboot_migrate.py",
    "compat/launcher/phase5_compat_preflight.py",
    "compat/launcher/profile_bridge.py",
    "compat/launcher/wcos_firstboot.py",
    "compat/peloader/tools/corpus_coverage.py",
}

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "httpx", "aiohttp", "ftplib", "socket"}


def _load(rel: str):
    p = REPO / rel
    if str(LAUNCHER_DIR) not in sys.path:
        sys.path.insert(0, str(LAUNCHER_DIR))
    name = "wcos_parity4_" + p.stem
    spec = importlib.util.spec_from_file_location(name, p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CompatLauncherAndPeloaderBareMetalParityContract(unittest.TestCase):
    def test_01_spdx_zero_network_and_static_parity_markers(self) -> None:
        for rel in TARGET_MODULES:
            p = REPO / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            text = p.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIn("0o444", text, f"{rel} missing 0o000 unreadable-file refusal")
            self.assertIn('replace("\\\\", "/")', text, f"{rel} missing backslash traversal normalization")
            self.assertIn("_scrub_user_path", text, f"{rel} missing unified PII path scrubber")
            if rel in WRITER_MODULES:
                self.assertIn("0o222", text, f"{rel} missing 0o555 read-only dir check")
                self.assertIn("ST_RDONLY", text, f"{rel} missing ST_RDONLY mount check")
            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)

    def test_02_readonly_ancestor_refusal_with_zero_residue(self) -> None:
        pb = _load("compat/launcher/profile_bridge.py")
        wf = _load("compat/launcher/wcos_firstboot.py")
        cc = _load("compat/peloader/tools/corpus_coverage.py")

        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o700)
            os.chmod(ro, 0o555)
            try:
                nested = ro / "sub" / "nested"
                with self.assertRaises(pb.BridgeError):
                    pb.apply_logpixels_reg(ro, 96)
                with self.assertRaises(wf.PrefixError):
                    wf._atomic_write_text(nested / "stamp.txt", "ok\n")
                with self.assertRaises(PermissionError):
                    cc._atomic_write_text(nested / "cov.md", "# ok\n")
                self.assertEqual(list(ro.iterdir()), [], "read-only parent must have zero residue")
            finally:
                os.chmod(ro, 0o700)

    def test_03_unreadable_0000_files_and_backslash_traversal_refused(self) -> None:
        ip = _load("compat/launcher/installer_preflight.py")
        cc = _load("compat/peloader/tools/corpus_coverage.py")
        d3 = _load("compat/launcher/wcos_d3d.py")

        with tempfile.TemporaryDirectory() as td:
            f0 = pathlib.Path(td) / "sample.exe"
            f0.write_bytes(b"MZ" + b"\x00" * 128)
            os.chmod(f0, 0o000)
            try:
                res = ip.classify_installer(str(f0))
                self.assertFalse(res.get("ok"), "0o000 installer must fail closed")
                with self.assertRaises((OSError, ValueError)):
                    cc._read_regular_bytes(f0, "test")
            finally:
                os.chmod(f0, 0o600)

        bad = "foo\\..\\bar"
        with self.assertRaises(ValueError):
            cc._assert_safe_path(bad, "test")
        self.assertNotEqual(d3.main(["--hwcheck", bad]), 0)

    def test_04_posix_and_windows_pii_scrub_parity(self) -> None:
        samples = [
            "/home/sampleuser/wcos/a.json",
            "/Users/sampleuser/Desktop/a.json",
            "/run/media/sampleuser/USB/a.json",
            "/mnt/sampleuser/a.json",
            "C:\\Users\\sampleuser\\AppData\\a.json",
        ]
        for rel in TARGET_MODULES:
            mod = _load(rel)
            for s in samples:
                scrubbed = mod._scrub_user_path(s)
                self.assertNotIn("sampleuser", scrubbed, f"{rel} leaked user in {scrubbed!r}")


if __name__ == "__main__":
    unittest.main()
