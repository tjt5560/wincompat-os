#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
compat/apps/{gen_compat_center,setup_manifest,tester_bundle}.py and
compat/launcher/guest/child-start/watch_opens.py.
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
APPS_DIR = REPO / "compat" / "apps"

TARGET_MODULES = {
    "compat/apps/gen_compat_center.py": "MPL-2.0",
    "compat/apps/setup_manifest.py": "MPL-2.0",
    "compat/apps/tester_bundle.py": "MPL-2.0",
    "compat/launcher/guest/child-start/watch_opens.py": "MIT",
}

WRITER_MODULES = {
    "compat/apps/gen_compat_center.py",
    "compat/apps/setup_manifest.py",
    "compat/apps/tester_bundle.py",
}

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "httpx", "aiohttp", "ftplib", "socket"}


def _load(rel: str):
    p = REPO / rel
    if str(APPS_DIR) not in sys.path:
        sys.path.insert(0, str(APPS_DIR))
    name = "wcos_parity5_" + p.stem
    spec = importlib.util.spec_from_file_location(name, p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CompatFinalWaveBareMetalParityContract(unittest.TestCase):
    def test_01_spdx_zero_network_and_static_parity_markers(self) -> None:
        for rel, expected_spdx in TARGET_MODULES.items():
            p = REPO / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            text = p.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:3])
            self.assertIn(f"SPDX-License-Identifier: {expected_spdx}", head, rel)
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
        gc = _load("compat/apps/gen_compat_center.py")
        sm = _load("compat/apps/setup_manifest.py")
        tb = _load("compat/apps/tester_bundle.py")

        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o700)
            os.chmod(ro, 0o555)
            try:
                nested = ro / "sub" / "nested"
                with self.assertRaises(PermissionError):
                    gc._atomic_write_text(nested / "compat_center.json", "{}\n")
                with self.assertRaises(sm.ManifestError):
                    sm._atomic_write_json(nested / "manifest.json", {"ok": True})
                with self.assertRaises(PermissionError):
                    tb._atomic_write_bytes(nested / "guide.md", b"# ok\n")
                self.assertEqual(list(ro.iterdir()), [], "read-only parent must have zero residue")
            finally:
                os.chmod(ro, 0o700)

    def test_03_unreadable_0000_files_and_backslash_traversal_refused(self) -> None:
        gc = _load("compat/apps/gen_compat_center.py")
        sm = _load("compat/apps/setup_manifest.py")
        tb = _load("compat/apps/tester_bundle.py")
        wo = _load("compat/launcher/guest/child-start/watch_opens.py")

        with tempfile.TemporaryDirectory() as td:
            f0 = pathlib.Path(td) / "sample.json"
            f0.write_text("{}\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            try:
                with self.assertRaises((OSError, ValueError)):
                    gc._read_safe_text(f0, "test")
                with self.assertRaises((OSError, sm.ManifestError)):
                    sm.load_manifest(f0)
                with self.assertRaises(ValueError):
                    tb._read_regular_bytes(f0, "test")
                with self.assertRaises((OSError, ValueError)):
                    wo._assert_safe_watch_path(str(f0))
            finally:
                os.chmod(f0, 0o600)

        bad_p = pathlib.Path("foo\\..\\bar")
        with self.assertRaises(ValueError):
            gc._assert_safe_fs_path(bad_p, "test")
        with self.assertRaises(sm.ManifestError):
            sm._assert_safe_path(bad_p, allow_missing=True)
        with self.assertRaises(ValueError):
            tb._check_safe_path_boundary(bad_p, "test")
        with self.assertRaises(ValueError):
            wo._assert_safe_watch_path("foo\\..\\bar")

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
