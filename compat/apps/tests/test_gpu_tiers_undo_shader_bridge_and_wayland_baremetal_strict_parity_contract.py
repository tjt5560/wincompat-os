#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
compat/apps/{gpu_tiers,prefix_undo,shader_cache,triage_bridge,wayland_readiness}.py.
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

TARGET_MODULES = [
    "compat/apps/gpu_tiers.py",
    "compat/apps/prefix_undo.py",
    "compat/apps/shader_cache.py",
    "compat/apps/triage_bridge.py",
    "compat/apps/wayland_readiness.py",
]

WRITER_MODULES = {
    "compat/apps/prefix_undo.py",
    "compat/apps/shader_cache.py",
    "compat/apps/triage_bridge.py",
}

FORBIDDEN_NET_IMPORTS = {"urllib", "urllib3", "requests", "http", "httpx", "aiohttp", "ftplib", "socket"}


def _load(rel: str):
    p = REPO / rel
    if str(APPS_DIR) not in sys.path:
        sys.path.insert(0, str(APPS_DIR))
    name = "wcos_parity3_" + p.stem
    spec = importlib.util.spec_from_file_location(name, p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CompatThirdWaveBareMetalParityContract(unittest.TestCase):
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
        pu = _load("compat/apps/prefix_undo.py")
        sc = _load("compat/apps/shader_cache.py")
        tb = _load("compat/apps/triage_bridge.py")

        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro_usb"
            ro.mkdir(mode=0o700)
            os.chmod(ro, 0o555)
            try:
                nested = ro / "sub" / "nested"
                with self.assertRaises(pu.UndoError):
                    pu._atomic_write_json(nested / "manifest.json", {"ok": True})
                with self.assertRaises(sc.ShaderCacheError):
                    sc._atomic_write_json(nested / "stamp.json", {"ok": True})
                with self.assertRaises(PermissionError):
                    tb._write_atomic_0600(nested / "triage.json", "{}\n")
                self.assertEqual(list(ro.iterdir()), [], "read-only parent must have zero residue")
            finally:
                os.chmod(ro, 0o700)

    def test_03_unreadable_0000_files_refused_fail_closed(self) -> None:
        gt = _load("compat/apps/gpu_tiers.py")
        pu = _load("compat/apps/prefix_undo.py")
        sc = _load("compat/apps/shader_cache.py")
        tb = _load("compat/apps/triage_bridge.py")
        wr = _load("compat/apps/wayland_readiness.py")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f0 = root / "sample.json"
            f0.write_text("{}\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            stamp = root / "driver_stamp.json"
            stamp.write_text('{"driver_stamp":"mesa"}\n', encoding="utf-8")
            os.chmod(stamp, 0o000)
            try:
                with self.assertRaises(ValueError):
                    gt.read_hwcheck_report(f0)
                with self.assertRaises(pu.UndoError):
                    pu._read_manifest_json(f0)
                with self.assertRaises(sc.ShaderCacheError):
                    sc._read_driver_stamp(root)
                with self.assertRaises(tb.BridgeError):
                    tb._read_safe_regular_json(f0, max_bytes=4096, label="test")
                with self.assertRaises((OSError, ValueError)):
                    wr._read_regular_bytes_bounded(f0, "test")
            finally:
                os.chmod(f0, 0o600)
                os.chmod(stamp, 0o600)

    def test_04_backslash_traversal_and_pii_scrub_parity(self) -> None:
        gt = _load("compat/apps/gpu_tiers.py")
        pu = _load("compat/apps/prefix_undo.py")
        sc = _load("compat/apps/shader_cache.py")
        tb = _load("compat/apps/triage_bridge.py")
        wr = _load("compat/apps/wayland_readiness.py")

        bad = pathlib.Path("foo\\..\\bar")
        with self.assertRaises(ValueError):
            gt.read_hwcheck_report(bad)
        with self.assertRaises(pu.UndoError):
            pu._assert_safe_path(bad, allow_missing=True)
        with self.assertRaises(sc.ShaderCacheError):
            sc._assert_safe_path(bad, allow_missing=True)
        with self.assertRaises(tb.BridgeError):
            tb._check_not_system_path(bad, "test")
        with self.assertRaises(ValueError):
            wr._assert_safe_host_path(bad, "test")

        samples = [
            "/home/sampleuser/wcos/a.json",
            "/Users/sampleuser/Desktop/a.json",
            "/run/media/sampleuser/USB/a.json",
            "C:\\Users\\sampleuser\\AppData\\a.json",
        ]
        for mod in (gt, pu, sc, tb, wr):
            for s in samples:
                scrubbed = mod._scrub_user_path(s)
                self.assertNotIn("sampleuser", scrubbed, f"{mod.__name__} leaked user in {scrubbed!r}")


if __name__ == "__main__":
    unittest.main()
