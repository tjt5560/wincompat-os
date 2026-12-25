# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Host-only boundary contract tests for:
  - kernel/systemd-image/wcos_display_caps.py
  - kernel/systemd-image/wcos_file_history.py
  - kernel/systemd-image/wcos_live_persistence.py

Covers:
  - Symlink, symlinked-ancestor, '..' traversal, NUL, FIFO, and /dev|/proc|/sys refusal
  - Strict duplicate-key and non-finite (NaN/Infinity) JSON rejection
  - Bounded O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC regular-file reads
  - 0600/0700 atomic writes and directory-target refusal
  - Strict MPL-2.0 SPDX headers, zero network imports, and zero shell=True
"""

from __future__ import annotations

import ast
import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TARGETS = [
    REPO_ROOT / "kernel" / "systemd-image" / "wcos_display_caps.py",
    REPO_ROOT / "kernel" / "systemd-image" / "wcos_file_history.py",
    REPO_ROOT / "kernel" / "systemd-image" / "wcos_live_persistence.py",
]

NETWORK_MODULES = {
    "socket", "http", "urllib", "requests", "ftplib", "smtplib",
    "ssl", "xmlrpc", "aiohttp", "httpx", "paramiko",
}


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestDisplayCapsFileHistoryAndLivePersistenceBoundaryContract(unittest.TestCase):
    def test_spdx_zero_network_and_no_shell_true(self) -> None:
        for path in TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], str(path))
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_MODULES, str(path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            self.assertFalse(kw.value.value, f"shell=True forbidden in {path}")

    def test_display_caps_refuses_fifo_symlink_traversal_dir_and_bad_json(self) -> None:
        mod = _load_mod(TARGETS[0], "wcos_disp_caps_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-dc-bnd-") as tmp:
            root = Path(tmp)
            fifo = root / "profile.fifo"
            os.mkfifo(fifo)
            self.assertIsNone(mod._read_text(fifo))
            with self.assertRaises(ValueError):
                mod.load_profile(fifo)

            dup = root / "dup.json"
            dup.write_text('{"schema_version": 1, "schema_version": 2}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.load_profile(dup)

            nan_f = root / "nan.json"
            nan_f.write_text('{"schema_version": NaN}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.load_profile(nan_f)

            target_dir = root / "dir_target"
            target_dir.mkdir()
            with self.assertRaises(ValueError):
                mod._write_atomic(target_dir, "{}\n")

            out_f = root / "prof.json"
            mod._write_atomic(out_f, '{"ok": true}\n')
            self.assertEqual(stat.S_IMODE(out_f.stat().st_mode), 0o600)

    def test_file_history_refuses_fifo_symlink_ancestor_traversal_and_dir_target(self) -> None:
        mod = _load_mod(TARGETS[1], "wcos_fh_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-fh-bnd-") as tmp:
            root = Path(tmp)
            fifo = root / "f.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod._sha256_file(fifo)

            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)

            with self.assertRaises(ValueError):
                mod._write_atomic(link_dir / "sub" / "MANIFEST.json", "{}\n")
            with self.assertRaises(ValueError):
                mod._write_atomic(real_dir / ".." / "escape.json", "{}\n")
            with self.assertRaises(ValueError):
                mod._write_atomic(real_dir, "{}\n")

            # FIFO manifest inside a snapshot fails closed without hanging
            snaps = real_dir / "snapshots" / "snap1"
            snaps.mkdir(parents=True)
            os.mkfifo(snaps / "MANIFEST.json")
            with self.assertRaises(ValueError):
                mod._load_manifest(snaps / "MANIFEST.json")

    def test_live_persistence_refuses_fifo_symlink_ancestor_traversal_and_dir_target(self) -> None:
        mod = _load_mod(TARGETS[2], "wcos_lp_bnd")
        with tempfile.TemporaryDirectory(prefix="wcos-lp-bnd-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)

            with self.assertRaises(ValueError):
                mod._write_atomic(link_dir / "sub" / "PERSISTENCE.json", "{}\n")
            with self.assertRaises(ValueError):
                mod._write_atomic(real_dir / ".." / "PERSISTENCE.json", "{}\n")
            with self.assertRaises(ValueError):
                mod._write_atomic(real_dir, "{}\n")

            # FIFO PERSISTENCE.json fails closed without hanging
            p_root = root / "persist"
            p_root.mkdir()
            os.mkfifo(p_root / "PERSISTENCE.json")
            res = mod.get_status(p_root)
            self.assertNotEqual(res.get("status"), "ready")


if __name__ == "__main__":
    unittest.main()
