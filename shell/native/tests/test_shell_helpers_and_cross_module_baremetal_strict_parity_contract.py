#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB strict-parity contract for shell helper/harness
scripts and cross-module wcos-shell + wcos-explorer invariants.
"""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
ATSPI_PY = REPO / "shell" / "native" / "tests" / "atspi_nodes.py"
LIVE_PY = REPO / "shell" / "native" / "tests" / "live_shell_test.py"
PROBE_PY = REPO / "shell" / "native" / "tests" / "probe_window.py"
FONTS_PY = REPO / "shell" / "mockup" / "fonts.py"
SHOT_PY = REPO / "shell" / "mockup" / "screenshot.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestShellHelpersAndCrossModuleBaremetalParity(unittest.TestCase):
    def test_atspi_and_probe_fail_closed_without_tracebacks(self) -> None:
        for cmd in (
            [sys.executable, str(ATSPI_PY)],
            [sys.executable, str(ATSPI_PY), "bad\x07name"],
            [sys.executable, str(PROBE_PY), "--color", "red; } body { display:none"],
            [sys.executable, str(PROBE_PY), "--retitle", "ok", "-5"],
            [sys.executable, str(PROBE_PY), "--title", "bad\x07title"],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 2, f"{cmd} expected rc=2, got {r.returncode}: {r.stderr}")
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("/home/", r.stderr)

    def test_live_shell_test_readonly_and_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-live-bm-") as td:
            root = Path(td)
            ro_dir = root / "ro"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                r = subprocess.run(
                    [sys.executable, str(LIVE_PY), "--out", str(ro_dir / "sub")],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertNotIn("/home/", r.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                ro_dir.chmod(0o755)

            live = _load_mod("wcos_live_bm_check", LIVE_PY)
            unreadable = root / "secret.png"
            unreadable.write_bytes(b"\x89PNG\r\n\x1a\n")
            unreadable.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    live._read_regular_bytes(unreadable)
            finally:
                unreadable.chmod(0o644)
            sym = root / "sym.png"
            sym.symlink_to(unreadable)
            with self.assertRaises(ValueError):
                live._read_regular_bytes(sym)

    def test_mockup_fonts_and_screenshot_baremetal_parity(self) -> None:
        fonts = _load_mod("wcos_fonts_bm_check", FONTS_PY)
        with tempfile.TemporaryDirectory(prefix="wcos-mockup-bm-") as td:
            root = Path(td)
            f0 = root / "font.ttf"
            f0.write_bytes(b"dummy")
            f0.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    fonts._sha256_regular_file(str(f0))
            finally:
                f0.chmod(0o644)
            sym = root / "sym.ttf"
            sym.symlink_to(f0)
            with self.assertRaises(ValueError):
                fonts._sha256_regular_file(str(sym))

            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                r = subprocess.run(
                    [sys.executable, str(SHOT_PY), "--out", str(ro_dir / "run")],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertNotIn("/home/", r.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                ro_dir.chmod(0o755)

    def test_cross_module_rust_spdx_no_unsafe_no_network(self) -> None:
        rs_files = sorted(SHELL_SRC.rglob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 40)
        for path in rs_files:
            src = path.read_text(encoding="utf-8")
            self.assertTrue(
                src.startswith("// SPDX-License-Identifier: MPL-2.0"),
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX",
            )
            self.assertNotIn("unsafe {", src, f"{path.relative_to(REPO)} must not use unsafe")
            for net_tok in ("std::net::TcpStream", "std::net::UdpSocket", "reqwest::"):
                self.assertNotIn(net_tok, src, f"{path.relative_to(REPO)} must stay offline")

    def test_cross_module_wcos_shell_and_wcos_explorer_baremetal_invariants(self) -> None:
        # Both binaries enforce TOCTOU-safe opens and read-only Live USB handling.
        for rel in (
            "events.rs",
            "start.rs",
            "snippets_cheatsheet.rs",
            "settings.rs",
            "fsops.rs",
            "local_files.rs",
        ):
            src = (SHELL_SRC / rel).read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"{rel} missing O_NOFOLLOW")
            self.assertIn(".is_file()", src, f"{rel} missing .is_file()")
        explorer_bin = (SHELL_SRC / "bin" / "wcos-explorer.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", explorer_bin)
        for rel in ("ready.rs", "registry.rs", "snippets_cheatsheet.rs", "personalize.rs"):
            src = (SHELL_SRC / rel).read_text(encoding="utf-8")
            self.assertIn("read-only", src, f"{rel} missing read-only Live USB copy")


if __name__ == "__main__":
    unittest.main()
