# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for:
  - testing/smoke/data_partition_layout.py
  - testing/smoke/desktop_screenshot.py
  - testing/smoke/desktop_window.py
  - testing/smoke/network_quiet.py

Covers missing/corrupt input artifacts, 0o555 read-only output/verdict dirs
with zero partial files, zero Python tracebacks, and AST-verified zero
network imports.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
DATA_LAYOUT = REPO_ROOT / "testing" / "smoke" / "data_partition_layout.py"
DESKTOP_SHOT = REPO_ROOT / "testing" / "smoke" / "desktop_screenshot.py"
DESKTOP_WIN = REPO_ROOT / "testing" / "smoke" / "desktop_window.py"
NET_QUIET = REPO_ROOT / "testing" / "smoke" / "network_quiet.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "requests",
    "httpx",
    "aiohttp",
})


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class DataPartitionDesktopAndNetworkQuietFailClosedStrictParityContractTest(unittest.TestCase):
    def test_zero_network_client_imports_across_all_four_scripts(self) -> None:
        # Note: desktop_screenshot.py and desktop_window.py use UNIX domain sockets
        # only for local QEMU QMP; verify zero HTTP/URL/client imports across all four.
        for p in (DATA_LAYOUT, DESKTOP_SHOT, DESKTOP_WIN, NET_QUIET):
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, str(p))
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(p))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, str(p))
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(p))

    def test_data_partition_layout_missing_and_corrupt_image_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Missing image fails closed (exit 1, zero traceback).
            r_miss = _run(DATA_LAYOUT, "--image", str(root / "missing.img"))
            self.assertEqual(r_miss.returncode, 1)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # Corrupt/truncated image in 0o555 read-only dir fails closed with zero partial files.
            ro_dir = root / "ro_img"
            ro_dir.mkdir()
            bad_img = ro_dir / "truncated.img"
            bad_img.write_bytes(b"\x00" * 1024)
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(DATA_LAYOUT, "--image", str(bad_img))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["truncated.img"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_desktop_screenshot_corrupt_verdict_and_readonly_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Missing --verdict-only dir fails closed (exit 1 or 2, zero traceback).
            r_miss = _run(DESKTOP_SHOT, "--verdict-only", str(root / "missing_vdir"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # Corrupt PPM in 0o555 read-only dir fails closed with zero partial files.
            ro_dir = root / "ro_shot"
            ro_dir.mkdir()
            (ro_dir / "desktop.ppm").write_bytes(b"P6\nBADHEADER")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(DESKTOP_SHOT, "--verdict-only", str(ro_dir))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["desktop.ppm"])

                # Atomic write helper into 0o555 dir fails closed with zero partial files.
                spec = importlib.util.spec_from_file_location("wcos_desktop_shot", DESKTOP_SHOT)
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                with self.assertRaises(OSError):
                    mod._write_bytes_atomic_0600(ro_dir / "out.png", b"png", label="out.png")
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["desktop.ppm"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_desktop_window_missing_and_corrupt_verdict_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(DESKTOP_WIN, "--verdict-only", str(root / "missing_win"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_win"
            ro_dir.mkdir()
            (ro_dir / "guest.log").write_text("partial\n", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(DESKTOP_WIN, "--verdict-only", str(ro_dir))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["guest.log"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_network_quiet_missing_and_corrupt_pcap_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(NET_QUIET, "--verdict-only", str(root / "missing_nq"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_nq"
            ro_dir.mkdir()
            (ro_dir / "capture.pcap").write_bytes(b"not-a-pcap")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(NET_QUIET, "--verdict-only", str(ro_dir))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["capture.pcap"])
            finally:
                os.chmod(ro_dir, 0o755)


if __name__ == "__main__":
    unittest.main()
