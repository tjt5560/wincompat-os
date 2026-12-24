#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only schema & CLI parity contract between Compat producers and Shell Wave 6 consumers.

Verifies `shell/native/src/setup_migration.rs` (P7-38) and
`shell/native/src/controller_launcher.rs` (P7-36) against live
`compat/apps/compat_cli.py` JSON output and
`docs/compat/PHASE7_SETUP_AND_CONTROLLER_CONTRACT.md`.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import app_installer  # noqa: E402

COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
CONTRACT_DOC = REPO_ROOT / "docs" / "compat" / "PHASE7_SETUP_AND_CONTROLLER_CONTRACT.md"
SHELL_SETUP_RS = REPO_ROOT / "shell" / "native" / "src" / "setup_migration.rs"
SHELL_CTRL_RS = REPO_ROOT / "shell" / "native" / "src" / "controller_launcher.rs"


def _write_fake_pe(path: Path) -> Path:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    path.write_bytes(bytes(dos) + b"PE\x00\x00" + struct.pack("<H", 0x8664) + b"\x00" * 18)
    return path


class TestPhase7ShellSchemaParityContract(unittest.TestCase):
    def test_p7_38_setup_manifest_producer_consumer_parity(self) -> None:
        rs = SHELL_SETUP_RS.read_text(encoding="utf-8")
        doc = CONTRACT_DOC.read_text(encoding="utf-8")
        self.assertIn('SETUP_MANIFEST_SCHEMA: &str = "wcos-compat-setup-manifest-v1"', rs)
        for token in (
            '"manifest"',
            '"export"',
            '"--output"',
            '"validate"',
            '"restore"',
            '"--dry-run"',
            '"--overwrite"',
            '"offline_only"',
            '"telemetry_enabled"',
            '"contains_binaries"',
            '"integrity_sha256"',
            '"source_filename"',
            '"source_sha256"',
            '"standalone_profiles"',
        ):
            self.assertIn(token, rs, f"missing {token} in setup_migration.rs")
        self.assertIn("wcos-compat-setup-manifest-v1", doc)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            desk = root / "desk"
            exe = _write_fake_pe(root / "7za.exe")
            app_installer.install_app(
                app_id="7zip-7za-x64-26.06",
                display_name="7-Zip command line (7za)",
                source_exe=exe,
                state_root=st,
                desktop_dir=desk,
                scan_hook=lambda p: (True, "clean"),
            )
            out_file = root / "setup.json"
            proc = subprocess.run(
                [sys.executable, str(COMPAT_CLI), "manifest", "--state-root", str(st), "export", "--output", str(out_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], "wcos-compat-setup-manifest-v1")
            self.assertIs(payload["offline_only"], True)
            self.assertIs(payload["telemetry_enabled"], False)
            self.assertIs(payload["contains_binaries"], False)
            self.assertEqual(len(payload["integrity_sha256"]), 64)
            self.assertEqual(len(payload["apps"]), 1)
            app = payload["apps"][0]
            for key in ("app_id", "display_name", "arch", "source_filename", "source_sha256"):
                self.assertIn(key, app)
            self.assertEqual(len(app["source_sha256"]), 64)
            self.assertIsInstance(payload["standalone_profiles"], list)

    def test_p7_36_controller_catalog_producer_consumer_parity(self) -> None:
        rs = SHELL_CTRL_RS.read_text(encoding="utf-8")
        doc = CONTRACT_DOC.read_text(encoding="utf-8")
        self.assertIn('CONTROLLER_LAUNCH_SCHEMA: &str = "wcos-controller-launch-v1"', rs)
        self.assertIn('REQUIRED_LAUNCH_VIA: &str = "/usr/bin/wcos-open"', rs)
        for token in (
            '"controller"',
            '"catalog"',
            '"--only-visible"',
            '"offline_only"',
            '"telemetry_enabled"',
            '"gpu_tier"',
            '"detected_controllers"',
            '"items"',
            '"launch_via"',
            '"scanner_enforced"',
            '"launch_argv"',
            '"effective_hud"',
            '"d3d_backend"',
        ):
            self.assertIn(token, rs, f"missing {token} in controller_launcher.rs")
        self.assertIn('{"device_name": "<entry>", "driver_hint": "<driver>"}', doc)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st = root / "state"
            desk = root / "desk"
            inp = root / "by-id"
            inp.mkdir()
            (inp / "usb-Sony_DualSense_Wireless-event-joystick").write_text("", encoding="utf-8")
            exe = _write_fake_pe(root / "7za.exe")
            app_installer.install_app(
                app_id="7zip-7za-x64-26.06",
                display_name="7-Zip command line (7za)",
                source_exe=exe,
                state_root=st,
                desktop_dir=desk,
                scan_hook=lambda p: (True, "clean"),
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_CLI),
                    "controller",
                    "--state-root",
                    str(st),
                    "catalog",
                    "--gpu-tier",
                    "Full",
                    "--input-dir",
                    str(inp),
                    "--only-visible",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "wcos-controller-launch-v1")
            self.assertIs(payload["offline_only"], True)
            self.assertIs(payload["telemetry_enabled"], False)
            self.assertEqual(payload["gpu_tier"], "Full")
            self.assertEqual(
                payload["detected_controllers"],
                [{"device_name": "usb-Sony_DualSense_Wireless-event-joystick", "driver_hint": "hid-playstation"}],
            )
            self.assertEqual(len(payload["items"]), 1)
            item = payload["items"][0]
            self.assertEqual(item["launch_via"], "/usr/bin/wcos-open")
            self.assertIs(item["scanner_enforced"], True)
            self.assertEqual(item["launch_argv"][0], "/usr/bin/wcos-open")
            for key in (
                "app_id",
                "display_name",
                "sort_category",
                "show_in_big_screen",
                "fullscreen_mode",
                "controller_profile",
                "effective_hud",
                "d3d_backend",
            ):
                self.assertIn(key, item)


if __name__ == "__main__":
    unittest.main()
