#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 7 Kernel Wave 4 (P7-39 Live USB persistence + P7-40 HDR/VRR)."""
from __future__ import annotations

import ast
import json
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
PERSIST_CLI = ROOT / "kernel" / "systemd-image" / "wcos_live_persistence.py"
DISP_CLI = ROOT / "kernel" / "systemd-image" / "wcos_display_caps.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "httpx",
    "aiohttp",
}


class TestPhase7KernelWave4(unittest.TestCase):
    def test_live_persistence_init_status_cmdline_and_confirmed_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proot = pathlib.Path(td) / "wcos-persist"

            # Uninitialized status
            st0 = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json", "status"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(st0.returncode, 0, st0.stderr)
            self.assertEqual(json.loads(st0.stdout)["status"], "uninitialized")

            # Init encrypted persistence
            init = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json",
                 "init", "--encrypted", "--size-mib", "2048"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            idata = json.loads(init.stdout)
            self.assertTrue(idata["metadata"]["encrypted"])
            self.assertTrue(idata["metadata"]["internal_disks_untouched"])
            self.assertEqual(stat.S_IMODE((proot / "PERSISTENCE.json").stat().st_mode), 0o600)

            # Write a user file inside upper/home
            saved = proot / "upper" / "home" / "note.txt"
            saved.write_text("persisted across reboot\n", encoding="utf-8")

            # Cmdline includes luks flag and partuuid; ephemeral bypasses persistence
            cmd = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json", "boot-cmdline"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cmd.returncode, 0, cmd.stderr)
            self.assertIn("wcos.persist=1", json.loads(cmd.stdout)["cmdline"])
            self.assertIn("wcos.persist_luks=1", json.loads(cmd.stdout)["cmdline"])

            eph = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json",
                 "boot-cmdline", "--ephemeral"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(json.loads(eph.stdout)["cmdline"], "wcos.persist=0")

            # Reset without --confirm fails closed
            bad_rst = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json", "reset"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad_rst.returncode, 1)
            self.assertTrue(saved.exists())

            # Confirmed reset wipes upper/ cleanly
            ok_rst = subprocess.run(
                [sys.executable, str(PERSIST_CLI), "--persist-root", str(proot), "--json", "reset", "--confirm"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok_rst.returncode, 0, ok_rst.stderr)
            self.assertFalse(saved.exists())
            self.assertTrue((proot / "upper" / "home").is_dir())

    def test_live_persistence_rejects_system_root(self) -> None:
        r = subprocess.run(
            [sys.executable, str(PERSIST_CLI), "--persist-root", "/etc", "--json", "init"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 1)
        self.assertIn("protected system root", json.loads(r.stdout)["error"])

    def test_display_caps_probe_and_fail_closed_vrr_hdr_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            drm = pathlib.Path(td) / "drm"
            dp1 = drm / "card0-DP-1"
            virt = drm / "card0-Virtual-1"
            dp1.mkdir(parents=True)
            virt.mkdir(parents=True)

            (dp1 / "status").write_text("connected\n", encoding="utf-8")
            (dp1 / "modes").write_text("2560x1440\n1920x1080\n", encoding="utf-8")
            (dp1 / "vrr_capable").write_text("1\n", encoding="utf-8")
            (dp1 / "max_bpc").write_text("10\n", encoding="utf-8")
            (dp1 / "hdr_output_metadata").write_text("supported\n", encoding="utf-8")

            (virt / "status").write_text("connected\n", encoding="utf-8")
            (virt / "modes").write_text("1280x800\n", encoding="utf-8")
            (virt / "vrr_capable").write_text("1\n", encoding="utf-8")  # ignored for virtual display

            p = subprocess.run(
                [sys.executable, str(DISP_CLI), "--drm-root", str(drm), "--json", "probe"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            pdata = json.loads(p.stdout)
            self.assertEqual(pdata["connected_count"], 2)
            by_out = {o["output"]: o for o in pdata["outputs"]}
            self.assertTrue(by_out["DP-1"]["vrr_capable"])
            self.assertTrue(by_out["DP-1"]["hdr_capable"])
            self.assertFalse(by_out["Virtual-1"]["vrr_capable"])
            self.assertFalse(by_out["Virtual-1"]["hdr_capable"])

            prof_file = pathlib.Path(td) / "display-profile.json"
            ok = subprocess.run(
                [sys.executable, str(DISP_CLI), "--drm-root", str(drm), "--json",
                 "set-profile", "--profile-file", str(prof_file),
                 "--output", "DP-1", "--vrr", "auto", "--hdr", "on"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(stat.S_IMODE(prof_file.stat().st_mode), 0o640)

            # Virtual display refuses VRR/HDR fail-closed
            bad = subprocess.run(
                [sys.executable, str(DISP_CLI), "--drm-root", str(drm), "--json",
                 "set-profile", "--profile-file", str(prof_file),
                 "--output", "Virtual-1", "--vrr", "on", "--hdr", "off"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("does not support VRR", json.loads(bad.stdout)["error"])

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        for p in (PERSIST_CLI, DISP_CLI, pathlib.Path(__file__).resolve()):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            py_compile.compile(str(p), doraise=True)
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
