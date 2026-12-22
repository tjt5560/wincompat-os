#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and contract tests for wcos-update-install systemd units and Security packaging hooks.

Covers:
- wcos-update-install.service hardening (no network, PrivateTmp=disconnected, no User= so the
  sandboxed engine health-check can drop caps, valid ExecStart flags, broker reload hook).
- wcos-update-install.path and wcos-update-check.path triggers matching Python constants.
- wcos-update-check.service and tmpfiles.conf agreement with the installer.
- packaging.json manifest and install-extras.sh staging (default + --with-open-gate, ensuring
  the DN-0005 scan-on-open gate ships disabled and unenabled by default).
"""
from __future__ import annotations

import configparser
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
SD = os.path.join(SP, "systemd")
sys.path.insert(0, SP)

import wcos_update_check as uc  # noqa: E402
import wcos_update_install as ui  # noqa: E402


def _read_unit(name: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None)
    cp.optionxform = str
    with open(os.path.join(SD, name), "r", encoding="utf-8") as f:
        cp.read_file(f)
    return cp


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


class TestUpdateInstallUnits(unittest.TestCase):
    def test_install_service_hardening_and_no_network(self):
        cp = _read_unit("wcos-update-install.service")
        s = cp["Service"]
        self.assertEqual(s["Type"], "oneshot")
        self.assertEqual(s["Slice"], "system.slice")
        self.assertNotIn("User", s, "no User= so the engine health check can drop caps inside its sandbox")
        self.assertEqual(s["Group"], "wcos-users")
        self.assertEqual(s["UMask"], "0022")
        self.assertEqual(s["StateDirectory"], "wcos-update-install")
        self.assertEqual(s["StateDirectoryMode"], "0750")
        # Strictly no network access
        self.assertEqual(s["RestrictAddressFamilies"], "AF_UNIX")
        for k, v in {
            "NoNewPrivileges": "yes",
            "ProtectSystem": "strict",
            "ProtectHome": "yes",
            "PrivateTmp": "disconnected",
            "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes",
            "ProtectKernelLogs": "yes",
            "ProtectControlGroups": "yes",
            "ProtectClock": "yes",
            "ProtectHostname": "yes",
            "RestrictRealtime": "yes",
            "RestrictSUIDSGID": "yes",
            "LockPersonality": "yes",
            "SystemCallArchitectures": "native",
            "MemoryDenyWriteExecute": "yes",
        }.items():
            self.assertEqual(s.get(k), v, k)
        self.assertEqual(set(s["RestrictNamespaces"].split()), {"net", "user"})
        rw = set(s["ReadWritePaths"].split())
        self.assertIn("-/var/lib/wcos/security", rw)
        self.assertIn("-/var/lib/wcos-update-check", rw)

    def test_install_service_execstart_and_reload(self):
        cp = _read_unit("wcos-update-install.service")
        s = cp["Service"]
        argv = shlex.split(s["ExecStart"])
        self.assertEqual(argv[:4], ["/usr/bin/python3", "-I", "-B", "/usr/lib/wcos/security/wcos_update_install.py"])
        self.assertIn("--status-file", argv)
        self.assertEqual(argv[argv.index("--status-file") + 1], "/var/lib/wcos-update-install/status.json")
        self.assertEqual(
            s["ExecStartPost"],
            "/usr/bin/systemctl try-reload-or-restart wcos-security-broker.service",
        )

    def test_path_units_match_code_constants(self):
        ip = _read_unit("wcos-update-install.path")
        self.assertEqual(ip["Path"]["PathExists"], os.path.join(ui.DOWNLOAD_DIR, "ready"))
        self.assertEqual(ip["Install"]["WantedBy"], "paths.target")

        cp = _read_unit("wcos-update-check.path")
        self.assertEqual(cp["Path"]["PathExists"], os.path.join(uc.SETTING_DIR, uc.REQUEST_NAME))
        self.assertEqual(cp["Install"]["WantedBy"], "paths.target")

    def test_check_service_and_tmpfiles_agree_with_installer(self):
        cs = _read_unit("wcos-update-check.service")["Service"]
        self.assertEqual(cs["User"], "wcos-update")
        self.assertEqual(cs["Group"], "wcos-users")
        self.assertEqual(cs["PrivateTmp"], "disconnected")
        argv = shlex.split(cs["ExecStart"])
        self.assertIn("--download-dir", argv)
        self.assertEqual(argv[argv.index("--download-dir") + 1], ui.DOWNLOAD_DIR)
        self.assertIn(f"-{uc.SETTING_DIR}", cs["ReadWritePaths"].split())

        tmpfiles = _read_text(os.path.join(SD, "wcos-update-check.tmpfiles.conf"))
        self.assertIn(f"d {uc.STORE} 0755 root root -", tmpfiles)
        self.assertIn(f"d {uc.SETTING_DIR} 2770 root wcos-users -", tmpfiles)


class TestPackagingHooks(unittest.TestCase):
    def test_manifest_files_exist_and_gate_is_disabled(self):
        manifest = json.loads(_read_text(os.path.join(SP, "packaging.json")))
        self.assertEqual(manifest["schema"], 1)
        comps = manifest["components"]
        self.assertTrue(comps["update_installer"]["enabled_by_default"])
        self.assertFalse(comps["open_gate"]["enabled_by_default"])
        self.assertEqual(comps["open_gate"]["enable_units"], [])
        self.assertEqual(
            set(comps["update_installer"]["enable_units"]),
            {"wcos-update-check.path", "wcos-update-install.path"},
        )
        for comp in comps.values():
            for entry in comp["files"]:
                src = os.path.join(SP, entry["src"])
                self.assertTrue(os.path.isfile(src), entry["src"])
                self.assertTrue(entry["dest"].startswith("/"), entry["dest"])
        gate_cfg = json.loads(_read_text(os.path.join(SP, "dbus", "open-gate.json")))
        self.assertIs(gate_cfg["enabled"], False)
        gate_unit = _read_unit("wcos-open-gate.service")
        self.assertNotIn("Install", gate_unit, "wcos-open-gate.service must not have an [Install] section while off by default")

    def test_install_extras_default_stages_update_installer_only(self):
        manifest = json.loads(_read_text(os.path.join(SP, "packaging.json")))
        with tempfile.TemporaryDirectory(prefix="wcos-stage-") as root:
            cp = subprocess.run(
                [os.path.join(SP, "install-extras.sh"), root],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            for entry in manifest["components"]["update_installer"]["files"]:
                dst = os.path.join(root, entry["dest"].lstrip("/"))
                self.assertTrue(os.path.isfile(dst), dst)
                self.assertEqual(_sha256(dst), _sha256(os.path.join(SP, entry["src"])))
                self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode), int(entry["mode"], 8))
            for entry in manifest["components"]["open_gate"]["files"]:
                dst = os.path.join(root, entry["dest"].lstrip("/"))
                self.assertFalse(os.path.exists(dst), f"open_gate file should not be staged without flag: {dst}")

    def test_install_extras_with_open_gate_keeps_it_disabled(self):
        manifest = json.loads(_read_text(os.path.join(SP, "packaging.json")))
        with tempfile.TemporaryDirectory(prefix="wcos-stage-") as root:
            cp = subprocess.run(
                [os.path.join(SP, "install-extras.sh"), root, "--with-open-gate"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            for comp in manifest["components"].values():
                for entry in comp["files"]:
                    dst = os.path.join(root, entry["dest"].lstrip("/"))
                    self.assertTrue(os.path.isfile(dst), dst)
                    self.assertEqual(_sha256(dst), _sha256(os.path.join(SP, entry["src"])))
                    self.assertEqual(stat.S_IMODE(os.stat(dst).st_mode), int(entry["mode"], 8))
            staged_cfg = json.loads(_read_text(os.path.join(root, "etc/wcos/security/open-gate.json")))
            self.assertIs(staged_cfg["enabled"], False)
            # Ensure no systemd .wants directory enables wcos-open-gate.service
            for dirpath, _dirs, files in os.walk(root):
                if ".wants" in dirpath:
                    self.assertNotIn("wcos-open-gate.service", files)


if __name__ == "__main__":
    unittest.main()
