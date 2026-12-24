#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only DN-0002, DN-0006, and MINI_PC_TESTING cross-layer parity test.

Verifies alignment across:
  - docs/design-notes/DN-0002-desktop-image.md, build-image.sh, wcos-desktop.service,
    install-desktop.sh, and kernel/preview/check_test_only.py
  - docs/design-notes/DN-0006-app-data-partition.md, build-image.sh, wcos-data-mount,
    10-wcos-privatetmp.conf, and installer/repart.d/40-data.conf
  - docs/MINI_PC_TESTING.md, docs/pc-runner/, testing/smoke/smoke.py, and
    kernel/preview/ bundle/runner tooling
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
DESKTOP_DIR = IMG_DIR / "desktop"
GUEST_DIR = IMG_DIR / "guest"
PREVIEW_DIR = REPO_ROOT / "kernel" / "preview"
REPART_DIR = REPO_ROOT / "installer" / "repart.d"
PC_RUNNER_DIR = REPO_ROOT / "docs" / "pc-runner"

DN0002_DOC = REPO_ROOT / "docs" / "design-notes" / "DN-0002-desktop-image.md"
DN0006_DOC = REPO_ROOT / "docs" / "design-notes" / "DN-0006-app-data-partition.md"
MINI_PC_DOC = REPO_ROOT / "docs" / "MINI_PC_TESTING.md"

BUILD_IMAGE_SH = IMG_DIR / "build-image.sh"
DESKTOP_SERVICE = DESKTOP_DIR / "wcos-desktop.service"
INSTALL_DESKTOP_SH = DESKTOP_DIR / "install-desktop.sh"
DATA_MOUNT_SH = GUEST_DIR / "wcos-data-mount"
PRIVATETMP_CONF = GUEST_DIR / "10-wcos-privatetmp.conf"
CHECK_TEST_ONLY_PY = PREVIEW_DIR / "check_test_only.py"
PACKAGE_PREVIEW_SH = PREVIEW_DIR / "package-vm-preview.sh"
VERIFY_PREVIEW_SH = PREVIEW_DIR / "verify-preview-release.sh"
SMOKE_PY = REPO_ROOT / "testing" / "smoke" / "smoke.py"

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def _read_ini(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    cp.read(path, encoding="utf-8")
    return cp


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDesktopImageDataPartitionAndPCRunnerParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dn0002 = DN0002_DOC.read_text(encoding="utf-8")
        cls.dn0006 = DN0006_DOC.read_text(encoding="utf-8")
        cls.minipc = MINI_PC_DOC.read_text(encoding="utf-8")
        cls.build_sh = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        cls.check_mod = _load_module("wcos_check_test_only_mod", CHECK_TEST_ONLY_PY)

    def test_dn0002_desktop_image_and_release_guard_parity(self) -> None:
        """Verify DN-0002 desktop session, package boundaries, and WCOS-TEST-ONLY release guard."""
        self.assertIn('WCOS_DESKTOP="${WCOS_DESKTOP:-0}"', self.build_sh)
        self.assertIn("WCOS_DESKTOP=1 needs WCOS_WINE=1", self.build_sh)
        self.assertIn("ROOT_LABEL=WCOS-TEST-ONLY", self.build_sh)
        self.assertEqual(self.check_mod.TEST_ONLY_LABEL, "WCOS-TEST-ONLY")

        # Both release packaging and release verification must invoke check_test_only.py.
        self.assertIn("check_test_only.py", PACKAGE_PREVIEW_SH.read_text(encoding="utf-8"))
        self.assertIn("check_test_only.py", VERIFY_PREVIEW_SH.read_text(encoding="utf-8"))

        # Verify wcos-desktop.service matches DN-0002 session contract.
        unit = _read_ini(DESKTOP_SERVICE)
        self.assertEqual(unit.get("Unit", "StartLimitIntervalSec"), "60")
        self.assertEqual(unit.get("Unit", "StartLimitBurst"), "5")
        self.assertEqual(unit.get("Service", "User"), "wcos-user")
        self.assertEqual(unit.get("Service", "PAMName"), "wcos-desktop")
        self.assertEqual(unit.get("Service", "TTYPath"), "/dev/tty1")
        self.assertEqual(unit.get("Service", "StandardInput"), "null")
        self.assertEqual(unit.get("Service", "Restart"), "always")
        self.assertEqual(unit.get("Install", "WantedBy"), "graphical.target")

        svc_text = DESKTOP_SERVICE.read_text(encoding="utf-8")
        for tok in (
            "LIBSEAT_BACKEND=logind",
            "WLR_RENDERER=pixman",
            "GSK_RENDERER=cairo",
            "labwc -C /usr/share/wcos/labwc -S /usr/libexec/wcos/wcos-desktop-session",
        ):
            self.assertIn(tok, svc_text)

        # grim stays out per DN-0002 coordinator ruling; QEMU screendump is used instead.
        pkg_out = subprocess.run(
            ["bash", str(INSTALL_DESKTOP_SH), "--packages"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        pkgs = {p.strip() for p in pkg_out.split(",") if p.strip()}
        self.assertNotIn("grim", pkgs)
        for required_pkg in ("labwc", "libpam-systemd", "dbus-user-session", "libgtk-4-1", "fonts-inter"):
            self.assertIn(required_pkg, pkgs)
        self.assertIn("fonts-dejavu-core", self.build_sh)

        for doc_tok in ("WCOS_DESKTOP=1", "WCOS-TEST-ONLY", "StandardInput=null", "Restart=always", "screendump"):
            self.assertIn(doc_tok, self.dn0002)

    def test_dn0006_app_data_partition_layout_and_mount_parity(self) -> None:
        """Verify DN-0006 partition layout, fixed DATA_UUID, grow/mount contract, and PrivateTmp."""
        self.assertIn('WCOS_DATA="${WCOS_DATA:-0}"', self.build_sh)
        self.assertIn("DEF_ROOT_MB=1920", self.build_sh)
        self.assertIn('ESP_MB="${ESP_MB:-128}"', self.build_sh)
        self.assertIn('DATA_MB="${DATA_MB:-896}"', self.build_sh)
        # 1 + 128 + 1920 + 896 + 1 == 2946 MiB (< 3072 MiB limit).
        self.assertEqual(1 + 128 + 1920 + 896 + 1, 2946)
        self.assertIn("2946 MiB", self.dn0006)
        self.assertIn("3072 MiB", self.dn0006)

        expected_uuid = "0fc63daf-0000-4000-8000-00000000da7a"
        self.assertIn(f'DATA_UUID="{expected_uuid}"', self.build_sh)

        data_repart = _read_ini(REPART_DIR / "40-data.conf")
        self.assertEqual(data_repart.get("Partition", "UUID"), expected_uuid)
        self.assertEqual(data_repart.get("Partition", "FactoryReset"), "no")

        mount_sh = DATA_MOUNT_SH.read_text(encoding="utf-8")
        for tok in (
            expected_uuid,
            'WAIT_SECS="300"',
            'GROW_MIN_MIB="${WCOS_DATA_GROW_MIN_MIB:-64}"',
            "/var/wcos-data",
            "/home",
            "/var/lib/wcos-app",
            "/var/tmp",
            "nosuid,nodev",
            "WCOS-DATA:",
        ):
            self.assertIn(tok, mount_sh, f"wcos-data-mount missing DN-0006 contract token: {tok}")

        # PrivateTmp=disconnected keeps system services running if /var/tmp on app-data fills up.
        pt = _read_ini(PRIVATETMP_CONF)
        self.assertEqual(pt.get("Service", "PrivateTmp"), "disconnected")
        self.assertIn("PrivateTmp=disconnected", self.dn0006)

    def test_mini_pc_testing_and_pc_runner_tooling_parity(self) -> None:
        """Verify MINI_PC_TESTING.md aligns with smoke.py runner flags, pc-runner docs, and preview tooling."""
        for tok in (
            "WSL2",
            "/dev/kvm",
            "Smart App Control",
            "C:\\WCOS-VM\\",
            "--runner",
            "WCOS_RUNNER",
            "WCOS_QEMU_ACCEL",
            "minipc-whpx",
            "minipc-tcg",
            "minipc-kvm",
        ):
            self.assertIn(tok, self.minipc, f"MINI_PC_TESTING.md missing expected token: {tok}")

        smoke_text = SMOKE_PY.read_text(encoding="utf-8")
        for sym in ("--runner", "WCOS_RUNNER", "WCOS_QEMU_ACCEL", "QEMU_ACCEL"):
            self.assertIn(sym, smoke_text, f"smoke.py missing runner/accel flag: {sym}")

        for required_path in (
            PC_RUNNER_DIR / "QUEUE.md",
            PC_RUNNER_DIR / "INSTALL_LOG.md",
            PREVIEW_DIR / "package-vm-preview.sh",
            PREVIEW_DIR / "verify-preview-release.sh",
            PREVIEW_DIR / "run-wcos-vm.sh",
            PREVIEW_DIR / "run-wcos-vm.ps1",
            CHECK_TEST_ONLY_PY,
        ):
            self.assertTrue(required_path.is_file(), f"Missing expected runner/preview file: {required_path}")

    def test_check_test_only_live_unit_behavior(self) -> None:
        """Exercise check_test_only.py against a non-GPT stand-in (pass) and missing file (fail-closed exit 2)."""
        with tempfile.TemporaryDirectory() as td:
            standin = Path(td) / "standin.img"
            standin.write_bytes(b"\x00" * 4096)
            self.assertIsNone(self.check_mod.root_label(str(standin)))

            ok = subprocess.run(
                [sys.executable, str(CHECK_TEST_ONLY_PY), str(standin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, f"check_test_only.py should pass stand-in: {ok.stdout} {ok.stderr}")

            missing = Path(td) / "does-not-exist.img"
            bad = subprocess.run(
                [sys.executable, str(CHECK_TEST_ONLY_PY), str(missing)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 2, "check_test_only.py must fail closed (exit 2) on missing image")

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports across this test and check_test_only.py."""
        for target in (Path(__file__), CHECK_TEST_ONLY_PY):
            tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"Forbidden network imports in {target.name}: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
