#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-script contract tests for boot/image/Live ISO/demo-proof pin consistency.

Covers (read-only on installer/):
  - kernel/systemd-image/build-image.sh
  - kernel/systemd-image/run-uefi-qemu.sh
  - kernel/boot/init & kernel/config/wcos.config
  - installer/make_live_iso.sh
  - installer/phase6_demo_proof.py
Verifies kernel version 7.3.9-wcos, bzImage-wcos/initrd/OVMF/cmdline/safe-mode invariants,
WCOS-BOOT-OK marker parity, fail-closed demo-proof parsing, and zero-network invariants.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import py_compile
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
RUN_UEFI_QEMU = REPO_ROOT / "kernel" / "systemd-image" / "run-uefi-qemu.sh"
BOOT_INIT = REPO_ROOT / "kernel" / "boot" / "init"
WCOS_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"
DEMO_PROOF = REPO_ROOT / "installer" / "phase6_demo_proof.py"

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


def _load_demo_proof():
    spec = importlib.util.spec_from_file_location("wcos_phase6_demo_proof_ro", DEMO_PROOF)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBootImageLiveIsoAndDemoProofParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build_image = BUILD_IMAGE.read_text(encoding="utf-8")
        cls.run_uefi_qemu = RUN_UEFI_QEMU.read_text(encoding="utf-8")
        cls.boot_init = BOOT_INIT.read_text(encoding="utf-8")
        cls.wcos_config = WCOS_CONFIG.read_text(encoding="utf-8")
        cls.make_live_iso = MAKE_LIVE_ISO.read_text(encoding="utf-8")
        cls.demo_proof_src = DEMO_PROOF.read_text(encoding="utf-8")
        cls.demo_proof = _load_demo_proof()

    def test_syntax_and_spdx_across_build_image_live_iso_and_demo_proof(self) -> None:
        """Verify shell/Python syntax, SPDX MPL-2.0 headers, and strict shell flags."""
        for script in (BUILD_IMAGE, RUN_UEFI_QEMU, MAKE_LIVE_ISO):
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script.name}: {res.stderr}")
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, f"Missing SPDX in {script.name}")
        self.assertIn("set -euo pipefail", self.build_image)
        self.assertIn("set -euo pipefail", self.make_live_iso)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.demo_proof_src)
        py_compile.compile(str(DEMO_PROOF), doraise=True)

    def test_kernel_version_and_bzimage_pin_consistency(self) -> None:
        """Verify 7.3.9-wcos kernel pin, bzImage-wcos/initrd paths, and GPT UUIDs stay consistent."""
        self.assertIn('CONFIG_LOCALVERSION="-wcos"', self.wcos_config)
        for tok in (
            "kernel/boot/work/bzImage-wcos",
            "echo 7.3.9",
            'ROOT_UUID="4f68bce3-0000-4000-8000-0000000000a1"',
            'DATA_UUID="0fc63daf-0000-4000-8000-00000000da7a"',
            "/EFI/wcos/bzImage-wcos-$slot",
            "/EFI/wcos/bzImage-wcos-a",
            "/EFI/wcos/bzImage-wcos-b",
        ):
            self.assertIn(tok, self.build_image, f"build-image.sh missing: {tok}")

        for tok in (
            "kernel/boot/work/bzImage-wcos",
            "kernel/boot/work/initramfs.cpio.gz",
            "systemd-bootx64.efi",
            "linux   /EFI/wcos/bzImage-wcos",
            "initrd  /EFI/wcos/initramfs.cpio.gz",
            "wcos-safe.conf",
        ):
            self.assertIn(tok, self.make_live_iso, f"make_live_iso.sh missing: {tok}")

    def test_boot_marker_ovmf_and_cmdline_invariants(self) -> None:
        """Verify WCOS-BOOT-OK marker, serial console, safe-mode, offline Live ISO, and OVMF 4M pins."""
        self.assertIn('echo "WCOS-BOOT-OK"', self.boot_init)
        self.assertIn('"WCOS-BOOT-OK" in iso_text', self.demo_proof_src)

        self.assertIn("console=ttyS0,115200", self.build_image)
        self.assertIn("sort-key wcos-safe", self.build_image)

        for tok in (
            "console=tty0 console=ttyS0,115200n8",
            "wcos.live=1 wcos.mode=try wcos.offline=1",
            "wcos.live=1 wcos.mode=install wcos.offline=1",
            "wcos.live=1 wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset",
        ):
            self.assertIn(tok, self.make_live_iso, f"make_live_iso.sh missing cmdline pin: {tok}")

        for tok in (
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
            'cp "$VARS" "$RUN/OVMF_VARS_4M.fd"',
        ):
            self.assertIn(tok, self.run_uefi_qemu, f"run-uefi-qemu.sh missing OVMF pin: {tok}")

    def test_phase6_demo_proof_fail_closed_and_marker_contract(self) -> None:
        """Verify phase6_demo_proof.py accepts valid 7.3.9-wcos + WCOS-BOOT-OK logs and fails closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-demo-proof-test-") as td:
            root = Path(td)
            iso_log = root / "live-iso-boot.log"
            wine_log = root / "wine-demo-kvm.log"
            meta = root / "run-meta.json"

            iso_log.write_text("Linux version 7.3.9-wcos\nWCOS-BOOT-OK\n", encoding="utf-8")
            wine_log.write_text(
                "\n".join(
                    [
                        "PHASE6-DEMO-GUEST: uname=7.3.9-wcos uid=1001 wine=wine-10.0",
                        "PHASE6-DEMO-NET: PASS offline loopback-only",
                        "PHASE6-DEMO-WINEBOOT: PASS",
                        "PHASE6-DEMO-APP 7zip-7zr-26.06 PASS 410ms",
                        "PHASE6-DEMO-APP notepadpp-x64-8.9.9.1 PASS 1200ms",
                        "PHASE6-DEMO-SUMMARY: passed=2 failed=0",
                        "PHASE6-DEMO-DONE: rc=0",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            meta.write_text(
                json.dumps({
                    "iso_boot_rc": 0,
                    "iso_boot_ms": 7200,
                    "wine_boot_rc": 0,
                    "wine_boot_ms": 11900,
                    "kernel_version": "7.3.9-wcos",
                }),
                encoding="utf-8",
            )

            ev = self.demo_proof.parse_demo_logs(
                iso_log_path=iso_log,
                wine_log_path=wine_log,
                meta_path=meta,
                qemu_accel="kvm",
            )
            self.assertEqual(ev["schema"], "wcos-phase6-demo-evidence-v1")
            self.assertTrue(ev["boot_passed"])
            self.assertTrue(ev["live_iso_boot_passed"])
            self.assertTrue(ev["wine_demo_boot_passed"])
            self.assertEqual(ev["guest_uname"], "7.3.9-wcos")
            self.assertEqual(ev["kernel_version"], "7.3.9-wcos")
            self.assertEqual(ev["non_root_uid"], 1001)
            self.assertTrue(ev["offline_only"])
            self.assertEqual(ev["demo_apps_passed"], 2)
            self.assertEqual(ev["demo_apps_failed"], 0)

            # Fail-closed: unsupported software-emulation accel must be rejected.
            with self.assertRaises(ValueError):
                self.demo_proof.parse_demo_logs(
                    iso_log_path=iso_log,
                    wine_log_path=wine_log,
                    meta_path=meta,
                    qemu_accel="tcg",
                )

            # Fail-closed: missing WCOS-BOOT-OK marker marks boot failed.
            iso_bad = root / "bad-iso.log"
            iso_bad.write_text("Linux version 7.3.9-wcos\n", encoding="utf-8")
            ev_bad = self.demo_proof.parse_demo_logs(
                iso_log_path=iso_bad,
                wine_log_path=wine_log,
                meta_path=meta,
                qemu_accel="kvm",
            )
            self.assertFalse(ev_bad["live_iso_boot_passed"])
            self.assertFalse(ev_bad["boot_passed"])

            # Fail-closed: symlink input must be refused.
            sym = root / "link.log"
            sym.symlink_to(iso_log)
            with self.assertRaises(ValueError):
                self.demo_proof.parse_demo_logs(
                    iso_log_path=sym,
                    wine_log_path=wine_log,
                    meta_path=meta,
                    qemu_accel="kvm",
                )

    def test_zero_network_invariants_and_ast_check(self) -> None:
        """Verify zero network imports in Python files and zero network tools/URLs in ISO/QEMU scripts."""
        for py_path in (DEMO_PROOF, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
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
            self.assertEqual(found, set(), f"Forbidden network imports in {py_path.name}: {sorted(found)}")

        net_re = re.compile(r"\b(?:curl|wget|ncat|ssh|scp)\b|https?://")
        for script_path, text in ((MAKE_LIVE_ISO, self.make_live_iso), (RUN_UEFI_QEMU, self.run_uefi_qemu)):
            code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
            match = net_re.search(code)
            self.assertIsNone(match, f"Unexpected network reference in {script_path.name}: {match}")


if __name__ == "__main__":
    unittest.main()
