# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""End-to-end host-only integration contract test for WCOS System Check.

Verifies cross-team wiring across Kernel, Compat, Security, and Shell:
  1. Running kernel/systemd-image/wcos_system_check.py with real
     compat/apps/compat_system_check.py and
     security/scanner-proto/security_system_check.py hooks produces an atomic
     0700/0600 wcos-system-check-<utc-ts>/ bundle (report.json + summary.txt)
     preferring a writable USB mount and falling back to Desktop.
  2. security_system_check.py --verify-bundle confirms zero leaked PII
     (IPv4, IPv6, MAC, UUID, email, serial, home path) across the generated
     bundle.
  3. shell/session/applications/org.wcos.SystemCheck.desktop,
     kernel/systemd-image/build-image.sh --stage-system-check-only, and
     installer/make_live_iso.sh --dry-run stage all 6 files consistently.
  4. shell/native/src/system_check.rs and start.rs wire the launcher and
     enforce fail-closed pii_scrubbed / telemetry_enabled parsing with zero
     unsafe and zero network access.
  5. Strict MPL-2.0 SPDX, AST zero-network imports, and zero shell=True across
     the entire WCOS System Check Python stack.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
KERNEL_SCRIPT = REPO_ROOT / "kernel" / "systemd-image" / "wcos_system_check.py"
KERNEL_WRAPPER = REPO_ROOT / "kernel" / "systemd-image" / "wcos-system-check"
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"
COMPAT_HOOK = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"
SECURITY_HOOK = REPO_ROOT / "security" / "scanner-proto" / "security_system_check.py"
DESKTOP_FILE = REPO_ROOT / "shell" / "session" / "applications" / "org.wcos.SystemCheck.desktop"
SHELL_RS = REPO_ROOT / "shell" / "native" / "src" / "system_check.rs"
START_RS = REPO_ROOT / "shell" / "native" / "src" / "start.rs"
THIS_TEST = Path(__file__).resolve()

FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


class WcosSystemCheckE2EContractTest(unittest.TestCase):
    def test_e2e_bundle_generation_with_real_hooks_and_pii_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb_dir = root / "usb-reports"
            usb_dir.mkdir(mode=0o700)
            desktop_dir = root / "Desktop"
            desktop_dir.mkdir(mode=0o700)
            tmp_dir = root / "tmp"
            tmp_dir.mkdir(mode=0o700)

            dmesg_file = root / "dmesg.log"
            synthetic_pii = (
                "192.0.2.42",
                "2001:db8::cafe:1",
                "fe80::cafe:1",
                "aa:bb:cc:dd:ee:ff",
                "12345678-1234-5678-1234-567812345678",
                "tester@example.invalid",
                "SN-TEST-987654",
                "/home/alice/secret",
            )
            dmesg_file.write_text(
                "\n".join(
                    [
                        "[    1.100] amdgpu 0000:03:00.0: Direct firmware load failed for amdgpu/test.bin",
                        "[    1.200] iwlwifi 0000:04:00.0: addr 192.0.2.42 mac aa:bb:cc:dd:ee:ff",
                        "[    1.300] r8169: ipv6 2001:db8::cafe:1 link fe80::cafe:1 uuid 12345678-1234-5678-1234-567812345678",
                        "[    1.400] usb 1-1: serial=SN-TEST-987654 contact tester@example.invalid path=/home/alice/secret",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            ts = "20261224T220000Z"
            res = subprocess.run(
                [
                    sys.executable,
                    str(KERNEL_SCRIPT),
                    "--usb-mount",
                    str(usb_dir),
                    "--desktop-dir",
                    str(desktop_dir),
                    "--tmp-dir",
                    str(tmp_dir),
                    "--timestamp",
                    ts,
                    "--dmesg-file",
                    str(dmesg_file),
                    "--no-live-dmesg",
                    "--compat-hook",
                    str(COMPAT_HOOK),
                    "--security-hook",
                    str(SECURITY_HOOK),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertEqual(report.get("schema"), "wcos-system-check-v1")
            self.assertTrue(report.get("pii_scrubbed"))
            self.assertFalse(report.get("telemetry_enabled"))

            self.assertTrue(report.get("offline_only"))
            # Both real Compat and Security hooks must have executed (present=True, not not_installed).
            details = report.get("details", {})
            checks = report.get("checks", {})
            self.assertIn("compat", details)
            self.assertIn("security", details)
            self.assertTrue(details["compat"].get("present"), details["compat"])
            self.assertTrue(details["security"].get("present"), details["security"])
            self.assertNotEqual(details["compat"].get("status"), "not_installed")
            self.assertNotEqual(details["security"].get("status"), "not_installed")
            self.assertIn("compat_check", checks)
            self.assertIn("security_check", checks)

            # Verify atomic 0700/0600 bundle on the USB mount.
            bundle_dir = usb_dir / f"wcos-system-check-{ts}"
            self.assertTrue(bundle_dir.is_dir(), f"expected USB bundle dir {bundle_dir}")
            self.assertEqual(stat.S_IMODE(os.lstat(bundle_dir).st_mode), 0o700)
            report_path = bundle_dir / "report.json"
            summary_path = bundle_dir / "summary.txt"
            self.assertTrue(report_path.is_file())
            self.assertTrue(summary_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(report_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(summary_path).st_mode), 0o600)

            # Verify zero raw synthetic PII survived into either bundle file.
            combined = report_path.read_text(encoding="utf-8") + "\n" + summary_path.read_text(encoding="utf-8")
            for token in synthetic_pii:
                self.assertNotIn(token, combined, f"leaked PII token {token!r} in bundle")

            # Cross-verify bundle with Security's independent PII-scrub verifier CLI.
            verify_res = subprocess.run(
                [
                    sys.executable,
                    str(SECURITY_HOOK),
                    "--verify-bundle",
                    str(bundle_dir),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(verify_res.returncode, 0, verify_res.stdout + verify_res.stderr)
            verify_doc = json.loads(verify_res.stdout)
            self.assertEqual(verify_doc.get("status"), "pass", verify_doc)

            # Verify fallback to Desktop when USB mount is absent, plus serial/home scrub.
            dmesg_extra = root / "dmesg-extra.log"
            dmesg_extra.write_text(
                "[    1.500] usb 1-1: serial=SN-TEST-987654 path=/home/alice/secret\n",
                encoding="utf-8",
            )
            missing_usb = root / "no-such-usb"
            ts2 = "20261224T220001Z"
            res2 = subprocess.run(
                [
                    sys.executable,
                    str(KERNEL_SCRIPT),
                    "--usb-mount",
                    str(missing_usb),
                    "--desktop-dir",
                    str(desktop_dir),
                    "--tmp-dir",
                    str(tmp_dir),
                    "--timestamp",
                    ts2,
                    "--dmesg-file",
                    str(dmesg_extra),
                    "--no-live-dmesg",
                    "--compat-hook",
                    str(COMPAT_HOOK),
                    "--security-hook",
                    str(SECURITY_HOOK),
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            fb_report = desktop_dir / f"wcos-system-check-{ts2}" / "report.json"
            self.assertTrue(fb_report.is_file())
            fb_txt = fb_report.read_text(encoding="utf-8")
            self.assertNotIn("SN-TEST-987654", fb_txt)
            self.assertNotIn("/home/alice/secret", fb_txt)

    def test_e2e_desktop_launcher_and_live_iso_staging(self) -> None:
        desktop_txt = DESKTOP_FILE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", desktop_txt.splitlines()[0])
        self.assertIn("Name=WCOS System Check", desktop_txt)
        self.assertIn("Exec=/usr/libexec/wcos/wcos-shell --show-system-check", desktop_txt)
        self.assertIn("Terminal=false", desktop_txt)
        self.assertIn("X-WCOS-Live-Desktop=true", desktop_txt)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_rootfs = root / "rootfs"
            fake_rootfs.mkdir()
            stage_kernel = root / "staging-kernel"
            stage_kernel.write_bytes(b"synthetic kernel")
            stage_env = os.environ.copy()
            stage_env["KERNEL"] = str(stage_kernel)
            stage_res = subprocess.run(
                [str(BUILD_IMAGE), "--stage-system-check-only", str(fake_rootfs)],
                env=stage_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(stage_res.returncode, 0, stage_res.stderr)

            expected_staged = (
                "usr/bin/wcos-system-check",
                "usr/bin/wcos_system_check.py",
                "usr/libexec/wcos/compat_system_check.py",
                "usr/libexec/wcos/security_system_check.py",
                "usr/share/applications/org.wcos.SystemCheck.desktop",
                "etc/skel/Desktop/org.wcos.SystemCheck.desktop",
            )
            for rel in expected_staged:
                staged = fake_rootfs / rel
                self.assertTrue(staged.is_file(), f"missing staged file: {rel}")
            self.assertTrue(
                bool(os.lstat(fake_rootfs / "usr/bin/wcos-system-check").st_mode & 0o111),
                "staged /usr/bin/wcos-system-check must be executable",
            )

            # Verify Live ISO dry-run manifest advertises the System Check bundle & icon.
            fake_k = root / "vmlinuz"
            fake_k.write_bytes(b"fake-kernel")
            fake_init = root / "initramfs.cpio.gz"
            fake_init.write_bytes(b"fake-initramfs")
            fake_efi = root / "BOOTX64.EFI"
            fake_efi.write_bytes(b"fake-efi")
            iso_out = root / "iso-out"
            iso_out.mkdir()
            dry_iso = subprocess.run(
                [
                    str(MAKE_LIVE_ISO),
                    "--dry-run",
                    "--kernel",
                    str(fake_k),
                    "--initramfs",
                    str(fake_init),
                    "--efi-boot",
                    str(fake_efi),
                    "--out-dir",
                    str(iso_out),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(dry_iso.returncode, 0, dry_iso.stderr)
            iso_doc = json.loads(dry_iso.stdout)
            sc = iso_doc["manifest"]["system_check"]
            self.assertEqual(sc["bin"], "/usr/bin/wcos-system-check")
            self.assertEqual(sc["desktop_entry"], "/usr/share/applications/org.wcos.SystemCheck.desktop")
            self.assertTrue(sc["pii_scrubbed"])
            self.assertTrue(sc["offline_only"])

    def test_e2e_shell_ui_contract_and_start_menu_wiring(self) -> None:
        rs_txt = SHELL_RS.read_text(encoding="utf-8")
        start_txt = START_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(rs_txt.splitlines()[:3]))
        self.assertIn('"/usr/bin/wcos-system-check"', rs_txt)
        self.assertIn('"org.wcos.SystemCheck.desktop"', rs_txt)
        self.assertIn("pii_scrubbed", rs_txt)
        self.assertIn("telemetry_enabled", rs_txt)
        # Pre-run Privacy & Trust confirmation popup invariants (fail-closed default).
        self.assertIn("PRIVACY_POPUP_TITLE", rs_txt)
        self.assertIn("Run System Check", rs_txt)
        self.assertIn("PRIVACY_CANCEL_LABEL", rs_txt)
        self.assertIn("PRIVACY_BULLETS", rs_txt)
        self.assertIn("SystemCheckConsentStage", rs_txt)
        self.assertIn("authorized_system_check_argv", rs_txt)
        self.assertIn("privacy_confirmation_prompt", rs_txt)
        self.assertNotIn("unsafe {", rs_txt)
        self.assertNotIn("std::net", rs_txt)
        self.assertIn("system_check_app", start_txt)

    def test_e2e_spdx_headers_and_zero_network_imports(self) -> None:
        for py_path in (KERNEL_SCRIPT, COMPAT_HOOK, SECURITY_HOOK, THIS_TEST):
            src = py_path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {py_path}")
            tree = ast.parse(src, filename=str(py_path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"forbidden shell=True in {py_path}")
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"network import in {py_path}")
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(KERNEL_WRAPPER.read_text(encoding="utf-8").splitlines()[:5]),
        )


if __name__ == "__main__":
    unittest.main()
