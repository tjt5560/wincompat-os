# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract test for WCOS System Check (wcos-system-check / wcos_system_check.py)
and its Live ISO / image staging wiring in build-image.sh and installer/make_live_iso.sh.

Verifies:
  - End-to-end offline checklist execution (hw-report, hwcheck, display_caps,
    sleep_check, PCI/USB modules & firmware, dmesg errors, optional Compat/Security hooks)
  - USB-first bundle persistence preference with Desktop and /tmp fallbacks
  - Atomic 0700/0600 bundle writes with zero temp residue and deterministic JSON
  - Complete PII scrubbing (IPv4, IPv6, MAC, UUID, email, serial, hostname, home path)
  - Fail-closed refusal of symlinks, symlinked ancestors, '..' traversal, and /dev|/proc|/sys
  - build-image.sh --stage-system-check-only, --dry-run, and make_live_iso.sh --dry-run wiring
  - Strict MPL-2.0 SPDX, bash -n, py_compile, zero-network AST, and zero shell=True invariants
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

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
WRAPPER = IMG_DIR / "wcos-system-check"
SCRIPT = IMG_DIR / "wcos_system_check.py"
BUILD_IMAGE = IMG_DIR / "build-image.sh"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"
THIS_TEST = Path(__file__).resolve()

NETWORK_MODULES = frozenset(
    {
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "imaplib",
        "poplib",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _make_synthetic_hw(base: Path) -> tuple[Path, Path, Path, Path]:
    sysfs = base / "sys"
    proc = base / "proc"
    dev = base / "dev"
    fw = base / "firmware"
    for d in (sysfs, proc, dev, fw):
        d.mkdir(parents=True, exist_ok=True)

    (proc / "meminfo").write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
    (proc / "cpuinfo").write_text(
        "processor\t: 0\n"
        "model name\t: Generic x86_64 Test CPU\n"
        "flags\t\t: fpu sse sse2 sse4_2 popcnt cx16 lahf_lm ssse3 sse4_1\n",
        encoding="utf-8",
    )
    (proc / "modules").write_text("amdgpu 12345 1 - Live 0x0\niwlwifi 54321 0 - Live 0x0\n", encoding="utf-8")

    (sysfs / "power").mkdir(parents=True, exist_ok=True)
    (sysfs / "power" / "state").write_text("freeze mem\n", encoding="utf-8")
    (sysfs / "power" / "mem_sleep").write_text("[s2idle] deep\n", encoding="utf-8")

    # Bound GPU + unbound Wi-Fi PCI devices
    gpu = sysfs / "bus" / "pci" / "devices" / "0000:00:02.0"
    gpu.mkdir(parents=True, exist_ok=True)
    (gpu / "class").write_text("0x030000\n", encoding="utf-8")
    (gpu / "vendor").write_text("0x1af4\n", encoding="utf-8")
    (gpu / "device").write_text("0x1050\n", encoding="utf-8")
    drv_target = base / "drv" / "virtio-pci"
    drv_target.mkdir(parents=True, exist_ok=True)
    (gpu / "driver").symlink_to(drv_target)

    wifi = sysfs / "bus" / "pci" / "devices" / "0000:01:00.0"
    wifi.mkdir(parents=True, exist_ok=True)
    (wifi / "class").write_text("0x028000\n", encoding="utf-8")
    (wifi / "vendor").write_text("0x8086\n", encoding="utf-8")
    (wifi / "device").write_text("0x2725\n", encoding="utf-8")

    # USB device
    usb = sysfs / "bus" / "usb" / "devices" / "1-1"
    usb.mkdir(parents=True, exist_ok=True)
    (usb / "idVendor").write_text("046d\n", encoding="utf-8")
    (usb / "idProduct").write_text("c52b\n", encoding="utf-8")
    (usb / "bDeviceClass").write_text("00\n", encoding="utf-8")

    (fw / "iwlwifi-test.ucode.zst").write_bytes(b"fake-fw")
    return sysfs, proc, dev, fw


def _make_stub_hook(path: Path, payload: dict[str, object]) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        f"print(json.dumps({payload!r}))\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


class TestWcosSystemCheckContract(unittest.TestCase):
    def test_end_to_end_usb_persistence_fallbacks_pii_scrub_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs, proc, dev, fw = _make_synthetic_hw(root)
            usb_dir = root / "usb_reports"
            usb_dir.mkdir()
            desktop_dir = root / "desktop"
            desktop_dir.mkdir()
            tmp_dir = root / "tmp"
            tmp_dir.mkdir()

            dmesg_file = root / "dmesg.log"
            dmesg_file.write_text(
                "[  1.234] iwlwifi 0000:01:00.0: Direct firmware load for iwlwifi-99.ucode failed\n"
                "[  2.000] wlan0: MAC aa:bb:cc:dd:ee:ff IP 192.168.1.42 fe80::1234:5678:abcd:ef01\n"
                "[  3.000] host hostname=secret-laptop-99 user=alice S/N: SN987654321 email tester@example.com "
                "uuid 12345678-1234-5678-1234-567812345678 path /home/alice/notes.txt\n",
                encoding="utf-8",
            )

            compat_hook = root / "compat_hook.py"
            _make_stub_hook(
                compat_hook,
                {
                    "status": "pass",
                    "summary": "wine + peloader ready for /home/alice/app.exe",
                    "hostname": "secret-laptop-99",
                },
            )
            sec_hook = root / "security_hook.py"
            _make_stub_hook(
                sec_hook,
                {
                    "status": "pass",
                    "summary": "yara + firewall ready, telemetry off",
                    "serial_number": "SN987654321",
                },
            )

            ts = "20261224T213500Z"
            base_cmd = [
                str(WRAPPER),
                "--timestamp", ts,
                "--sysfs-root", str(sysfs),
                "--proc-root", str(proc),
                "--dev-root", str(dev),
                "--firmware-root", str(fw),
                "--dmesg-file", str(dmesg_file),
                "--no-live-dmesg",
                "--compat-hook", str(compat_hook),
                "--security-hook", str(sec_hook),
                "--usb-mount", str(usb_dir),
                "--desktop-dir", str(desktop_dir),
                "--tmp-dir", str(tmp_dir),
                "--json",
            ]
            r1 = subprocess.run(base_cmd, capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = subprocess.run(base_cmd, capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            def _norm_free_gib(obj):
                if isinstance(obj, dict):
                    return {k: (0.0 if k == "free_gib" else _norm_free_gib(v)) for k, v in obj.items()}
                if isinstance(obj, list):
                    return [_norm_free_gib(x) for x in obj]
                return obj

            self.assertEqual(_norm_free_gib(json.loads(r1.stdout)), _norm_free_gib(json.loads(r2.stdout)))

            doc = json.loads(r1.stdout)
            self.assertEqual(doc["schema"], "wcos-system-check-v1")
            self.assertTrue(doc["offline_only"])
            self.assertFalse(doc["telemetry_enabled"])
            self.assertTrue(doc["pii_scrubbed"])
            self.assertEqual(doc["persistence"], "usb")
            self.assertEqual(
                set(doc["checks"].keys()),
                {
                    "hw_report",
                    "hw_preflight",
                    "display_caps",
                    "sleep_check",
                    "modules_and_firmware",
                    "dmesg_errors",
                    "compat_check",
                    "security_check",
                },
            )
            self.assertEqual(doc["checks"]["compat_check"]["status"], "pass")
            self.assertEqual(doc["checks"]["security_check"]["status"], "pass")
            self.assertEqual(len(doc["details"]["modules_and_firmware"]["unbound_pci_devices"]), 1)
            self.assertEqual(doc["details"]["modules_and_firmware"]["firmware_file_count"], 1)

            bundle = usb_dir / f"wcos-system-check-{ts}"
            self.assertTrue(bundle.is_dir())
            self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
            report_path = bundle / "report.json"
            summary_path = bundle / "summary.txt"
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(summary_path.stat().st_mode), 0o600)
            self.assertEqual(list(bundle.glob(".wcos-syscheck-*.tmp")), [])

            # PII scrub verification across BOTH report.json and summary.txt
            combined = report_path.read_text(encoding="utf-8") + "\n" + summary_path.read_text(encoding="utf-8")
            for pii in (
                "192.168.1.42",
                "fe80::1234:5678:abcd:ef01",
                "aa:bb:cc:dd:ee:ff",
                "12345678-1234-5678-1234-567812345678",
                "tester@example.com",
                "SN987654321",
                "secret-laptop-99",
                "/home/alice",
            ):
                self.assertNotIn(pii, combined, f"PII token leaked into bundle: {pii}")

            # Fallback to Desktop when USB mount is missing
            missing_usb = root / "no-such-usb"
            r_desk = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--timestamp", ts,
                    "--sysfs-root", str(sysfs),
                    "--proc-root", str(proc),
                    "--dev-root", str(dev),
                    "--no-live-dmesg",
                    "--usb-mount", str(missing_usb),
                    "--desktop-dir", str(desktop_dir),
                    "--tmp-dir", str(tmp_dir),
                    "--json",
                ],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(r_desk.returncode, 0, r_desk.stderr)
            self.assertEqual(json.loads(r_desk.stdout)["persistence"], "desktop")
            self.assertTrue((desktop_dir / f"wcos-system-check-{ts}" / "report.json").is_file())

            # Fallback to /tmp when neither USB nor Desktop exists
            r_tmp = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--timestamp", ts,
                    "--sysfs-root", str(sysfs),
                    "--proc-root", str(proc),
                    "--dev-root", str(dev),
                    "--no-live-dmesg",
                    "--usb-mount", str(missing_usb),
                    "--desktop-dir", str(root / "no-such-desktop"),
                    "--tmp-dir", str(tmp_dir),
                    "--json",
                ],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(r_tmp.returncode, 0, r_tmp.stderr)
            self.assertEqual(json.loads(r_tmp.stdout)["persistence"], "tmp")
            self.assertTrue((tmp_dir / f"wcos-system-check-{ts}" / "report.json").is_file())

    def test_fail_closed_symlink_traversal_virtual_paths_and_bad_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs, proc, dev, _fw = _make_synthetic_hw(root)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)

            bad_cases = [
                ("--out-dir", "/dev/shm/wcos-bad"),
                ("--out-dir", "/proc/self"),
                ("--out-dir", "/sys/kernel"),
                ("--out-dir", str(sym_dir)),
                ("--out-dir", str(sym_dir / "child")),
                ("--out-dir", str(real_dir / ".." / "real")),
                ("--timestamp", "../evil"),
                ("--dmesg-file", "/dev/null"),
            ]
            for flag, val in bad_cases:
                res = subprocess.run(
                    [
                        sys.executable, str(SCRIPT),
                        "--sysfs-root", str(sysfs),
                        "--proc-root", str(proc),
                        "--dev-root", str(dev),
                        "--no-live-dmesg",
                        flag, val,
                    ],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {flag} {val}, got {res.returncode}")

    def test_build_image_and_live_iso_staging_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_rootfs = root / "rootfs"
            fake_rootfs.mkdir()
            stage_res = subprocess.run(
                [str(BUILD_IMAGE), "--stage-system-check-only", str(fake_rootfs)],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(stage_res.returncode, 0, stage_res.stderr)
            self.assertIn("STAGE-SYSTEM-CHECK: bin=/usr/bin/wcos-system-check", stage_res.stdout)
            for rel in (
                "usr/bin/wcos-system-check",
                "usr/bin/wcos_system_check.py",
                "usr/bin/wcos-hw-report",
                "usr/bin/wcos_hw_report.py",
            ):
                staged = fake_rootfs / rel
                self.assertTrue(staged.is_file() and not staged.is_symlink(), f"missing {rel}")
                self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o755)

            # Refuse unsafe staging targets
            sym_rf = root / "sym_rf"
            sym_rf.symlink_to(fake_rootfs)
            for bad in ("/dev", "/proc", "/sys", str(sym_rf)):
                r_bad = subprocess.run(
                    [str(BUILD_IMAGE), "--stage-system-check-only", bad],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                self.assertNotEqual(r_bad.returncode, 0, f"expected refusal for {bad}")

            # build-image.sh --dry-run exposes system_check paths
            fake_k = root / "bzImage-wcos"
            fake_k.write_bytes(b"fake-kernel")
            env = os.environ.copy()
            env["KERNEL"] = str(fake_k)
            dry_bi = subprocess.run(
                [str(BUILD_IMAGE), "--dry-run"],
                capture_output=True, text=True, env=env, check=False, timeout=30,
            )
            self.assertEqual(dry_bi.returncode, 0, dry_bi.stderr)
            self.assertIn("system_check_bin=/usr/bin/wcos-system-check", dry_bi.stdout)
            self.assertIn("system_check_desktop=/usr/share/applications/org.wcos.SystemCheck.desktop", dry_bi.stdout)

            # make_live_iso.sh --dry-run exposes system_check manifest block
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
                    "--kernel", str(fake_k),
                    "--initramfs", str(fake_init),
                    "--efi-boot", str(fake_efi),
                    "--out-dir", str(iso_out),
                ],
                capture_output=True, text=True, check=False, timeout=30,
            )
            self.assertEqual(dry_iso.returncode, 0, dry_iso.stderr)
            iso_doc = json.loads(dry_iso.stdout)
            sc = iso_doc["manifest"]["system_check"]
            self.assertEqual(sc["bin"], "/usr/bin/wcos-system-check")
            self.assertEqual(sc["desktop_entry"], "/usr/share/applications/org.wcos.SystemCheck.desktop")
            self.assertTrue(sc["pii_scrubbed"])
            self.assertTrue(sc["offline_only"])

    def test_spdx_bash_syntax_zero_network_and_zero_shell_true(self) -> None:
        for path in (WRAPPER, SCRIPT, THIS_TEST):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")

        for sh in (WRAPPER, BUILD_IMAGE, MAKE_LIVE_ISO):
            res = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, check=False, timeout=15)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {sh}: {res.stderr}")

        for py in (SCRIPT, THIS_TEST):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_MODULES, f"network import in {py}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_MODULES, f"network import in {py}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {py}")


if __name__ == "__main__":
    unittest.main()
