#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only tests for installer/make_live_iso.sh (Phase 5 UEFI hybrid Live ISO)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "installer" / "make_live_iso.sh"


class TestMakeLiveIso(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wcos-make-iso-test-")
        self.tmp = Path(self._tmp.name)
        self.kernel = self.tmp / "bzImage-wcos"
        self.initramfs = self.tmp / "initramfs.cpio.gz"
        self.efi = self.tmp / "systemd-bootx64.efi"
        self.squashfs = self.tmp / "wcos-rootfs.squashfs"
        self.kernel.write_bytes(b"MZ" + b"\x00" * 4094)
        self.initramfs.write_bytes(b"\x1f\x8b" + b"\x00" * 2046)
        self.efi.write_bytes(b"MZ" + b"\x00" * 1022)
        self.squashfs.write_bytes(b"hsqs" + b"\x00" * 4092)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dry_run_plan_and_clean_room_boot_entries(self) -> None:
        stage = self.tmp / "stage"
        out_dir = self.tmp / "out"
        p = self._run(
            "--dry-run",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--rootfs-squashfs", str(self.squashfs),
            "--out-dir", str(out_dir),
            "--stage-dir", str(stage),
            "--version", "0.1.0-live-test",
        )
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["status"], "dry_run_ok")
        manifest = doc["manifest"]
        self.assertEqual(manifest["schema"], "wcos-live-iso-manifest-v1")
        self.assertTrue(manifest["offline_only"])
        self.assertTrue(manifest["hybrid_gpt_uefi"])
        self.assertGreaterEqual(manifest["esp_size_mib"], 64)
        titles = [e["title"] for e in manifest["boot_entries"]]
        self.assertEqual(
            titles,
            [
                "Try WCOS without installing",
                "Install WCOS",
                "WCOS Safe Mode (basic graphics)",
            ],
        )
        self.assertIn("rootfs_squashfs", manifest["artifacts"])

        loader = (stage / "esp-stage" / "loader" / "loader.conf").read_text(encoding="utf-8")
        try_cfg = (stage / "esp-stage" / "loader" / "entries" / "wcos-try.conf").read_text(encoding="utf-8")
        inst_cfg = (stage / "esp-stage" / "loader" / "entries" / "wcos-install.conf").read_text(encoding="utf-8")
        safe_cfg = (stage / "esp-stage" / "loader" / "entries" / "wcos-safe.conf").read_text(encoding="utf-8")
        self.assertIn("default wcos-try.conf", loader)
        self.assertIn("editor no", loader)
        self.assertIn("wcos.mode=try wcos.offline=1", try_cfg)
        self.assertIn("wcos.mode=install wcos.offline=1", inst_cfg)
        self.assertIn("wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset", safe_cfg)

        # Clean-room check: no bot names or network URLs in generated configs/manifest.
        combined = loader + try_cfg + inst_cfg + safe_cfg + p.stdout
        for forbidden in ("Kernel", "a Shell team", "Compat", "Security", "Testing", "http://", "https://"):
            self.assertNotIn(forbidden, combined)

    def test_plan_only_alias_and_tester_bundle_staging(self) -> None:
        stage = self.tmp / "stage-bundle"
        bundle = self.tmp / "tester-bundle"
        bundle.mkdir()
        (bundle / "MANIFEST.sha256").write_text("0" * 64 + "  compat_center.json\n", encoding="utf-8")
        (bundle / "compat_center.json").write_text("{}\n", encoding="utf-8")

        p = self._run(
            "--plan-only",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--tester-bundle", str(bundle),
            "--out-dir", str(self.tmp / "out2"),
            "--stage-dir", str(stage),
        )
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        doc = json.loads(p.stdout)
        self.assertTrue(doc["manifest"]["tester_bundle_embedded"])
        self.assertTrue((stage / "iso-root" / "live" / "tester-bundle" / "MANIFEST.sha256").is_file())

    def test_fail_closed_missing_inputs_and_unsafe_dev_output(self) -> None:
        p_missing = self._run(
            "--dry-run",
            "--kernel", str(self.tmp / "does-not-exist"),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--out-dir", str(self.tmp / "out"),
        )
        self.assertEqual(p_missing.returncode, 1)

        p_dev = self._run(
            "--dry-run",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--out-dir", "/dev/shm/not-allowed",
        )
        self.assertEqual(p_dev.returncode, 2)

        sym_out = self.tmp / "sym-out"
        os.symlink(self.tmp / "out", sym_out)
        p_sym = self._run(
            "--dry-run",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--out-dir", str(sym_out),
        )
        self.assertEqual(p_sym.returncode, 2)

        p_bad_name = self._run(
            "--dry-run",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--out-dir", str(self.tmp / "out"),
            "--iso-name", "../escape.iso",
        )
        self.assertEqual(p_bad_name.returncode, 1)

    def test_script_has_valid_bash_syntax_and_zero_network_calls(self) -> None:
        p = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        src = SCRIPT.read_text(encoding="utf-8")
        for pat in (r"\bcurl\b", r"\bwget\b", r"\bapt-get\b", r"\bssh\b", r"\bscp\b", r"https?://"):
            self.assertIsNone(re.search(pat, src), msg=f"unexpected network reference matching {pat}")


    def test_phase6_constrained_ram_tuning_wired(self) -> None:
        stage = self.tmp / "stage-tune"
        p = self._run(
            "--dry-run",
            "--kernel", str(self.kernel),
            "--initramfs", str(self.initramfs),
            "--efi-boot", str(self.efi),
            "--out-dir", str(self.tmp / "out"),
            "--stage-dir", str(stage),
        )
        self.assertEqual(p.returncode, 0, msg=p.stderr)
        data = json.loads(p.stdout)
        manifest = data["manifest"]
        for entry in manifest["boot_entries"]:
            self.assertIn("quiet", entry["options"])
            self.assertIn("loglevel=3", entry["options"])
        tune = manifest["constrained_ram_tuning"]
        self.assertEqual(tune["sysctl"]["vm.swappiness"], 10)
        self.assertEqual(tune["sysctl"]["vm.vfs_cache_pressure"], 50)
        self.assertEqual(tune["sysctl"]["vm.dirty_ratio"], 10)
        self.assertEqual(tune["sysctl"]["vm.dirty_background_ratio"], 5)
        self.assertEqual(tune["wineserver_persist_sec"], 30)
        sysctl_file = stage / "iso-root" / "live" / "tuning" / "90-wcos-constrained-ram.conf"
        wine_file = stage / "iso-root" / "live" / "tuning" / "90-wcos-wine-tuning.sh"
        self.assertTrue(sysctl_file.is_file())
        self.assertTrue(wine_file.is_file())
        self.assertIn("vm.swappiness = 10", sysctl_file.read_text(encoding="utf-8"))
        self.assertIn("WCOS_WINESERVER_PERSIST", wine_file.read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
