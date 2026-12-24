#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for guest data-partition, firewall, and boot assessment units.

Covers all 17 files under kernel/systemd-image/guest/:
  - wcos-boot-check, wcos-boot-check.service
  - wcos-data-mount, wcos-data-mount.service
  - wcos-data-problem, wcos-data-problem.service
  - wcos-data-umount
  - wcos-efi-ready, 10-wcos-efi-ready.bless-boot.conf
  - 10-wcos-desktop-data.conf
  - 10-wcos-firewall-required.network-pre.conf, firewall-last-resort.nft
  - wcos-firewall-boot, wcos-firewall.service
  - wcos-heartbeat.service
  - wcos-selftest, wcos-selftest.service

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import configparser
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_DIR = REPO_ROOT / "kernel/systemd-image/guest"

SH_SCRIPTS = (
    GUEST_DIR / "wcos-boot-check",
    GUEST_DIR / "wcos-efi-ready",
    GUEST_DIR / "wcos-firewall-boot",
    GUEST_DIR / "wcos-selftest",
)
BASH_SCRIPTS = (
    GUEST_DIR / "wcos-data-mount",
    GUEST_DIR / "wcos-data-problem",
    GUEST_DIR / "wcos-data-umount",
)
UNIT_FILES = (
    GUEST_DIR / "wcos-boot-check.service",
    GUEST_DIR / "wcos-data-mount.service",
    GUEST_DIR / "wcos-data-problem.service",
    GUEST_DIR / "10-wcos-efi-ready.bless-boot.conf",
    GUEST_DIR / "10-wcos-desktop-data.conf",
    GUEST_DIR / "10-wcos-firewall-required.network-pre.conf",
    GUEST_DIR / "wcos-firewall.service",
    GUEST_DIR / "wcos-heartbeat.service",
    GUEST_DIR / "wcos-selftest.service",
)
NFT_LAST_RESORT = GUEST_DIR / "firewall-last-resort.nft"
ALL_TARGETS = (*SH_SCRIPTS, *BASH_SCRIPTS, *UNIT_FILES, NFT_LAST_RESORT)

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    cfg.optionxform = str
    cfg.read_string(path.read_text(encoding="utf-8"))
    return cfg


class TestGuestDataFirewallBootUnitsContract(unittest.TestCase):
    def test_guest_scripts_executable_syntax_and_spdx_headers(self) -> None:
        """Verify executable bits, sh -n/bash -n syntax, and SPDX headers."""
        for path in ALL_TARGETS:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")

        for script in SH_SCRIPTS:
            rel = script.relative_to(REPO_ROOT)
            self.assertTrue(os.access(script, os.X_OK), f"{rel} must be executable")
            text = script.read_text(encoding="utf-8")
            self.assertEqual(text.splitlines()[0], "#!/bin/sh", f"{rel} must use #!/bin/sh")
            proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"sh -n failed for {rel}: {proc.stderr}")

        for script in BASH_SCRIPTS:
            rel = script.relative_to(REPO_ROOT)
            self.assertTrue(os.access(script, os.X_OK), f"{rel} must be executable")
            text = script.read_text(encoding="utf-8")
            self.assertEqual(text.splitlines()[0], "#!/usr/bin/env bash", f"{rel} must use bash")
            self.assertIn("SPDX-License-Identifier: MIT", "\n".join(text.splitlines()[:5]))
            self.assertRegex(text, r"(?m)^set -euo pipefail$", f"{rel} missing set -euo pipefail")
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {rel}: {proc.stderr}")

        self_text = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(self_text.splitlines()[:5]))

    def test_firewall_last_resort_and_fail_closed_boot_units_contract(self) -> None:
        """Verify last-resort nftables drop policy, wcos-firewall.service hardening, and CLI."""
        nft_text = NFT_LAST_RESORT.read_text(encoding="utf-8")
        for marker in (
            "add table inet wcos_fw",
            "delete table inet wcos_fw",
            "table inet wcos_fw {",
            "chain input {",
            "type filter hook input priority 0; policy drop;",
            'iifname "lo" accept',
            "ct state established,related accept",
        ):
            self.assertIn(marker, nft_text, f"firewall-last-resort.nft missing {marker}")
        self.assertNotIn("policy accept", nft_text)

        fw_cfg = _parse_unit(GUEST_DIR / "wcos-firewall.service")
        self.assertEqual(fw_cfg["Unit"]["DefaultDependencies"], "no")
        self.assertIn("network-pre.target", fw_cfg["Unit"]["Before"])
        self.assertIn("nftables.service", fw_cfg["Unit"]["Conflicts"])
        self.assertEqual(fw_cfg["Service"]["Type"], "oneshot")
        self.assertEqual(fw_cfg["Service"]["RemainAfterExit"], "yes")
        self.assertEqual(fw_cfg["Service"]["ExecStart"], "/usr/libexec/wcos/wcos-firewall-boot start")
        self.assertEqual(fw_cfg["Service"]["ExecStopPost"], "/usr/libexec/wcos/wcos-firewall-boot stop-post")
        self.assertEqual(fw_cfg["Service"]["CapabilityBoundingSet"], "CAP_NET_ADMIN CAP_NET_RAW")
        self.assertEqual(fw_cfg["Service"]["RestrictAddressFamilies"], "AF_NETLINK AF_UNIX")
        self.assertEqual(fw_cfg["Service"]["NoNewPrivileges"], "yes")
        self.assertEqual(fw_cfg["Service"]["ProtectSystem"], "strict")
        self.assertEqual(fw_cfg["Service"]["Environment"], "PYTHONDONTWRITEBYTECODE=1")

        net_pre = _parse_unit(GUEST_DIR / "10-wcos-firewall-required.network-pre.conf")
        self.assertEqual(net_pre["Unit"]["Requires"], "wcos-firewall.service")
        self.assertEqual(net_pre["Unit"]["After"], "wcos-firewall.service")

        fw_boot_text = (GUEST_DIR / "wcos-firewall-boot").read_text(encoding="utf-8")
        self.assertIn('ip link set dev "$n" down', fw_boot_text)
        self.assertIn('nft -f "$LAST"', fw_boot_text)

        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["WCOS_RUN_DIR"] = tmp
            proc = subprocess.run(
                [str(GUEST_DIR / "wcos-firewall-boot"), "bogus"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("usage: wcos-firewall-boot start|stop-post", proc.stderr)

    def test_data_partition_mount_umount_and_problem_units_contract(self) -> None:
        """Verify DN-0006 data-partition units, fixed PARTUUID, and live fail-closed behavior."""
        mount_cfg = _parse_unit(GUEST_DIR / "wcos-data-mount.service")
        self.assertEqual(mount_cfg["Unit"]["DefaultDependencies"], "no")
        self.assertEqual(mount_cfg["Unit"]["OnFailure"], "wcos-data-problem.service")
        self.assertIn("local-fs.target", mount_cfg["Unit"]["Before"])
        self.assertIn("wcos-desktop.service", mount_cfg["Unit"]["Before"])
        self.assertIn("wcos-open-gate.service", mount_cfg["Unit"]["Before"])
        self.assertEqual(mount_cfg["Service"]["ExecStart"], "/usr/libexec/wcos/wcos-data-mount")
        self.assertEqual(mount_cfg["Service"]["ExecStop"], "/usr/libexec/wcos/wcos-data-umount")
        self.assertEqual(mount_cfg["Service"]["TimeoutStartSec"], "330")

        prob_cfg = _parse_unit(GUEST_DIR / "wcos-data-problem.service")
        self.assertEqual(prob_cfg["Service"]["TTYPath"], "/dev/tty1")
        self.assertEqual(prob_cfg["Service"]["StandardInput"], "null")
        self.assertEqual(prob_cfg["Service"]["StandardOutput"], "tty")
        self.assertEqual(prob_cfg["Service"]["TTYReset"], "yes")
        self.assertEqual(prob_cfg["Service"]["TTYVHangup"], "yes")
        self.assertEqual(prob_cfg["Service"]["ExecStart"], "/usr/libexec/wcos/wcos-data-problem")

        desk_data = _parse_unit(GUEST_DIR / "10-wcos-desktop-data.conf")
        self.assertEqual(desk_data["Unit"]["Requires"], "wcos-data-mount.service")
        self.assertIn("wcos-data-mount.service", desk_data["Unit"]["After"])
        self.assertIn("wcos-open-gate.service", desk_data["Unit"]["After"])

        mount_text = (GUEST_DIR / "wcos-data-mount").read_text(encoding="utf-8")
        self.assertIn("0fc63daf-0000-4000-8000-00000000da7a", mount_text)
        self.assertIn("mount -t ext4 -o rw,nosuid,nodev", mount_text)
        self.assertIn("mount -o remount,bind,nosuid,nodev", mount_text)
        self.assertNotRegex(mount_text, r"(?m)^\s*(fsck|e2fsck)\b")

        umount_text = (GUEST_DIR / "wcos-data-umount").read_text(encoding="utf-8")
        self.assertIn("systemctl stop wcos-desktop.service wcos.slice", umount_text)

        # Live fail-closed wcos-data-mount with 0s timeout and missing device link
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["WCOS_DATA_DEV_LINK"] = str(Path(tmp) / "no-such-partuuid")
            env["WCOS_DATA_WAIT_SECS"] = "0"
            proc_mount = subprocess.run(
                [str(GUEST_DIR / "wcos-data-mount")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_mount.returncode, 1)
            self.assertIn("WCOS-DATA: ERROR partition", proc_mount.stdout)

            # Live wcos-data-problem with real copy file and fallback when missing
            copy_file = REPO_ROOT / "shell/session/app-data-problem.txt"
            self.assertTrue(copy_file.is_file())
            env["WCOS_DATA_PROBLEM_FILE"] = str(copy_file)
            proc_prob = subprocess.run(
                [str(GUEST_DIR / "wcos-data-problem")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_prob.returncode, 0)
            self.assertIn("WCOS-DATA: ERROR", proc_prob.stdout)

            env["WCOS_DATA_PROBLEM_FILE"] = str(Path(tmp) / "missing.txt")
            proc_fallback = subprocess.run(
                [str(GUEST_DIR / "wcos-data-problem")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_fallback.returncode, 0)
            self.assertIn("WCOS-DATA: ERROR", proc_fallback.stdout)

    def test_boot_check_efi_ready_heartbeat_and_selftest_units_contract(self) -> None:
        """Verify A/B boot assessment, late-EFI drop-in, heartbeat, and selftest units."""
        bc_cfg = _parse_unit(GUEST_DIR / "wcos-boot-check.service")
        self.assertEqual(bc_cfg["Unit"]["Requires"], "wcos-firewall.service")
        self.assertEqual(bc_cfg["Unit"]["Before"], "boot-complete.target")
        self.assertEqual(bc_cfg["Install"]["RequiredBy"], "boot-complete.target")
        self.assertEqual(bc_cfg["Service"]["ExecStart"], "/usr/libexec/wcos/wcos-boot-check")

        efi_cfg = _parse_unit(GUEST_DIR / "10-wcos-efi-ready.bless-boot.conf")
        self.assertEqual(efi_cfg["Service"]["ExecStartPre"], "/usr/libexec/wcos/wcos-efi-ready")
        self.assertEqual(efi_cfg["Service"]["TimeoutStartSec"], "360")
        efi_text = (GUEST_DIR / "wcos-efi-ready").read_text(encoding="utf-8")
        self.assertIn("mountpoint -q /efi", efi_text)
        self.assertIn("efi.mount", efi_text)

        hb_cfg = _parse_unit(GUEST_DIR / "wcos-heartbeat.service")
        self.assertEqual(hb_cfg["Service"]["Restart"], "always")
        self.assertEqual(hb_cfg["Service"]["RestartSec"], "1")
        self.assertIn("WCOS-HEARTBEAT:", hb_cfg["Service"]["ExecStart"])

        st_cfg = _parse_unit(GUEST_DIR / "wcos-selftest.service")
        self.assertEqual(st_cfg["Unit"]["Wants"], "wcos-heartbeat.service")
        self.assertIn("boot-complete.target", st_cfg["Unit"]["After"])
        self.assertIn("systemd-bless-boot.service", st_cfg["Unit"]["After"])
        self.assertEqual(st_cfg["Service"]["ExecStart"], "/usr/local/sbin/wcos-selftest")

        st_text = (GUEST_DIR / "wcos-selftest").read_text(encoding="utf-8")
        self.assertIn("WCOS-SYSTEMD-OK", st_text)
        self.assertIn("WCOS-SYSTEMD-FAIL", st_text)

    def test_zero_network_ast_and_secret_hygiene(self) -> None:
        """Verify zero network AST imports on this test and zero URLs/secrets in all 17 files."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in ALL_TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
