#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit/contract tests for kernel/boot scripts, stall-watch.py, and wcos-open-hook.service.

Covers:
  - kernel/boot/build-initramfs.sh (syntax, fail-closed static busybox & vermagic guards)
  - kernel/boot/ensure-pkgs.sh (syntax, fail-closed usage, cleanup trap, policy-rc.d, no-recommends)
  - kernel/boot/guest/wcos-diag.sh (POSIX sh syntax, SPDX, diagnostic markers)
  - kernel/boot/run-qemu.sh (syntax, fail-closed missing kernel, multi-CPU/q35 defaults)
  - kernel/systemd-image/stall-watch.py (local AF_UNIX HMP contract, MAX=0 clean exit, missing-args fail-closed)
  - kernel/systemd-image/open-hook-compare/guest-root/etc/systemd/system/wcos-open-hook.service
    (test-only ordering after firewall/bless-boot and before selftest, oneshot ExecStart target).
"""

from __future__ import annotations

import ast
import py_compile
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_INITRAMFS = REPO_ROOT / "kernel" / "boot" / "build-initramfs.sh"
ENSURE_PKGS = REPO_ROOT / "kernel" / "boot" / "ensure-pkgs.sh"
WCOS_DIAG = REPO_ROOT / "kernel" / "boot" / "guest" / "wcos-diag.sh"
RUN_QEMU = REPO_ROOT / "kernel" / "boot" / "run-qemu.sh"
STALL_WATCH = REPO_ROOT / "kernel" / "systemd-image" / "stall-watch.py"
OPEN_HOOK_ROOT = REPO_ROOT / "kernel" / "systemd-image" / "open-hook-compare" / "guest-root"
OPEN_HOOK_UNIT = OPEN_HOOK_ROOT / "etc" / "systemd" / "system" / "wcos-open-hook.service"
OPEN_HOOK_BIN = OPEN_HOOK_ROOT / "usr" / "local" / "sbin" / "wcos-open-hook"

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


class TestBootScriptsStallWatchAndOpenHookUnit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build_initramfs = BUILD_INITRAMFS.read_text(encoding="utf-8")
        cls.ensure_pkgs = ENSURE_PKGS.read_text(encoding="utf-8")
        cls.wcos_diag = WCOS_DIAG.read_text(encoding="utf-8")
        cls.run_qemu = RUN_QEMU.read_text(encoding="utf-8")
        cls.stall_watch = STALL_WATCH.read_text(encoding="utf-8")
        cls.open_hook_unit = OPEN_HOOK_UNIT.read_text(encoding="utf-8")

    def test_boot_scripts_syntax_and_fail_closed_flags(self) -> None:
        """Verify shell syntax, SPDX headers, strict flags, and fail-closed CLI errors."""
        for script in (BUILD_INITRAMFS, ENSURE_PKGS, RUN_QEMU):
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
            self.assertIn("set -euo pipefail", text)

        diag_res = subprocess.run(["sh", "-n", str(WCOS_DIAG)], capture_output=True, text=True, check=False)
        self.assertEqual(diag_res.returncode, 0, f"sh -n failed for wcos-diag.sh: {diag_res.stderr}")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.wcos_diag)
        self.assertIn('echo "WCOS-DIAG: start"', self.wcos_diag)
        self.assertIn('echo "WCOS-DIAG: end"', self.wcos_diag)

        ep_res = subprocess.run(["bash", str(ENSURE_PKGS)], capture_output=True, text=True, check=False)
        self.assertNotEqual(ep_res.returncode, 0)
        self.assertIn("usage: ensure-pkgs.sh ROOTFS_DIR PKGS", ep_res.stderr + ep_res.stdout)

        rq_res = subprocess.run(
            ["bash", str(RUN_QEMU), "/nonexistent/wcos-kernel-missing"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(rq_res.returncode, 0)
        self.assertIn("no kernel image", rq_res.stderr + rq_res.stdout)

    def test_build_initramfs_and_ensure_pkgs_contracts(self) -> None:
        """Verify build-initramfs.sh and ensure-pkgs.sh safety and hygiene contracts."""
        for tok in (
            'statically linked',
            'wcos-peload.static',
            'ln -s wcos-peload "$STAGE/bin/wcos-binfmt"',
            'initramfs.cpio.gz',
            'initramfs-distro.cpio.gz',
            'vermagic=',
        ):
            self.assertIn(tok, self.build_initramfs, f"build-initramfs.sh missing: {tok}")

        for tok in (
            "trap cleanup EXIT",
            "policy-rc.d",
            "exit 101",
            "DEBIAN_FRONTEND=noninteractive",
            "--no-install-recommends",
            "apt-get clean",
            "resolv.conf.wcos-saved",
        ):
            self.assertIn(tok, self.ensure_pkgs, f"ensure-pkgs.sh missing: {tok}")

    def test_run_qemu_defaults_and_smp_contract(self) -> None:
        """Verify run-qemu.sh multi-CPU q35 defaults and distro initrd selection."""
        for tok in (
            'QEMU_TIMEOUT:-300',
            'QEMU_MEM:-512M',
            'QEMU_SMP:-4',
            '-machine q35,accel="$ACCEL"',
            '-cpu max',
            '-nographic -no-reboot',
            'console=ttyS0 panic=-1 loglevel=4',
            'initramfs-distro.cpio.gz',
        ):
            self.assertIn(tok, self.run_qemu, f"run-qemu.sh missing: {tok}")

    def test_stall_watch_contract_and_exit_on_max_zero(self) -> None:
        """Verify stall-watch.py AF_UNIX-only HMP contract, clean MAX=0 exit, and missing-args fail-closed."""
        py_compile.compile(str(STALL_WATCH), doraise=True)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.stall_watch)
        self.assertIn("socket.AF_UNIX", self.stall_watch)
        self.assertNotIn("AF_INET", self.stall_watch)
        for cmd in ("info status", "info registers -a", "system_reset"):
            self.assertIn(cmd, self.stall_watch)

        bad_res = subprocess.run([sys.executable, str(STALL_WATCH)], capture_output=True, text=True, check=False)
        self.assertNotEqual(bad_res.returncode, 0, "stall-watch.py must fail closed when args are missing")

        with tempfile.TemporaryDirectory(prefix="wcos-stall-test-") as td:
            res = subprocess.run(
                [sys.executable, str(STALL_WATCH), f"{td}/hmp.sock", f"{td}/serial.log", "15", "0", f"{td}/out.log"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"stall-watch.py with MAX=0 should exit 0: {res.stderr}")
            self.assertFalse((Path(td) / "out.log").exists())

    def test_open_hook_service_unit_ordering_and_zero_network_ast(self) -> None:
        """Verify wcos-open-hook.service ordering/target and static AST zero-network guarantee."""
        for tok in (
            "test-only, injected with --extra-units",
            "dbus.service",
            "multi-user.target",
            "wcos-firewall.service",
            "wcos-boot-check.service",
            "boot-complete.target",
            "systemd-bless-boot.service",
            "wcos-child-start.service",
            "Before=wcos-selftest.service",
            "Type=oneshot",
            "ExecStart=/usr/bin/python3 /usr/local/sbin/wcos-open-hook",
            "TimeoutStartSec=3600",
        ):
            self.assertIn(tok, self.open_hook_unit, f"wcos-open-hook.service missing: {tok}")

        self.assertTrue(OPEN_HOOK_BIN.is_file(), "Missing guest-root/usr/local/sbin/wcos-open-hook")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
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
        self.assertEqual(found, set(), f"Forbidden network imports found: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
