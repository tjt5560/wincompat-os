#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for boot initramfs distro-module and non-root guest alignment.

Covers functional and marker alignment between:
  - kernel/boot/tests/test-initramfs-distro-module.sh <-> kernel/boot/build-initramfs.sh
  - kernel/boot/tests/test-nonroot-guest.sh <-> kernel/boot/guest/wcos-guest-init,
    kernel/boot/install-guest.sh, and kernel/systemd-image/guest/wcos-app.sysusers.conf
Verifies non-root uid=1001 invariants, distro-module exclusion markers, binfmt_misc FIFO
allowlist parity, POSIX sh compatibility on test-nonroot-guest.sh & wcos-guest-init,
SPDX headers, and zero-network guarantees without duplicating
test_display_tmpfiles_and_shell_harnesses_contract.py.
"""

from __future__ import annotations

import ast
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
TEST_DISTRO_MOD = BOOT_DIR / "tests" / "test-initramfs-distro-module.sh"
TEST_NONROOT = BOOT_DIR / "tests" / "test-nonroot-guest.sh"
BUILD_INITRAMFS = BOOT_DIR / "build-initramfs.sh"
GUEST_INIT = BOOT_DIR / "guest" / "wcos-guest-init"
INSTALL_GUEST = BOOT_DIR / "install-guest.sh"
SYSUSERS_CONF = REPO_ROOT / "kernel" / "systemd-image" / "guest" / "wcos-app.sysusers.conf"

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


class TestBootInitramfsAndNonrootAlignmentContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.test_distro_mod = TEST_DISTRO_MOD.read_text(encoding="utf-8")
        cls.test_nonroot = TEST_NONROOT.read_text(encoding="utf-8")
        cls.build_initramfs = BUILD_INITRAMFS.read_text(encoding="utf-8")
        cls.guest_init = GUEST_INIT.read_text(encoding="utf-8")
        cls.install_guest = INSTALL_GUEST.read_text(encoding="utf-8")
        cls.sysusers = SYSUSERS_CONF.read_text(encoding="utf-8")

    def test_initramfs_distro_module_and_build_initramfs_alignment(self) -> None:
        """Verify build-initramfs.sh and test-initramfs-distro-module.sh align on module exclusion & vermagic."""
        # Shared vermagic and kernel-version extraction pipelines
        vermagic_sed = r"sed -n 's/^vermagic=\([^ ]*\).*/\1/p'"
        kver_sed = r"sed -n 's/.*, version \([^ ]*\) .*/\1/p'"
        self.assertIn(vermagic_sed, self.build_initramfs)
        self.assertIn(vermagic_sed, self.test_distro_mod)
        self.assertIn(kver_sed, self.build_initramfs)
        self.assertIn(kver_sed, self.test_distro_mod)

        # Primary initramfs.cpio.gz is built BEFORE any lib/modules staging, and lib/ is removed afterward
        pos_primary = self.build_initramfs.index('"$WORK/initramfs.cpio.gz"')
        pos_mod_stage = self.build_initramfs.index('"$STAGE/lib/modules/$KV"')
        pos_distro_out = self.build_initramfs.index('"$WORK/initramfs-distro.cpio.gz"', pos_mod_stage)
        pos_lib_cleanup = self.build_initramfs.index('rm -rf "${STAGE:?}/lib"')
        self.assertLess(pos_primary, pos_mod_stage, "Primary initramfs must be built before module staging")
        self.assertLess(pos_mod_stage, pos_distro_out)
        self.assertLess(pos_distro_out, pos_lib_cleanup, "lib/ must be removed after building distro initramfs")

        # Mismatch exclusion markers in build-initramfs.sh and test-initramfs-distro-module.sh
        self.assertIn('rm -f "$WORK/initramfs-distro.cpio.gz"', self.build_initramfs)
        self.assertIn("distro image NOT built", self.build_initramfs)
        for tok in (
            'lib/modules/$2/binfmt_misc.ko',
            'expected exactly one .ko',
            'detector flags a vermagic/kernel mismatch',
            'exit 77',
        ):
            self.assertIn(tok, self.test_distro_mod, f"test-initramfs-distro-module.sh missing: {tok}")

        # Exercise negative-control detector live with missing artifacts (must pass negative control & exit 77)
        with tempfile.TemporaryDirectory(prefix="wcos-distro-mod-check-") as td:
            missing_cpio = Path(td) / "missing-initramfs-distro.cpio.gz"
            missing_kern = Path(td) / "missing-vmlinuz-distro"
            res = subprocess.run(
                ["bash", str(TEST_DISTRO_MOD), str(missing_cpio), str(missing_kern)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 77, f"Expected exit 77 on missing artifacts: {res.stdout}\n{res.stderr}")
            self.assertIn("ok   detector flags a vermagic/kernel mismatch", res.stdout)
            self.assertIn("1 passed, 0 failed", res.stdout)

    def test_nonroot_uid_1001_invariants_across_init_install_and_sysusers(self) -> None:
        """Verify wcos-app uid/gid 1001 and /var/lib/wcos-app invariants align across all 4 files."""
        # wcos-guest-init drops privilege to wcos-app with env -i + setpriv and isolates /results & FIFOs
        for tok in (
            "APP_USER=wcos-app",
            "APP_HOME=/var/lib/wcos-app",
            'chown "$APP_USER:$APP_USER" /results "$APP_HOME"',
            "mkfifo -m 0600 /run/wcos/bm.req /run/wcos/bm.ack",
            'chown "$APP_USER:$APP_USER" /run/wcos/bm.req /run/wcos/bm.ack',
            'env -i PATH="$PATH" HOME="$APP_HOME" USER="$APP_USER" LOGNAME="$APP_USER" LANG=C.UTF-8',
            'setpriv --reuid="$APP_USER" --regid="$APP_USER" --init-groups',
        ):
            self.assertIn(tok, self.guest_init, f"wcos-guest-init missing: {tok}")

        # install-guest.sh pins uid/gid 1001, 0700 home, nologin shell, and clash refusal
        for tok in (
            "APP_USER=wcos-app; APP_ID=1001; APP_HOME=/var/lib/wcos-app",
            "APP_SHELL=/usr/sbin/nologin",
            'sudo install -d -o $APP_ID -g $APP_ID -m 0700 "$D$APP_HOME" "$D$APP_HOME/.wine"',
            'sudo chown $APP_ID:$APP_ID "$D/results"',
        ):
            self.assertIn(tok, self.install_guest, f"install-guest.sh missing: {tok}")

        # systemd sysusers file pins exact same uid/gid 1001, home, and nologin
        self.assertRegex(self.sysusers, r"(?m)^g wcos-app 1001$")
        self.assertRegex(
            self.sysusers,
            r'(?m)^u wcos-app 1001:1001 "WCOS app account" /var/lib/wcos-app /usr/sbin/nologin$',
        )

        # test-nonroot-guest.sh enforces these exact invariants
        for tok in (
            "setpriv --reuid=",
            "APP_USER=wcos-app",
            "APP_HOME=/var/lib/wcos-app",
            r"PHASE1-NONROOT: uid \$U PASS",
            "PHASE1-NONROOT: uid 0 FAIL",
            "APP_USER=wcos-app; APP_ID=1001;",
        ):
            self.assertIn(tok, self.test_nonroot, f"test-nonroot-guest.sh missing: {tok}")

    def test_nonroot_guest_fifo_allowlist_and_live_execution(self) -> None:
        """Verify binfmt_misc FIFO allowlist parity and run test-nonroot-guest.sh live under POSIX sh."""
        for tok in (
            '"register :wcos-pe:M::MZ::/tmp/bin/wcos-binfmt-stub:"',
            '"register :wine:M::MZ::/usr/bin/wine:"',
            '"wine 0"|"wine 1"|"wcos-pe -1"',
            "*) rc=1 ;;",
        ):
            self.assertIn(tok, self.guest_init, f"wcos-guest-init missing FIFO allowlist entry: {tok}")

        for tok in (
            "bm_write register ':wine:M::MZ::/usr/bin/wine:'",
            "bm_write wine 0",
            "bm_write register ':evil:M::MZ::/tmp/x:'",
            "bm_write status -1",
            "bm_write wcos-pe -1",
        ):
            self.assertIn(tok, self.test_nonroot, f"test-nonroot-guest.sh missing FIFO test case: {tok}")

        # Execute test-nonroot-guest.sh live (host-only, no QEMU, no sudo)
        res = subprocess.run(["bash", str(TEST_NONROOT)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"test-nonroot-guest.sh failed:\n{res.stdout}\n{res.stderr}")
        self.assertRegex(res.stdout, r"test-nonroot-guest: \d+ passed, 0 failed")

    def test_posix_sh_compatibility_and_spdx_headers(self) -> None:
        """Verify POSIX sh compatibility on test-nonroot-guest.sh & wcos-guest-init and SPDX MPL-2.0 headers."""
        bashism_re = re.compile(
            r"\[\[\s|\b(?:local|declare|typeset|function|source)\s+|set\s+-[^\n]*pipefail|\+=?\(|<<<|\$\{!"
        )
        for sh_script, text in ((GUEST_INIT, self.guest_init),):
            first = text.splitlines()[0].strip()
            self.assertEqual(first, "#!/bin/sh", f"{sh_script.name} must use #!/bin/sh")
            res = subprocess.run(["sh", "-n", str(sh_script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"sh -n failed for {sh_script.name}: {res.stderr}")
            code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
            match = bashism_re.search(code)
            self.assertIsNone(match, f"Non-POSIX bashism in {sh_script.name}: {match}")

        for bash_script, text in ((BUILD_INITRAMFS, self.build_initramfs), (INSTALL_GUEST, self.install_guest), (TEST_NONROOT, self.test_nonroot)):
            res = subprocess.run(["bash", "-n", str(bash_script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {bash_script.name}: {res.stderr}")
            self.assertIn("set -euo pipefail", text, f"Missing set -euo pipefail in {bash_script.name}")

        for spdx_path in (BUILD_INITRAMFS, INSTALL_GUEST, TEST_DISTRO_MOD, TEST_NONROOT, Path(__file__)):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                spdx_path.read_text(encoding="utf-8"),
                f"Missing SPDX MPL-2.0 header in {spdx_path.name}",
            )

    def test_zero_network_guarantees_and_ast_hygiene(self) -> None:
        """Verify zero network imports in this test and zero network tools/URLs in covered boot scripts."""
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
        self.assertEqual(found, set(), f"Forbidden network imports: {sorted(found)}")

        net_re = re.compile(r"\b(?:curl|wget|ncat|netcat|ssh|scp|rsync|ftp|apt-get)\b|https?://")
        for script_path in (BUILD_INITRAMFS, GUEST_INIT, INSTALL_GUEST, TEST_DISTRO_MOD, TEST_NONROOT):
            code = "\n".join(
                ln for ln in script_path.read_text(encoding="utf-8").splitlines()
                if not ln.lstrip().startswith("#")
            )
            match = net_re.search(code)
            self.assertIsNone(match, f"Unexpected network reference in {script_path.name}: {match}")


if __name__ == "__main__":
    unittest.main()
