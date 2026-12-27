#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit/contract tests for wine-boot-test.sh, wcos-wine-tests.sh, and wcos-guest-init.

Covers:
  - kernel/boot/wine-boot-test.sh (bash syntax, fail-closed missing kernel, -snapshot & expect verdicts)
  - kernel/boot/guest/wcos-guest-init (POSIX sh syntax, mounts, wcos-app setpriv drop, binfmt FIFO allowlist)
  - kernel/boot/guest/wcos-wine-tests.sh (POSIX sh syntax, non-root check, disk/wineboot fail-closed, template & markers)
  - Zero-network invariants across all three scripts and this test module.
"""

from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WINE_BOOT_TEST = REPO_ROOT / "kernel" / "boot" / "wine-boot-test.sh"
WINE_TESTS = REPO_ROOT / "kernel" / "boot" / "guest" / "wcos-wine-tests.sh"
GUEST_INIT = REPO_ROOT / "kernel" / "boot" / "guest" / "wcos-guest-init"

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


class TestWineBootGuestInitAndTestsUnit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.wine_boot = WINE_BOOT_TEST.read_text(encoding="utf-8")
        cls.wine_tests = WINE_TESTS.read_text(encoding="utf-8")
        cls.guest_init = GUEST_INIT.read_text(encoding="utf-8")

    def test_shell_syntax_and_spdx_headers(self) -> None:
        """Verify shell syntax, SPDX headers, strict flags, and fail-closed missing-kernel exit."""
        res = subprocess.run(["bash", "-n", str(WINE_BOOT_TEST)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"bash -n failed for wine-boot-test.sh: {res.stderr}")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.wine_boot)
        self.assertIn("set -euo pipefail", self.wine_boot.splitlines())

        for script in (WINE_TESTS, GUEST_INIT):
            sh_res = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(sh_res.returncode, 0, f"sh -n failed for {script.name}: {sh_res.stderr}")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.wine_tests)

        bad_res = subprocess.run(
            ["bash", str(WINE_BOOT_TEST), "/nonexistent/wcos-kernel-missing"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_res.returncode, 1)
        self.assertIn("no kernel at", bad_res.stderr + bad_res.stdout)

    def test_wine_boot_test_qemu_and_verdict_contract(self) -> None:
        """Verify wine-boot-test.sh QEMU flags, skip-77 handling, and required verdict markers."""
        for tok in (
            'skip() { echo "SKIP: $1"; exit 77; }',
            'QEMU_TIMEOUT:-3000',
            'QEMU_SMP:-4',
            'QEMU_MEM:-3G',
            '-nographic -no-reboot -snapshot',
            'results.tar",format=raw,if=virtio,snapshot=off',
            'init=/sbin/wcos-guest-init',
            'expect "WCOS-GUEST: kernel 7.3.9-wcos"',
            'expect "WCOS-WINE: wine-10"',
            'expect "WCOS-WINE: 7zr add rc=0"',
            'expect "WCOS-WINE: 7zr extract rc=0"',
            'expect "WCOS-WINE: 7zr checksum verify PASS"',
            'expect "WCOS-WINE: done"',
            '[ "$fail" -eq 0 ]',
        ):
            self.assertIn(tok, self.wine_boot, f"wine-boot-test.sh missing: {tok}")

    def test_guest_init_privilege_drop_and_binfmt_allowlist(self) -> None:
        """Verify wcos-guest-init mounts, unprivileged setpriv drop, binfmt FIFO allowlist, and poweroff."""
        for tok in (
            "mount -t proc proc /proc",
            "mount -t sysfs sys /sys",
            "mount -t tmpfs tmpfs /tmp",
            "mount -t tmpfs tmpfs /run",
            "/dev/ntsync",
            "wcos.diag=1",
            "mkfifo -m 0600 /run/wcos/bm.req /run/wcos/bm.ack",
            '"register :wcos-pe:M::MZ::/tmp/bin/wcos-binfmt-stub:"',
            '"register :wine:M::MZ::/usr/bin/wine:"',
            "*) rc=1 ;;",
            "env -i PATH=",
            'setpriv --reuid="$APP_USER" --regid="$APP_USER" --init-groups',
            "tar -C /results -cf /dev/vdb .",
            "poweroff -f",
        ):
            self.assertIn(tok, self.guest_init, f"wcos-guest-init missing: {tok}")
        start = self.guest_init.index("\nAPP_USER=") + 1
        end = self.guest_init.index('_reject_unsafe_path "APP_HOME"', start)
        block = self.guest_init[start:end]
        for env, expected in (
            ({}, "/var/lib/wcos-app"),
            ({"WCOS_APP_HOME": "/var/lib/custom-app"}, "/var/lib/custom-app"),
            ({"WCOS_APP_HOME": ""}, ""),
        ):
            with self.subTest(env=env):
                res = subprocess.run(
                    ["sh", "-c", block + '\nprintf "%s\\n%s" "$APP_USER" "$APP_HOME"'],
                    env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout, "wcos-app\n" + expected)
        self.assertLess(end, self.guest_init.index('setpriv --reuid="$APP_USER"'))

    def test_wine_tests_prefix_template_and_marker_contract(self) -> None:
        """Verify wcos-wine-tests.sh non-root contract, fail-closed disk/wineboot checks, and template logic."""
        for tok in (
            'WINEDLLOVERRIDES="mscoree,mshtml="',
            'PHASE1-NONROOT: uid $U PASS',
            'PHASE1-NONROOT: uid 0 FAIL',
            "MIN_MB=${MIN_MB:-1024}",
            "WCOS-WINE: FATAL low disk:",
            "/usr/share/wcos/wine-prefix-template",
            ".wcos-template-version",
            "WCOS-WINE: FATAL wineboot failed",
            "/run/wcos/bm.req",
            'echo "WCOS-WINE: summary ',
            'echo "WCOS-WINE: done"',
        ):
            self.assertIn(tok, self.wine_tests, f"wcos-wine-tests.sh missing: {tok}")
        start = self.wine_tests.index('if [ "${HOME+set}"')
        end = self.wine_tests.index('_reject_unsafe_path "HOME"', start)
        block = self.wine_tests[start:end]
        for env, expected in (
            ({}, ("/var/lib/wcos-app", "/var/lib/wcos-app/.wine")),
            ({"HOME": "/var/lib/custom"}, ("/var/lib/custom", "/var/lib/custom/.wine")),
            ({"HOME": "/var/lib/custom", "WINEPREFIX": "/var/lib/prefix"}, ("/var/lib/custom", "/var/lib/prefix")),
            ({"HOME": "", "WINEPREFIX": ""}, ("", "")),
        ):
            with self.subTest(env=env):
                res = subprocess.run(
                    ["sh", "-c", block + '\nprintf "%s\\n%s" "$HOME" "$WINEPREFIX"'],
                    env={"PATH": "/usr/bin:/bin", **env}, capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout, "\n".join(expected))
        self.assertIn('_reject_unsafe_path "WINEPREFIX" "$WINEPREFIX"', self.wine_tests[end:])

    def test_zero_network_invariants_and_ast_check(self) -> None:
        """Verify zero external network calls in all 3 scripts and zero network imports in this test."""
        strict_net_re = re.compile(r"\b(?:curl|wget|ncat|ssh|scp)\b|https?://")
        for path, text in (
            (WINE_BOOT_TEST, self.wine_boot),
            (GUEST_INIT, self.guest_init),
        ):
            code_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
            match = strict_net_re.search("\n".join(code_lines))
            self.assertIsNone(match, f"Unexpected network reference in {path.name}: {match}")

        wine_code = "\n".join(ln for ln in self.wine_tests.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIsNone(re.search(r"\b(?:wget|ncat|ssh|scp)\b", wine_code))
        urls = re.findall(r'https?://[^\s\'"\)]+', wine_code)
        self.assertTrue(
            all(u == "https://example.invalid" for u in urls),
            f"Unexpected non-fixture URLs in wcos-wine-tests.sh: {urls}",
        )
        self.assertIn('wine $APPS/curl.exe -sS -o', wine_code)
        self.assertIn('"file:///Z:/tmp/7ztest/data/text.txt"', wine_code)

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
