#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for desktop/Wine docs and guest install/boot scripts.

Covers:
  - kernel/systemd-image/DESKTOP_PACKAGES.md
  - kernel/systemd-image/WINE_IN_SYSTEMD_IMAGE.md
  - kernel/systemd-image/desktop/install-desktop.sh
  - kernel/boot/install-guest.sh
  - kernel/boot/install-security.sh
  - kernel/boot/wine-boot-test.sh

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DESKTOP_DOC = REPO_ROOT / "kernel/systemd-image/DESKTOP_PACKAGES.md"
WINE_DOC = REPO_ROOT / "kernel/systemd-image/WINE_IN_SYSTEMD_IMAGE.md"
INSTALL_DESKTOP = REPO_ROOT / "kernel/systemd-image/desktop/install-desktop.sh"
INSTALL_GUEST = REPO_ROOT / "kernel/boot/install-guest.sh"
INSTALL_SECURITY = REPO_ROOT / "kernel/boot/install-security.sh"
WINE_BOOT_TEST = REPO_ROOT / "kernel/boot/wine-boot-test.sh"

SCRIPTS = (
    INSTALL_DESKTOP,
    INSTALL_GUEST,
    INSTALL_SECURITY,
    WINE_BOOT_TEST,
)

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

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _check_relative_md_links(doc: Path, test_case: unittest.TestCase) -> None:
    text = doc.read_text(encoding="utf-8")
    for raw_target in MD_LINK_RE.findall(text):
        target = raw_target.strip()
        if not target or target.startswith(("#", "http://", "https://", "mailto:")):
            continue
        rel_path = target.split("#", 1)[0]
        resolved = (doc.parent / rel_path).resolve()
        test_case.assertTrue(
            resolved.is_relative_to(REPO_ROOT),
            f"{doc.relative_to(REPO_ROOT)} link escapes repo: {target}",
        )
        test_case.assertTrue(
            resolved.exists(),
            f"{doc.relative_to(REPO_ROOT)} broken link: {target}",
        )


class TestDesktopWineDocsAndGuestInstallScriptsContract(unittest.TestCase):
    def test_install_scripts_executable_syntax_and_spdx_headers(self) -> None:
        """Verify executable bit, bash -n syntax, strict mode, MPL-2.0 SPDX, and --packages."""
        for script in SCRIPTS:
            rel = script.relative_to(REPO_ROOT)
            self.assertTrue(script.is_file(), f"missing {rel}")
            self.assertTrue(os.access(script, os.X_OK), f"{rel} must be executable")
            text = script.read_text(encoding="utf-8")
            first_line = text.splitlines()[0]
            self.assertEqual(
                first_line,
                "#!/usr/bin/env bash",
                f"{rel} must use #!/usr/bin/env bash",
            )
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(text.splitlines()[:5]),
                f"{rel} missing MPL-2.0 SPDX header",
            )
            self.assertRegex(
                text,
                r"(?m)^set -e?uo pipefail$",
                f"{rel} missing strict pipefail mode",
            )
            proc = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {rel}: {proc.stderr}")

        self_text = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(self_text.splitlines()[:5]))

        pkgs_proc = subprocess.run(
            [str(INSTALL_DESKTOP), "--packages"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pkgs_proc.returncode, 0, pkgs_proc.stderr)
        pkgs = [p.strip() for p in pkgs_proc.stdout.strip().split(",") if p.strip()]
        for required in (
            "libpam-systemd",
            "dbus-user-session",
            "labwc",
            "libegl1",
            "libgles2",
            "libgl1-mesa-dri",
            "libgtk-4-1",
            "libgtk4-layer-shell0",
            "at-spi2-core",
            "fonts-inter",
            "fonts-wine",
        ):
            self.assertIn(required, pkgs, f"install-desktop.sh --packages missing {required}")

    def test_desktop_packages_doc_and_install_desktop_parity(self) -> None:
        """Verify DESKTOP_PACKAGES.md links/licences and install-desktop.sh DN-0002 invariants."""
        self.assertTrue(DESKTOP_DOC.is_file())
        _check_relative_md_links(DESKTOP_DOC, self)

        doc_text = DESKTOP_DOC.read_text(encoding="utf-8")
        for marker in (
            "DN-0002",
            "liblzo2",
            "GPL-2",
            "testing-only",
            "labwc",
            "libgtk-4-1",
            "libgtk4-layer-shell0",
            "fonts-inter",
            "fonts-dejavu-core",
            "dbus-user-session",
            "libpam-systemd",
            "at-spi2-core",
            "libegl1",
            "libgles2",
            "libgl1-mesa-dri",
        ):
            self.assertIn(marker, doc_text, f"DESKTOP_PACKAGES.md missing {marker}")

        script_text = INSTALL_DESKTOP.read_text(encoding="utf-8")
        for marker in (
            'key="W-e"',
            "/usr/bin/wcos-explorer",
            "^Exec=/usr/bin/wcos-explorer",
            "signal.signal(signal.SIGUSR1",
            "libgtk4-layer-shell\\.so",
            "libwayland-client\\.so",
            "systemctl mask getty@tty1.service",
            "systemctl enable wcos-desktop.service",
            "systemctl set-default graphical.target",
            "video|input|render|seat",
            "wayland_readiness.py",
            "--require-wayland-ready",
        ):
            self.assertIn(marker, script_text, f"install-desktop.sh missing {marker}")

        for rel_path in (
            "shell/session/wcos-desktop-session",
            "shell/session/labwc/rc.xml",
            "shell/session/labwc/menu.xml",
            "shell/session/applications/wcos-explorer.desktop",
            "compat/launcher/wcos-open",
            "compat/launcher/hung/wcos-hung.c",
            "compat/apps/wayland_readiness.py",
            "kernel/systemd-image/desktop/wcos-shell-placeholder",
            "kernel/systemd-image/desktop/wcos-app-display",
            "kernel/systemd-image/desktop/wcos-app-display.tmpfiles.conf",
            "kernel/systemd-image/desktop/wcos-desktop.service",
            "kernel/systemd-image/desktop/wcos-desktop.pam",
            "kernel/systemd-image/desktop/launcher.conf",
        ):
            self.assertTrue(
                (REPO_ROOT / rel_path).is_file(),
                f"install-desktop.sh source file missing: {rel_path}",
            )

    def test_wine_in_systemd_image_doc_and_guest_parity(self) -> None:
        """Verify WINE_IN_SYSTEMD_IMAGE.md invariants and wcos-app account parity."""
        self.assertTrue(WINE_DOC.is_file())
        _check_relative_md_links(WINE_DOC, self)

        doc_text = WINE_DOC.read_text(encoding="utf-8")
        for marker in (
            "WCOS_WINE=1",
            "WINE_PKGS=",
            "wine32:i386",
            "python3-yara",
            "/etc/sudoers.d/wcos-launcher",
            "0440",
            "wcos-app",
            "1001",
            "wcos-user",
            "1002",
            "wcos-users",
            "/usr/lib/binfmt.d/wcos-wine.conf",
            ":wcos-wine:M::MZ::/usr/bin/wcos-run:F",
            "/usr/lib/wcos/security/rules/",
        ):
            self.assertIn(marker, doc_text, f"WINE_IN_SYSTEMD_IMAGE.md missing {marker}")

        for rel_path in (
            "kernel/systemd-image/build-image.sh",
            "kernel/systemd-image/wine/launcher.conf",
            "kernel/systemd-image/wine/wcos-launcher.sudoers",
            "kernel/systemd-image/guest/wcos-app.sysusers.conf",
            "kernel/boot/install-security.sh",
            "compat/launcher/wcos-run",
            "compat/launcher/wcos-run-helper",
            "compat/launcher/wcos-gate",
            "compat/launcher/wcos-scan-step",
            "compat/launcher/wcos_scan.py",
            "compat/apps/corpus.toml",
        ):
            self.assertTrue(
                (REPO_ROOT / rel_path).is_file(),
                f"WINE_IN_SYSTEMD_IMAGE.md referenced file missing: {rel_path}",
            )

        sysusers = (REPO_ROOT / "kernel/systemd-image/guest/wcos-app.sysusers.conf").read_text(
            encoding="utf-8"
        )
        guest_sh = INSTALL_GUEST.read_text(encoding="utf-8")
        self.assertIn("wcos-app", sysusers)
        self.assertIn("1001", sysusers)
        self.assertIn("/var/lib/wcos-app", sysusers)
        self.assertIn("APP_USER=wcos-app; APP_ID=1001; APP_HOME=/var/lib/wcos-app", guest_sh)

    def test_install_guest_install_security_and_wine_boot_test_contracts(self) -> None:
        """Verify install-security.sh module staging, install-guest.sh invariants, and wine-boot-test.sh."""
        sec_text = INSTALL_SECURITY.read_text(encoding="utf-8")
        mods_match = re.search(r'^MODS="([^"]+)"', sec_text, flags=re.MULTILINE)
        self.assertIsNotNone(mods_match, "install-security.sh missing MODS list")
        mods = mods_match.group(1).split()
        self.assertGreaterEqual(len(mods), 10)

        sp = REPO_ROOT / "security/scanner-proto"
        for mod in mods:
            self.assertTrue(
                (sp / f"{mod}.py").is_file(),
                f"install-security.sh module missing: security/scanner-proto/{mod}.py",
            )
        rules_files = [p for p in (sp / "rules").rglob("*") if p.is_file()]
        self.assertGreater(len(rules_files), 0, "security/scanner-proto/rules is empty")
        for rel in (
            "dbus/broker.guest.json",
            "systemd/wcos-security-broker.service",
            "dbus/org.wcos.Security1.service",
            "dbus/org.wcos.Security1.conf",
        ):
            self.assertTrue((sp / rel).is_file(), f"missing security/scanner-proto/{rel}")
        self.assertNotIn("systemctl enable", sec_text, "broker must remain bus-activated")

        guest_text = INSTALL_GUEST.read_text(encoding="utf-8")
        self.assertIn('"$HERE/install-security.sh" "$D"', guest_text)
        self.assertIn("compat/launcher/wcos_scan.py", guest_text)
        self.assertIn("-m 0644 \"$SCANC\" \"$D/usr/libexec/wcos/wcos_scan.py\"", guest_text)
        self.assertIn("already used in /etc/$f", guest_text)
        self.assertIn("-m 0700 \"$D$APP_HOME\" \"$D$APP_HOME/.wine\"", guest_text)
        for guest_file in (
            "kernel/boot/guest/wcos-guest-init",
            "kernel/boot/guest/wcos-wine-tests.sh",
            "kernel/boot/guest/wcos-diag.sh",
        ):
            self.assertTrue((REPO_ROOT / guest_file).is_file(), f"missing {guest_file}")

        wine_test_text = WINE_BOOT_TEST.read_text(encoding="utf-8")
        for marker in (
            '-machine q35,accel="$ACCEL"',
            "-nographic -no-reboot -snapshot",
            "init=/sbin/wcos-guest-init",
            "WCOS-GUEST: kernel 7.3.9-wcos",
            "WCOS-WINE: wine-10",
            "WCOS-WINE: 7zr add rc=0",
            "WCOS-WINE: 7zr extract rc=0",
            "WCOS-WINE: 7zr checksum verify PASS",
            "WCOS-WINE: done",
        ):
            self.assertIn(marker, wine_test_text, f"wine-boot-test.sh missing {marker}")
        for forbidden in ("-netdev user", "-nic user", "hostfwd="):
            self.assertNotIn(forbidden, wine_test_text, f"wine-boot-test.sh must stay offline: {forbidden}")

        with tempfile.TemporaryDirectory() as tmp:
            missing_kernel = Path(tmp) / "no-such-bzImage"
            proc = subprocess.run(
                [str(WINE_BOOT_TEST), str(missing_kernel)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("no kernel at", proc.stdout + proc.stderr)

    def test_zero_network_ast_and_url_hygiene(self) -> None:
        """Verify zero network AST imports on this test and zero URLs/secrets in covered targets."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for script in SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{script.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{script.name} must not invoke curl/wget")

        for path in (*SCRIPTS, DESKTOP_DOC, WINE_DOC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
