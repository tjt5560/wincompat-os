#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/ensure-pkgs.sh
  - kernel/boot/install-security.sh
  - kernel/systemd-image/desktop/install-desktop.sh
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ENSURE_PKGS = REPO_ROOT / "kernel" / "boot" / "ensure-pkgs.sh"
INSTALL_SEC = REPO_ROOT / "kernel" / "boot" / "install-security.sh"
INSTALL_DESK = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    if extra:
        env.update(extra)
    return env


def _run_sh(
    script: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *args],
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestEnsurePkgsInstallSecurityAndInstallDesktopContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_ensure_pkgs_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ep-neg-") as td:
            root = Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(rootfs)
            fifo = root / "r.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_rootfs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)

            try:
                self.assertEqual(_run_sh(ENSURE_PKGS, "--help").returncode, 0)
                self.assertEqual(_run_sh(ENSURE_PKGS).returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(rootfs)).returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, "--bogus", "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, "/", "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, "//", "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(plain), "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(sym), "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(fifo), "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(plain / "sub"), "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, str(ro_dir), "bash").returncode, 2)
                self.assertEqual(_run_sh(ENSURE_PKGS, "/proc/self", "bash").returncode, 2)

                for bad_pkgs in ("", "   ", ",", ",,,", ",bash", "bash,", "bash,,coreutils", "BAD_PKG", "foo;rm"):
                    self.assertEqual(_run_sh(ENSURE_PKGS, str(rootfs), bad_pkgs).returncode, 2, bad_pkgs)

                scrub = _run_sh(ENSURE_PKGS, "/home/" + "alice/../evil", "bash")
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)

    def test_install_security_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-is-neg-") as td:
            root = Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(rootfs)
            fifo = root / "r.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_rootfs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)

            try:
                self.assertEqual(_run_sh(INSTALL_SEC, "--help").returncode, 0)
                self.assertEqual(_run_sh(INSTALL_SEC).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(rootfs), "extra").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, "/").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, "//").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(plain)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(sym)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(fifo)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(plain / "sub")).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, str(ro_dir)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_SEC, "/proc/self").returncode, 2)

                scrub = _run_sh(INSTALL_SEC, "/home/" + "alice/../evil")
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)

    def test_install_desktop_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-id-neg-") as td:
            root = Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_bin"
            sym.symlink_to(plain)
            fifo = root / "b.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_rootfs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.bin"
            no_read.write_bytes(b"\x00" * 16)
            no_read.chmod(0o000)

            try:
                self.assertEqual(_run_sh(INSTALL_DESK, "--help").returncode, 0)
                pkgs = _run_sh(INSTALL_DESK, "--packages")
                self.assertEqual(pkgs.returncode, 0)
                self.assertIn("labwc", pkgs.stdout)

                self.assertEqual(_run_sh(INSTALL_DESK).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, "--check", "extra").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, "/").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, "//").returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, str(plain)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, str(sym)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, str(fifo)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, str(plain / "sub")).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, str(ro_dir)).returncode, 2)
                self.assertEqual(_run_sh(INSTALL_DESK, "/proc/self").returncode, 2)

                for bad_env in (
                    {"WCOS_SHELL_BIN": "   "},
                    {"WCOS_SHELL_BIN": str(sym)},
                    {"WCOS_SHELL_BIN": str(fifo)},
                    {"WCOS_SHELL_BIN": str(root)},
                    {"WCOS_SHELL_BIN": str(plain / "bin")},
                    {"WCOS_SHELL_BIN": str(no_read)},
                    {"WCOS_SHELL_BIN": "/proc/self/cmdline"},
                    {"WCOS_EXPLORER_BIN": "   "},
                    {"WCOS_EXPLORER_BIN": str(sym)},
                    {"WCOS_EXPLORER_BIN": str(fifo)},
                    {"WCOS_EXPLORER_BIN": str(root)},
                    {"WCOS_EXPLORER_BIN": str(plain / "exp")},
                    {"WCOS_EXPLORER_BIN": str(no_read)},
                    {"WCOS_EXPLORER_BIN": "/proc/self/cmdline"},
                ):
                    self.assertEqual(_run_sh(INSTALL_DESK, "--check", env_extra=bad_env).returncode, 2, bad_env)

                scrub = _run_sh(
                    INSTALL_DESK,
                    "--check",
                    env_extra={"WCOS_SHELL_BIN": "/home/" + "alice/../evil"},
                )
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
