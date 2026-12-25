#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 unit/contract tests for testing/smoke/shell_session.py,
testing/smoke/desktop/{guest_data_partition.py,guest_shell_live.py,wcos-shell-live.service,wcos-desktop-check.service},
testing/smoke/network/{wcos-network-check.service,wcos-network-up.service},
and testing/smoke/corpus/{guest_corpus.py,wcos-corpus.service}.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import re
import sys
import tempfile
import os
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SMOKE_DIR = REPO_ROOT / "testing/smoke"

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSmokeShellDesktopNetworkCorpusContract(unittest.TestCase):
    def test_shell_session_py_contract(self) -> None:
        mod = _load_module("wcos_test_shell_session", SMOKE_DIR / "shell_session.py")
        self.assertEqual(mod.HEADLESS["WLR_BACKENDS"], "headless")
        self.assertEqual(mod.HEADLESS["WLR_RENDERER"], "pixman")
        self.assertEqual(mod.HEADLESS["GSK_RENDERER"], "cairo")
        self.assertIsNotNone(re.match(mod.READY, "WCOS-SHELL-READY 0 752 1280 48"))
        self.assertIsNotNone(re.match(mod.START_OPEN, "WCOS-SHELL-START-OPEN 8 200 420 540"))
        self.assertIsNotNone(re.match(mod.STARTED, "WCOS-TEST-SHELL-STARTED"))

        with tempfile.TemporaryDirectory() as td:
            sess = mod.Session(os.path.realpath("/bin/true"), td, name="unit", settings="theme = aurora\n")
            try:
                for dropped in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DEBUG"):
                    self.assertNotIn(dropped, sess.env)
                self.assertEqual(sess.env["WCOS_APP_DISPLAY_CMD"], os.path.realpath("/bin/true"))
                self.assertIn("no-system-bus", sess.env["DBUS_SYSTEM_BUS_ADDRESS"])
                self.assertEqual(sess.settings.read_text(encoding="utf-8"), "theme = aurora\n")
                sess.configure("theme = dusk\n")
                self.assertEqual(sess.settings.read_text(encoding="utf-8"), "theme = dusk\n")
                tmp_dir = sess.tmp
            finally:
                sess.__exit__()
            self.assertFalse(tmp_dir.exists())

    def test_guest_data_partition_py_contract(self) -> None:
        mod = _load_module("wcos_test_guest_data_partition", SMOKE_DIR / "desktop/guest_data_partition.py")
        self.assertEqual(mod.DATA_ROOT, "/var/wcos-data")
        self.assertEqual(mod.BIND_PATHS, ("/home", "/var/lib/wcos-app", "/var/tmp"))

        good = "\n".join([
            "20 1 8:2 / / ro,relatime - ext4 /dev/sda2 rw",
            "21 20 8:3 / /var/wcos-data rw,nosuid,nodev,relatime - ext4 /dev/sda3 rw",
            "22 20 8:3 /home /home rw,nosuid,nodev - ext4 /dev/sda3 rw",
            "23 20 8:3 /app /var/lib/wcos-app rw,nosuid,nodev - ext4 /dev/sda3 rw",
            "24 20 8:3 /tmp /var/tmp rw,nosuid,nodev - ext4 /dev/sda3 rw",
        ])
        self.assertEqual(mod.check_mounts(good), [])
        self.assertEqual(mod.check_mounts(""), ["missing / in mountinfo"])

        bad_noexec = good.replace("/var/tmp rw,nosuid,nodev", "/var/tmp rw,nosuid,nodev,noexec")
        self.assertTrue(any("noexec" in p for p in mod.check_mounts(bad_noexec)))

        bad_same_dev = good.replace("21 20 8:3 / /var/wcos-data", "21 20 8:2 / /var/wcos-data")
        self.assertTrue(any("system partition" in p for p in mod.check_mounts(bad_same_dev)))

        bad_missing_nosuid = good.replace("/home rw,nosuid,nodev", "/home rw,nodev")
        self.assertTrue(any("nosuid" in p for p in mod.check_mounts(bad_missing_nosuid)))

    def test_guest_shell_live_py_contract(self) -> None:
        mod = _load_module("wcos_test_guest_shell_live", SMOKE_DIR / "desktop/guest_shell_live.py")
        self.assertEqual(mod.PORT, "/dev/ttyS1")
        self.assertEqual(set(mod.COMMANDS.keys()), {"theme", "restart", "stroke", "measure"})

        src = (SMOKE_DIR / "desktop/guest_shell_live.py").read_text(encoding="utf-8")
        self.assertIn("SHELL-LIVE-GUEST: waiting", src)
        self.assertIn('if name == "done":', src)
        self.assertIn('{"error": repr(e)}', src)

    def test_guest_corpus_py_contract(self) -> None:
        mod = _load_module("wcos_test_guest_corpus", SMOKE_DIR / "corpus/guest_corpus.py")
        self.assertEqual(mod.APP_USER, "wcos-app")
        self.assertIn("xvfb", mod.WANT_PKGS)
        self.assertIn("openssl", mod.WANT_PKGS)
        self.assertIn("register :wine:M::MZ::/usr/bin/wine:", mod.BM_ALLOWED)

        img_status = (
            "Package: libc6\nStatus: install ok installed\n\n"
            "Package: skipped\nStatus: deinstall ok config-files\n"
        )
        donor_status = (
            "Package: libc6\nStatus: install ok installed\n\n"
            "Package: xvfb\nStatus: install ok installed\nDepends: libc6, libxfont2 (>= 1.0) | alt\n\n"
            "Package: libxfont2\nStatus: install ok installed\nDepends: libc6\n"
        )
        self.assertEqual(mod.missing_packages(img_status, donor_status, want=("xvfb",)), ["libxfont2", "xvfb"])
        with self.assertRaises(SystemExit) as ctx:
            mod.missing_packages(img_status, donor_status, want=("nonexistent-pkg",))
        self.assertIn("CORPUS-GUEST: FAIL", str(ctx.exception))

    def test_systemd_test_units_and_zero_network_ast(self) -> None:
        check_units = (
            SMOKE_DIR / "desktop/wcos-shell-live.service",
            SMOKE_DIR / "desktop/wcos-desktop-check.service",
            SMOKE_DIR / "network/wcos-network-check.service",
            SMOKE_DIR / "corpus/wcos-corpus.service",
        )
        for u in check_units:
            cp = configparser.ConfigParser(interpolation=None)
            cp.read_string(u.read_text(encoding="utf-8"))
            self.assertIn("test-only, injected with --extra-units", cp["Unit"]["Description"])
            self.assertEqual(cp["Unit"]["Before"], "wcos-selftest.service")
            self.assertIn("wcos-boot-check.service", cp["Unit"]["After"])
            self.assertIn("systemd-bless-boot.service", cp["Unit"]["After"])
            self.assertEqual(cp["Service"]["Type"], "oneshot")
            self.assertEqual(cp["Service"]["StandardOutput"], "journal+console")
            self.assertEqual(cp["Service"]["StandardError"], "journal+console")
            self.assertTrue(cp["Service"]["ExecStart"].startswith("/usr/bin/python3 "))
            self.assertGreaterEqual(int(cp["Service"]["TimeoutStartSec"]), 3600)

        net_up = SMOKE_DIR / "network/wcos-network-up.service"
        cp_up = configparser.ConfigParser(interpolation=None)
        cp_up.read_string(net_up.read_text(encoding="utf-8"))
        self.assertIn("test-only, injected with --extra-units", cp_up["Unit"]["Description"])
        self.assertEqual(cp_up["Unit"]["DefaultDependencies"], "no")
        self.assertEqual(cp_up["Unit"]["After"], "local-fs.target")
        self.assertEqual(cp_up["Service"]["Type"], "oneshot")
        self.assertEqual(cp_up["Service"]["RemainAfterExit"], "yes")
        self.assertEqual(cp_up["Service"]["ExecStart"], "/usr/bin/python3 /usr/local/sbin/wcos-network-check up")

        for py_path in (
            Path(__file__),
            SMOKE_DIR / "shell_session.py",
            SMOKE_DIR / "desktop/guest_data_partition.py",
            SMOKE_DIR / "desktop/guest_shell_live.py",
            SMOKE_DIR / "corpus/guest_corpus.py",
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_path} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
