# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for install-extras.sh, sandbox.py, wcos_dbus.py, and wcos_defs.py."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
INSTALL_EXTRAS = PROTO / "install-extras.sh"
WCOS_DBUS = PROTO / "wcos_dbus.py"
WCOS_DEFS = PROTO / "wcos_defs.py"

if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))

import definitions as defs_mod  # noqa: E402
import sandbox  # noqa: E402
import wcos_dbus  # noqa: E402
import wcos_defs  # noqa: E402


class TestInstallExtrasBoundary(unittest.TestCase):
    def test_rejects_missing_arg_traversal_system_path_symlink_and_non_dir(self) -> None:
        cp_empty = subprocess.run(["bash", str(INSTALL_EXTRAS)], capture_output=True, text=True, check=False)
        self.assertEqual(cp_empty.returncode, 2)
        for bad in ("/dev/null", "/proc/self", "/sys/kernel", "/tmp/../etc/wcos-test"):
            cp = subprocess.run(["bash", str(INSTALL_EXTRAS), bad], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 2, f"expected rc=2 for {bad!r}, got {cp.returncode}: {cp.stderr}")
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = pathlib.Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = pathlib.Path(tmp) / "link"
            os.symlink(real_dir, link_dir)
            cp_link = subprocess.run(["bash", str(INSTALL_EXTRAS), str(link_dir)], capture_output=True, text=True, check=False)
            self.assertEqual(cp_link.returncode, 2)
            cp_anc = subprocess.run(["bash", str(INSTALL_EXTRAS), str(link_dir / "child")], capture_output=True, text=True, check=False)
            self.assertEqual(cp_anc.returncode, 2)
            reg_file = pathlib.Path(tmp) / "notadir"
            reg_file.write_text("x", encoding="utf-8")
            cp_reg = subprocess.run(["bash", str(INSTALL_EXTRAS), str(reg_file)], capture_output=True, text=True, check=False)
            self.assertEqual(cp_reg.returncode, 2)

    def test_stages_clean_rootfs_with_open_gate_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rootfs = pathlib.Path(tmp) / "rootfs"
            rootfs.mkdir()
            cp = subprocess.run(
                ["bash", str(INSTALL_EXTRAS), str(rootfs), "--with-open-gate"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertTrue((rootfs / "usr/lib/wcos/security/wcos_update_install.py").is_file())
            self.assertTrue((rootfs / "etc/wcos/security/open-gate.json").is_file())


class TestSandboxBoundary(unittest.TestCase):
    def test_build_filter_rejects_invalid_pids(self) -> None:
        for bad in (0, -1, True, False, 0x80000000, "123"):
            with self.assertRaises(ValueError):
                sandbox.build_filter(pid=bad)
        self.assertGreater(len(sandbox.build_filter(pid=1234)), 0)

    def test_write_proc_and_read_file_guards(self) -> None:
        for bad in ("/tmp/evil", "/proc/self/mem", "/proc/self/../self/uid_map"):
            with self.assertRaises(ValueError):
                sandbox._write_proc(bad, "0 0 1")
        with self.assertRaises(ValueError):
            sandbox._write_proc("/proc/self/setgroups", "deny\x00")
        self.assertEqual(sandbox._read_file("/tmp/../etc/passwd"), "")
        self.assertEqual(sandbox._read_file("/etc/hostname\x00"), "")
        self.assertEqual(sandbox._read_file("/proc/self/status", limit=True), "")

    def test_apply_rejects_invalid_numeric_args(self) -> None:
        with self.assertRaises(sandbox.SandboxError):
            sandbox.apply(address_space_mb=True)
        with self.assertRaises(sandbox.SandboxError):
            sandbox.apply(cpu_seconds=0)
        with self.assertRaises(sandbox.SandboxError):
            sandbox.apply(drop_uid=0, require_uid_drop=True)


class TestWcosDbusBoundary(unittest.TestCase):
    def test_read_config_and_load_reject_unsafe_paths_symlinks_and_fifos(self) -> None:
        for bad in ("/dev/null", "/proc/self/cmdline", "/tmp/../etc/passwd", "/tmp/a\x00b"):
            with self.assertRaises(ValueError):
                wcos_dbus.read_config(bad)
            with self.assertRaises(ValueError):
                wcos_dbus.Config.load(bad)
        with tempfile.TemporaryDirectory() as tmp:
            real = pathlib.Path(tmp) / "cfg.json"
            real.write_text("{}", encoding="utf-8")
            link = pathlib.Path(tmp) / "link.json"
            os.symlink(real, link)
            fifo = pathlib.Path(tmp) / "cfg.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                wcos_dbus.read_config(str(link))
            with self.assertRaises(ValueError):
                wcos_dbus.read_config(str(fifo))

    def test_config_rejects_unsafe_path_keys_and_cli_rejects_ctrl_address(self) -> None:
        for key in ("status_dir", "gate_socket", "compiled_pack_dir", "defs_store_dir", "defs_keys_dir", "alerts_log_path"):
            with self.assertRaises(ValueError):
                wcos_dbus.Config(**{key: "/dev/null"})
            with self.assertRaises(ValueError):
                wcos_dbus.Config(**{key: "/tmp/../etc"})
        rc = wcos_dbus.main(["serve", "--address", "unix:path=/tmp/bad\nline"])
        self.assertEqual(rc, 2)


class TestWcosDefsBoundary(unittest.TestCase):
    def test_check_safe_path_and_cli_exit_2_on_unsafe_args(self) -> None:
        for bad in ("/dev/null", "/proc/self", "/sys/kernel", "/tmp/../etc", "/tmp/a\x00b"):
            with self.assertRaises(defs_mod.DefinitionsError):
                wcos_defs._check_safe_path(bad)
        for argv in (
            ["verify", "--source", "/dev/null", "--keys", "/tmp"],
            ["status", "--store", "/tmp/../etc", "--keys", "/tmp"],
            ["apply", "--source", "/tmp", "--store", "/tmp", "--keys", "/proc/self"],
            ["apply", "--source", "/tmp", "--store", "/tmp", "--keys", "/tmp", "--rust-verifier", "/dev/null"],
        ):
            cp = subprocess.run(
                [sys.executable, str(WCOS_DEFS), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 2, f"expected rc=2 for {argv}, got {cp.returncode}")


if __name__ == "__main__":
    unittest.main()
