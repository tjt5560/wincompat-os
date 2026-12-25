#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Strict boundary-parity contract tests for:

- security/firewall/fw_policy.py
- security/firewall/wcos_fw.py
- security/scanner-proto/amsi_stub.py
- security/scanner-proto/app_permissions.py

Host-only, zero network, zero QEMU.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
FW_DIR = REPO_ROOT / "security" / "firewall"
SP_DIR = REPO_ROOT / "security" / "scanner-proto"
for _p in (str(FW_DIR), str(SP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import amsi_stub  # noqa: E402
import app_permissions  # noqa: E402
import fw_policy  # noqa: E402
import wcos_fw  # noqa: E402


class FwPolicyStrictParityTests(unittest.TestCase):
    def test_source_uses_o_noctty_and_control_char_guard(self) -> None:
        src = (FW_DIR / "fw_policy.py").read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", src)
        self.assertIn("O_NONBLOCK", src)
        self.assertIn("O_CLOEXEC", src)
        self.assertIn("O_NOCTTY", src)
        self.assertIn("0x20", src)
        self.assertIn("0x7F", src)

    def test_load_policy_refuses_control_chars_fifo_symlink_and_virtual_fs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "policy.fifo"
            os.mkfifo(fifo)
            real = base / "real.toml"
            real.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")
            sym = base / "link.toml"
            sym.symlink_to(real)

            for bad in (
                "",
                "bad\x00policy.toml",
                "bad\npolicy.toml",
                "bad\x1fpolicy.toml",
                "bad\x7fpolicy.toml",
                str(base / ".." / "escape.toml"),
                "/dev/null",
                "/proc/self/cmdline",
                "/sys/kernel/notes",
                str(fifo),
                str(sym),
            ):
                with self.assertRaises(fw_policy.PolicyError, msg=f"accepted {bad!r}"):
                    fw_policy.load_policy(bad)

            pol = fw_policy.load_policy(str(real))
            self.assertEqual(pol.outbound_default, "allow")


class WcosFwStrictParityTests(unittest.TestCase):
    def test_source_uses_strict_flags_and_allow_nan_false(self) -> None:
        src = (FW_DIR / "wcos_fw.py").read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", src)
        self.assertIn("_no_duplicate_keys", src)
        self.assertIn("_reject_constant", src)
        self.assertIn("allow_nan=False", src)
        self.assertIn("_has_control_chars", src)

    def test_ruleset_json_rejects_duplicate_keys_and_non_finite_constants(self) -> None:
        for bad_json in (
            '{"nftables": [], "nftables": []}',
            '{"nftables": [{"x": NaN}]}',
            '{"nftables": [{"x": Infinity}]}',
            '{"nftables": [{"x": -Infinity}]}',
        ):
            fake_run = lambda *a, **kw: subprocess.CompletedProcess(
                args=[], returncode=0, stdout=bad_json, stderr=""
            )
            nft = wcos_fw.Nft(binary="/usr/sbin/nft", run=fake_run)
            with self.assertRaises(wcos_fw.FirewallError, msg=f"accepted {bad_json!r}"):
                nft.ruleset_json()

    def test_check_safe_path_and_atomic_write_and_cli_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "state.fifo"
            os.mkfifo(fifo)
            for bad in (
                "",
                "bad\npath",
                "bad\x07path",
                "bad\x7fpath",
                str(base / ".." / "escape"),
                "/dev/null",
                "/proc/self",
                "/sys/kernel",
                str(fifo),
            ):
                with self.assertRaises(wcos_fw.FirewallError, msg=f"accepted {bad!r}"):
                    wcos_fw._check_safe_path(bad)

            target = base / "sub" / "current.nft"
            wcos_fw._atomic_write(str(target), "add table inet wcos_fw\n")
            self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(target.parent).st_mode), 0o700)

            for bad_argv in (
                ["--nft", "", "generate-fallback"],
                ["--nft", "/usr/sbin/nft\n", "generate-fallback"],
                ["--cgroup-root", "", "generate-fallback"],
                ["--cgroup-root", "/tmp/../etc", "generate-fallback"],
                ["--cgroup-root", "/tmp/bad\x1fcg", "generate-fallback"],
            ):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = wcos_fw.main(bad_argv)
                self.assertEqual(rc, 2, f"expected exit 2 for {bad_argv!r}, got {rc}")


class AmsiStubStrictParityTests(unittest.TestCase):
    def test_max_buffer_bytes_ceiling_and_bool_rejected(self) -> None:
        for bad in (0, -1, True, False, amsi_stub.MAX_CONFIGURABLE_BUFFER_BYTES + 1):
            with self.assertRaises(ValueError, msg=f"accepted {bad!r}"):
                amsi_stub.AmsiBrokerStub(max_buffer_bytes=bad)

    def test_excessive_detections_fail_closed_and_sha256_sanitized(self) -> None:
        stub = amsi_stub.AmsiBrokerStub(
            scan_fn=lambda fd, label: {
                "verdict": "malicious",
                "detections": [f"rule_{i}" for i in range(amsi_stub.MAX_AMSI_DETECTIONS + 1)],
                "sha256": "abc\n123\x7f",
            }
        )
        v = stub.scan_buffer(b"hello", "test-app")
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason_code, "protocol_error")

        stub_ok = amsi_stub.AmsiBrokerStub(
            scan_fn=lambda fd, label: {
                "verdict": "clean",
                "detections": [],
                "sha256": "deadbeef\n\x07\x7f",
            }
        )
        v2 = stub_ok.scan_buffer(b"hello", "test-app")
        self.assertTrue(v2.allowed)
        self.assertEqual(v2.sha256, "deadbeef")

    def test_scan_memfd_refuses_write_only_fd_fail_closed(self) -> None:
        stub = amsi_stub.AmsiBrokerStub(
            scan_fn=lambda fd, label: {"verdict": "clean", "detections": [], "sha256": "00"}
        )
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "wo.bin"
            p.write_bytes(b"hello")
            fd = os.open(str(p), os.O_WRONLY)
            try:
                v = stub.scan_memfd(fd, "test-app")
                self.assertFalse(v.allowed)
                self.assertEqual(v.reason_code, "invalid_fd")
            finally:
                os.close(fd)


class AppPermissionsStrictParityTests(unittest.TestCase):
    def test_source_uses_o_noctty_and_allow_nan_false(self) -> None:
        src = (SP_DIR / "app_permissions.py").read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", src)
        self.assertIn("O_NONBLOCK", src)
        self.assertIn("O_CLOEXEC", src)
        self.assertIn("O_NOCTTY", src)
        self.assertIn("allow_nan=False", src)

    def test_bool_timestamp_and_control_char_and_fifo_paths_refused(self) -> None:
        with self.assertRaises(ValueError):
            app_permissions.empty_store(timestamp_unix=True)
        with self.assertRaises(ValueError):
            app_permissions.empty_store(timestamp_unix=-1)

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "perms.fifo"
            os.mkfifo(fifo)
            for bad in (
                "",
                "bad\x00.json",
                "bad\n.json",
                "bad\x1f.json",
                "bad\x7f.json",
                str(base / ".." / "escape.json"),
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(fifo),
            ):
                with self.assertRaises(ValueError, msg=f"accepted {bad!r}"):
                    app_permissions._check_safe_path(bad)

            # Empty --store or control-char --store returns CLI exit 2 (not Path(".")).
            for bad_store in ("", f"{base}/bad\n.json", str(fifo), "/proc/self/status"):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = app_permissions.main(["--store", bad_store, "export"])
                self.assertEqual(rc, 2, f"expected exit 2 for --store {bad_store!r}, got {rc}")

            # Valid CLI register + export works cleanly and writes 0o640 atomically.
            store = base / "sub" / "perms.json"
            out = io.StringIO()
            with redirect_stdout(out):
                rc = app_permissions.main(
                    ["--store", str(store), "register", "demo.app", "--name", "Demo App"]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(store).st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(os.lstat(store.parent).st_mode), 0o700)
            self.assertEqual(json.loads(out.getvalue())["app_id"], "demo.app")


if __name__ == "__main__":
    unittest.main()
