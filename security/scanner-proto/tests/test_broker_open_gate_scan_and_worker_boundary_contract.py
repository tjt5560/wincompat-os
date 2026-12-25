#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for wcos_broker.py, wcos_open_gate.py, wcos_scan.py, and engine_worker.py."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROTO = ROOT / "security" / "scanner-proto"
sys.path.insert(0, str(PROTO))

import engine_worker
import wcos_broker
import wcos_open_gate
import wcos_scan


class TestWcosBrokerBoundaries(unittest.TestCase):
    def test_check_safe_path_rejects_traversal_nul_system_and_symlinks(self):
        for bad in ("", "a\x00b", "/tmp/../etc/passwd", "/dev/null", "/proc/self/environ", "/sys/kernel/notes"):
            with self.assertRaises(wcos_broker.BrokerError):
                wcos_broker._check_safe_path(bad, "test", check_final_symlink=True)

        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "symdir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(wcos_broker.BrokerError):
                wcos_broker._check_safe_path(str(sym_dir / "sock"), "socket")
            sym_file = Path(td) / "symfile"
            sym_file.symlink_to(real_dir / "target")
            with self.assertRaises(wcos_broker.BrokerError):
                wcos_broker._check_safe_path(str(sym_file), "socket", check_final_symlink=True)

    def test_client_request_rejects_bad_socket_and_timeout(self):
        with self.assertRaises(wcos_broker.BrokerError):
            wcos_broker.client_request("/dev/null", "status")
        with self.assertRaises(wcos_broker.BrokerError):
            wcos_broker.client_request("/tmp/nope/../sock", "status")
        for bad_timeout in (True, 0, -1, float("nan"), float("inf")):
            with self.assertRaises(wcos_broker.BrokerError):
                wcos_broker.client_request("/tmp/wcos-nonexistent.sock", "status", timeout=bad_timeout)

    def test_cli_exits_2_on_unsafe_paths_and_negative_uid(self):
        for argv in (
            ["status", "--store", "/proc/self"],
            ["status", "--hashes", "/tmp/../etc/passwd"],
            ["serve", "--socket", "/dev/null"],
            ["serve", "--socket", "/tmp/wcos-test.sock", "--allow-uid", "-1"],
        ):
            r = subprocess.run(
                [sys.executable, str(PROTO / "wcos_broker.py"), *argv],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, msg=f"argv={argv} stderr={r.stderr}")


class TestWcosOpenGateBoundaries(unittest.TestCase):
    def test_gate_config_load_rejects_traversal_system_symlink_and_fifo(self):
        for bad in ("", "x\x00y", "/tmp/../etc/passwd", "/dev/null", "/proc/self/cmdline", "/sys/kernel/notes"):
            with self.assertRaises(ValueError):
                wcos_open_gate.GateConfig.load(bad)

        with tempfile.TemporaryDirectory() as td:
            real_cfg = Path(td) / "real.json"
            real_cfg.write_text('{"enabled": false}\n', encoding="utf-8")
            sym_cfg = Path(td) / "sym.json"
            sym_cfg.symlink_to(real_cfg)
            with self.assertRaises(ValueError):
                wcos_open_gate.GateConfig.load(str(sym_cfg))

            fifo = Path(td) / "gate.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                wcos_open_gate.GateConfig.load(str(fifo))

    def test_gate_config_parse_rejects_unsafe_paths(self):
        with self.assertRaises(ValueError):
            wcos_open_gate.GateConfig.parse(json.dumps({"broker_socket": "/tmp/../escape.sock"}).encode())
        with self.assertRaises(ValueError):
            wcos_open_gate.GateConfig.parse(json.dumps({"pending_file": "/proc/self/pending"}).encode())
        with self.assertRaises(ValueError):
            wcos_open_gate.GateConfig.parse(json.dumps({"deny_log": "/dev/null"}).encode())
        with self.assertRaises(ValueError):
            wcos_open_gate.GateConfig.parse(json.dumps({"mark_paths": ["/proc/self"]}).encode())
        with self.assertRaises(ValueError):
            wcos_open_gate.GateConfig.parse(json.dumps({"mark_paths": ["/tmp/../etc"]}).encode())

    def test_cli_exits_2_on_unsafe_config_path(self):
        r = subprocess.run(
            [sys.executable, str(PROTO / "wcos_open_gate.py"), "run", "--config", "/dev/null"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r.returncode, 2, msg=r.stderr)


class TestWcosScanBoundaries(unittest.TestCase):
    def test_load_hashes_rejects_traversal_system_symlink_fifo_dup_keys_and_nan(self):
        for bad in ("/tmp/../etc/passwd", "/dev/null", "/proc/self/cmdline", "/sys/kernel/notes"):
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.load_hashes(bad, required=True)

        with tempfile.TemporaryDirectory() as td:
            real_h = Path(td) / "hashes.json"
            real_h.write_text('{"entries": {}}\n', encoding="utf-8")
            sym_h = Path(td) / "sym.json"
            sym_h.symlink_to(real_h)
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.load_hashes(str(sym_h), required=True)

            fifo = Path(td) / "hashes.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.load_hashes(str(fifo), required=True)

            dup = Path(td) / "dup.json"
            dup.write_text('{"entries": {}, "entries": {}}\n', encoding="utf-8")
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.load_hashes(str(dup), required=True)

            nan_f = Path(td) / "nan.json"
            nan_f.write_text('{"entries": {}, "x": NaN}\n', encoding="utf-8")
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.load_hashes(str(nan_f), required=True)

    def test_compile_rules_rejects_traversal_and_symlinks(self):
        with self.assertRaises(wcos_scan.RuleError):
            wcos_scan.compile_rules(["/tmp/../etc/passwd"], explicit=True)
        with tempfile.TemporaryDirectory() as td:
            real_r = Path(td) / "r.yar"
            real_r.write_text("rule ok { condition: false }\n", encoding="utf-8")
            sym_r = Path(td) / "sym.yar"
            sym_r.symlink_to(real_r)
            with self.assertRaises(wcos_scan.RuleError):
                wcos_scan.compile_rules([str(sym_r)], explicit=True)


class TestEngineWorkerBoundaries(unittest.TestCase):
    def test_read_fd_rejects_bad_fd_and_limits(self):
        for bad_fd in (True, -1, "3"):
            data, reason = engine_worker.read_fd(bad_fd, 1024)
            self.assertIsNone(data)
            self.assertIn("invalid file descriptor", reason)
        data, reason = engine_worker.read_fd(0, True)
        self.assertIsNone(data)
        self.assertIn("invalid size limit", reason)

    def test_cli_exits_2_on_unsafe_paths_and_fd_collision(self):
        for argv in (
            ["--fd", "3", "--hashes", "/dev/null"],
            ["--fd", "3", "--rules", "/tmp/../etc/passwd"],
            ["--fd", "3", "--compiled-fd", "3"],
        ):
            r = subprocess.run(
                [sys.executable, str(PROTO / "engine_worker.py"), *argv],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, msg=f"argv={argv} stderr={r.stderr}")


if __name__ == "__main__":
    unittest.main()
