#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ modules:
  - crash_rollback.py
  - disposable_sandbox.py
  - engine_worker.py
  - event_consumer.py
  - guest_session.py
"""

import ast
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import crash_rollback
import disposable_sandbox
import engine_worker
import event_consumer
import guest_session

TARGETS = (
    "crash_rollback.py",
    "disposable_sandbox.py",
    "engine_worker.py",
    "event_consumer.py",
    "guest_session.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "requests", "ftplib", "smtplib",
})


class CrashDisposableWorkerConsumerGuestStrictParityContractTest(unittest.TestCase):
    def test_spdx_zero_network_and_umask_markers(self) -> None:
        for name in TARGETS:
            text = (SP / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, name)
                        if name != "engine_worker.py":
                            self.assertNotEqual(top, "socket", name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, name)
                    if name != "engine_worker.py":
                        self.assertNotEqual(top, "socket", name)
            if name != "event_consumer.py":
                self.assertIn("os.umask(0o077)", text, name)

    def test_crash_rollback_and_engine_worker_strict_path_and_cli_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cr-ew-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir_child = str(reg / "child")

            for bad in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), non_dir_child):
                with self.assertRaises(ValueError):
                    crash_rollback._check_safe_path(bad)
                with self.assertRaises(ValueError):
                    engine_worker._validate_worker_path(bad)

            for cmd in (
                [sys.executable, str(SP / "crash_rollback.py"), "status", "--state", "   "],
                [sys.executable, str(SP / "crash_rollback.py"), "status", "--state", str(fifo)],
                [sys.executable, str(SP / "engine_worker.py"), "--fd", "3", "--hashes", ""],
                [sys.executable, str(SP / "engine_worker.py"), "--fd", "3", "--hashes", "   "],
                [sys.executable, str(SP / "engine_worker.py"), "--fd", "3", "--hashes", str(fifo)],
                [sys.executable, str(SP / "engine_worker.py"), "--fd", "3", "--expected-rule-count", "2000000"],
            ):
                proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")

    def test_disposable_sandbox_and_guest_session_strict_cli_and_path_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ds-gs-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            for mod in (disposable_sandbox, guest_session):
                for bad in (Path("   "), Path("/tmp/../etc/x"), Path("/dev/null"), fifo):
                    with self.assertRaises(ValueError):
                        mod._assert_safe_path(bad)

            for cmd in (
                [sys.executable, str(SP / "disposable_sandbox.py"), "stage", ""],
                [sys.executable, str(SP / "disposable_sandbox.py"), "stage", "   "],
                [sys.executable, str(SP / "disposable_sandbox.py"), "stage", str(fifo)],
                [sys.executable, str(SP / "guest_session.py"), "start", "--sessions-root", ""],
                [sys.executable, str(SP / "guest_session.py"), "start", "--sessions-root", "   "],
                [sys.executable, str(SP / "guest_session.py"), "start", "--sessions-root", str(fifo)],
            ):
                proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")

    def test_event_consumer_strict_bounds_and_label_sanitization(self) -> None:
        info = event_consumer.WineProcessInfo(
            pid=101, wineserver_pid=100, prefix="/home/u/.wine", pe_path="C:\\bad\x1b[31m\napp.exe"
        )
        aid = info.app_id()
        self.assertTrue(aid.startswith("wine:"))
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7F for c in aid))

        wmap = event_consumer.WineProcessMap(max_entries=4)
        with self.assertRaises(ValueError):
            wmap.put(event_consumer.WineProcessInfo(pid=0, wineserver_pid=1, prefix="/p", pe_path="a.exe"))

        consumer = event_consumer.EventConsumer()
        with self.assertRaises(ValueError):
            consumer.consume_jsonl_stream(io.BytesIO(b""), max_line_bytes=2_000_000)
        with self.assertRaises(ValueError):
            consumer.consume_jsonl_stream(io.BytesIO(b""), max_lines=0)


if __name__ == "__main__":
    unittest.main()
