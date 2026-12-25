#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
event_consumer.py, guest_session.py, ipc.py, and license_inventory.py."""

import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"

sys.dont_write_bytecode = True
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import event_consumer as ec  # noqa: E402
import guest_session as gs  # noqa: E402
import ipc  # noqa: E402
import license_inventory as lic  # noqa: E402


def _fake_user() -> str:
    return "sample" + "user" + "84"


class EventConsumerGuestSessionIpcAndLicenseBaremetalContract(unittest.TestCase):
    def test_spdx_headers_and_zero_network_in_all_four_modules(self):
        for name in ("event_consumer.py", "guest_session.py", "ipc.py", "license_inventory.py"):
            txt = (SP / name).read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, name)
            self.assertNotIn("urllib", txt, name)
            self.assertNotIn("requests", txt, name)
            self.assertNotIn("http.client", txt, name)

    def test_event_consumer_refuses_readonly_0o555_output_dir_with_zero_residue(self):
        tmp = Path(tempfile.mkdtemp(prefix="wcos-ec-bm-"))
        try:
            ro = tmp / "ro"
            ro.mkdir()
            os.chmod(ro, 0o555)
            consumer = ec.EventConsumer()
            with self.assertRaises(PermissionError):
                consumer.consume_jsonl_stream(
                    io.BytesIO(b""),
                    events_out_path=str(ro / "events.jsonl"),
                    alerts_out_path=str(ro / "alerts.jsonl"),
                )
            os.chmod(ro, 0o755)
            self.assertEqual(list(ro.iterdir()), [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_guest_session_readonly_unreadable_and_pii_scrubbed_cli(self):
        fake = _fake_user()
        tmp = Path(tempfile.mkdtemp(prefix="wcos-gs-bm-"))
        try:
            # 1. Read-only 0o555 sessions root -> exit 2, zero residue, zero tracebacks.
            ro = tmp / "ro-sessions"
            ro.mkdir()
            os.chmod(ro, 0o555)
            cp_ro = subprocess.run(
                [sys.executable, str(SP / "guest_session.py"), "start", "--sessions-root", str(ro)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(ro, 0o755)
            self.assertEqual(cp_ro.returncode, 2, cp_ro.stderr)
            self.assertNotIn("Traceback", cp_ro.stderr)
            self.assertEqual(list(ro.iterdir()), [])

            # 2. 0o000 unreadable profile file -> validate exits 2, zero tracebacks.
            p0 = tmp / "profile.json"
            p0.write_text("{}", encoding="utf-8")
            os.chmod(p0, 0o000)
            cp_u0 = subprocess.run(
                [sys.executable, str(SP / "guest_session.py"), "validate", str(p0)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(p0, 0o600)
            self.assertEqual(cp_u0.returncode, 2, cp_u0.stderr)
            self.assertNotIn("Traceback", cp_u0.stderr)

            # 3. PII scrubbing on validate missing path.
            cp_pii = subprocess.run(
                [sys.executable, str(SP / "guest_session.py"), "validate", f"/home/{fake}/missing.json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_pii.returncode, 2)
            self.assertNotIn(fake, cp_pii.stderr)
            self.assertIn("/<user-dir>", cp_pii.stderr)
            self.assertNotIn("Traceback", cp_pii.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_ipc_rejects_none_socket_closed_fd_and_directory_fd(self):
        with self.assertRaises(ipc.IpcError):
            ipc.recv_msg(None)  # type: ignore[arg-type]

        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        dir_fd = os.open(tempfile.gettempdir(), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(a, {"op": "ping"}, fds=[99999])
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(a, {"op": "ping"}, fds=[dir_fd])
        finally:
            os.close(dir_fd)
            a.close()
            b.close()

    def test_license_inventory_readonly_out_0o000_read_and_pii_scrubbing(self):
        fake = _fake_user()
        tmp = Path(tempfile.mkdtemp(prefix="wcos-lic-bm-"))
        try:
            # 1. Read-only 0o555 --out parent -> exit 2, zero .tmp or partial dir residue.
            ro = tmp / "ro-out"
            ro.mkdir()
            os.chmod(ro, 0o555)
            cp_ro = subprocess.run(
                [
                    sys.executable,
                    str(SP / "license_inventory.py"),
                    "--repo-root",
                    str(REPO),
                    "--out",
                    str(ro / "sub" / "inv.json"),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            os.chmod(ro, 0o755)
            self.assertEqual(cp_ro.returncode, 2, cp_ro.stderr)
            self.assertNotIn("Traceback", cp_ro.stderr)
            self.assertEqual(list(ro.iterdir()), [])

            # 2. 0o000 unreadable regular file refused by _read_regular_bytes.
            f0 = tmp / "unreadable.toml"
            f0.write_text("x = 1\n", encoding="utf-8")
            os.chmod(f0, 0o000)
            with self.assertRaises(PermissionError):
                lic._read_regular_bytes(f0, "cargo_toml")
            os.chmod(f0, 0o600)

            # 3. PII scrubbed on failing CLI error.
            cp_pii = subprocess.run(
                [
                    sys.executable,
                    str(SP / "license_inventory.py"),
                    "--repo-root",
                    f"/run/media/{fake}/missing-repo/..",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_pii.returncode, 2)
            self.assertNotIn(fake, cp_pii.stderr)
            self.assertIn("/<user-dir>", cp_pii.stderr)
            self.assertNotIn("Traceback", cp_pii.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
