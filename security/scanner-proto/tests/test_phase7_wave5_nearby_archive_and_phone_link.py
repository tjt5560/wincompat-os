#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for Phase 7 Wave 5: P7-32 nearby_drop, P7-18 archive_scan_hook, and P7-41 Phone Link spec."""

from __future__ import annotations

import ast
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import archive_scan_hook as ash  # noqa: E402
import nearby_drop as nd  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

NEARBY_MOD = PROTO_DIR / "nearby_drop.py"
ARCHIVE_MOD = PROTO_DIR / "archive_scan_hook.py"
PHONE_SPEC = REPO_ROOT / "docs" / "security" / "PHASE7_PHONE_LINK_SECURITY_SPEC.md"

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
}


class Phase7Wave5SecurityTests(unittest.TestCase):
    def test_p7_32_nearby_drop_off_by_default_lan_only_pin_and_scan_gate(self) -> None:
        st = nd.default_state(now_unix=1766592000)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(nd.is_receive_active(st, now_unix=1766592000))

        # Rejects wildcard and public WAN IPs; accepts RFC1918 LAN IP
        for bad_ip in ("0.0.0.0", "::", "8.8.8.8", "127.0.0.1", "224.0.0.1", "not-an-ip"):
            self.assertFalse(nd.is_lan_only_address(bad_ip), f"must reject {bad_ip}")
            with self.assertRaises(ValueError):
                nd.enable_receive_window(st, bind_address=bad_ip, now_unix=1766592000)

        self.assertTrue(nd.is_lan_only_address("192.168.1.42"))
        self.assertTrue(nd.is_lan_only_address("10.0.0.15"))
        self.assertTrue(nd.is_lan_only_address("fd12:3456:789a::1"))

        nd.enable_receive_window(st, bind_address="192.168.1.42", timeout_secs=600, now_unix=1766592000)
        self.assertTrue(nd.is_receive_active(st, now_unix=1766592100))
        self.assertFalse(nd.is_receive_active(st, now_unix=1766592601))  # 10-min auto-expiry

        with tempfile.TemporaryDirectory(prefix="wcos-drop-test-") as td:
            base = Path(td)
            stage = base / "stage"
            dest = base / "NearbyDrop"

            # Path traversal rejected
            with self.assertRaises(ValueError):
                nd.stage_incoming_transfer(
                    st,
                    sender_label="Phone",
                    filename="../../etc/passwd",
                    payload_bytes=b"hello",
                    staging_root=stage,
                    now_unix=1766592010,
                )

            # Wrong PIN purges staged file fail-closed
            rec_bad_pin = nd.stage_incoming_transfer(
                st,
                sender_label="Phone",
                filename="photo.jpg",
                payload_bytes=b"JPEGDATA",
                staging_root=stage,
                now_unix=1766592011,
            )
            with self.assertRaises(PermissionError):
                nd.accept_staged_transfer(
                    st,
                    transfer_id=rec_bad_pin["transfer_id"],
                    confirmed_pin="000000" if rec_bad_pin["sas_pin"] != "000000" else "999999",
                    user_accepted=True,
                    scan_verdict="clean",
                    dest_dir=dest,
                    now_unix=1766592012,
                )
            self.assertFalse(Path(rec_bad_pin["staged_path"]).exists())

            # Malicious scanner verdict purges staged file fail-closed
            rec_bad_scan = nd.stage_incoming_transfer(
                st,
                sender_label="Phone",
                filename="bad.exe",
                payload_bytes=b"MZbad",
                staging_root=stage,
                now_unix=1766592013,
            )
            with self.assertRaises(PermissionError):
                nd.accept_staged_transfer(
                    st,
                    transfer_id=rec_bad_scan["transfer_id"],
                    confirmed_pin=rec_bad_scan["sas_pin"],
                    user_accepted=True,
                    scan_verdict="malicious",
                    dest_dir=dest,
                    now_unix=1766592014,
                )
            self.assertFalse(Path(rec_bad_scan["staged_path"]).exists())

            # Valid PIN + explicit Accept + clean scan promotes into NearbyDrop
            rec_ok = nd.stage_incoming_transfer(
                st,
                sender_label="Phone",
                filename="notes.txt",
                payload_bytes=b"hello from lan",
                staging_root=stage,
                now_unix=1766592015,
            )
            out = nd.accept_staged_transfer(
                st,
                transfer_id=rec_ok["transfer_id"],
                confirmed_pin=rec_ok["sas_pin"],
                user_accepted=True,
                scan_verdict="clean",
                dest_dir=dest,
                now_unix=1766592016,
            )
            self.assertEqual(out["status"], "accepted")
            final_file = Path(out["dest_path"])
            self.assertTrue(final_file.is_file())
            self.assertEqual(stat.S_IMODE(final_file.stat().st_mode), 0o640)
            self.assertEqual(out["receipt_event"]["outcome"], "clean")

            # CLI smoke
            st_file = base / "state.json"
            for cmd in (
                [sys.executable, str(NEARBY_MOD), "--help"],
                [sys.executable, str(NEARBY_MOD), "--state", str(st_file), "status"],
                [sys.executable, str(NEARBY_MOD), "--state", str(st_file), "enable", "--bind", "192.168.1.42"],
                [sys.executable, str(NEARBY_MOD), "--state", str(st_file), "disable"],
            ):
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

    def test_p7_18_archive_scan_hook_blocks_zipslip_symlinks_and_dirty_scan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-arc-test-") as td:
            base = Path(td)
            stage = base / "stage"

            # Valid zip inspection + clean extraction vs blocked extraction
            good_zip = base / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("docs/readme.txt", "clean content")
            rep = ash.inspect_archive_readonly(good_zip)
            self.assertEqual(rep["format"], "zip")
            self.assertEqual(rep["entry_count"], 1)

            res_clean = ash.extract_and_scan_member(
                good_zip,
                "docs/readme.txt",
                staging_root=stage,
                scanner_fn=lambda p: "clean",
            )
            self.assertEqual(res_clean["verdict"], "clean")
            self.assertTrue(Path(res_clean["extracted_path"]).is_file())

            with self.assertRaises(PermissionError):
                ash.extract_and_scan_member(
                    good_zip,
                    "docs/readme.txt",
                    staging_root=stage,
                    scanner_fn=lambda p: "malicious",
                )

            # Zip-slip archive rejected
            slip_zip = base / "slip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../escape.txt", "nope")
            with self.assertRaises(ValueError):
                ash.inspect_archive_readonly(slip_zip)

            # Tar symlink member rejected
            sym_tar = base / "sym.tar"
            with tarfile.open(sym_tar, "w") as tf:
                ti = tarfile.TarInfo(name="evil_link")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(ValueError):
                ash.inspect_archive_readonly(sym_tar)

            r_cli = subprocess.run([sys.executable, str(ARCHIVE_MOD), "inspect", str(good_zip)], capture_output=True, text=True)
            self.assertEqual(r_cli.returncode, 0, r_cli.stderr)
            self.assertEqual(json.loads(r_cli.stdout)["entry_count"], 1)

    def test_p7_41_phone_link_spec_and_self_spdx_zero_network_hygiene(self) -> None:
        self.assertTrue(PHONE_SPEC.is_file(), f"missing {PHONE_SPEC}")
        txt = PHONE_SPEC.read_text(encoding="utf-8")
        self.assertEqual(sla.scan_text_for_secrets(PHONE_SPEC.name, txt), [])
        for marker in (
            "P7-41",
            "wcos-phone-link-v1",
            "enabled: false",
            "TLSv1.3",
            "telemetry_enabled: false",
            "6-digit",
            "clipboard_sync",
            "Unpair",
        ):
            self.assertIn(marker, txt, f"missing P7-41 spec requirement {marker!r}")
        for target in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", txt):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (PHONE_SPEC.parent / target).resolve()
            self.assertTrue(resolved.exists() and str(resolved).startswith(str(REPO_ROOT)), f"broken link {target!r}")

        for path in (NEARBY_MOD, ARCHIVE_MOD, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
