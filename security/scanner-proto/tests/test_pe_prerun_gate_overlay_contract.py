#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: the pre-run PE gate scans PE overlays (self-extractor style data after the last section).

A zip or 7z overlay is listed and every member is extracted and scanned by the archive scan hook;
a malicious member blocks as malicious, and an overlay that cannot be inspected (encrypted,
unsupported codec, truncated, over the hook's limits, or an unknown format) blocks as unscannable.
All fixtures are built at test time in a temp dir; EICAR is assembled in memory.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
ROOT = PROTO.parents[1]
GATE = PROTO / "pe_prerun_gate.py"
sys.path[:0] = [str(PROTO), str(HERE)]
import archive_fixtures as fx  # noqa: E402
import pe_prerun_gate as gate  # noqa: E402
from test_pe_prerun_gate_contract import make_pe  # noqa: E402

CLEAN = [("readme.txt", b"synthetic clean installer payload\n"), ("bin/tool.dat", b"\x01\x02\x03" * 40)]
CERT_DIR = 0x80 + 24 + 112 + 4 * 8  # PE32+ data directory 4 (certificate table) in make_pe images


def stub() -> bytes:
    return make_pe(b"\xc3synthetic sfx stub")


def signed(cert_len: int = 64, after: bytes = b"") -> bytes:
    img = bytearray(stub())
    off = len(img)
    struct.pack_into("<II", img, CERT_DIR, off, cert_len)
    return bytes(img) + struct.pack("<IHH", cert_len, 0x0200, 0x0002) + b"\x30" * (cert_len - 8) + after


class PePrerunGateOverlayContract(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-pe-overlay-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.private_tmp = self.tmp / "tmpdir"
        self.private_tmp.mkdir()
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update({"HOME": "/nonexistent", "TMPDIR": str(self.private_tmp),
                         "PYTHONDONTWRITEBYTECODE": "1"})

    def check(self, name: str, data: bytes) -> tuple[int, dict]:
        exe = self.tmp / name
        exe.write_bytes(data)
        res = subprocess.run([sys.executable, "-B", str(GATE), "check", str(exe)], env=self.env,
                             capture_output=True, text=True, timeout=300)
        self.assertNotIn("Traceback", res.stderr)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["schema"], "wcos-pe-prerun-gate-v1")
        self.assertIs(type(doc["overlay_members_scanned"]), int)
        self.assertEqual(doc["sha256"], hashlib.sha256(data).hexdigest())
        self.assertNotIn(str(self.tmp), res.stdout)
        self.assertEqual(exe.read_bytes(), data, "gate must not modify the input")
        self.assertEqual(list(self.private_tmp.iterdir()), [], "gate left overlay files behind")
        return res.returncode, doc

    def assert_unscannable(self, name: str, data: bytes) -> dict:
        rc, doc = self.check(name, data)
        self.assertEqual((rc, doc["decision"], doc["reason"]), (3, "block", "unscannable"))
        self.assertEqual(doc["overlay_members_scanned"], 0)
        return doc

    def test_clean_sfx_overlays_are_allowed_with_member_count(self) -> None:
        cfg = b';!@Install@!UTF-8!\r\nTitle="Synthetic"\r\n;!@InstallEnd@!\r\n'
        cases = {"sfx-7z.exe": stub() + fx.make_7z(CLEAN),
                 "sfx-7z-config.exe": stub() + cfg + fx.make_7z(CLEAN, method="lzma2", solid=False),
                 "sfx-zip.exe": stub() + fx.make_zip(CLEAN)}
        for name, data in cases.items():
            with self.subTest(name):
                rc, doc = self.check(name, data)
                self.assertEqual((rc, doc["decision"], doc["reason"]), (0, "allow", "clean"))
                self.assertEqual(doc["overlay_members_scanned"], 2)

    def test_no_overlay_padding_and_certificate_table_are_not_overlay(self) -> None:
        for name, data in {"plain.exe": stub(), "padded.exe": stub() + b"\0" * 7,
                           "signed.exe": signed(), "signed-padded.exe": signed(after=b"\0" * 4)}.items():
            with self.subTest(name):
                rc, doc = self.check(name, data)
                self.assertEqual((rc, doc["reason"], doc["overlay_members_scanned"]), (0, "clean", 0))

    def test_eicar_inside_overlay_is_malicious(self) -> None:
        for name, arc in {"sfx-eicar-7z.exe": fx.make_7z(CLEAN + [("payload/e.com", fx.eicar())]),
                          "sfx-eicar-zip.exe": fx.make_zip(CLEAN + [("payload/e.com", fx.eicar())])}.items():
            with self.subTest(name):
                rc, doc = self.check(name, stub() + arc)
                self.assertEqual((rc, doc["decision"], doc["reason"]), (1, "block", "malicious"))
                self.assertTrue(doc["detections"])
        # The hook path on its own also blocks the member (not only the whole-file scan).
        work = self.tmp / "direct"
        work.mkdir(mode=0o700)
        reason, members, _detail = gate._scan_overlay(
            fx.make_7z(CLEAN + [("payload/e.com", fx.eicar())]), str(work), [])
        self.assertEqual((reason, members), ("malicious", 0))

    def test_encrypted_and_unsupported_overlays_are_unscannable(self) -> None:
        cases = {"sfx-aes.exe": fx.make_7z(CLEAN, method="aes"),
                 "sfx-aes-header.exe": fx.make_7z(CLEAN, method="aes", encode_header=True),
                 "sfx-ppmd.exe": fx.make_7z(CLEAN, method="ppmd")}
        for name, arc in cases.items():
            with self.subTest(name):
                self.assert_unscannable(name, stub() + arc)

    def test_unknown_truncated_and_limit_breaking_overlays_are_unscannable(self) -> None:
        full = fx.make_7z(CLEAN)
        bomb = fx.make_zip([("zeros.bin", b"\0" * (8 << 20))], method=zipfile.ZIP_DEFLATED)
        cases = {"unknown.exe": stub() + b"SYNTHETIC-UNKNOWN-OVERLAY" * 20,
                 "sfx-config-only.exe": stub() + b";!@Install@!UTF-8!\r\nTitle=\"x\"\r\n" + b"A" * 64,
                 "sfx-7z-truncated.exe": stub() + full[:len(full) - 7],
                 "sfx-7z-trailing.exe": stub() + full + b"TRAILING",
                 "sfx-zip-ratio.exe": stub() + bomb,
                 "after-cert.exe": signed(after=b"hidden data after the certificate")}
        for name, data in cases.items():
            with self.subTest(name):
                self.assert_unscannable(name, data)

    def test_overlay_field_present_on_every_verdict(self) -> None:
        for doc in (gate._verdict("block", "not_pe"), gate.check_pe(self.tmp / "missing.exe")):
            self.assertEqual(doc["overlay_members_scanned"], 0)

    def test_interface_note_documents_overlays(self) -> None:
        doc = (ROOT / "docs/security/PE_PRERUN_GATE.md").read_text(encoding="utf-8")
        for needle in ("`overlay_members_scanned`", "## Overlays", "archive_scan_hook.py",
                       "unknown format", "certificate table", ";!@Install@!UTF-8!"):
            self.assertIn(needle, doc)
        self.assertNotIn("Self-extracting archives: an archive appended", doc)


if __name__ == "__main__":
    unittest.main()
