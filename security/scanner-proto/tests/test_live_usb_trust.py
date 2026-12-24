#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 Secure Boot / live-USB verifier & USB log redaction gate."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = os.path.dirname(TESTS_DIR)
for p in (PROTO_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import defs_fixtures as fx
import installer_image_verify as iiv
import live_usb_trust as lut

NETWORK_MODULES = frozenset({
    "socket", "http", "urllib", "ftplib", "smtplib", "imaplib", "poplib",
    "xmlrpc", "ssl", "asyncio", "requests", "httpx", "aiohttp", "websocket",
})


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _make_synthetic_pe32plus(*, signed: bool = True, cert_type: int = 0x0002, body: bytes = b"WCOS-EFI") -> bytes:
    """Build a minimal synthetic PE32+ EFI image with an optional PKCS#7 Certificate Table."""
    pe_off = 0x80
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    opt_size = 240
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)       # PE32+
    struct.pack_into("<I", buf, opt_off + 108, 16)    # NumberOfRvaAndSizes
    buf[0x1D0 : 0x1D0 + len(body)] = body
    if signed:
        cert_off = len(buf)
        cert_payload = b"SYNTHETIC-PKCS7-BLOB" * 4
        cert_hdr = struct.pack("<IHH", 8 + len(cert_payload), 0x0200, cert_type)
        cert_blob = cert_hdr + cert_payload
        struct.pack_into("<II", buf, opt_off + 112 + (4 * 8), cert_off, len(cert_blob))
        buf.extend(cert_blob)
    return bytes(buf)


class LiveUsbTrustTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-live-usb-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.db_cert_sha = hashlib.sha256(b"wcos-test-uefi-db-cert").hexdigest()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_valid_usb(self, name: str = "usb") -> tuple[str, dict]:
        usb_root = os.path.join(self.root, name)
        os.makedirs(os.path.join(usb_root, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "EFI", "Linux"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "live"), exist_ok=True)

        with open(os.path.join(usb_root, "EFI", "BOOT", "BOOTX64.EFI"), "wb") as f:
            f.write(_make_synthetic_pe32plus(signed=True, body=b"SHIM"))
        with open(os.path.join(usb_root, "EFI", "BOOT", "systemd-bootx64.efi"), "wb") as f:
            f.write(_make_synthetic_pe32plus(signed=True, body=b"SDBOOT"))
        with open(os.path.join(usb_root, "EFI", "Linux", "wcos-live.efi"), "wb") as f:
            f.write(_make_synthetic_pe32plus(signed=True, body=b"UKI"))
        with open(os.path.join(usb_root, "live", "rootfs.squashfs"), "wb") as f:
            f.write(b"WCOS-SQUASHFS-SYNTHETIC" * 256)

        specs = [
            {"role": "efi_shim", "rel_path": "EFI/BOOT/BOOTX64.EFI"},
            {"role": "efi_bootloader", "rel_path": "EFI/BOOT/systemd-bootx64.efi"},
            {"role": "uki_kernel", "rel_path": "EFI/Linux/wcos-live.efi"},
            {"role": "live_rootfs", "rel_path": "live/rootfs.squashfs"},
        ]
        doc = lut.build_signed_live_usb_manifest(
            usb_root,
            release_version="0.1.0-live",
            security_epoch=5,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=specs,
        )
        return usb_root, doc

    def test_valid_live_usb_tree_and_cli_verify_without_fd_leak(self) -> None:
        fds_before = _open_fd_count()
        usb_root, _ = self._build_valid_usb()
        doc = lut.verify_live_usb_tree(usb_root, self.keys_dir)
        self.assertEqual(doc["release_version"], "0.1.0-live")
        self.assertEqual(doc["security_epoch"], 5)
        self.assertEqual(len(doc["artifacts"]), 4)

        script = os.path.join(PROTO_DIR, "live_usb_trust.py")
        r = subprocess.run(
            [sys.executable, script, "verify-usb", "--usb-root", usb_root, "--keys", self.keys_dir],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["artifacts"], 4)
        self.assertEqual(_open_fd_count(), fds_before)

    def test_secure_boot_unsigned_pe_unlisted_efi_tamper_and_domain_separation(self) -> None:
        # 1. Unsigned EFI binary (no Certificate Table) rejected fail-closed
        usb_u = os.path.join(self.root, "usb_unsigned")
        os.makedirs(os.path.join(usb_u, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_u, "live"), exist_ok=True)
        with open(os.path.join(usb_u, "EFI", "BOOT", "systemd-bootx64.efi"), "wb") as f:
            f.write(_make_synthetic_pe32plus(signed=False))
        with open(os.path.join(usb_u, "live", "rootfs.squashfs"), "wb") as f:
            f.write(b"ROOTFS")
        lut.build_signed_live_usb_manifest(
            usb_u,
            release_version="0.1.0-live",
            security_epoch=5,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=[
                {"role": "efi_bootloader", "rel_path": "EFI/BOOT/systemd-bootx64.efi"},
                {"role": "live_rootfs", "rel_path": "live/rootfs.squashfs"},
            ],
        )
        with self.assertRaises(lut.LiveUsbTrustError) as ctx:
            lut.verify_live_usb_tree(usb_u, self.keys_dir)
        self.assertEqual(ctx.exception.code, "unsigned_pe")

        # 2. Rogue unlisted .efi dropped into EFI/BOOT/ rejected fail-closed
        usb_root, _ = self._build_valid_usb("usb_rogue")
        with open(os.path.join(usb_root, "EFI", "BOOT", "rogue.efi"), "wb") as f:
            f.write(_make_synthetic_pe32plus(signed=True))
        with self.assertRaises(lut.LiveUsbTrustError) as ctx:
            lut.verify_live_usb_tree(usb_root, self.keys_dir)
        self.assertEqual(ctx.exception.code, "unlisted_efi")
        os.unlink(os.path.join(usb_root, "EFI", "BOOT", "rogue.efi"))

        # 3. Symlink inside EFI/ rejected
        os.symlink(
            os.path.join(usb_root, "live", "rootfs.squashfs"),
            os.path.join(usb_root, "EFI", "BOOT", "link.efi"),
        )
        with self.assertRaises(lut.LiveUsbTrustError) as ctx:
            lut.verify_live_usb_tree(usb_root, self.keys_dir)
        self.assertEqual(ctx.exception.code, "io")
        os.unlink(os.path.join(usb_root, "EFI", "BOOT", "link.efi"))

        # 4. Tampered rootfs rejected
        with open(os.path.join(usb_root, "live", "rootfs.squashfs"), "r+b") as f:
            f.seek(0)
            f.write(b"X")
        with self.assertRaises(lut.LiveUsbTrustError) as ctx:
            lut.verify_live_usb_tree(usb_root, self.keys_dir)
        self.assertEqual(ctx.exception.code, "mismatch")

        # 5. Cross-domain signature reuse (installer image domain instead of live-usb domain) rejected
        usb_dom, _ = self._build_valid_usb("usb_domain")
        with open(os.path.join(usb_dom, "live-usb-manifest.json"), "rb") as f:
            raw_m = f.read()
        bad_sig = self.key.sign(iiv.IMAGE_MANIFEST_DOMAIN + raw_m)
        import base64
        with open(os.path.join(usb_dom, "live-usb-manifest.sig"), "wb") as f:
            f.write(f"{lut.LIVE_USB_SIG_MAGIC} {self.key.key_id} {base64.b64encode(bad_sig).decode('ascii')}\n".encode("ascii"))
        with self.assertRaises(lut.LiveUsbTrustError) as ctx:
            lut.verify_live_usb_tree(usb_dom, self.keys_dir)
        self.assertEqual(ctx.exception.code, "bad_sig")

        # 6. Secure Boot policy & ADR-0005 privacy violations rejected in manifest parser
        base_doc = json.loads(raw_m.decode("utf-8"))
        for mutator, want_code in (
            (lambda d: d["secure_boot"].__setitem__("required", False), "secure_boot"),
            (lambda d: d["secure_boot"].__setitem__("unsigned_fallback_allowed", True), "secure_boot"),
            (lambda d: d["artifacts"][0].__setitem__("pe_signed", False), "secure_boot"),
            (lambda d: d["privacy_defaults"].__setitem__("telemetry_enabled", True), "privacy_policy"),
        ):
            d2 = json.loads(json.dumps(base_doc))
            mutator(d2)
            with self.assertRaises(lut.LiveUsbTrustError) as ctx:
                lut.parse_live_usb_manifest_bytes(json.dumps(d2).encode("utf-8"))
            self.assertEqual(ctx.exception.code, want_code)

    def test_usb_log_redaction_gate_and_fail_closed_audit(self) -> None:
        raw_log = "\n".join([
            "2026-12-23 17:35:00 ERROR installer failed at partition step",
            "host=my-personal-laptop local_user=alice_demo",
            "path=/home/alice_demo/docs and C:\\Users\\alice_demo\\Desktop",
            "contact=alice.example@domain.test ip=192.168.1.42 loopback=127.0.0.1",
            "ipv6=2001:0db8:85a3:0000:0000:8a2e:0370:7334 mac=aa:bb:cc:dd:ee:ff",
            "url=https://alice:hunter2@mirror.example.org/iso",
            "Authorization: " + "Bearer " + "supersecret" + "bearertoken12345",
            "token=" + "ghp_" + "1234567890abcdefghij1234567890abcd",
            "wpa_passphrase=my-home-wifi-pass password=localpass",
            "serial_number=NVME-99887766 SSID=HomeWiFi5G",
            "-" * 5 + "BEGIN " + "OPENSSH PRIVATE KEY" + "-" * 5,
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
            "-" * 5 + "END " + "OPENSSH PRIVATE KEY" + "-" * 5,
        ])

        usb_dir = os.path.join(self.root, "usb_mount")
        os.makedirs(usb_dir, exist_ok=True)
        res = lut.save_redacted_log_to_usb(
            raw_log,
            usb_dir,
            extra_redact_literals=["my-personal-laptop", "alice_demo"],
        )
        self.assertEqual(res["status"], "ok")
        with open(res["dest"], "r", encoding="utf-8") as f:
            saved = f.read()

        # Verify every sensitive token is gone and safe diagnostics + loopback survive
        for forbidden in (
            "alice_demo", "my-personal-laptop", "alice.example@domain.test",
            "192.168.1.42", "2001:0db8", "aa:bb:cc:dd:ee:ff", "hunter2",
            "".join(("super", "secret", "bearer", "token", "12345")), "ghp_" + "1234567890", "my-home-wifi-pass",
            "localpass", "NVME-99887766", "HomeWiFi5G", "BEGIN OPENSSH PRIVATE KEY",
        ):
            self.assertNotIn(forbidden, saved)
        self.assertIn("ERROR installer failed at partition step", saved)
        self.assertIn("127.0.0.1", saved)
        self.assertIn("Zero Network Upload", saved)

        # CLI redact-log and audit-log round-trip
        in_log = os.path.join(self.root, "raw.log")
        with open(in_log, "w", encoding="utf-8") as f:
            f.write(raw_log)
        script = os.path.join(PROTO_DIR, "live_usb_trust.py")
        r1 = subprocess.run(
            [
                sys.executable, script, "redact-log",
                "--in-log", in_log, "--usb-dir", usb_dir, "--filename", "cli-err.log",
                "--redact-literal", "my-personal-laptop", "--redact-literal", "alice_demo",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r1.returncode, 0, msg=r1.stderr)

        r2 = subprocess.run(
            [sys.executable, script, "audit-log", "--log", os.path.join(usb_dir, "cli-err.log")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r2.returncode, 0, msg=r2.stderr)

        # Fail-closed audit rejects raw unredacted log (exit 2)
        r3 = subprocess.run(
            [sys.executable, script, "audit-log", "--log", in_log],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r3.returncode, 2)
        self.assertIn("redaction_leak", r3.stderr)

        # Refuse /dev, symlink usb_dir, and path-traversal filename
        with self.assertRaises(lut.LiveUsbTrustError):
            lut.save_redacted_log_to_usb("ok", "/dev")
        with self.assertRaises(lut.LiveUsbTrustError):
            lut.save_redacted_log_to_usb("ok", usb_dir, filename="../escape.log")
        link_usb = os.path.join(self.root, "usb_link")
        os.symlink(usb_dir, link_usb)
        with self.assertRaises(lut.LiveUsbTrustError):
            lut.save_redacted_log_to_usb("ok", link_usb)

    def test_static_zero_network_imports(self) -> None:
        src_path = os.path.join(PROTO_DIR, "live_usb_trust.py")
        with open(src_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=src_path)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & NETWORK_MODULES, set())


if __name__ == "__main__":
    unittest.main()
