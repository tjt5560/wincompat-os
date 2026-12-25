#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB trust & security_system_check edge-case contract test."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import defs_fixtures as fx  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import live_usb_trust as lut  # noqa: E402
import security_system_check as ssc  # noqa: E402

EFI_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def _make_signed_pe_stub() -> bytes:
    """Minimal valid PE32+ image with an in-bounds WIN_CERTIFICATE PKCS#7 directory."""
    pe_off = 0x80
    opt_off = pe_off + 24
    opt_size = 240
    cert_off = 0x200
    cert_payload = b"\x30\x80" + b"\x00" * 30
    cert_len = 8 + len(cert_payload)
    buf = bytearray(cert_off + cert_len)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    struct.pack_into("<H", buf, opt_off, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt_off + 108, 16)  # NumberOfRvaAndSizes
    sec_dir_off = opt_off + 112 + (4 * 8)
    struct.pack_into("<II", buf, sec_dir_off, cert_off, cert_len)
    struct.pack_into("<IHH", buf, cert_off, cert_len, 0x0200, 0x0002)
    buf[cert_off + 8 : cert_off + cert_len] = cert_payload
    return bytes(buf)


def _generate_ed25519_keypair(td: Path) -> tuple[fx.TestKey, Path, str]:
    keys_dir = td / "keys"
    keys_dir.mkdir()
    key = fx.TestKey(use_openssl=True)
    key.write_pub(str(keys_dir))
    return key, keys_dir, key.key_id


def _sign_live_usb_manifest(key: fx.TestKey, key_id: str, manifest_bytes: bytes, td: Path) -> bytes:
    sig_bytes = key.sign(lut.LIVE_USB_DOMAIN + manifest_bytes)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    return f"{lut.LIVE_USB_SIG_MAGIC} {key_id} {sig_b64}\n".encode("ascii")


def _build_valid_live_usb_tree(root: Path, priv_pem: Path, key_id: str, td: Path) -> None:
    efi_boot = root / "EFI" / "BOOT"
    live_dir = root / "live"
    efi_boot.mkdir(parents=True)
    live_dir.mkdir(parents=True)

    pe_bytes = _make_signed_pe_stub()
    rootfs_bytes = b"WCOS-LIVE-ROOTFS-TEST-PAYLOAD" * 64
    (efi_boot / "BOOTX64.EFI").write_bytes(pe_bytes)
    (live_dir / "rootfs.squashfs").write_bytes(rootfs_bytes)

    db_sha = "a" * 64
    kek_sha = "b" * 64
    manifest = {
        "format": 1,
        "type": "wcos-live-usb",
        "release_version": "0.1.0-preview",
        "security_epoch": 1,
        "signing_key_id": key_id,
        "privacy_defaults": iiv.default_privacy_defaults(),
        "secure_boot": {
            "required": True,
            "signing_scheme": "uefi-authenticode+ed25519",
            "db_cert_sha256": db_sha,
            "kek_cert_sha256": kek_sha,
            "shim_verified": True,
            "unsigned_fallback_allowed": False,
        },
        "artifacts": [
            {
                "role": "efi_bootloader",
                "rel_path": "EFI/BOOT/BOOTX64.EFI",
                "sha256": hashlib.sha256(pe_bytes).hexdigest(),
                "size_bytes": len(pe_bytes),
                "pe_signed": True,
                "signer_cert_sha256": db_sha,
            },
            {
                "role": "live_rootfs",
                "rel_path": "live/rootfs.squashfs",
                "sha256": hashlib.sha256(rootfs_bytes).hexdigest(),
                "size_bytes": len(rootfs_bytes),
                "pe_signed": False,
                "signer_cert_sha256": None,
            },
        ],
    }
    raw_manifest = json.dumps(manifest, sort_keys=True).encode("utf-8")
    (root / "live-usb-manifest.json").write_bytes(raw_manifest)
    (root / "live-usb-manifest.sig").write_bytes(
        _sign_live_usb_manifest(priv_pem, key_id, raw_manifest, td)
    )


class BareMetalLiveUsbTrustAndSystemCheckContractTest(unittest.TestCase):
    def test_firmware_trust_posture_secure_boot_states_and_missing_efivars_tpm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)

            # 1. Missing efivars and missing TPM (legacy BIOS / unfamiliar hardware) -> graceful warn
            res_missing = ssc.check_firmware_trust_posture(
                efivars_dir=base / "no-efivars",
                tpm_dir=base / "no-tpm",
            )
            self.assertEqual(res_missing["status"], "warn")
            self.assertEqual(res_missing["details"]["secure_boot"], "unavailable")
            self.assertFalse(res_missing["details"]["tpm_present"])

            # 2. Secure Boot ON + SetupMode OFF + TPM present -> pass
            efi = base / "efivars"
            tpm = base / "tpm"
            efi.mkdir()
            tpm.mkdir()
            (tpm / "tpm0").mkdir()
            (efi / f"SecureBoot-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x01")
            (efi / f"SetupMode-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x00")
            res_on = ssc.check_firmware_trust_posture(efivars_dir=efi, tpm_dir=tpm)
            self.assertEqual(res_on["status"], "pass")
            self.assertEqual(res_on["details"]["secure_boot"], "enabled")
            self.assertFalse(res_on["details"]["setup_mode"])
            self.assertTrue(res_on["details"]["tpm_present"])

            # 3. Secure Boot OFF + SetupMode OFF -> warn
            (efi / f"SecureBoot-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x00")
            res_off = ssc.check_firmware_trust_posture(efivars_dir=efi, tpm_dir=tpm)
            self.assertEqual(res_off["status"], "warn")
            self.assertEqual(res_off["details"]["secure_boot"], "disabled")

            # 4. SetupMode ON -> warn with setup_mode
            (efi / f"SecureBoot-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x01")
            (efi / f"SetupMode-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x01")
            res_sm = ssc.check_firmware_trust_posture(efivars_dir=efi, tpm_dir=tpm)
            self.assertEqual(res_sm["status"], "warn")
            self.assertEqual(res_sm["details"]["secure_boot"], "setup_mode")
            self.assertTrue(res_sm["details"]["setup_mode"])

            # 5. Truncated/corrupt EFI variable (< 5 bytes) -> fail closed
            (efi / f"SecureBoot-{EFI_GUID}").write_bytes(b"\x06\x00")
            res_bad = ssc.check_firmware_trust_posture(efivars_dir=efi, tpm_dir=tpm)
            self.assertEqual(res_bad["status"], "fail")
            self.assertEqual(res_bad["details"]["secure_boot"], "invalid")

            # 6. CLI integration with --efivars-dir and --tpm-dir
            (efi / f"SecureBoot-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x01")
            (efi / f"SetupMode-{EFI_GUID}").write_bytes(b"\x06\x00\x00\x00\x00")
            cp = subprocess.run(
                [
                    sys.executable,
                    str(SP / "security_system_check.py"),
                    "--json",
                    "--efivars-dir",
                    str(efi),
                    "--tpm-dir",
                    str(tpm),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            doc = json.loads(cp.stdout)
            fw_checks = [c for c in doc["checks"] if c["id"] == "firmware_trust"]
            self.assertEqual(len(fw_checks), 1)
            self.assertEqual(fw_checks[0]["details"]["secure_boot"], "enabled")

    def test_readonly_iso9660_root_verification_and_readonly_usb_log_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            priv, keys_dir, kid = _generate_ed25519_keypair(base)
            self.addCleanup(priv.cleanup)
            usb_root = base / "iso9660-ro"
            _build_valid_live_usb_tree(usb_root, priv, kid, base)

            # Lock tree read-only (simulating ISO9660 mount: 0555 dirs, 0444 files)
            all_paths = sorted(usb_root.rglob("*"), reverse=True)
            try:
                for item in all_paths:
                    item.chmod(0o555 if item.is_dir() else 0o444)
                usb_root.chmod(0o555)

                # Verification must succeed with zero writes to the read-only tree
                doc = lut.verify_live_usb_tree(str(usb_root), str(keys_dir))
                self.assertEqual(doc["release_version"], "0.1.0-preview")

                # Saving a redacted log into a read-only directory must fail closed with LiveUsbTrustError("io")
                if os.geteuid() != 0:
                    with self.assertRaises(lut.LiveUsbTrustError) as ctx:
                        lut.save_redacted_log_to_usb("boot error line\n", str(usb_root))
                    self.assertEqual(ctx.exception.code, "io")

                    in_log = base / "raw.log"
                    in_log.write_text("boot error line\n", encoding="utf-8")
                    cp = subprocess.run(
                        [
                            sys.executable,
                            str(SP / "live_usb_trust.py"),
                            "redact-log",
                            "--in-log",
                            str(in_log),
                            "--usb-dir",
                            str(usb_root),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(cp.returncode, 2)
                    err = json.loads(cp.stderr)
                    self.assertEqual(err["code"], "io")
            finally:
                usb_root.chmod(0o755)
                for item in all_paths:
                    item.chmod(0o755 if item.is_dir() else 0o644)

    def test_tampered_and_truncated_live_usb_manifest_and_artifacts_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            priv, keys_dir, kid = _generate_ed25519_keypair(base)
            self.addCleanup(priv.cleanup)

            # 1. Truncated manifest JSON
            usb1 = base / "usb-truncated-manifest"
            _build_valid_live_usb_tree(usb1, priv, kid, base)
            raw = (usb1 / "live-usb-manifest.json").read_bytes()
            (usb1 / "live-usb-manifest.json").write_bytes(raw[: len(raw) // 2])
            with self.assertRaises(lut.LiveUsbTrustError):
                lut.verify_live_usb_tree(str(usb1), str(keys_dir))

            # 2. Tampered artifact byte (SHA-256 mismatch)
            usb2 = base / "usb-tampered-artifact"
            _build_valid_live_usb_tree(usb2, priv, kid, base)
            rf = usb2 / "live" / "rootfs.squashfs"
            data = bytearray(rf.read_bytes())
            data[0] ^= 0xFF
            rf.write_bytes(bytes(data))
            with self.assertRaises(lut.LiveUsbTrustError) as ctx:
                lut.verify_live_usb_tree(str(usb2), str(keys_dir))
            self.assertEqual(ctx.exception.code, "mismatch")

            # 3. Truncated signature file
            usb3 = base / "usb-truncated-sig"
            _build_valid_live_usb_tree(usb3, priv, kid, base)
            (usb3 / "live-usb-manifest.sig").write_bytes(f"wcos-live-usb-sig-v1 {kid} AAAA\n".encode("ascii"))
            with self.assertRaises(lut.LiveUsbTrustError) as ctx:
                lut.verify_live_usb_tree(str(usb3), str(keys_dir))
            self.assertEqual(ctx.exception.code, "bad_sig")

    def test_bare_metal_hardware_serials_and_pii_fully_redacted(self) -> None:
        # Synthetic PII/hardware-serial values built by concatenation so zero raw tokens exist in source
        s_board = "BRD-" + "99887766"
        s_chassis = "CHS-" + "11223344"
        s_disk = "NVME-" + "55667788"
        s_sys = "SYS-" + "44332211"
        s_uuid = "11112222-" + "3333-4444-5555-666677778888"
        s_mac = "aa:bb:" + "cc:dd:ee:ff"
        s_ip = "192.168." + "42.77"
        s_email = "tester" + "@" + "example.invalid"

        sample = (
            f"board_serial={s_board}\n"
            f"chassis_serial={s_chassis}\n"
            f"nvme_serial={s_disk}\n"
            f"system_serial={s_sys}\n"
            f"system_uuid={s_uuid}\n"
            f"mac={s_mac} ip={s_ip} mail={s_email}\n"
        )
        scrubbed, counts = ssc.scrub_pii_text(sample)
        for leak in (s_board, s_chassis, s_disk, s_sys, s_uuid, s_mac, s_ip, s_email):
            self.assertNotIn(leak, scrubbed)
        self.assertGreaterEqual(counts.get("serial_kv", 0), 5)
        lut.audit_redacted_log(scrubbed)

        # Unredacted hardware serial inside a bundle must fail verify_bundle_pii_scrubbed()
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            (bdir / "hw.txt").write_text(f"nvme_serial={s_disk}\n", encoding="utf-8")
            chk = ssc.verify_bundle_pii_scrubbed(bdir)
            self.assertEqual(chk["status"], "fail")
            self.assertTrue(any("serial_kv" in f.get("category", "") for f in chk["details"]["findings"]))

        # Scrubbed serial=[REDACTED:ID] at the end of a JSON string value must NOT false-positive
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "json-bundle"
            bdir.mkdir()
            json_doc = json.dumps({"summary": "serial=[REDACTED:ID]", "hw": "nvme_serial=[REDACTED:ID]"})
            (bdir / "report.json").write_text(json_doc + "\n", encoding="utf-8")
            lut.audit_redacted_log(json_doc)
            chk_ok = ssc.verify_bundle_pii_scrubbed(bdir)
            self.assertEqual(chk_ok["status"], "pass", chk_ok)

            # While an unredacted serial inside JSON must still fail closed
            bad_json = json.dumps({"summary": f"serial={s_sys}"})
            (bdir / "report.json").write_text(bad_json + "\n", encoding="utf-8")
            chk_bad = ssc.verify_bundle_pii_scrubbed(bdir)
            self.assertEqual(chk_bad["status"], "fail")
            self.assertTrue(any("serial_kv" in f.get("category", "") for f in chk_bad["details"]["findings"]))

    def test_live_usb_and_live_iso_docs_parity(self) -> None:
        trust_doc = (REPO / "docs" / "security" / "LIVE_USB_TRUST.md").read_text(encoding="utf-8")
        iso_doc = (REPO / "docs" / "security" / "LIVE_ISO_VERIFICATION.md").read_text(encoding="utf-8")
        for token in ("verify-usb", "redact-log", "audit-log", "WCOS-LIVE-USB-v1", "live_usb_trust.py"):
            self.assertIn(token, trust_doc)
        for token in ("verify-iso", "sign-iso", "WCOS-LIVE-ISO-v1", "phase5_security_verify.py", "--require-signature", "--require-authenticode"):
            self.assertIn(token, iso_doc)


if __name__ == "__main__":
    unittest.main()
