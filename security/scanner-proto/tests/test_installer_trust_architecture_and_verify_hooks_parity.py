#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only doc-to-code parity tests for installer/live-USB trust, suite architecture, and verification hooks.

Verifies fail-closed parity between:
  - docs/security/INSTALLER_IMAGE_TRUST.md <-> installer_image_verify.py
  - docs/security/INSTALLER_SECURITY_GATE.md <-> installer_security_gate.py
  - docs/security/LIVE_USB_TRUST.md <-> live_usb_trust.py
  - docs/security/SECURITY_SUITE_ARCHITECTURE.md & DEFINITIONS_UPDATE.md <->
    phase5_security_verify.py, release_security_audit.py, definitions.py, wcos_broker.py, kernel/config/wcos.config

Host-only, zero network, no QEMU, <1 s.
"""
from __future__ import annotations

import ast
import copy
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
SECURITY_DIR = SCANNER_DIR.parent
REPO_ROOT = SECURITY_DIR.parent

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import definitions  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import installer_security_gate as isg  # noqa: E402
import live_usb_trust as lut  # noqa: E402
import phase5_security_verify as p5v  # noqa: E402
import precompiled_rules as pcr  # noqa: E402
import release_security_audit as rsa  # noqa: E402
import wcos_broker  # noqa: E402

DOCS_SEC = REPO_ROOT / "docs" / "security"
IMG_TRUST_DOC = DOCS_SEC / "INSTALLER_IMAGE_TRUST.md"
GATE_DOC = DOCS_SEC / "INSTALLER_SECURITY_GATE.md"
LIVE_USB_DOC = DOCS_SEC / "LIVE_USB_TRUST.md"
ARCH_DOC = DOCS_SEC / "SECURITY_SUITE_ARCHITECTURE.md"
DEFS_DOC = DOCS_SEC / "DEFINITIONS_UPDATE.md"
KERNEL_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"

NETWORK_IMPORTS = frozenset(
    {"socket", "ssl", "http", "urllib", "requests", "aiohttp", "httpx", "ftplib", "smtplib", "xmlrpc"}
)
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


class InstallerTrustArchitectureVerifyHooksParityTests(unittest.TestCase):
    def test_installer_image_trust_and_domain_separation_parity(self) -> None:
        doc = IMG_TRUST_DOC.read_text(encoding="utf-8")
        self.assertIn("wcos-image-sig-v1", doc)
        self.assertIn('b"WCOS-INSTALLER-IMAGE-v1\\x00"', doc)
        self.assertIn("installer_network_egress", doc)
        self.assertIn("O_NOFOLLOW", doc)

        self.assertEqual(iiv.IMAGE_MANIFEST_FORMAT, 1)
        self.assertEqual(iiv.IMAGE_MANIFEST_TYPE, "wcos-installer-image")
        self.assertEqual(iiv.IMAGE_MANIFEST_DOMAIN, b"WCOS-INSTALLER-IMAGE-v1\x00")
        self.assertEqual(iiv.IMAGE_SIG_MAGIC, "wcos-image-sig-v1")

        # All five Ed25519 signing domains across the security suite must be pairwise distinct.
        domains = [
            definitions.DOMAIN,
            pcr.PACK_DOMAIN,
            iiv.IMAGE_MANIFEST_DOMAIN,
            lut.LIVE_USB_DOMAIN,
            p5v.LIVE_ISO_SIG_DOMAIN,
        ]
        self.assertEqual(len(domains), len(set(domains)), f"duplicate Ed25519 domain prefix: {domains}")

        # ADR-0005 privacy defaults pass by default and fail closed on any violation.
        priv = iiv.default_privacy_defaults()
        self.assertEqual(iiv.validate_privacy_defaults(priv), priv)
        for bad_key, bad_val in (("telemetry_enabled", True), ("installer_network_egress", "https")):
            tampered = dict(priv)
            tampered[bad_key] = bad_val
            with self.assertRaises(iiv.InstallerTrustError) as cm:
                iiv.validate_privacy_defaults(tampered)
            self.assertEqual(cm.exception.code, "privacy_policy")

    def test_installer_security_gate_and_live_usb_trust_parity(self) -> None:
        gate_doc = GATE_DOC.read_text(encoding="utf-8")
        self.assertIn("wcos-installer-trust-handoff-v1", gate_doc)
        self.assertIn("WCOS-RECOVERY-KEY-FP-v1\\0", gate_doc)
        self.assertIn("argon2id", gate_doc)
        self.assertIn("WCOS-ESP", gate_doc)

        self.assertEqual(isg.POLICY_SCHEMA, "wcos-installer-security-policy-v1")
        self.assertEqual(isg.HANDOFF_RECEIPT_SCHEMA, "wcos-installer-trust-handoff-v1")
        self.assertEqual(isg.RECOVERY_KEY_FP_DOMAIN, b"WCOS-RECOVERY-KEY-FP-v1\x00")
        self.assertEqual(isg.ALLOWED_CIPHERS, frozenset({"aes-xts-plain64", "xchacha12,aes-adiantum-plain64"}))
        self.assertEqual(isg.ALLOWED_KDFS, frozenset({"argon2id"}))
        self.assertEqual(
            isg.FORBIDDEN_ENCRYPT_PARTITIONS,
            frozenset({"WCOS-ESP", "WCOS-LIVE-ESP", "WCOS-LIVE-LOGS"}),
        )

        # Default policy passes; silent disables and embedded secrets fail closed.
        pol = isg.default_installer_security_policy()
        self.assertEqual(isg.validate_installer_security_policy(pol)["schema"], isg.POLICY_SCHEMA)

        silent_upd = copy.deepcopy(pol)
        silent_upd["updates"]["updates_enabled"] = False
        silent_upd["updates"]["explicit_opt_out"] = False
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(silent_upd)

        silent_enc = copy.deepcopy(pol)
        silent_enc["encryption"]["enabled"] = False
        silent_enc["encryption"]["explicit_unencrypted_opt_out"] = False
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(silent_enc)

        secret_pol = copy.deepcopy(pol)
        secret_pol["encryption"]["passphrase"] = "do-not-store"
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(secret_pol)

        # Recovery key export refuses /dev and writes mode 0600 with secret-free receipt.
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.export_recovery_key("/dev")
        with tempfile.TemporaryDirectory() as tmp:
            receipt = isg.export_recovery_key(tmp)
            key_path = Path(receipt["exported_path"])
            self.assertTrue(key_path.is_file())
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
            self.assertRegex(receipt["key_fingerprint_sha256"], r"^[0-9a-f]{64}$")

        # LIVE_USB_TRUST.md <-> live_usb_trust.py parity & redaction gate.
        usb_doc = LIVE_USB_DOC.read_text(encoding="utf-8")
        self.assertIn("wcos-live-usb-sig-v1", usb_doc)
        self.assertIn('b"WCOS-LIVE-USB-v1\\x00"', usb_doc)
        self.assertIn("uefi-authenticode+ed25519", usb_doc)
        self.assertIn("2 MiB", usb_doc)

        self.assertEqual(lut.LIVE_USB_FORMAT, 1)
        self.assertEqual(lut.LIVE_USB_TYPE, "wcos-live-usb")
        self.assertEqual(lut.LIVE_USB_DOMAIN, b"WCOS-LIVE-USB-v1\x00")
        self.assertEqual(lut.LIVE_USB_SIG_MAGIC, "wcos-live-usb-sig-v1")
        self.assertEqual(
            lut.ALLOWED_SIGNING_SCHEMES,
            frozenset({"uefi-authenticode+ed25519", "uefi-mok+ed25519"}),
        )
        self.assertEqual(
            lut.PE_SIGNED_ROLES,
            frozenset({"efi_shim", "efi_bootloader", "uki_kernel", "kernel"}),
        )
        self.assertEqual(lut.MAX_USB_LOG_BYTES, 2 << 20)

        with tempfile.TemporaryDirectory() as tmp:
            raw_log = Path(tmp) / "raw.log"
            usb_dir = Path(tmp) / "usb"
            usb_dir.mkdir()
            raw_log.write_text(
                "user=alice@example.com ip=198.51.100.42 Authorization: Bearer supersecret999\n",
                encoding="utf-8",
            )
            res = lut.save_redacted_log_to_usb(str(raw_log), str(usb_dir))
            out_text = Path(res["dest"]).read_text(encoding="utf-8")
            self.assertNotIn("alice@example.com", out_text)
            self.assertNotIn("198.51.100.42", out_text)
            self.assertNotIn("supersecret999", out_text)
            self.assertIsNone(lut.audit_redacted_log(out_text))

    def test_phase5_and_phase6_verification_hooks_parity(self) -> None:
        self.assertEqual(p5v.SIGNOFF_RECEIPT_SCHEMA, "wcos-phase5-security-signoff-v1")
        self.assertEqual(p5v.LIVE_ISO_RECEIPT_SCHEMA, "wcos-phase5-live-iso-receipt-v1")
        self.assertEqual(p5v.LIVE_ISO_SIG_MAGIC, "wcos-live-iso-sig-v1")
        self.assertEqual(p5v.LIVE_ISO_SIG_DOMAIN, b"WCOS-LIVE-ISO-v1\x00")

        opt_out = p5v._verify_policy_opt_out_gates(isg.default_installer_security_policy())
        self.assertTrue(all(opt_out.values()), f"opt-out gate failed: {opt_out}")

        self.assertEqual(rsa.SCHEMA, "wcos-phase6-release-audit-v1")
        standing = rsa.check_standing_defaults(REPO_ROOT)
        self.assertTrue(standing["passed"], f"standing defaults check failed: {standing}")
        guides = rsa.check_phase6_guides_and_scripts(REPO_ROOT)
        self.assertTrue(guides["passed"], f"phase6 guides/scripts check failed: {guides}")

    def test_security_suite_architecture_and_definitions_update_parity(self) -> None:
        arch_doc = ARCH_DOC.read_text(encoding="utf-8")
        self.assertIn("Fail closed", arch_doc)
        self.assertIn("YARA + SHA-256 (ClamAV deferred)", arch_doc)
        self.assertIn("FAN_OPEN_PERM", arch_doc)
        self.assertIn("BPF LSM", arch_doc)
        self.assertIn("Landlock", arch_doc)

        defs_doc = DEFS_DOC.read_text(encoding="utf-8")
        self.assertIn("/usr/lib/wcos/security/keys", defs_doc)
        self.assertIn("Every failure exits 2", defs_doc)
        self.assertIn("120 days", defs_doc)

        # Live broker engine & sandbox primitives match architecture doc.
        self.assertEqual(wcos_broker.ENGINES, {"yara", "sha256"})
        self.assertEqual(wcos_broker.REQUIRED_SANDBOX, ("rlimits", "no_new_privs", "seccomp"))
        self.assertEqual(definitions.FORMAT, 1)
        self.assertEqual(definitions.ENGINE_API, 1)
        self.assertEqual(definitions.MAX_VALIDITY, 120 * 86400)

        # Kernel config includes the security suite primitives from SECURITY_SUITE_ARCHITECTURE.md.
        kcfg = KERNEL_CONFIG.read_text(encoding="utf-8")
        for opt in (
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y",
            "CONFIG_BPF_SYSCALL=y",
            "CONFIG_BPF_LSM=y",
            "CONFIG_SECURITY_LANDLOCK=y",
            "CONFIG_NF_TABLES=y",
            "CONFIG_SECCOMP_FILTER=y",
        ):
            self.assertIn(opt, kcfg)

        # Standalone Phase 5/6 trust & audit modules stay outside wcos_dbus/engine_worker imports.
        standalone = {
            "installer_image_verify",
            "installer_security_gate",
            "live_usb_trust",
            "phase5_security_verify",
            "release_security_audit",
        }
        for runtime_mod in (SCANNER_DIR / "wcos_dbus.py", SCANNER_DIR / "engine_worker.py"):
            overlap = _top_level_imports(runtime_mod) & standalone
            self.assertEqual(overlap, set(), f"broker runtime {runtime_mod.name} must not import {overlap}")

    def test_docs_links_and_zero_network_imports(self) -> None:
        for doc_path in (IMG_TRUST_DOC, GATE_DOC, LIVE_USB_DOC, ARCH_DOC, DEFS_DOC):
            text = doc_path.read_text(encoding="utf-8")
            for raw_target in MD_LINK_RE.findall(text):
                target = raw_target.strip().split()[0]
                if target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                rel = target.split("#", 1)[0]
                if not rel:
                    continue
                resolved = (doc_path.parent / rel).resolve()
                self.assertTrue(resolved.exists(), f"Broken relative link {target!r} in {doc_path}")

        for py_path in (
            Path(__file__).resolve(),
            SCANNER_DIR / "installer_image_verify.py",
            SCANNER_DIR / "installer_security_gate.py",
            SCANNER_DIR / "live_usb_trust.py",
            SCANNER_DIR / "phase5_security_verify.py",
            SCANNER_DIR / "release_security_audit.py",
        ):
            bad = _top_level_imports(py_path) & NETWORK_IMPORTS
            self.assertEqual(bad, set(), f"Unexpected network imports {bad} in {py_path}")


if __name__ == "__main__":
    unittest.main()
