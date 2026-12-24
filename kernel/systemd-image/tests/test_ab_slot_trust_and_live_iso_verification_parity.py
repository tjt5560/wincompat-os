#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only A/B slot trust & Live ISO verification cross-layer parity test.

Verifies alignment across:
  - docs/security/AB_SLOT_TRUST.md and security/scanner-proto/ab_slot_policy.py
  - docs/security/LIVE_ISO_VERIFICATION.md and installer/make_live_iso.sh
  - installer/repart.d/{20-root-a.conf,30-root-b.conf,40-data.conf}
  - kernel/systemd-image/build-image.sh and guest boot-bless / boot-check units
  - kernel/config/wcos.config integrity, module-signing, and lockdown flags
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = IMG_DIR / "guest"
CONFIG_DIR = REPO_ROOT / "kernel" / "config"
INSTALLER_DIR = REPO_ROOT / "installer"
REPART_DIR = INSTALLER_DIR / "repart.d"
SEC_DIR = REPO_ROOT / "security" / "scanner-proto"

AB_TRUST_DOC = REPO_ROOT / "docs" / "security" / "AB_SLOT_TRUST.md"
LIVE_ISO_DOC = REPO_ROOT / "docs" / "security" / "LIVE_ISO_VERIFICATION.md"
AB_POLICY_PY = SEC_DIR / "ab_slot_policy.py"
MAKE_LIVE_ISO_SH = INSTALLER_DIR / "make_live_iso.sh"
BUILD_IMAGE_SH = IMG_DIR / "build-image.sh"
WCOS_CONFIG = CONFIG_DIR / "wcos.config"
BOOT_CHECK_UNIT = GUEST_DIR / "wcos-boot-check.service"
EFI_READY_DROPIN = GUEST_DIR / "10-wcos-efi-ready.bless-boot.conf"

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def _read_ini(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    cp.read(path, encoding="utf-8")
    return cp


def _load_ab_policy() -> Any:
    if str(SEC_DIR) not in sys.path:
        sys.path.insert(0, str(SEC_DIR))
    spec = importlib.util.spec_from_file_location("wcos_ab_slot_policy_mod", str(AB_POLICY_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _manifest(ab: Any, epoch: int, version: str, fill: str) -> dict[str, Any]:
    return {
        "format": ab.iiv.IMAGE_MANIFEST_FORMAT,
        "type": ab.iiv.IMAGE_MANIFEST_TYPE,
        "security_epoch": epoch,
        "image_version": version,
        "image_sha256": (fill * 64)[:64],
        "privacy_defaults": {**ab.iiv.REQUIRED_PRIVACY_EXACT, "anonymous_update_checks_default": False},
    }


class TestABSlotTrustAndLiveISOVerificationParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ab = _load_ab_policy()

    def test_ab_slot_trust_doc_policy_and_repart_parity(self) -> None:
        """Verify 1:1 parity across AB_SLOT_TRUST.md, ab_slot_policy.py, repart.d, and build-image.sh."""
        root_a = _read_ini(REPART_DIR / "20-root-a.conf")
        root_b = _read_ini(REPART_DIR / "30-root-b.conf")
        data_p = _read_ini(REPART_DIR / "40-data.conf")

        self.assertEqual(self.ab.SLOT_METADATA["a"]["label"], root_a.get("Partition", "Label"))
        self.assertEqual(self.ab.SLOT_METADATA["a"]["uuid"], root_a.get("Partition", "UUID"))
        self.assertEqual(self.ab.SLOT_METADATA["b"]["label"], root_b.get("Partition", "Label"))
        self.assertEqual(self.ab.SLOT_METADATA["b"]["uuid"], root_b.get("Partition", "UUID"))
        self.assertEqual(data_p.get("Partition", "FactoryReset"), "no")
        self.assertEqual(self.ab.DEFAULT_TRIAL_BOOTS, 3)

        build_text = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn(self.ab.SLOT_METADATA["a"]["uuid"], build_text)
        self.assertIn("wcos-a+3.conf", build_text)
        self.assertIn("wcos-b+3.conf", build_text)

        doc_text = AB_TRUST_DOC.read_text(encoding="utf-8")
        for token in (
            "wcos-root-a",
            "wcos-root-b",
            "WCOS-INSTALLER-IMAGE-v1\\0",
            "security_epoch",
            "downgrade_blocked",
            "trial_in_progress",
            "rollback_to_fallback",
            "validate-state",
            "boot-attempt",
            "commit-healthy",
            "fail-trial",
            "check-transition",
        ):
            self.assertIn(token, doc_text, f"AB_SLOT_TRUST.md missing required token: {token}")

    def test_monotonic_epoch_and_fail_closed_slot_transitions(self) -> None:
        """Exercise live ab_slot_policy anti-downgrade, trial lock, 3-boot rollback, and epoch ratchet."""
        ab = self.ab
        s0 = ab.initial_state_from_verified_manifest(_manifest(ab, 5, "0.1.0-a", "a"), active_slot="a")
        self.assertEqual(s0["boot_slot"], "a")
        self.assertEqual(s0["min_security_epoch"], 5)

        # Downgrade (< 5) and same-epoch replay (== 5 without explicit override) fail closed.
        with self.assertRaises(ab.ABSlotPolicyError) as ctx_low:
            ab.stage_update(s0, _manifest(ab, 4, "0.0.9-old", "4"))
        self.assertEqual(ctx_low.exception.code, "downgrade_blocked")

        with self.assertRaises(ab.ABSlotPolicyError) as ctx_eq:
            ab.stage_update(s0, _manifest(ab, 5, "0.1.0-dup", "5"))
        self.assertEqual(ctx_eq.exception.code, "downgrade_blocked")

        # Stage epoch 6 onto inactive Slot B: Slot A stays 'good', min_security_epoch stays 5 during trial.
        s1 = ab.stage_update(s0, _manifest(ab, 6, "0.1.1-b", "b"), trial_boots=3)
        ab.validate_transition(s0, s1)
        self.assertEqual(s1["boot_slot"], "b")
        self.assertEqual(s1["slots"]["b"]["state"], "trial")
        self.assertEqual(s1["slots"]["b"]["tries_left"], 3)
        self.assertEqual(s1["slots"]["a"]["state"], "good")
        self.assertEqual(s1["min_security_epoch"], 5)

        # Staging while trial is in progress fails closed so fallback Slot A cannot be overwritten.
        with self.assertRaises(ab.ABSlotPolicyError) as ctx_trial:
            ab.stage_update(s1, _manifest(ab, 7, "0.1.2-c", "c"))
        self.assertEqual(ctx_trial.exception.code, "trial_in_progress")

        # Exhaust 3 trial boots -> 4th boot automatically rolls back to Slot A and marks Slot B 'bad'.
        cur = s1
        for expected_left in (2, 1, 0):
            cur, outcome = ab.record_boot_attempt(cur)
            self.assertEqual(outcome, "boot_trial")
            self.assertEqual(cur["slots"]["b"]["tries_left"], expected_left)
        rolled, outcome = ab.record_boot_attempt(cur)
        self.assertEqual(outcome, "rollback_to_fallback")
        self.assertEqual(rolled["boot_slot"], "a")
        self.assertEqual(rolled["slots"]["a"]["state"], "active")
        self.assertEqual(rolled["slots"]["b"]["state"], "bad")

        # Healthy commit on a new epoch-7 trial ratchets min_security_epoch to 7 permanently.
        s_ok = ab.stage_update(rolled, _manifest(ab, 7, "0.1.2-b", "7"), trial_boots=3)
        s_booted, _ = ab.record_boot_attempt(s_ok)
        s_committed = ab.commit_boot_healthy(s_booted)
        self.assertEqual(s_committed["boot_slot"], "b")
        self.assertEqual(s_committed["slots"]["b"]["state"], "active")
        self.assertEqual(s_committed["min_security_epoch"], 7)

        with self.assertRaises(ab.ABSlotPolicyError) as ctx_ratchet:
            ab.stage_update(s_committed, _manifest(ab, 6, "0.1.1-downgrade", "6"))
        self.assertEqual(ctx_ratchet.exception.code, "downgrade_blocked")

    def test_live_iso_verification_doc_and_make_live_iso_parity(self) -> None:
        """Verify LIVE_ISO_VERIFICATION.md, installer/make_live_iso.sh, and build-image.sh trust contracts."""
        iso_script = MAKE_LIVE_ISO_SH.read_text(encoding="utf-8")
        iso_doc = LIVE_ISO_DOC.read_text(encoding="utf-8")
        build_text = BUILD_IMAGE_SH.read_text(encoding="utf-8")

        # make_live_iso.sh locks loader editor off, sets offline boot on all 3 entries, pins artifacts & SquashFS.
        self.assertIn("editor no", iso_script)
        for entry in ("wcos-try.conf", "wcos-install.conf", "wcos-safe.conf"):
            self.assertIn(entry, iso_script)
        self.assertGreaterEqual(iso_script.count("wcos.offline=1"), 3)
        for artifact in (
            "wcos-live-iso-manifest-v1",
            "live/WCOS_LIVE_MANIFEST.json",
            "EFI/BOOT/BOOTX64.EFI",
            "EFI/wcos/bzImage-wcos",
            "EFI/wcos/initramfs.cpio.gz",
            "live/wcos-rootfs.squashfs",
        ):
            self.assertIn(artifact, iso_script)

        # LIVE_ISO_VERIFICATION.md documents the same fail-closed checks and signature options.
        for doc_tok in (
            "WCOS_LIVE",
            "editor no",
            "wcos.offline=1",
            "live/WCOS_LIVE_MANIFEST.json",
            "live/SHA256SUMS",
            "EFI/BOOT/BOOTX64.EFI",
            "WCOS-LIVE-ISO-v1\\0",
            "--require-signature",
            "--require-authenticode",
            "Exit code `2`",
        ):
            self.assertIn(doc_tok, iso_doc, f"LIVE_ISO_VERIFICATION.md missing: {doc_tok}")

        # build-image.sh keeps loader editor locked, remount-ro on errors, 0077 /efi umask, 0555 stub mountpoints.
        self.assertIn("editor no", build_text)
        self.assertIn("errors=remount-ro", build_text)
        self.assertIn("umask=0077,nofail", build_text)
        self.assertIn('install -d -m 0555 "$DIR/var/wcos-data" "$DIR/home"', build_text)

    def test_kernel_config_trust_and_boot_bless_gating(self) -> None:
        """Verify kernel/config/wcos.config integrity/lockdown flags and boot-bless service gating."""
        kcfg = WCOS_CONFIG.read_text(encoding="utf-8")
        for sym in (
            "CONFIG_INTEGRITY_SIGNATURE=y",
            "CONFIG_IMA=y",
            "CONFIG_EVM=y",
            "CONFIG_MODULE_SIG=y",
            "CONFIG_SECURITY_LOCKDOWN_LSM=y",
            "CONFIG_SECURITY_LANDLOCK=y",
            "CONFIG_FANOTIFY=y",
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y",
        ):
            self.assertIn(sym, kcfg, f"wcos.config missing trust/integrity flag: {sym}")

        bc = _read_ini(BOOT_CHECK_UNIT)
        self.assertIn("boot-complete.target", bc.get("Unit", "Before", fallback="").split())
        self.assertIn("boot-complete.target", bc.get("Install", "RequiredBy", fallback="").split())
        self.assertIn("wcos-firewall.service", bc.get("Unit", "Requires", fallback="").split())

        dropin = _read_ini(EFI_READY_DROPIN)
        self.assertEqual(dropin.get("Service", "ExecStartPre", fallback=""), "/usr/libexec/wcos/wcos-efi-ready")

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports across this test and ab_slot_policy.py."""
        for target in (Path(__file__), AB_POLICY_PY):
            tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"Forbidden network imports in {target.name}: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
