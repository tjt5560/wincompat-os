#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 guided recovery flows & A/B slot contracts.

Covers FUTURE_STRUCTURE.md Areas 2 & 6 (Resilience/recovery & modular contracts):
  1. Guided boot/update recovery states (`healthy_active_slot`,
     `ab_rollback_active`, `partial_install`, `malformed_boot_metadata`) expose
     plain-language, non-destructive, offline next steps and never delete user
     files.
  2. Safe-mode and A/B rollback entry definitions (`build-image.sh`,
     `make_live_iso.sh`, `wcos-data-problem`) keep `editor no`, offline basic
     graphics (`wcos.offline=1`, `wcos.safe_mode=1`, `wcos.graphics=basic`,
     `nomodeset`), software renderers (`pixman`/`cairo`), and isolated A/B boot
     counting (`default wcos-*` with `safe-wcos.conf` non-default).
  3. Corrupt A/B candidate slot manifests (bad JSON, unknown slot, missing/bad
     hash, path traversal, active-slot overwrite) are rejected fail-closed
     without mutating the active slot, boot entry, or `/var/wcos-data`.
  4. Persistent `wcos-data` PARTUUID and `FactoryReset=no` invariants match
     across `build-image.sh`, `wcos-data-mount`, and `installer/repart.d/40-data.conf`,
     and offline diagnostic capture writes `0600` reports without touching data.
  5. Static AST check confirms zero network imports in this test and
     `installer/recovery_verify.py`.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = SYSTEMD_IMG_DIR / "guest"
INSTALLER_DIR = REPO_ROOT / "installer"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
FORBIDDEN_DESTRUCTIVE_ADVICE_RE = re.compile(
    r"\b(?:mkfs\.[a-z0-9]+|wipefs|rm\s+-rf|dd\s+if=|fdisk|parted|shred)\b|https?://",
    re.IGNORECASE,
)
VALID_SLOTS = frozenset({"slot_a", "slot_b"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_candidate_ab_manifest(raw_bytes: bytes, active_slot: str) -> tuple[bool, str]:
    """Fail-closed A/B candidate slot manifest validator.

    Rejects corrupt, malformed, traversal, or active-slot-clobbering manifests
    before any boot entry or slot metadata is touched.
    """
    try:
        doc: Any = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "invalid JSON"

    if not isinstance(doc, dict):
        return False, "manifest root must be an object"

    candidate = str(doc.get("candidate_slot", "")).strip()
    if candidate not in VALID_SLOTS:
        return False, f"unknown candidate_slot: {candidate!r}"
    if candidate == active_slot:
        return False, "candidate_slot must not overwrite active_slot"

    kernel_path = str(doc.get("kernel_path", "")).strip()
    if (
        not kernel_path
        or not kernel_path.startswith("/EFI/wcos/")
        or ".." in kernel_path
        or "\\" in kernel_path
    ):
        return False, f"unsafe kernel_path: {kernel_path!r}"

    kernel_sha = str(doc.get("kernel_sha256", "")).strip()
    if not SHA256_HEX_RE.fullmatch(kernel_sha):
        return False, "missing or invalid kernel_sha256"

    tries = doc.get("boot_tries")
    if not isinstance(tries, int) or isinstance(tries, bool) or not (1 <= tries <= 5):
        return False, "boot_tries must be an integer in 1..5"

    return True, "ok"


class TestRecoveryFlowAndABContract(unittest.TestCase):
    def _assert_plain_non_destructive(self, diag: rcv.RecoveryDiagnostic) -> None:
        self.assertEqual(diag.schema, rcv.RECOVERY_DIAG_SCHEMA)
        self.assertTrue(diag.user_data_preserved)
        self.assertTrue(diag.plain_language_prompt.strip())
        self.assertGreaterEqual(len(diag.next_steps), 1)
        combined = diag.plain_language_prompt + "\n" + "\n".join(diag.next_steps)
        self.assertIsNone(
            FORBIDDEN_DESTRUCTIVE_ADVICE_RE.search(combined),
            msg=f"destructive advice or URL in recovery prompt: {combined}",
        )

    def test_guided_recovery_states_expose_plain_language_non_destructive_steps(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-flow-") as td:
            base = Path(td)

            # 1) Missing metadata dir -> malformed_boot_metadata
            d_missing = rcv.diagnose_recovery_state(base / "does-not-exist")
            self.assertEqual(d_missing.state, "malformed_boot_metadata")
            self.assertEqual(d_missing.safe_to_boot_target, "live_usb_rescue")
            self._assert_plain_non_destructive(d_missing)

            # 2) Healthy active slot
            m_ok = base / "healthy"
            m_ok.mkdir()
            (m_ok / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}) + "\n", encoding="utf-8"
            )
            d_ok = rcv.diagnose_recovery_state(m_ok)
            self.assertEqual(d_ok.state, "healthy_active_slot")
            self.assertEqual(d_ok.safe_to_boot_target, "slot_a")
            self._assert_plain_non_destructive(d_ok)

            # 3) Automatic A/B rollback active
            m_rb = base / "rollback"
            m_rb.mkdir()
            (m_rb / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "slot_b",
                        "candidate_slot": "slot_a",
                        "rollback_from": "slot_a",
                        "tries_left": 0,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            d_rb = rcv.diagnose_recovery_state(m_rb)
            self.assertEqual(d_rb.state, "ab_rollback_active")
            self.assertTrue(d_rb.ab_rollback_active)
            self.assertEqual(d_rb.safe_to_boot_target, "slot_b")
            self._assert_plain_non_destructive(d_rb)

            # 4) Interrupted install while Windows remains intact
            m_partial = base / "partial"
            m_partial.mkdir()
            (m_partial / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "windows",
                        "windows_boot_preserved": True,
                        "install_in_progress": True,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (m_partial / "slot_update.tmp").write_text("partial", encoding="utf-8")
            d_partial = rcv.diagnose_recovery_state(m_partial)
            self.assertEqual(d_partial.state, "partial_install")
            self.assertEqual(d_partial.safe_to_boot_target, "windows")
            self.assertEqual(d_partial.dangling_tmp_count, 1)
            self._assert_plain_non_destructive(d_partial)

            # 5) Malformed inputs: truncated JSON, non-object JSON, unknown slot, symlink
            malformed_payloads = [
                ("truncated", "{not valid json"),
                ("array", "[]"),
                ("unknown_slot", json.dumps({"active_slot": "slot_z"})),
            ]
            for name, payload in malformed_payloads:
                mdir = base / f"bad_{name}"
                mdir.mkdir()
                (mdir / "boot_entries.json").write_text(payload, encoding="utf-8")
                diag = rcv.diagnose_recovery_state(mdir)
                self.assertEqual(diag.state, "malformed_boot_metadata", msg=name)
                self.assertEqual(diag.safe_to_boot_target, "live_usb_rescue", msg=name)
                self._assert_plain_non_destructive(diag)

            m_sym = base / "bad_symlink"
            m_sym.mkdir()
            os.symlink("/etc/hostname", m_sym / "boot_entries.json")
            d_sym = rcv.diagnose_recovery_state(m_sym)
            self.assertEqual(d_sym.state, "malformed_boot_metadata")
            self._assert_plain_non_destructive(d_sym)

    def test_safe_mode_and_ab_rollback_entries_contract(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")
        desktop_unit = (SYSTEMD_IMG_DIR / "desktop" / "wcos-desktop.service").read_text(encoding="utf-8")
        iso_sh = (INSTALLER_DIR / "make_live_iso.sh").read_text(encoding="utf-8")
        data_prob = (GUEST_DIR / "wcos-data-problem").read_text(encoding="utf-8")

        for label, text in (("build-image.sh", build_sh), ("make_live_iso.sh", iso_sh)):
            self.assertIn("editor no", text, msg=label)
            self.assertIn("wcos.safe_mode=1", text, msg=label)
            self.assertIn("wcos.graphics=basic", text, msg=label)
            self.assertIn("wcos.offline=1", text, msg=label)
            self.assertIn("nomodeset", text, msg=label)

        self.assertIn("WLR_RENDERER=pixman", desktop_unit)
        self.assertIn("GSK_RENDERER=cairo", desktop_unit)
        self.assertRegex(iso_sh, r"WLR_RENDERER=.*pixman")
        self.assertRegex(iso_sh, r"GSK_RENDERER=.*cairo")

        # A/B counting entries stay isolated from non-default safe-wcos.conf.
        self.assertIn("default wcos-*", build_sh)
        self.assertIn("wcos-a+3.conf", build_sh)
        self.assertIn("wcos-b+3.conf", build_sh)
        self.assertIn("safe-wcos.conf", build_sh)
        self.assertIn("wcos-safe.conf", iso_sh)

        # Data problem handler prints plain-language guidance even without /var/wcos-data.
        self.assertIn("WCOS can", data_prob)
        self.assertIn("your files and apps", data_prob)

    def test_corrupt_ab_slot_manifest_rejected_without_breaking_active_slot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-corrupt-") as td:
            root = Path(td)
            meta_dir = root / "meta"
            esp_entries = root / "esp" / "loader" / "entries"
            user_doc = root / "var" / "wcos-data" / "home" / "wcos-user" / "Documents" / "keep.txt"
            meta_dir.mkdir(parents=True)
            esp_entries.mkdir(parents=True)
            user_doc.parent.mkdir(parents=True)

            active_meta = meta_dir / "boot_entries.json"
            active_meta.write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            active_entry = esp_entries / "wcos-a.conf"
            active_entry.write_text(
                "title WCOS (slot A)\nlinux /EFI/wcos/bzImage-wcos-a\n", encoding="utf-8"
            )
            user_doc.write_text("Important user file preserved across corrupt updates.\n", encoding="utf-8")

            pre_meta_sha = _sha256_file(active_meta)
            pre_entry_sha = _sha256_file(active_entry)
            pre_user_sha = _sha256_file(user_doc)

            good_sha = "a" * 64
            corrupt_cases = [
                ("bad_json", b"{corrupt"),
                ("unknown_slot", json.dumps({"candidate_slot": "slot_c", "kernel_path": "/EFI/wcos/bzImage-wcos-c", "kernel_sha256": good_sha, "boot_tries": 3}).encode()),
                ("clobbers_active", json.dumps({"candidate_slot": "slot_a", "kernel_path": "/EFI/wcos/bzImage-wcos-a", "kernel_sha256": good_sha, "boot_tries": 3}).encode()),
                ("path_traversal", json.dumps({"candidate_slot": "slot_b", "kernel_path": "/EFI/wcos/../../etc/passwd", "kernel_sha256": good_sha, "boot_tries": 3}).encode()),
                ("bad_sha", json.dumps({"candidate_slot": "slot_b", "kernel_path": "/EFI/wcos/bzImage-wcos-b", "kernel_sha256": "not-a-sha", "boot_tries": 3}).encode()),
                ("bad_tries", json.dumps({"candidate_slot": "slot_b", "kernel_path": "/EFI/wcos/bzImage-wcos-b", "kernel_sha256": good_sha, "boot_tries": 0}).encode()),
            ]

            for label, payload in corrupt_cases:
                ok, _reason = _validate_candidate_ab_manifest(payload, active_slot="slot_a")
                self.assertFalse(ok, msg=f"corrupt manifest unexpectedly accepted: {label}")

            # Verify valid candidate slot B manifest passes.
            valid_manifest = json.dumps(
                {
                    "candidate_slot": "slot_b",
                    "kernel_path": "/EFI/wcos/bzImage-wcos-b",
                    "kernel_sha256": good_sha,
                    "boot_tries": 3,
                }
            ).encode()
            ok, reason = _validate_candidate_ab_manifest(valid_manifest, active_slot="slot_a")
            self.assertTrue(ok, msg=reason)

            # Active slot, ESP entry, and user files remain bit-for-bit untouched.
            self.assertEqual(_sha256_file(active_meta), pre_meta_sha)
            self.assertEqual(_sha256_file(active_entry), pre_entry_sha)
            self.assertEqual(_sha256_file(user_doc), pre_user_sha)

            diag = rcv.diagnose_recovery_state(meta_dir)
            self.assertEqual(diag.state, "healthy_active_slot")
            self.assertEqual(diag.safe_to_boot_target, "slot_a")

    def test_user_data_partition_preserved_across_ab_rollback_and_fault_recovery(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")
        data_mount = (GUEST_DIR / "wcos-data-mount").read_text(encoding="utf-8")
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")

        self.assertIn(f'DATA_UUID="{EXPECTED_DATA_PARTUUID}"', build_sh)
        self.assertIn(EXPECTED_DATA_PARTUUID, data_mount)
        self.assertIn("Label=wcos-data", repart_data)
        self.assertIn("FactoryReset=no", repart_data)

        with tempfile.TemporaryDirectory(prefix="wcos-diag-cap-") as td:
            root = Path(td)
            meta_dir = root / "meta"
            meta_dir.mkdir()
            (meta_dir / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_b", "rollback_from": "slot_a", "tries_left": 0}) + "\n",
                encoding="utf-8",
            )
            out_file = root / "logs" / "recovery-diag.json"
            diag = rcv.capture_recovery_diagnostic(meta_dir, out_file)
            self.assertEqual(diag["state"], "ab_rollback_active")
            self.assertTrue(out_file.is_file())
            mode = stat.S_IMODE(out_file.stat().st_mode)
            self.assertEqual(mode, 0o600)
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["state"], "ab_rollback_active")
            self.assertTrue(parsed["user_data_preserved"])

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), INSTALLER_DIR / "recovery_verify.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, msg=str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, msg=str(path))


if __name__ == "__main__":
    unittest.main()
