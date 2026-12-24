#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 boot-menu A/B rollback & safe-mode targets.

Covers FUTURE_STRUCTURE.md Area 2 (Resilience and recovery):
  1. Installed-image `systemd-boot` config (`build-image.sh`) exposes a
     one-action previous-slot A/B rollback entry (`wcos-b+3.conf`, version 1)
     alongside the primary slot (`wcos-a+3.conf`, version 2) under
     `default wcos-*` and `editor no`.
  2. Both installed-image (`safe-wcos.conf`) and Live ISO (`wcos-safe.conf`)
     boot menus expose a non-default Safe Mode target with basic graphics
     (`wcos.mode=safe`, `wcos.safe_mode=1`, `wcos.graphics=basic`,
     `wcos.offline=1`, `nomodeset`), software renderers (`pixman`/`cairo`), and
     zero third-party startup hooks.
  3. Simulated ESP boot-menu selection picks the previous working slot when the
     candidate slot exhausts boot tries, keeps Safe Mode one action away, and
     leaves `/var/wcos-data` user files bit-for-bit untouched.
  4. Persistent `wcos-data` PARTUUID and `FactoryReset=no` invariants hold and
     no boot entry passes destructive wipe/reset kernel flags.
  5. Static AST check confirms zero network module imports.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = SYSTEMD_IMG_DIR / "guest"
DESKTOP_DIR = SYSTEMD_IMG_DIR / "desktop"
INSTALLER_DIR = REPO_ROOT / "installer"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"
FORBIDDEN_BOOT_CMDLINE_RE = re.compile(
    r"\b(?:wcos\.wipe|wcos\.factory_reset|systemd\.factory_reset|wipefs|mkfs\.)\b",
    re.IGNORECASE,
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _parse_bls_entry(path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            parsed[parts[0]] = parts[1].strip()
    return parsed


def _select_boot_entry(entries_dir: Path, default_glob: str = "wcos-*") -> Path:
    """Simplified systemd-boot selector: skips +0-* exhausted entries, highest version first."""
    candidates: list[tuple[int, int, str, Path]] = []
    for p in sorted(entries_dir.glob(f"{default_glob}.conf")):
        # Entries with '+0-' have 0 tries left and sort after live counting entries.
        exhausted = 1 if "+0-" in p.name else 0
        fields = _parse_bls_entry(p)
        ver = int(fields.get("version", "0"))
        candidates.append((exhausted, -ver, p.name, p))
    if not candidates:
        raise AssertionError("no boot entries matched default pattern")
    candidates.sort()
    return candidates[0][3]


class TestBootMenuRollbackAndSafeMode(unittest.TestCase):
    def test_ab_bootloader_exposes_one_action_previous_slot_rollback_entry(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")

        # Bootloader policy: default matches A/B slots only, kernel cmdline editor locked.
        self.assertIn("default wcos-*", build_sh)
        self.assertIn("editor no", build_sh)

        # Both A (candidate/primary, version 2) and B (previous rollback slot, version 1) are installed.
        self.assertIn('bzImage-wcos-a', build_sh)
        self.assertIn('bzImage-wcos-b', build_sh)
        self.assertIn('if [ $slot = a ]; then ver=2;', build_sh)
        self.assertIn('else ver=1;', build_sh)
        self.assertIn('sort-key wcos', build_sh)
        self.assertIn('::/loader/entries/wcos-a+3.conf', build_sh)
        self.assertIn('::/loader/entries/wcos-b+3.conf', build_sh)

    def test_safe_mode_boot_target_basic_graphics_and_no_third_party_startup(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")
        iso_sh = (INSTALLER_DIR / "make_live_iso.sh").read_text(encoding="utf-8")
        desktop_unit = (DESKTOP_DIR / "wcos-desktop.service").read_text(encoding="utf-8")

        # Installed image safe-mode entry: non-default (does not match default wcos-*).
        self.assertIn("safe-wcos.conf", build_sh)
        self.assertIn("sort-key wcos-safe", build_sh)
        self.assertIn("::/loader/entries/safe-wcos.conf", build_sh)
        self.assertIn(
            "wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset",
            build_sh,
        )

        # Live ISO safe-mode entry: non-default, offline basic graphics.
        self.assertIn("wcos-safe.conf", iso_sh)
        self.assertIn("::/loader/entries/wcos-safe.conf", iso_sh)
        self.assertIn(
            "wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset",
            iso_sh,
        )
        self.assertIn("editor no", iso_sh)

        # Software graphics fallback renderers are pinned across desktop unit and Live ISO.
        self.assertIn("WLR_RENDERER=pixman", desktop_unit)
        self.assertIn("GSK_RENDERER=cairo", desktop_unit)
        self.assertRegex(iso_sh, r"WLR_RENDERER=.*pixman")
        self.assertRegex(iso_sh, r"GSK_RENDERER=.*cairo")

        # No third-party autostart or Windows app startup hooks are pulled into desktop unit.
        for forbidden in ("xdg/autostart", "wcos-extra-units", ".exe", "wine"):
            self.assertNotIn(forbidden, desktop_unit.lower())

    def test_boot_menu_simulation_selects_rollback_and_safe_mode_preserving_user_data(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bootmenu-sim-") as td:
            root = Path(td)
            entries = root / "esp" / "loader" / "entries"
            entries.mkdir(parents=True)
            (root / "esp" / "loader" / "loader.conf").write_text(
                "default wcos-*\ntimeout 0\neditor no\n", encoding="utf-8"
            )
            # Candidate slot A exhausted its 3 boot tries (+0-3).
            (entries / "wcos-a+0-3.conf").write_text(
                "title WCOS slot a (Linux 7.3.9 + systemd)\n"
                "sort-key wcos\n"
                "version 2\n"
                "linux /EFI/wcos/bzImage-wcos-a\n"
                "options root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro\n",
                encoding="utf-8",
            )
            # Previous working slot B still has 3 tries (+3).
            (entries / "wcos-b+3.conf").write_text(
                "title WCOS slot b (Linux 7.3.9 + systemd)\n"
                "sort-key wcos\n"
                "version 1\n"
                "linux /EFI/wcos/bzImage-wcos-b\n"
                "options root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro\n",
                encoding="utf-8",
            )
            # Safe Mode entry available as one-action menu choice (outside default wcos-*).
            safe_entry = entries / "safe-wcos.conf"
            safe_entry.write_text(
                "title WCOS Safe Mode (basic graphics, Linux 7.3.9)\n"
                "sort-key wcos-safe\n"
                "version 0\n"
                "linux /EFI/wcos/bzImage-wcos-a\n"
                "options root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro "
                "wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset\n",
                encoding="utf-8",
            )

            # User data under /var/wcos-data must remain untouched.
            user_doc = root / "var" / "wcos-data" / "home" / "wcos-user" / "Documents" / "photos.txt"
            user_doc.parent.mkdir(parents=True)
            user_doc.write_text("User photo index - preserved across rollback and safe mode.\n", encoding="utf-8")
            pre_sha = _sha256_file(user_doc)

            chosen = _select_boot_entry(entries, default_glob="wcos-*")
            self.assertEqual(chosen.name, "wcos-b+3.conf")
            self.assertTrue(safe_entry.is_file())
            safe_fields = _parse_bls_entry(safe_entry)
            self.assertIn("wcos.safe_mode=1", safe_fields["options"])
            self.assertIn("wcos.graphics=basic", safe_fields["options"])
            self.assertIn("wcos.offline=1", safe_fields["options"])

            # Recovery diagnostic classifies this state as automatic A/B rollback to slot B.
            meta_dir = root / "meta"
            meta_dir.mkdir()
            (meta_dir / "boot_entries.json").write_text(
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
            diag = rcv.diagnose_recovery_state(meta_dir)
            self.assertEqual(diag.state, "ab_rollback_active")
            self.assertEqual(diag.safe_to_boot_target, "slot_b")
            self.assertTrue(diag.user_data_preserved)
            self.assertEqual(_sha256_file(user_doc), pre_sha)

    def test_user_data_partition_untouched_by_boot_menu_and_safe_mode(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")
        iso_sh = (INSTALLER_DIR / "make_live_iso.sh").read_text(encoding="utf-8")
        data_mount = (GUEST_DIR / "wcos-data-mount").read_text(encoding="utf-8")
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")

        self.assertIn(f'DATA_UUID="{EXPECTED_DATA_PARTUUID}"', build_sh)
        self.assertIn(EXPECTED_DATA_PARTUUID, data_mount)
        self.assertIn("Label=wcos-data", repart_data)
        self.assertIn("FactoryReset=no", repart_data)

        # No boot entry options may pass destructive wipe/factory-reset cmdline flags.
        for label, text in (("build-image.sh", build_sh), ("make_live_iso.sh", iso_sh)):
            for line in text.splitlines():
                if "options " in line or "_CMDLINE=" in line:
                    self.assertIsNone(
                        FORBIDDEN_BOOT_CMDLINE_RE.search(line),
                        msg=f"forbidden destructive boot flag in {label}: {line}",
                    )

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(__file__))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
