#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 corrupted-slot auto-rollback & boot health.

Covers FUTURE_STRUCTURE.md Area 2 (Resilience and recovery):
  1. `wcos-boot-check` (and `wcos-fw-live`) fails closed on deliberately
     corrupted or incomplete update slots (forced bootcheck failure, missing or
     corrupt firewall state, inactive firewall/slice, missing or permissive
     live nftables input chain) and never emits `WCOS-BOOTCHECK: OK`.
  2. `wcos-boot-check.service` gates `boot-complete.target` and
     `10-wcos-efi-ready.bless-boot.conf` gates `systemd-bless-boot.service`,
     so a failed health check or unmountable `/efi` refuses to bless the slot.
  3. End-to-end 3-try `systemd-boot` countdown simulation driven by real
     `wcos-boot-check` runs decrements corrupted slot A (`+3` -> `+2-1` ->
     `+1-2` -> `+0-3`) without blessing it, then automatically falls back to
     previous good slot B and blesses it (`wcos-b.conf`).
  4. User files under `/var/wcos-data` remain bit-for-bit untouched across the
     entire failed-update rollback cycle, and `wcos-data-mount` + `40-data.conf`
     enforce PARTUUID-addressed, `FactoryReset=no` persistence.
  5. `installer/recovery_verify.diagnose_recovery_state()` emits plain-language,
     offline recovery guidance for both automatic A/B rollback and corrupted
     update metadata, with zero network imports in static AST checks.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = SYSTEMD_IMG_DIR / "guest"
INSTALLER_DIR = REPO_ROOT / "installer"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402

BOOT_CHECK_SCRIPT = GUEST_DIR / "wcos-boot-check"
EFI_READY_SCRIPT = GUEST_DIR / "wcos-efi-ready"
EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"

LIVE_NFT_OK = (
    '{"nftables": [{"chain": {"family": "inet", "table": "wcos_fw", '
    '"name": "input", "type": "filter", "hook": "input", "prio": 0, '
    '"policy": "drop"}}]}'
)

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
FORBIDDEN_GUIDANCE_RE = re.compile(
    r"(?:https?://|Traceback \(most recent call last\)|/home/|/Users/|C:\\Users\\)",
    re.IGNORECASE,
)


def _sha256_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def _run_boot_check(
    cmdline: str,
    fw_state: str | None,
    *,
    fw_active: bool = True,
    slice_active: bool = True,
    nft_mode: str = "ok",
) -> tuple[int, str]:
    """Execute the real guest/wcos-boot-check script with isolated mock tools."""
    with tempfile.TemporaryDirectory(prefix="wcos-bootcheck-") as td:
        base = Path(td)
        bin_dir = base / "bin"
        run_dir = base / "run"
        bin_dir.mkdir()
        run_dir.mkdir()

        systemctl = bin_dir / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            "for a; do u=$a; done\n"
            f'case "$u" in wcos.slice) exit {0 if slice_active else 3};; '
            f'*) exit {0 if fw_active else 3};; esac\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o755)

        nft_payload = {
            "ok": LIVE_NFT_OK,
            "accept": LIVE_NFT_OK.replace('"policy": "drop"', '"policy": "accept"'),
            "prio10": LIVE_NFT_OK.replace('"prio": 0', '"prio": 10'),
            "corrupt_json": "{not-valid-json",
        }.get(nft_mode, "")
        nft = bin_dir / "nft"
        if nft_mode == "none":
            nft.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        else:
            nft.write_text(f"#!/bin/sh\nprintf '%s\\n' '{nft_payload}'\n", encoding="utf-8")
        nft.chmod(0o755)

        cmdline_file = base / "cmdline"
        cmdline_file.write_text(cmdline + "\n", encoding="utf-8")
        if fw_state is not None:
            (run_dir / "firewall.state").write_text(fw_state + "\n", encoding="utf-8")

        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "WCOS_CMDLINE_FILE": str(cmdline_file),
            "WCOS_RUN_DIR": str(run_dir),
            "WCOS_LIBEXEC": str(GUEST_DIR),
        }
        res = subprocess.run(
            ["sh", str(BOOT_CHECK_SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return res.returncode, res.stdout + res.stderr


def _parse_counting_name(name: str) -> tuple[str, int | None, int]:
    """Parse systemd-boot entry filename into (stem, tries_left_or_None, tries_done)."""
    m = re.fullmatch(r"(.+)\+(\d+)(?:-(\d+))?\.conf", name)
    if not m:
        return name[:-5], None, 0
    return m.group(1), int(m.group(2)), int(m.group(3) or "0")


def _parse_version(path: Path) -> int:
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0] == "version":
            return int(parts[1])
    return 0


def _select_next_slot(entries_dir: Path) -> Path:
    """Pick the highest-version non-exhausted wcos-* entry (systemd-boot order)."""
    candidates: list[tuple[int, int, str, Path]] = []
    for p in sorted(entries_dir.glob("wcos-*.conf")):
        _, tries_left, _ = _parse_counting_name(p.name)
        exhausted = 1 if tries_left == 0 else 0
        candidates.append((exhausted, -_parse_version(p), p.name, p))
    if not candidates:
        raise AssertionError("no wcos-* entries found")
    candidates.sort()
    return candidates[0][3]


def _step_boot_attempt(entries_dir: Path, entry: Path, health_ok: bool) -> Path:
    """Simulate systemd-boot decrement + conditional systemd-bless-boot rename."""
    stem, tries_left, tries_done = _parse_counting_name(entry.name)
    if tries_left is None:
        return entry
    if tries_left <= 0:
        raise AssertionError(f"booted an exhausted entry: {entry.name}")
    # systemd-boot decrements tries_left and increments tries_done before booting kernel.
    after_boot = entries_dir / f"{stem}+{tries_left - 1}-{tries_done + 1}.conf"
    entry.rename(after_boot)
    if health_ok:
        # systemd-bless-boot strips the +L-D suffix only after boot-complete.target succeeds.
        blessed = entries_dir / f"{stem}.conf"
        after_boot.rename(blessed)
        return blessed
    return after_boot


class TestCorruptedSlotAutoRollbackAndHealth(unittest.TestCase):
    def test_bootcheck_fails_closed_on_corrupted_or_incomplete_slot(self) -> None:
        failure_cases = [
            ("forced abtest bootcheck", "root=PARTUUID=x wcos.abtest=bootcheck", "policy", True, True, "ok"),
            ("missing firewall state", "root=PARTUUID=x", None, True, True, "ok"),
            ("corrupted firewall state", "root=PARTUUID=x", "corrupted-slot", True, True, "ok"),
            ("firewall state none", "root=PARTUUID=x", "none", True, True, "ok"),
            ("inactive firewall unit", "root=PARTUUID=x", "policy", False, True, "ok"),
            ("missing live nft table", "root=PARTUUID=x", "policy", True, True, "none"),
            ("permissive accept policy", "root=PARTUUID=x", "policy", True, True, "accept"),
            ("wrong hook priority", "root=PARTUUID=x", "policy", True, True, "prio10"),
            ("corrupt nft json output", "root=PARTUUID=x", "policy", True, True, "corrupt_json"),
            ("inactive wcos.slice", "root=PARTUUID=x", "policy", True, False, "ok"),
        ]
        for label, cmdline, fw_state, fw_active, slice_active, nft_mode in failure_cases:
            with self.subTest(case=label):
                rc, out = _run_boot_check(
                    cmdline,
                    fw_state,
                    fw_active=fw_active,
                    slice_active=slice_active,
                    nft_mode=nft_mode,
                )
                self.assertEqual(rc, 1, msg=f"{label} must fail closed, got rc={rc}, out={out!r}")
                self.assertIn("WCOS-BOOTCHECK: FAIL", out, msg=f"{label} missing FAIL marker: {out!r}")
                self.assertNotIn("WCOS-BOOTCHECK: OK", out, msg=f"{label} must not emit OK: {out!r}")

        # Verify unit wiring: boot-check gates boot-complete.target and efi-ready gates bless-boot.
        bc_unit = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        bc_unit.optionxform = str
        bc_unit.read(GUEST_DIR / "wcos-boot-check.service", encoding="utf-8")
        self.assertIn("boot-complete.target", bc_unit.get("Unit", "Before", fallback="").split())
        self.assertIn("boot-complete.target", bc_unit.get("Install", "RequiredBy", fallback="").split())
        self.assertIn("wcos-firewall.service", bc_unit.get("Unit", "Requires", fallback="").split())

        bless_dropin = (GUEST_DIR / "10-wcos-efi-ready.bless-boot.conf").read_text(encoding="utf-8")
        self.assertIn("ExecStartPre=/usr/libexec/wcos/wcos-efi-ready", bless_dropin)

    def test_corrupted_slot_countdown_auto_rolls_back_without_blessing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-corrupt-sim-") as td:
            root = Path(td)
            entries = root / "esp" / "loader" / "entries"
            entries.mkdir(parents=True)

            # Candidate slot A (version 2, 3 tries) is deliberately corrupted/incomplete.
            (entries / "wcos-a+3.conf").write_text(
                "title WCOS slot a (corrupted candidate)\n"
                "sort-key wcos\n"
                "version 2\n"
                "linux /EFI/wcos/bzImage-wcos-a\n"
                "options root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro\n",
                encoding="utf-8",
            )
            # Previous working slot B (version 1, 3 tries).
            (entries / "wcos-b+3.conf").write_text(
                "title WCOS slot b (previous known-good)\n"
                "sort-key wcos\n"
                "version 1\n"
                "linux /EFI/wcos/bzImage-wcos-b\n"
                "options root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro\n",
                encoding="utf-8",
            )

            # User data under /var/wcos-data must survive all 3 failed tries + rollback untouched.
            data_root = root / "var" / "wcos-data"
            (data_root / "home" / "wcos-user" / "Documents").mkdir(parents=True)
            (data_root / "home" / "wcos-user" / "Documents" / "taxes.txt").write_text(
                "Important user document.\n", encoding="utf-8"
            )
            (data_root / "apps").mkdir(parents=True)
            (data_root / "apps" / "settings.json").write_text('{"theme":"aurora"}\n', encoding="utf-8")
            before_hashes = _sha256_tree(data_root)

            # Boots 1..3 select candidate slot A; each fails real wcos-boot-check -> never blessed.
            corrupt_faults = [
                ("root=PARTUUID=x", None, True, True, "ok"),       # missing firewall state
                ("root=PARTUUID=x", "policy", True, False, "ok"),  # inactive wcos.slice
                ("root=PARTUUID=x", "policy", True, True, "none"), # missing live nft table
            ]
            expected_a_names = ["wcos-a+2-1.conf", "wcos-a+1-2.conf", "wcos-a+0-3.conf"]
            for (cmdline, fw_state, fw_active, slice_active, nft_mode), expected_name in zip(
                corrupt_faults, expected_a_names
            ):
                picked = _select_next_slot(entries)
                self.assertTrue(picked.name.startswith("wcos-a+"), msg=f"expected slot A, got {picked.name}")
                rc, out = _run_boot_check(
                    cmdline,
                    fw_state,
                    fw_active=fw_active,
                    slice_active=slice_active,
                    nft_mode=nft_mode,
                )
                self.assertEqual(rc, 1, msg=f"corrupted slot A must fail health check: {out!r}")
                result_entry = _step_boot_attempt(entries, picked, health_ok=(rc == 0))
                self.assertEqual(result_entry.name, expected_name)
                self.assertFalse((entries / "wcos-a.conf").exists(), "corrupted slot A must never be blessed")

            # Boot 4 automatically selects previous good slot B, passes health check, and blesses B.
            picked_b = _select_next_slot(entries)
            self.assertEqual(picked_b.name, "wcos-b+3.conf")
            rc_b, out_b = _run_boot_check("root=PARTUUID=x", "policy")
            self.assertEqual(rc_b, 0, msg=f"good slot B must pass health check: {out_b!r}")
            self.assertIn("WCOS-BOOTCHECK: OK firewall=policy live=ok wcos.slice=active", out_b)
            blessed_b = _step_boot_attempt(entries, picked_b, health_ok=(rc_b == 0))
            self.assertEqual(blessed_b.name, "wcos-b.conf")
            self.assertTrue((entries / "wcos-a+0-3.conf").is_file())
            self.assertTrue((entries / "wcos-b.conf").is_file())

            # /var/wcos-data is bit-for-bit unchanged.
            self.assertEqual(_sha256_tree(data_root), before_hashes)

    def test_efi_ready_fails_closed_when_efi_cannot_mount(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-efi-fail-") as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            mp = bin_dir / "mountpoint"
            mp.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            mp.chmod(0o755)
            sc = bin_dir / "systemctl"
            sc.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "show" ]; then echo failed; fi\n'
                "exit 0\n",
                encoding="utf-8",
            )
            sc.chmod(0o755)

            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "WCOS_EFI_WAIT": "0",
                "WCOS_EFI_STEP": "0",
            }
            res = subprocess.run(
                ["sh", str(EFI_READY_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 1, msg=f"expected fail-closed rc=1, got {res.returncode}")
            self.assertIn("WCOS-EFI: ERROR /efi can't be mounted", res.stdout)
            self.assertIn("this boot can't be marked good", res.stdout)

    def test_user_data_persistence_and_plain_language_recovery_guidance(self) -> None:
        data_mount = (GUEST_DIR / "wcos-data-mount").read_text(encoding="utf-8")
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")
        self.assertIn(EXPECTED_DATA_PARTUUID, data_mount)
        self.assertIn("/dev/disk/by-partuuid/$PARTUUID", data_mount)
        self.assertIn("FactoryReset=no", repart_data)

        with tempfile.TemporaryDirectory(prefix="wcos-recovery-diag-") as td:
            root = Path(td)

            # Case 1: Automatic A/B rollback active after candidate slot exhausted tries.
            meta_rb = root / "meta-rollback"
            meta_rb.mkdir()
            (meta_rb / "boot_entries.json").write_text(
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
            diag_rb = rcv.diagnose_recovery_state(meta_rb)
            self.assertEqual(diag_rb.state, "ab_rollback_active")
            self.assertEqual(diag_rb.safe_to_boot_target, "slot_b")
            self.assertTrue(diag_rb.ab_rollback_active)
            self.assertTrue(diag_rb.user_data_preserved)
            self.assertGreaterEqual(len(diag_rb.next_steps), 1)
            self.assertTrue(diag_rb.plain_language_prompt.strip())
            self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(diag_rb.plain_language_prompt))
            for step in diag_rb.next_steps:
                self.assertTrue(step.strip())
                self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(step))

            # Case 2: Corrupted / truncated boot metadata from an interrupted update write.
            meta_corrupt = root / "meta-corrupt"
            meta_corrupt.mkdir()
            (meta_corrupt / "boot_entries.json").write_text('{"active_slot": "slot_a", ', encoding="utf-8")
            diag_corrupt = rcv.diagnose_recovery_state(meta_corrupt)
            self.assertEqual(diag_corrupt.state, "malformed_boot_metadata")
            self.assertEqual(diag_corrupt.safe_to_boot_target, "live_usb_rescue")
            self.assertTrue(diag_corrupt.user_data_preserved)
            self.assertGreaterEqual(len(diag_corrupt.next_steps), 1)
            self.assertTrue(diag_corrupt.plain_language_prompt.strip())
            self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(diag_corrupt.plain_language_prompt))
            for step in diag_corrupt.next_steps:
                self.assertTrue(step.strip())
                self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(step))

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), INSTALLER_DIR / "recovery_verify.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
