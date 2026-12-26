#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for A/B rollback & verity sig.

Exercises:
  - kernel/config/check_verity_sig.py: fail-closed exit codes on missing/disabled verity
    signature symbols, missing Kconfig symbol, non-UTF-8/corrupted fragment, missing file,
    symlink, path traversal, and /proc system path; deterministic output and valid baseline.
  - kernel/systemd-image/wcos_ab_rollback.py: fail-closed rejection on invalid slot names,
    missing ESP/slot metadata, tampered PARTUUID, missing kernel image, destructive cmdline
    flags, exhausted (+0-3) bad slot, symlinked loader/entries, and path traversal; plus
    deterministic dry-run, arm-rollback, and cancel-rollback transitions in a temp dir.
  - Zero network imports in both scripts (AST check).

Zero network, zero QEMU, zero host-state mutation, zero PYTHONPATH.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ROLLBACK_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_ab_rollback.py"
VERITY_SCRIPT = REPO_ROOT / "kernel/config/check_verity_sig.py"

SLOT_A_UUID = "4f68bce3-0000-4000-8000-0000000000a1"
SLOT_B_UUID = "4f68bce3-0000-4000-8000-0000000000b2"
FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "socket", "requests", "ftplib", "smtplib"})


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        check=False,
    )


def _make_esp(
    root: Path,
    *,
    slot_a_entry: str = "wcos-a.conf",
    slot_b_entry: str = "wcos-b.conf",
    slot_a_uuid: str = SLOT_A_UUID,
    slot_b_uuid: str = SLOT_B_UUID,
    slot_b_extra_opts: str = "",
    create_b_kernel: bool = True,
) -> tuple[Path, Path]:
    esp = root / "esp"
    entries = esp / "loader" / "entries"
    entries.mkdir(parents=True)
    (esp / "loader" / "loader.conf").write_text("default wcos-*\ntimeout 3\neditor no\n", encoding="utf-8")
    (esp / "vmlinuz-a").write_bytes(b"fake-kernel-a")
    if create_b_kernel:
        (esp / "vmlinuz-b").write_bytes(b"fake-kernel-b")
    (entries / slot_a_entry).write_text(
        f"title WCOS Slot A\nversion 2\nlinux /vmlinuz-a\noptions root=PARTUUID={slot_a_uuid} ro quiet\n",
        encoding="utf-8",
    )
    b_opts = f"root=PARTUUID={slot_b_uuid} ro quiet"
    if slot_b_extra_opts:
        b_opts = f"{b_opts} {slot_b_extra_opts}"
    (entries / slot_b_entry).write_text(
        f"title WCOS Slot B\nversion 1\nlinux /vmlinuz-b\noptions {b_opts}\n",
        encoding="utf-8",
    )
    state_file = root / "state" / "ab-rollback.json"
    return esp, state_file


class TestAbRollbackAndVeritySigFailClosedNegativeContract(unittest.TestCase):
    def test_zero_network_imports_in_targets(self) -> None:
        for script in (ROLLBACK_SCRIPT, VERITY_SCRIPT):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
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
            self.assertEqual(found, set(), f"unexpected network imports in {script.name}: {sorted(found)}")

    def test_check_verity_sig_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            frag_only_force = base / "only_force.config"
            frag_only_force.write_text("CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n", encoding="utf-8")

            frag_full = base / "full.config"
            frag_full.write_text(
                "CONFIG_DM_VERITY=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n"
                "CONFIG_SECONDARY_TRUSTED_KEYRING=y\n",
                encoding="utf-8",
            )

            kconfig_old = base / "Kconfig.old"
            kconfig_old.write_text("config DM_VERITY\nconfig DM_VERITY_VERIFY_ROOTHASH_SIG\n", encoding="utf-8")

            kconfig_new = base / "Kconfig.new"
            kconfig_new.write_text(
                "config DM_VERITY\nconfig DM_VERITY_VERIFY_ROOTHASH_SIG\nconfig DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE\n",
                encoding="utf-8",
            )

            resolved_bad = base / "resolved.bad"
            resolved_bad.write_text(
                "CONFIG_MD=y\nCONFIG_BLK_DEV_DM=y\nCONFIG_DM_VERITY=y\n"
                "# CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG is not set\n"
                "# CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE is not set\n",
                encoding="utf-8",
            )

            resolved_ok = base / "resolved.ok"
            resolved_ok.write_text(
                "CONFIG_MD=y\nCONFIG_BLK_DEV_DM=y\nCONFIG_DM_VERITY=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n"
                "CONFIG_SECONDARY_TRUSTED_KEYRING=y\n",
                encoding="utf-8",
            )

            corrupt_bin = base / "corrupt.config"
            corrupt_bin.write_bytes(b"\xff\xfe\x00\x80invalid-utf8")

            link_frag = base / "link.config"
            link_frag.symlink_to(frag_full)

            # 1. Missing required companion symbols -> deterministic exit 1
            r1a = _run_py(VERITY_SCRIPT, str(frag_only_force))
            r1b = _run_py(VERITY_SCRIPT, str(frag_only_force))
            self.assertEqual(r1a.returncode, 1)
            self.assertEqual((r1a.returncode, r1a.stdout, r1a.stderr), (r1b.returncode, r1b.stdout, r1b.stderr))
            self.assertIn("verity-sig-check: FAIL:", r1a.stdout)

            # 2. Kernel tree missing FORCE symbol -> exit 1
            r_old = _run_py(VERITY_SCRIPT, "--kconfig", str(kconfig_old), str(frag_full))
            self.assertEqual(r_old.returncode, 1)
            self.assertIn("no DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE symbol", r_old.stdout)

            # 3. Resolved .config drops signature enforcement -> exit 1
            r_res = _run_py(
                VERITY_SCRIPT, "--kconfig", str(kconfig_new), "--resolved", str(resolved_bad), str(frag_full)
            )
            self.assertEqual(r_res.returncode, 1)
            self.assertIn("resolved config does not have", r_res.stdout)

            # 4. Corrupted UTF-8, missing file, symlink, path traversal, /proc -> exit 2
            for bad_arg in (
                str(corrupt_bin),
                str(base / "does-not-exist.config"),
                str(link_frag),
                str(base / ".." / base.name / "full.config"),
                "/proc/cmdline",
            ):
                rb = _run_py(VERITY_SCRIPT, bad_arg)
                self.assertEqual(rb.returncode, 2, f"expected exit 2 for {bad_arg!r}, got {rb.returncode}: {rb.stderr}")
                self.assertIn("verity-sig-check: ERROR:", rb.stderr)

            # 5. Valid baseline -> exit 0
            r_ok = _run_py(
                VERITY_SCRIPT, "--kconfig", str(kconfig_new), "--resolved", str(resolved_ok), str(frag_full)
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("verity-sig-check: ok", r_ok.stdout)

    def test_ab_rollback_fail_closed_on_invalid_slots_and_tampered_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Invalid slot names rejected by CLI parser (exit 2)
            for bad_slot in ("c", "../a", "A", ""):
                r = _run_py(
                    ROLLBACK_SCRIPT,
                    "--esp-dir",
                    str(root / "empty-esp"),
                    "--active-slot",
                    bad_slot,
                    "status",
                )
                self.assertEqual(r.returncode, 2, f"invalid slot {bad_slot!r} must exit 2")

            # 2. Missing slot metadata (empty ESP) -> arm-rollback refused (exit 1), no files created
            empty_esp = root / "empty-esp"
            empty_esp.mkdir()
            empty_state = root / "empty-state" / "state.json"
            r_empty_st = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(empty_esp),
                "--state-file",
                str(empty_state),
                "--active-slot",
                "a",
                "--json",
                "status",
            )
            self.assertEqual(r_empty_st.returncode, 0, r_empty_st.stderr)
            st_data = json.loads(r_empty_st.stdout)
            self.assertFalse(st_data["rollback_available"])

            r_empty_arm = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(empty_esp),
                "--state-file",
                str(empty_state),
                "--active-slot",
                "a",
                "--json",
                "arm-rollback",
            )
            self.assertEqual(r_empty_arm.returncode, 1)
            self.assertFalse(empty_state.exists())

            # 3. Four tampered/unbootable inactive-slot scenarios -> all refused (exit 1) with zero loader.conf mutation
            tamper_cases = [
                ("bad_partuuid", {"slot_b_uuid": "00000000-0000-4000-8000-00000000bad0"}),
                ("missing_kernel", {"create_b_kernel": False}),
                ("destructive_cmdline", {"slot_b_extra_opts": "wcos.wipe=1"}),
                ("exhausted_bad_slot", {"slot_b_entry": "wcos-b+0-3.conf"}),
            ]
            for name, kwargs in tamper_cases:
                case_dir = root / name
                esp, state_file = _make_esp(case_dir, **kwargs)
                before_loader = (esp / "loader" / "loader.conf").read_text(encoding="utf-8")
                r_arm = _run_py(
                    ROLLBACK_SCRIPT,
                    "--esp-dir",
                    str(esp),
                    "--state-file",
                    str(state_file),
                    "--cmdline",
                    f"root=PARTUUID={SLOT_A_UUID} ro",
                    "--json",
                    "arm-rollback",
                )
                self.assertEqual(r_arm.returncode, 1, f"{name}: expected refusal exit 1, got {r_arm.stdout}")
                self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), before_loader)
                self.assertFalse(state_file.exists(), f"{name}: refused arm-rollback must not write state file")

            # 4. Path traversal & symlinked loader.conf refused (non-zero)
            trav = _run_py(ROLLBACK_SCRIPT, "--esp-dir", str(root / ".." / root.name), "status")
            self.assertNotEqual(trav.returncode, 0)

            sym_dir = root / "sym_case"
            esp_sym, state_sym = _make_esp(sym_dir)
            real_loader = esp_sym / "loader" / "loader.conf"
            target_loader = sym_dir / "outside.conf"
            target_loader.write_text("default wcos-*\n", encoding="utf-8")
            real_loader.unlink()
            real_loader.symlink_to(target_loader)
            r_sym = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(esp_sym),
                "--state-file",
                str(state_sym),
                "--active-slot",
                "a",
                "arm-rollback",
            )
            self.assertNotEqual(r_sym.returncode, 0)

    def test_ab_rollback_deterministic_dry_run_arm_and_cancel_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            esp, state_file = _make_esp(root)
            loader_conf = esp / "loader" / "loader.conf"
            before_loader = loader_conf.read_text(encoding="utf-8")
            cmdline = f"root=PARTUUID={SLOT_A_UUID} ro quiet"

            # 1. Dry-run is deterministic and mutates nothing
            d1 = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(esp),
                "--state-file",
                str(state_file),
                "--cmdline",
                cmdline,
                "--json",
                "arm-rollback",
                "--dry-run",
            )
            d2 = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(esp),
                "--state-file",
                str(state_file),
                "--cmdline",
                cmdline,
                "--json",
                "arm-rollback",
                "--dry-run",
            )
            self.assertEqual(d1.returncode, 0, d1.stderr)
            self.assertEqual(d2.returncode, 0, d2.stderr)
            p1, p2 = json.loads(d1.stdout), json.loads(d2.stdout)
            self.assertEqual(p1["receipt"]["from_slot"], "a")
            self.assertEqual(p1["receipt"]["to_slot"], "b")
            self.assertTrue(p1["receipt"]["dry_run"])
            self.assertEqual(p1["receipt"]["to_entry"], p2["receipt"]["to_entry"])
            self.assertEqual(loader_conf.read_text(encoding="utf-8"), before_loader)
            self.assertFalse(state_file.exists())

            # 2. Real arm-rollback updates loader.conf & writes receipt
            arm = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(esp),
                "--state-file",
                str(state_file),
                "--cmdline",
                cmdline,
                "--json",
                "arm-rollback",
            )
            self.assertEqual(arm.returncode, 0, arm.stderr)
            arm_data = json.loads(arm.stdout)
            self.assertEqual(arm_data["receipt"]["schema"], "wcos-ab-rollback-receipt-v1")
            self.assertFalse(arm_data["receipt"]["dry_run"])
            self.assertIn("default wcos-b.conf", loader_conf.read_text(encoding="utf-8"))
            self.assertTrue(state_file.is_file())

            st_armed = json.loads(
                _run_py(
                    ROLLBACK_SCRIPT,
                    "--esp-dir",
                    str(esp),
                    "--state-file",
                    str(state_file),
                    "--cmdline",
                    cmdline,
                    "--json",
                    "status",
                ).stdout
            )
            self.assertTrue(st_armed["rollback_armed"])

            # 3. Cancel-rollback deterministically restores default wcos-* and clears armed state
            cancel = _run_py(
                ROLLBACK_SCRIPT,
                "--esp-dir",
                str(esp),
                "--state-file",
                str(state_file),
                "--json",
                "cancel-rollback",
            )
            self.assertEqual(cancel.returncode, 0, cancel.stderr)
            self.assertIn("default wcos-*", loader_conf.read_text(encoding="utf-8"))

            st_after = json.loads(
                _run_py(
                    ROLLBACK_SCRIPT,
                    "--esp-dir",
                    str(esp),
                    "--state-file",
                    str(state_file),
                    "--cmdline",
                    cmdline,
                    "--json",
                    "status",
                ).stdout
            )
            self.assertFalse(st_after["rollback_armed"])


if __name__ == "__main__":
    unittest.main()
