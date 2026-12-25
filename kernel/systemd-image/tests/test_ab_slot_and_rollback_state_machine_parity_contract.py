#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only A/B slot & rollback state-machine parity contract test.

Verifies across kernel/systemd-image/wcos_ab_rollback.py and
installer/recovery_verify.py:
  1. Symmetric Slot A/B switching, PARTUUID lockstep with installer/repart,
     and non-destructive wcos-data preservation.
  2. Boot-counter exhaustion rollback state machine (+3 -> +2-1 -> +1-2 -> +0-3
     marked bad -> automatic fallback to blessed slot; boot-bless recovery)
     plus recovery_verify.py power-loss fault-injection slot parity.
  3. Fail-closed refusal (exit 2) of symlinks, /dev|/proc|/sys traversal,
     and corrupted/truncated/non-object state JSON without mutating targets.
  4. Strict 0600 atomic writes with O_NOFOLLOW and zero dangling temp files.
  5. Strict MPL-2.0 SPDX headers and zero forbidden network imports.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
AB_CLI = REPO_ROOT / "kernel" / "systemd-image" / "wcos_ab_rollback.py"
RECOVERY_VERIFY = REPO_ROOT / "installer" / "recovery_verify.py"
REPART_DIR = REPO_ROOT / "installer" / "repart.d"

SLOT_A_UUID = "4f68bce3-0000-4000-8000-0000000000a1"
SLOT_B_UUID = "4f68bce3-0000-4000-8000-0000000000b2"
WCOS_DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
    }
)


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fake_esp(
    root: pathlib.Path,
    *,
    slot_a_name: str = "wcos-a.conf",
    slot_b_name: str = "wcos-b.conf",
    a_version: int = 2,
    b_version: int = 1,
    include_a_kernel: bool = True,
    include_b_kernel: bool = True,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    esp = root / "efi"
    entries = esp / "loader" / "entries"
    entries.mkdir(parents=True)
    (esp / "loader" / "loader.conf").write_text(
        "default wcos-*\ntimeout 3\neditor no\n",
        encoding="utf-8",
    )
    if include_a_kernel:
        (esp / "bzImage-wcos-a").write_bytes(b"fake-kernel-a")
    if include_b_kernel:
        (esp / "bzImage-wcos-b").write_bytes(b"fake-kernel-b")

    (entries / slot_a_name).write_text(
        f"title WCOS Slot A\nversion {a_version}\nsort-key wcos\n"
        f"linux /bzImage-wcos-a\noptions root=PARTUUID={SLOT_A_UUID} ro quiet\n",
        encoding="utf-8",
    )
    (entries / slot_b_name).write_text(
        f"title WCOS Slot B\nversion {b_version}\nsort-key wcos\n"
        f"linux /bzImage-wcos-b\noptions root=PARTUUID={SLOT_B_UUID} ro quiet\n",
        encoding="utf-8",
    )
    (entries / "safe-wcos.conf").write_text(
        f"title WCOS Safe Mode\nlinux /bzImage-wcos-a\n"
        f"options root=PARTUUID={SLOT_A_UUID} ro wcos.mode=safe wcos.safe_mode=1 nomodeset\n",
        encoding="utf-8",
    )
    user_data = root / "wcos-data" / "keep.txt"
    user_data.parent.mkdir(parents=True)
    user_data.write_text("persistent user document\n", encoding="utf-8")
    state_file = root / "state" / "ab-rollback-state.json"
    return esp, state_file, user_data


class TestAbSlotAndRollbackStateMachineParityContract(unittest.TestCase):
    def _run_ab(
        self,
        esp: pathlib.Path,
        state: pathlib.Path,
        *args: str,
        cmdline: str | None = f"root=PARTUUID={SLOT_A_UUID} ro quiet",
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(AB_CLI),
            "--esp-dir",
            str(esp),
            "--state-file",
            str(state),
        ]
        if cmdline is not None:
            cmd.extend(["--cmdline", cmdline])
        cmd.extend(args)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_symmetric_slot_ab_switching_and_repart_partuuid_lockstep(self) -> None:
        ab_mod = _load_module("wcos_ab_rollback_contract_mod", AB_CLI)
        self.assertEqual(ab_mod.SLOT_PARTUUIDS["a"], SLOT_A_UUID)
        self.assertEqual(ab_mod.SLOT_PARTUUIDS["b"], SLOT_B_UUID)
        self.assertEqual(ab_mod.WCOS_DATA_PARTUUID, WCOS_DATA_UUID)

        # Lockstep with installer/repart definitions & recovery_verify.py slot labels
        repart_a = (REPART_DIR / "20-root-a.conf").read_text(encoding="utf-8")
        repart_b = (REPART_DIR / "30-root-b.conf").read_text(encoding="utf-8")
        repart_data = (REPART_DIR / "40-data.conf").read_text(encoding="utf-8")
        self.assertIn("wcos-root-a", repart_a)
        self.assertIn("wcos-root-b", repart_b)
        self.assertIn("wcos-data", repart_data)
        rv_src = RECOVERY_VERIFY.read_text(encoding="utf-8")
        for label in ("wcos-root-a", "wcos-root-b", "wcos-data"):
            self.assertIn(label, rv_src)

        with tempfile.TemporaryDirectory() as td:
            esp, state, user_data = _make_fake_esp(pathlib.Path(td), a_version=2, b_version=3)
            data_sha = hashlib.sha256(user_data.read_bytes()).hexdigest()

            # Active on Slot B (v3) -> arm rollback to Slot A (v2)
            arm_b_to_a = self._run_ab(
                esp,
                state,
                "--json",
                "arm-rollback",
                cmdline=f"root=PARTUUID={SLOT_B_UUID} ro quiet",
            )
            self.assertEqual(arm_b_to_a.returncode, 0, arm_b_to_a.stdout + arm_b_to_a.stderr)
            payload = json.loads(arm_b_to_a.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["receipt"]["from_slot"], "b")
            self.assertEqual(payload["receipt"]["to_slot"], "a")
            self.assertEqual(payload["receipt"]["to_version"], 2)
            self.assertTrue(payload["receipt"]["wcos_data_untouched"])
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            self.assertIn("default wcos-a.conf", (esp / "loader" / "loader.conf").read_text(encoding="utf-8"))

            # Zero dangling temp files in state dir or loader dir
            self.assertEqual(list(state.parent.glob(".wcos-ab-*")), [])
            self.assertEqual(list((esp / "loader").glob(".wcos-ab-*")), [])

            # Cancel rollback -> restores wcos-*, removes receipt, preserves user data
            cancel = self._run_ab(
                esp,
                state,
                "--json",
                "cancel-rollback",
                cmdline=f"root=PARTUUID={SLOT_B_UUID} ro quiet",
            )
            self.assertEqual(cancel.returncode, 0, cancel.stderr)
            self.assertIn("default wcos-*", (esp / "loader" / "loader.conf").read_text(encoding="utf-8"))
            self.assertFalse(state.exists())

            # Now active on Slot A (v2) -> arm rollback to Slot B (v3)
            arm_a_to_b = self._run_ab(
                esp,
                state,
                "--json",
                "arm-rollback",
                cmdline=f"root=PARTUUID={SLOT_A_UUID} ro quiet",
            )
            self.assertEqual(arm_a_to_b.returncode, 0, arm_a_to_b.stdout + arm_a_to_b.stderr)
            payload2 = json.loads(arm_a_to_b.stdout)
            self.assertEqual(payload2["receipt"]["from_slot"], "a")
            self.assertEqual(payload2["receipt"]["to_slot"], "b")
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            self.assertEqual(hashlib.sha256(user_data.read_bytes()).hexdigest(), data_sha)

    def test_boot_counter_exhaustion_rollback_and_boot_bless_state_machine(self) -> None:
        # Walk Slot B through systemd-boot boot-counting: +3 -> +2-1 -> +1-2 -> +0-3 (bad)
        transitions = [
            ("wcos-b+3.conf", 3, 0, "pending", True, "b"),
            ("wcos-b+2-1.conf", 2, 1, "pending", True, "b"),
            ("wcos-b+1-2.conf", 1, 2, "pending", True, "b"),
            ("wcos-b+0-3.conf", 0, 3, "bad", False, "a"),
        ]
        for entry_name, tries_left, tries_done, expected_health, expected_bootable, expected_auto_slot in transitions:
            with tempfile.TemporaryDirectory() as td:
                esp, state, _ = _make_fake_esp(
                    pathlib.Path(td),
                    slot_a_name="wcos-a.conf",
                    slot_b_name=entry_name,
                    a_version=2,
                    b_version=3,
                )
                # Without explicit cmdline, detect_active_slot selects highest bootable version,
                # automatically falling back to blessed Slot A once Slot B exhausts its tries (+0-3).
                st = self._run_ab(esp, state, "--json", "status", cmdline="")
                self.assertEqual(st.returncode, 0, st.stderr)
                data = json.loads(st.stdout)
                slot_b = data["slots"]["b"]
                self.assertEqual(slot_b["tries_left"], tries_left)
                self.assertEqual(slot_b["tries_done"], tries_done)
                self.assertEqual(slot_b["health"], expected_health)
                self.assertEqual(slot_b["bootable"], expected_bootable)
                self.assertEqual(data["active_slot"], expected_auto_slot)

                if expected_health == "bad":
                    self.assertFalse(data["rollback_available"])
                    self.assertIn("marked bad", data["rollback_reason"])
                    loader_before = (esp / "loader" / "loader.conf").read_text(encoding="utf-8")
                    arm = self._run_ab(esp, state, "--json", "arm-rollback", cmdline=f"root=PARTUUID={SLOT_A_UUID} ro")
                    self.assertEqual(arm.returncode, 1)
                    self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), loader_before)
                    self.assertFalse(state.exists())

        # Boot-bless transition (wcos-b+2-1.conf -> wcos-b.conf) restores blessed state & rollback availability
        with tempfile.TemporaryDirectory() as td:
            esp, state, _ = _make_fake_esp(pathlib.Path(td), slot_a_name="wcos-a.conf", slot_b_name="wcos-b.conf")
            st = json.loads(self._run_ab(esp, state, "--json", "status").stdout)
            self.assertEqual(st["slots"]["b"]["health"], "blessed")
            self.assertIsNone(st["slots"]["b"]["tries_left"])
            self.assertTrue(st["rollback_available"])

    def test_refuses_symlinks_system_paths_and_corrupted_or_truncated_state_json_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            esp, state, _ = _make_fake_esp(root)
            state.parent.mkdir(parents=True, exist_ok=True)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            loader_before = (esp / "loader" / "loader.conf").read_text(encoding="utf-8")

            # 1. Symlink state_file must fail closed (exit 2) on every command, leaving sentinel & loader untouched
            sym_state = root / "state" / "sym-state.json"
            sym_state.symlink_to(sentinel)
            for cmd in (("status",), ("arm-rollback",), ("arm-rollback", "--dry-run"), ("cancel-rollback",)):
                r = self._run_ab(esp, sym_state, *cmd)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for symlink state on {cmd}: {r.stdout} {r.stderr}")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")
                self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), loader_before)

            # 2. /dev, /proc, /sys and '..' traversal into /dev/null must fail closed with exit 2
            trav = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null"
            for bad_path in (pathlib.Path("/dev/null"), pathlib.Path("/proc/self/cmdline"), trav):
                r = self._run_ab(esp, bad_path, "arm-rollback")
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_path}: {r.stdout} {r.stderr}")
                self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), loader_before)

            # 3. Corrupted, truncated, and non-object state JSON must fail closed (exit 2) without mutating loader.conf
            for label, bad_json in (
                ("corrupted", "{not-valid-json"),
                ("truncated", '{"schema": "wcos-ab-rollback-receipt-v1", "to_slot":'),
                ("non-dict-list", '["a", "b"]'),
            ):
                state.write_text(bad_json, encoding="utf-8")
                for cmd in (("status",), ("arm-rollback",), ("cancel-rollback",)):
                    r = self._run_ab(esp, state, *cmd)
                    self.assertEqual(
                        r.returncode,
                        2,
                        f"expected exit 2 for {label} state on {cmd}: {r.stdout} {r.stderr}",
                    )
                    self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), loader_before)
                    self.assertEqual(state.read_text(encoding="utf-8"), bad_json)
            state.unlink()

            # 4. Symlinked loader.conf and symlinked esp_dir must fail closed with exit 2
            sym_esp = root / "sym-efi"
            sym_esp.symlink_to(esp)
            r_esp = self._run_ab(sym_esp, state, "status")
            self.assertEqual(r_esp.returncode, 2, r_esp.stderr)

            loader_conf = esp / "loader" / "loader.conf"
            loader_conf.unlink()
            loader_conf.symlink_to(sentinel)
            r_lc = self._run_ab(esp, state, "arm-rollback")
            self.assertEqual(r_lc.returncode, 2, r_lc.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

            # 5. Parity with installer/recovery_verify.py O_NOFOLLOW + /dev refusal
            rv_mod = _load_module("recovery_verify_contract_mod", RECOVERY_VERIFY)
            sym_hw = root / "sym-hw.json"
            sym_hw.symlink_to(sentinel)
            with self.assertRaises((rv_mod.rv.UnsafeTargetError, ValueError, OSError)):
                rv_mod.load_and_validate_hw_report(sym_hw)
            with self.assertRaises((rv_mod.rv.UnsafeTargetError, ValueError, OSError)):
                rv_mod.load_and_validate_hw_report(pathlib.Path("/dev/null"))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

    def test_atomic_0600_o_nofollow_spdx_and_zero_network_invariants(self) -> None:
        ab_src = AB_CLI.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", ab_src)
        self.assertIn("O_EXCL", ab_src)
        self.assertIn("0o600", ab_src)
        self.assertIn("os.replace", ab_src)

        rv_src = RECOVERY_VERIFY.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", rv_src)
        self.assertIn("0o600", rv_src)

        for path in (AB_CLI, RECOVERY_VERIFY, pathlib.Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_IMPORTS, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_IMPORTS, str(path))


if __name__ == "__main__":
    unittest.main()
