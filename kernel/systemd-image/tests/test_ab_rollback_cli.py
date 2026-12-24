#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for P7-27 visible A/B rollback backend/CLI."""
from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
CLI = ROOT / "kernel" / "systemd-image" / "wcos_ab_rollback.py"

SLOT_A_UUID = "4f68bce3-0000-4000-8000-0000000000a1"
SLOT_B_UUID = "4f68bce3-0000-4000-8000-0000000000b2"
DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "httpx",
    "aiohttp",
}


def _make_fake_esp(
    root: pathlib.Path,
    slot_a_name: str = "wcos-a.conf",
    slot_b_name: str = "wcos-b.conf",
    include_b_kernel: bool = True,
    b_extra_opts: str = "",
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    esp = root / "efi"
    entries = esp / "loader" / "entries"
    entries.mkdir(parents=True)
    (esp / "loader" / "loader.conf").write_text("default wcos-*\ntimeout 3\neditor no\n", encoding="utf-8")
    (esp / "bzImage-wcos-a").write_bytes(b"fake-kernel-a-v2")
    if include_b_kernel:
        (esp / "bzImage-wcos-b").write_bytes(b"fake-kernel-b-v1")

    (entries / slot_a_name).write_text(
        f"title WCOS Slot A\nversion 2\nsort-key wcos\nlinux /bzImage-wcos-a\n"
        f"options root=PARTUUID={SLOT_A_UUID} ro quiet\n",
        encoding="utf-8",
    )
    (entries / slot_b_name).write_text(
        f"title WCOS Slot B\nversion 1\nsort-key wcos\nlinux /bzImage-wcos-b\n"
        f"options root=PARTUUID={SLOT_B_UUID} ro quiet {b_extra_opts}\n",
        encoding="utf-8",
    )
    (entries / "safe-wcos.conf").write_text(
        f"title WCOS Safe Mode\nlinux /bzImage-wcos-a\n"
        f"options root=PARTUUID={SLOT_A_UUID} ro wcos.mode=safe wcos.safe_mode=1 nomodeset\n",
        encoding="utf-8",
    )
    user_data = root / "wcos-data" / "notes.txt"
    user_data.parent.mkdir(parents=True)
    user_data.write_text("user document must never be touched\n", encoding="utf-8")
    state_file = root / "state" / "ab-rollback-state.json"
    return esp, state_file, user_data


class TestAbRollbackCli(unittest.TestCase):
    def _run(self, esp: pathlib.Path, state: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(CLI),
                "--esp-dir", str(esp),
                "--state-file", str(state),
                "--cmdline", f"root=PARTUUID={SLOT_A_UUID} ro quiet",
                *args,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_status_arm_and_cancel_rollback_leave_user_data_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            esp, state, user_data = _make_fake_esp(pathlib.Path(td))
            data_hash_before = hashlib.sha256(user_data.read_bytes()).hexdigest()

            st = self._run(esp, state, "--json", "status")
            self.assertEqual(st.returncode, 0, st.stderr)
            data = json.loads(st.stdout)
            self.assertEqual(data["schema"], "wcos-ab-rollback-status-v1")
            self.assertEqual(data["active_slot"], "a")
            self.assertEqual(data["previous_slot"], "b")
            self.assertTrue(data["rollback_available"])
            self.assertFalse(data["rollback_armed"])
            self.assertEqual(data["safe_mode_entry"], "safe-wcos.conf")
            self.assertEqual(data["wcos_data_partuuid"], DATA_UUID)
            self.assertIn("Start previous version", data["boot_menu_hint"])

            # Arm rollback
            arm = self._run(esp, state, "--json", "arm-rollback")
            self.assertEqual(arm.returncode, 0, arm.stdout + arm.stderr)
            arm_data = json.loads(arm.stdout)
            self.assertTrue(arm_data["ok"])
            self.assertEqual(arm_data["receipt"]["to_slot"], "b")
            self.assertEqual(arm_data["receipt"]["to_version"], 1)
            self.assertTrue(arm_data["receipt"]["wcos_data_untouched"])
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)

            loader_txt = (esp / "loader" / "loader.conf").read_text(encoding="utf-8")
            self.assertIn("default wcos-b.conf", loader_txt)
            self.assertIn("editor no", loader_txt)
            b_entry = (esp / "loader" / "entries" / "wcos-b.conf").read_text(encoding="utf-8")
            self.assertIn("Start previous version", b_entry)

            st2 = json.loads(self._run(esp, state, "--json", "status").stdout)
            self.assertTrue(st2["rollback_armed"])

            # Cancel rollback restores default wcos-*
            cancel = self._run(esp, state, "--json", "cancel-rollback")
            self.assertEqual(cancel.returncode, 0, cancel.stderr)
            self.assertIn("default wcos-*", (esp / "loader" / "loader.conf").read_text(encoding="utf-8"))
            self.assertFalse(state.exists())
            self.assertEqual(hashlib.sha256(user_data.read_bytes()).hexdigest(), data_hash_before)

    def test_refuses_rollback_when_previous_slot_is_bad_missing_kernel_or_destructive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            esp, state, _ = _make_fake_esp(pathlib.Path(td), slot_b_name="wcos-b+0-3.conf")
            r = self._run(esp, state, "--json", "arm-rollback")
            self.assertEqual(r.returncode, 1)
            self.assertIn("marked bad", json.loads(r.stdout)["error"])

        with tempfile.TemporaryDirectory() as td:
            esp, state, _ = _make_fake_esp(pathlib.Path(td), include_b_kernel=False)
            r = self._run(esp, state, "--json", "arm-rollback")
            self.assertEqual(r.returncode, 1)
            self.assertIn("kernel image is missing", json.loads(r.stdout)["error"])

        with tempfile.TemporaryDirectory() as td:
            esp, state, _ = _make_fake_esp(pathlib.Path(td), b_extra_opts="wcos.wipe=1")
            r = self._run(esp, state, "--json", "arm-rollback")
            self.assertEqual(r.returncode, 1)
            self.assertIn("forbidden wipe/reset", json.loads(r.stdout)["error"])

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        for p in (CLI, pathlib.Path(__file__).resolve()):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            py_compile.compile(str(p), doraise=True)
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
