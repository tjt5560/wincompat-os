#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 read-only troubleshooting & user-data safety.

Covers FUTURE_STRUCTURE.md Area 2 (Resilience and recovery):
  1. Recovery and troubleshooting diagnostics (`recovery_verify.py diagnose`) run
     strictly read-only (succeeding on a `0555` metadata directory), emit a
     plain-language status and at least one concrete next step, and never
     modify or delete user data paths.
  2. Boot preflight and problem-screen hooks (`wcos-hwcheck.service`,
     `wcos-data-problem.service`, `wcos-data-problem`, `wcos-boot-check`) stay
     offline and read-only with respect to `/var/wcos-data` and `/home`.
  3. Any destructive disk action (`install_type = "replace_disk"`) is rejected
     fail-closed unless `confirm_erase_disk = true` is explicitly set, and
     `installer/repart.d/40-data.conf` enforces `FactoryReset=no`.
  4. Safe-mode / A/B rollback troubleshooting preserves `/var/wcos-data` files
     bit-for-bit without requiring user sign-in or destructive repair.
  5. Static AST check confirms zero network imports across this test,
     `installer/recovery_verify.py`, and `installer/answer_file.py`.
"""

from __future__ import annotations

import ast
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

import answer_file as af  # noqa: E402
import recovery_verify as rcv  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
DESTRUCTIVE_CMD_RE = re.compile(
    r"\b(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*f|rm\s+-[a-zA-Z]*f[a-zA-Z]*r|mkfs\.[a-z0-9]+|wipefs|shred|(?:e2)?fsck)\b"
)


def _parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    sections: dict[str, dict[str, list[str]]] = {}
    current: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if current is not None and "=" in line:
            key, val = line.split("=", 1)
            sections[current].setdefault(key.strip(), []).append(val.strip())
    return sections


def _unit_val(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> str:
    vals = unit.get(section, {}).get(key, [])
    return vals[-1] if vals else ""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestTroubleshootingAndUserDataSafety(unittest.TestCase):
    def test_diagnostics_run_strictly_read_only_with_plain_status_and_one_next_step(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ro-diag-") as td:
            root = Path(td)
            meta_dir = root / "meta"
            meta_dir.mkdir()
            boot_meta = meta_dir / "boot_entries.json"
            boot_meta.write_text(
                json.dumps(
                    {
                        "active_slot": "slot_b",
                        "candidate_slot": "slot_a",
                        "rollback_from": "slot_a",
                        "tries_left": 0,
                    },
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            user_file = root / "var" / "wcos-data" / "home" / "wcos-user" / "Documents" / "family.txt"
            user_file.parent.mkdir(parents=True)
            user_file.write_text("Important family notes - diagnostics must stay read-only.\n", encoding="utf-8")

            pre_meta_sha = _sha256_file(boot_meta)
            pre_user_sha = _sha256_file(user_file)

            # Make metadata directory and file strictly read-only to prove no writes occur.
            os.chmod(boot_meta, 0o444)
            os.chmod(meta_dir, 0o555)
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(INSTALLER_DIR / "recovery_verify.py"),
                        "diagnose",
                        "--metadata-dir",
                        str(meta_dir),
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["schema"], rcv.RECOVERY_DIAG_SCHEMA)
                self.assertEqual(payload["state"], "ab_rollback_active")
                self.assertTrue(payload["user_data_preserved"])
                self.assertTrue(payload["plain_language_prompt"].strip())
                self.assertGreaterEqual(len(payload["next_steps"]), 1)
                self.assertEqual(sorted(p.name for p in meta_dir.iterdir()), ["boot_entries.json"])
            finally:
                os.chmod(meta_dir, 0o755)
                os.chmod(boot_meta, 0o644)

            self.assertEqual(_sha256_file(boot_meta), pre_meta_sha)
            self.assertEqual(_sha256_file(user_file), pre_user_sha)

    def test_troubleshooting_and_preflight_units_are_read_only_and_offline(self) -> None:
        hw = _parse_unit(GUEST_DIR / "wcos-hwcheck.service")
        self.assertEqual(_unit_val(hw, "Service", "ProtectSystem"), "strict")
        self.assertEqual(_unit_val(hw, "Service", "ProtectHome"), "yes")
        self.assertEqual(_unit_val(hw, "Service", "PrivateNetwork"), "yes")
        self.assertEqual(_unit_val(hw, "Service", "PrivateTmp"), "disconnected")
        self.assertEqual(_unit_val(hw, "Service", "CapabilityBoundingSet"), "")
        hw_rw = " ".join(hw.get("Service", {}).get("ReadWritePaths", []))
        self.assertNotIn("/var/wcos-data", hw_rw)
        self.assertNotIn("/home", hw_rw)

        dp = _parse_unit(GUEST_DIR / "wcos-data-problem.service")
        self.assertEqual(_unit_val(dp, "Service", "StandardInput"), "null")
        self.assertEqual(_unit_val(dp, "Service", "ExecStart"), "/usr/libexec/wcos/wcos-data-problem")

        # Execute wcos-data-problem fallback inside an empty read-only directory.
        with tempfile.TemporaryDirectory(prefix="wcos-dp-ro-") as td:
            ro_cwd = Path(td)
            os.chmod(ro_cwd, 0o555)
            try:
                env = dict(os.environ)
                env["WCOS_DATA_PROBLEM_FILE"] = str(ro_cwd / "missing-msg.txt")
                proc = subprocess.run(
                    ["bash", str(GUEST_DIR / "wcos-data-problem")],
                    cwd=str(ro_cwd),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertIn("WCOS can't open your files and apps", proc.stdout)
                self.assertEqual(list(ro_cwd.iterdir()), [])
            finally:
                os.chmod(ro_cwd, 0o755)

        # Boot check script stays read-only with respect to user data.
        boot_check = "\n".join(
            ln
            for ln in (GUEST_DIR / "wcos-boot-check").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        )
        self.assertIsNone(DESTRUCTIVE_CMD_RE.search(boot_check))
        self.assertNotIn("/var/wcos-data", boot_check)

    def test_destructive_disk_reset_requires_explicit_confirmation_flag(self) -> None:
        # Default answer-file policy never confirms disk erasure.
        raw_unconfirmed = """\
schema = "wcos-install-answer-v1"

[locale]
language = "en_CA.UTF-8"
timezone = "America/Toronto"
keyboard = "us"

[user]
username = "tester"
display_name = "WCOS Tester"

[install]
install_type = "replace_disk"
target_disk = "/dev/vda"
confirm_erase_disk = false

[updates]
auto_check = false

[privacy]
telemetry = false
crash_reports = false
"""
        with tempfile.TemporaryDirectory(prefix="wcos-ans-confirm-") as td:
            ans_path = Path(td) / "answer.toml"
            ans_path.write_text(raw_unconfirmed, encoding="utf-8")
            cfg, findings = af.load_answer_file(ans_path)
            self.assertIsNone(cfg)
            self.assertTrue(
                any("confirm_erase_disk=true" in f for f in findings),
                msg=f"expected confirm_erase_disk=true finding, got: {findings}",
            )

        # Persistent user-data partition forbids FactoryReset.
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")
        self.assertIn("Label=wcos-data", repart_data)
        self.assertIn("FactoryReset=no", repart_data)

    def test_rollback_and_safe_mode_hooks_preserve_user_data_without_confirmation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-safe-udata-") as td:
            root = Path(td)
            meta_dir = root / "meta"
            meta_dir.mkdir()
            (meta_dir / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}) + "\n", encoding="utf-8"
            )
            doc = root / "var" / "wcos-data" / "home" / "wcos-user" / "Documents" / "tax-notes.txt"
            reg = root / "var" / "wcos-data" / "wcos-app" / ".wcos" / "prefix" / "system.reg"
            doc.parent.mkdir(parents=True)
            reg.parent.mkdir(parents=True)
            doc.write_text("2026 notes - never touched by troubleshooting.\n", encoding="utf-8")
            reg.write_text("WINE REGISTRY Version 2\n", encoding="utf-8")

            pre_doc = _sha256_file(doc)
            pre_reg = _sha256_file(reg)

            out_report = root / "logs" / "diag.json"
            diag = rcv.capture_recovery_diagnostic(meta_dir, out_report)
            self.assertEqual(diag["state"], "healthy_active_slot")
            self.assertTrue(diag["user_data_preserved"])
            self.assertEqual(_sha256_file(doc), pre_doc)
            self.assertEqual(_sha256_file(reg), pre_reg)

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), INSTALLER_DIR / "recovery_verify.py", INSTALLER_DIR / "answer_file.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, msg=str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, msg=str(path))


if __name__ == "__main__":
    unittest.main()
