# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only tests for FUTURE_STRUCTURE Areas 4 & 5 (installer progressive disclosure
and plain-language, actionable installer error/recovery screens).
"""

from __future__ import annotations

import ast
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER_DIR = REPO_ROOT / "installer"
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import answer_file as af  # noqa: E402
import install_plan as ip  # noqa: E402
import recovery_verify as rv  # noqa: E402

INSTALL_HANDOFF_RS = REPO_ROOT / "shell" / "native" / "src" / "install_handoff.rs"
OOBE_RS = REPO_ROOT / "shell" / "native" / "src" / "oobe.rs"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)
FORBIDDEN_TEXT_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r"https?://", re.IGNORECASE),
    re.compile(r"/home/[A-Za-z0-9._-]+", re.IGNORECASE),
    re.compile(r"C:\\\\Users\\\\", re.IGNORECASE),
)


class InstallerProgressiveDisclosureAndErrorsTests(unittest.TestCase):
    def _assert_plain_actionable(self, text: str, context: str) -> None:
        self.assertGreaterEqual(len(text.strip()), 12, f"{context}: message too short: {text!r}")
        for pat in FORBIDDEN_TEXT_PATTERNS:
            self.assertIsNone(pat.search(text), f"{context}: forbidden pattern {pat.pattern} in {text!r}")

    def test_installer_default_path_within_6_clicks_and_supports_custom_partitioning(self) -> None:
        handoff_src = INSTALL_HANDOFF_RS.read_text(encoding="utf-8")
        screens_m = re.search(r"pub const INSTALL_TOTAL_SCREENS:\s*u8\s*=\s*(\d+);", handoff_src)
        clicks_m = re.search(r"pub const INSTALL_DEFAULT_CLICKS:\s*u8\s*=\s*(\d+);", handoff_src)
        self.assertIsNotNone(screens_m, "INSTALL_TOTAL_SCREENS constant missing")
        self.assertIsNotNone(clicks_m, "INSTALL_DEFAULT_CLICKS constant missing")
        self.assertLessEqual(int(screens_m.group(1)), 5)
        self.assertLessEqual(int(clicks_m.group(1)), 6)
        self.assertIn('install_type: "alongside"', handoff_src)
        self.assertIn("confirm_erase_disk: false", handoff_src)
        self.assertIn('"custom"', handoff_src)

        oobe_src = OOBE_RS.read_text(encoding="utf-8")
        self.assertIn("<= 6 clicks", oobe_src)
        self.assertIn("Decide later", oobe_src)
        self.assertIn("SearchSelection::Unselected", oobe_src)

        # Verify answer_file.py supports alongside, replace_disk, and custom partitioning.
        self.assertEqual(af.ALLOWED_INSTALL_TYPES, frozenset({"alongside", "replace_disk", "custom"}))
        cfg_default, errs_default = af.validate_answer_data(
            {"meta": {"schema_version": 1}, "account": {"username": "tester"}},
            require_privacy_defaults=True,
        )
        self.assertEqual(errs_default, [])
        self.assertEqual(cfg_default.install_type, "alongside")
        self.assertTrue(cfg_default.offline_mode)

        cfg_custom, errs_custom = af.validate_answer_data(
            {
                "meta": {"schema_version": 1},
                "install": {"install_type": "custom"},
                "account": {"username": "tester"},
            },
            require_privacy_defaults=True,
        )
        self.assertEqual(errs_custom, [])
        self.assertEqual(cfg_custom.install_type, "custom")

        # Destructive replace_disk must fail closed without explicit confirmation.
        _, errs_erase = af.validate_answer_data(
            {
                "meta": {"schema_version": 1},
                "install": {"install_type": "replace_disk"},
                "account": {"username": "tester"},
            },
            require_privacy_defaults=True,
        )
        self.assertTrue(errs_erase, "replace_disk without confirm_erase_disk must fail closed")
        self._assert_plain_actionable(errs_erase[0], "replace_disk missing confirm")

    def test_dual_boot_and_bitlocker_error_messages_are_plain_and_actionable(self) -> None:
        required_wcos_bytes = 24 * 1024**3
        fixture_bitlocker = ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=32 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture(
                    name="win-os",
                    fs_type="ntfs",
                    size_bytes=80 * 1024**3,
                    bitlocker=True,
                    windows_boot=True,
                    shrinkable_bytes=0,
                ),
            ),
        )
        for install_type in ("alongside", "replace_disk", "custom"):
            cfg = af.AnswerConfig(
                install_type=install_type,
                confirm_erase_disk=(install_type == "replace_disk"),
                username="tester",
            )
            res = ip.evaluate_dual_boot_preflight(
                fixture_bitlocker,
                cfg,
                required_wcos_bytes=required_wcos_bytes,
                allow_bitlocker_erase=False,
            )
            self.assertFalse(res.ok, f"BitLocker must block install_type={install_type!r}")
            self.assertTrue(res.findings, f"BitLocker findings must be non-empty for {install_type!r}")
            for msg in res.findings:
                self._assert_plain_actionable(msg, f"bitlocker:{install_type}")
                self.assertIn("BitLocker", msg)

        fixture_low_space = ip.DiskFixture(
            total_bytes=64 * 1024**3,
            free_bytes=2 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture(
                    name="win-os",
                    fs_type="ntfs",
                    size_bytes=60 * 1024**3,
                    bitlocker=False,
                    windows_boot=True,
                    shrinkable_bytes=0,
                ),
            ),
        )
        res_space = ip.evaluate_dual_boot_preflight(
            fixture_low_space,
            af.AnswerConfig(install_type="alongside", username="tester"),
            required_wcos_bytes=required_wcos_bytes,
            allow_bitlocker_erase=False,
        )
        self.assertFalse(res_space.ok, "Insufficient space must block alongside install")
        self.assertTrue(res_space.findings)
        for msg in res_space.findings:
            self._assert_plain_actionable(msg, "low_space:alongside")

    def test_installer_recovery_diagnostics_have_plain_message_and_clear_next_step(self) -> None:
        scenarios = {
            "missing_metadata": None,
            "corrupt_json": "{not-valid-json",
            "partial_install": json.dumps(
                {
                    "schema_version": 1,
                    "active_slot": "a",
                    "install_in_progress": True,
                    "windows_bootable": True,
                    "entries": [{"id": "windows", "target": "windows", "default": True}],
                }
            ),
            "ab_rollback_active": json.dumps(
                {
                    "schema_version": 1,
                    "active_slot": "b",
                    "previous_slot": "a",
                    "rollback_reason": "slot_a_boot_failed",
                    "entries": [
                        {"id": "wcos-b", "target": "slot_b", "default": True},
                        {"id": "wcos-a", "target": "slot_a", "default": False},
                    ],
                }
            ),
            "healthy_active_slot": json.dumps(
                {
                    "schema_version": 1,
                    "active_slot": "a",
                    "entries": [{"id": "wcos-a", "target": "slot_a", "default": True}],
                }
            ),
        }

        for name, content in scenarios.items():
            with tempfile.TemporaryDirectory(prefix=f"wcos-diag-{name}-") as td:
                meta_dir = Path(td)
                if content is not None:
                    (meta_dir / "boot_entries.json").write_text(content, encoding="utf-8")
                diag = rv.diagnose_recovery_state(meta_dir)
                self.assertTrue(diag.offline_only, f"{name}: diagnostic must be offline_only")
                self.assertTrue(diag.user_data_preserved, f"{name}: user_data_preserved must be True")
                self._assert_plain_actionable(diag.plain_language_prompt, f"diag:{name}:prompt")
                self.assertTrue(diag.next_steps, f"{name}: expected at least one clear next step")
                for step in diag.next_steps:
                    self._assert_plain_actionable(step, f"diag:{name}:next_step")

    def test_zero_network_imports_ast(self) -> None:
        paths = (
            Path(__file__),
            INSTALLER_DIR / "answer_file.py",
            INSTALLER_DIR / "install_plan.py",
            INSTALLER_DIR / "recovery_verify.py",
        )
        for path in paths:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            self.assertEqual(
                roots & FORBIDDEN_NET_MODULES,
                set(),
                f"Forbidden network imports in {path.relative_to(REPO_ROOT)}: {roots & FORBIDDEN_NET_MODULES}",
            )


if __name__ == "__main__":
    unittest.main()
