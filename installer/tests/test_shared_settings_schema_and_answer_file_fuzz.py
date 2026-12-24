#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fuzz & contract tests for installer <-> shell shared settings schema.

Covers FUTURE_STRUCTURE.md Areas 4 & 6 (Progressive disclosure, simplicity,
and shared settings schema validation):
  1. Verifies shared schema parity between `installer/answer_file.py` and
     `shell/native/src/{install_handoff.rs,oobe.rs,settings.rs}` (themes,
     alphabetical neutral search choices, privacy flags, local-account defaults,
     and valid handoff payload round-trip through `validate_answer_data`).
  2. Verifies the default install & OOBE path stays within `<= 6` clicks
     (`<= 5` screens), defaults to non-destructive `alongside`, supports
     `custom` partitioning, and fails closed on unconfirmed `replace_disk`.
  3. Runs deterministic + adversarial fuzzing (truncated TOML, invalid UTF-8,
     control chars, unknown sections/keys, wrong types, reserved/email
     usernames, plaintext password hashes, online accounts, enabled telemetry/
     ads, bad custom search URLs, oversized files, symlinks) confirming
     `answer_file.py` never crashes and fallback `AnswerConfig()` preserves
     private local-account defaults.
  4. Verifies shell OOBE/settings parsers enforce size caps and safe defaults.
  5. Static AST check confirms zero network module imports.
"""

from __future__ import annotations

import ast
import os
import random
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
SHELL_SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import answer_file as af  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)


def _assert_safe_private_defaults(tc: unittest.TestCase, cfg: af.AnswerConfig) -> None:
    tc.assertEqual(cfg.schema_version, 1)
    tc.assertEqual(cfg.install_type, "alongside")
    tc.assertFalse(cfg.confirm_erase_disk)
    tc.assertTrue(cfg.offline_mode)
    tc.assertEqual(cfg.theme, "aurora")
    tc.assertEqual(cfg.account_type, "local")
    tc.assertFalse(cfg.diagnostic_reports)
    tc.assertFalse(cfg.security_cloud_lookups)
    tc.assertFalse(cfg.security_sample_upload)
    tc.assertFalse(cfg.location_services)
    tc.assertFalse(cfg.ads_and_promotions)
    tc.assertFalse(cfg.bundled_third_party_apps)
    tc.assertTrue(cfg.anonymous_update_checks)
    tc.assertIn(cfg.search_choice, {"none", "decide_later"})
    tc.assertEqual(cfg.search_custom_url, "")


class TestSharedSettingsSchemaAndAnswerFileFuzz(unittest.TestCase):
    def test_shared_schema_parity_between_installer_and_shell(self) -> None:
        handoff_rs = (SHELL_SRC_DIR / "install_handoff.rs").read_text(encoding="utf-8")
        oobe_rs = (SHELL_SRC_DIR / "oobe.rs").read_text(encoding="utf-8")

        # 1) Theme slugs match 1:1 between installer and shell.
        for slug in af.ALLOWED_THEMES:
            self.assertIn(f'"{slug}"', handoff_rs, msg=f"missing theme slug {slug!r} in install_handoff.rs")

        # 2) Neutral search providers in install_handoff.rs are alphabetical and accepted by answer_file.py.
        block = re.search(
            r"pub const ANSWER_SEARCH_CHOICES:.*?=\s*&\[(.*?)\];",
            handoff_rs,
            re.DOTALL,
        )
        self.assertIsNotNone(block, "ANSWER_SEARCH_CHOICES not found in install_handoff.rs")
        shell_providers = re.findall(r'\("([a-z0-9_-]+)",\s*"[^"]+"\)', block.group(1))
        self.assertGreaterEqual(len(shell_providers), 4)
        self.assertEqual(shell_providers, sorted(shell_providers), "search providers must be strictly alphabetical")
        for provider in shell_providers:
            self.assertIn(provider, af.ALLOWED_SEARCH_CHOICES)

        # 3) Privacy & local-account fields match across installer and OOBE/handoff.
        for field in (
            "diagnostic_reports",
            "security_cloud_lookups",
            "location_services",
            "anonymous_update_checks",
        ):
            self.assertIn(field, handoff_rs)
            self.assertIn(field, oobe_rs)
        self.assertIn("security_sample_upload", handoff_rs)

        # 4) Default shell InstallAnswer handoff payload validates cleanly under strict privacy defaults.
        handoff_default_payload = {
            "meta": {"schema_version": 1, "mode": "interactive"},
            "install": {
                "install_type": "alongside",
                "confirm_erase_disk": False,
                "offline_mode": True,
                "locale": "en_US.UTF-8",
                "keyboard": "us",
                "timezone": "UTC",
                "theme": "aurora",
                "encryption": True,
            },
            "account": {
                "account_type": "local",
                "username": "user",
                "password_mode": "password",
            },
            "privacy": {
                "diagnostic_reports": False,
                "security_cloud_lookups": False,
                "security_sample_upload": False,
                "location_services": False,
                "ads_and_promotions": False,
                "bundled_third_party_apps": False,
                "anonymous_update_checks": True,
            },
            "search": {
                "choice": "decide_later",
                "custom_url": "",
            },
        }
        cfg, findings = af.validate_answer_data(handoff_default_payload, require_privacy_defaults=True)
        self.assertEqual(findings, [], msg=f"unexpected findings: {findings}")
        self.assertIsNotNone(cfg)
        _assert_safe_private_defaults(self, cfg)

    def test_default_install_path_click_budget_and_custom_partitioning(self) -> None:
        handoff_rs = (SHELL_SRC_DIR / "install_handoff.rs").read_text(encoding="utf-8")
        oobe_rs = (SHELL_SRC_DIR / "oobe.rs").read_text(encoding="utf-8")

        m_screens = re.search(r"pub const INSTALL_TOTAL_SCREENS:\s*u8\s*=\s*(\d+);", handoff_rs)
        m_clicks = re.search(r"pub const INSTALL_DEFAULT_CLICKS:\s*u8\s*=\s*(\d+);", handoff_rs)
        self.assertIsNotNone(m_screens)
        self.assertIsNotNone(m_clicks)
        self.assertLessEqual(int(m_screens.group(1)), 5)
        self.assertLessEqual(int(m_clicks.group(1)), 6)

        m_oobe_screens = re.search(r"pub const MAX_OOBE_SCREENS:\s*usize\s*=\s*(\d+);", oobe_rs)
        m_oobe_clicks = re.search(r"pub const MAX_OOBE_CLICKS:\s*u32\s*=\s*(\d+);", oobe_rs)
        m_oobe_default = re.search(r"pub const MAX_DEFAULT_PATH_CLICKS:\s*u32\s*=\s*(\d+);", oobe_rs)
        self.assertIsNotNone(m_oobe_screens)
        self.assertIsNotNone(m_oobe_clicks)
        self.assertIsNotNone(m_oobe_default)
        self.assertLessEqual(int(m_oobe_screens.group(1)), 5)
        self.assertLessEqual(int(m_oobe_clicks.group(1)), 6)
        self.assertLessEqual(int(m_oobe_default.group(1)), 6)

        # Custom partitioning is explicitly supported alongside non-destructive default.
        self.assertIn("custom", af.ALLOWED_INSTALL_TYPES)
        self.assertIn("alongside", af.ALLOWED_INSTALL_TYPES)
        self.assertIn('"custom"', handoff_rs)

        custom_payload = {
            "meta": {"schema_version": 1, "mode": "interactive"},
            "install": {"install_type": "custom", "offline_mode": True, "theme": "glass-silk"},
            "account": {"account_type": "local", "username": "wcos_user"},
            "privacy": {"diagnostic_reports": False, "anonymous_update_checks": True},
            "search": {"choice": "none"},
        }
        cfg, findings = af.validate_answer_data(custom_payload, require_privacy_defaults=True)
        self.assertEqual(findings, [])
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.install_type, "custom")

        # Unconfirmed replace_disk fails closed.
        erase_unconfirmed = {
            "meta": {"schema_version": 1, "mode": "unattended"},
            "install": {"install_type": "replace_disk", "confirm_erase_disk": False, "offline_mode": True},
            "account": {"account_type": "local", "username": "wcos_user"},
        }
        cfg_bad, bad_findings = af.validate_answer_data(erase_unconfirmed, require_privacy_defaults=True)
        self.assertIsNone(cfg_bad)
        self.assertTrue(any("confirm_erase_disk" in f for f in bad_findings))

    def test_answer_file_fuzz_never_crashes_and_falls_back_to_safe_defaults(self) -> None:
        # 1) Structured adversarial dict payloads.
        adversarial_dicts = [
            None,
            [],
            "not-a-dict",
            42,
            {},
            {"unknown_section": {"foo": "bar"}},
            {"meta": "not-a-table"},
            {"meta": {"schema_version": 999, "extra": 1}},
            {"meta": {"schema_version": True, "mode": "evil"}},
            {
                "meta": {"schema_version": 1},
                "install": {
                    "install_type": "wipe_everything",
                    "offline_mode": False,
                    "theme": "windows95",
                    "timezone": "../../etc/shadow",
                    "locale": "bad\x00locale",
                },
                "account": {
                    "account_type": "microsoft_online",
                    "username": "root",
                    "password_mode": "password",
                    "password_hash": "plaintext123",
                },
                "privacy": {
                    "diagnostic_reports": True,
                    "security_cloud_lookups": "yes",
                    "ads_and_promotions": True,
                    "bundled_third_party_apps": True,
                },
                "search": {
                    "choice": "custom",
                    "custom_url": "http://user:pass@evil.example/search?q={query}",
                },
            },
            {
                "meta": {"schema_version": 1},
                "account": {"account_type": "local", "username": "alice@example.com"},
                "search": {"choice": "google"},
            },
            {
                "meta": {"schema_version": 1},
                "account": {"account_type": "local", "username": "alice"},
                "search": {"choice": "none", "custom_url": "https://example.org/?q={query}"},
            },
        ]
        for idx, payload in enumerate(adversarial_dicts):
            with self.subTest(adversarial_idx=idx):
                cfg, findings = af.validate_answer_data(payload, require_privacy_defaults=True)  # type: ignore[arg-type]
                self.assertIsNone(cfg)
                self.assertGreaterEqual(len(findings), 1)
                # Safe fallback object always preserves private local-account defaults.
                _assert_safe_private_defaults(self, af.AnswerConfig())

        # 2) File-level deterministic fuzzing: truncated TOML, invalid UTF-8, oversized, symlink.
        rng = random.Random(20261224)
        raw_fuzz_samples: list[bytes] = [
            b"",
            b"[meta\nschema_version = 1",
            b"\xff\xfe\x00\x01[meta]\n",
            b'[meta]\nschema_version = 1\n[account]\nusername = "user\x00bad"\n',
            b"[privacy]\ndiagnostic_reports = 123\n",
            b"a" * (af.MAX_INPUT_BYTES + 128),
        ]
        valid_sample = (
            b'[meta]\nschema_version = 1\nmode = "unattended"\n'
            b'[install]\ninstall_type = "alongside"\noffline_mode = true\ntheme = "aurora"\n'
            b'[account]\naccount_type = "local"\nusername = "wcos_user"\n'
            b'[privacy]\ndiagnostic_reports = false\nanonymous_update_checks = true\n'
            b'[search]\nchoice = "none"\n'
        )
        for _ in range(25):
            cut = rng.randint(1, len(valid_sample) - 1)
            mutated = bytearray(valid_sample[:cut])
            if mutated:
                pos = rng.randrange(len(mutated))
                mutated[pos] = rng.randrange(0, 256)
            raw_fuzz_samples.append(bytes(mutated))

        with tempfile.TemporaryDirectory(prefix="wcos-answer-fuzz-") as td:
            base = Path(td)
            for idx, blob in enumerate(raw_fuzz_samples):
                fpath = base / f"fuzz_{idx}.toml"
                fpath.write_bytes(blob)
                try:
                    cfg, findings = af.load_answer_file(fpath, require_privacy_defaults=True)
                except af.AnswerFileError as exc:
                    # Must be a clean one-line error with no newlines/traceback.
                    self.assertNotIn("\n", str(exc))
                    fallback = af.AnswerConfig()
                    _assert_safe_private_defaults(self, fallback)
                else:
                    if cfg is None:
                        self.assertGreaterEqual(len(findings), 1)
                        _assert_safe_private_defaults(self, af.AnswerConfig())
                    else:
                        _assert_safe_private_defaults(self, cfg)

            # Symlinked answer file must be refused fail-closed via O_NOFOLLOW.
            real_ok = base / "real.toml"
            real_ok.write_bytes(valid_sample)
            sym = base / "link.toml"
            os.symlink(real_ok, sym)
            with self.assertRaises(af.AnswerFileError):
                af.load_answer_file(sym, require_privacy_defaults=True)

    def test_shell_settings_and_oobe_parsers_enforce_bounds_and_safe_defaults(self) -> None:
        settings_rs = (SHELL_SRC_DIR / "settings.rs").read_text(encoding="utf-8")
        oobe_rs = (SHELL_SRC_DIR / "oobe.rs").read_text(encoding="utf-8")

        self.assertIn("MAX_SETTINGS_BYTES", settings_rs)
        self.assertIn("MAX_PRIVACY_BYTES", oobe_rs)
        self.assertIn("MAX_FIRSTBOOT_FLAG_BYTES", oobe_rs)
        self.assertIn("Theme::Aurora", settings_rs)
        self.assertIn("SearchProvider::None", settings_rs)
        self.assertIn("diagnostic_reports: false", oobe_rs)
        self.assertIn("security_cloud_lookups: false", oobe_rs)
        self.assertIn("location_services: false", oobe_rs)
        self.assertIn("anonymous_update_checks: true", oobe_rs)

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), INSTALLER_DIR / "answer_file.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
