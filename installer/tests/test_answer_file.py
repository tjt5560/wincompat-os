#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for WCOS Phase 5 unattended answer-file validator & package allow-list.

Covers Installer M1 criteria 9, 11-14, and 17 plus ADR-0005 privacy defaults.
Run with:
  python3 -W error::ResourceWarning -m unittest discover -s installer/tests -v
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

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
ALLOWLIST_PATH = INSTALLER_DIR / "package_allowlist.toml"
ANSWER_SCRIPT = INSTALLER_DIR / "answer_file.py"

sys.path.insert(0, str(INSTALLER_DIR))
import answer_file as af  # noqa: E402


VALID_MINIMAL_TOML = """\
[meta]
schema_version = 1

[account]
username = "alice"
"""

VALID_FULL_TOML = """\
[meta]
schema_version = 1
mode = "unattended"

[install]
install_type = "replace_disk"
confirm_erase_disk = true
offline_mode = true
locale = "en_CA.UTF-8"
keyboard = "us"
timezone = "America/Toronto"
theme = "glass-silk"
encryption = true

[account]
account_type = "local"
username = "alex"
full_name = "Alex Tester"
password_mode = "password"
password_hash = "$6$saltsaltsalt1234$hashedvalue0123456789abcdef"

[privacy]
diagnostic_reports = false
security_cloud_lookups = false
security_sample_upload = false
location_services = false
ads_and_promotions = false
bundled_third_party_apps = false
anonymous_update_checks = true

[search]
choice = "custom"
custom_url = "https://search.example.org/?q={query}"
"""


class TestAnswerFileAndAllowlist(unittest.TestCase):
    def test_valid_minimal_and_full_answer_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ans-ok-") as tmpdir:
            p_min = Path(tmpdir) / "minimal.toml"
            p_min.write_text(VALID_MINIMAL_TOML, encoding="utf-8")
            cfg, findings = af.load_answer_file(p_min, require_privacy_defaults=True)
            self.assertEqual(findings, [])
            self.assertIsNotNone(cfg)
            assert cfg is not None
            self.assertEqual(cfg.install_type, "alongside")
            self.assertTrue(cfg.offline_mode)
            self.assertEqual(cfg.account_type, "local")
            self.assertEqual(cfg.username, "alice")
            self.assertFalse(cfg.diagnostic_reports)
            self.assertFalse(cfg.security_cloud_lookups)
            self.assertFalse(cfg.security_sample_upload)
            self.assertFalse(cfg.location_services)
            self.assertFalse(cfg.ads_and_promotions)
            self.assertFalse(cfg.bundled_third_party_apps)
            self.assertTrue(cfg.anonymous_update_checks)
            self.assertEqual(cfg.search_choice, "none")

            p_full = Path(tmpdir) / "full.toml"
            p_full.write_text(VALID_FULL_TOML, encoding="utf-8")
            cfg2, findings2 = af.load_answer_file(p_full, require_privacy_defaults=True)
            self.assertEqual(findings2, [])
            self.assertIsNotNone(cfg2)
            assert cfg2 is not None
            self.assertEqual(cfg2.install_type, "replace_disk")
            self.assertEqual(cfg2.theme, "glass-silk")
            self.assertEqual(cfg2.search_choice, "custom")

    def test_no_password_requires_explicit_acknowledgement(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "no-ack.toml"
            bad.write_text(
                '[meta]\nschema_version = 1\n[account]\nusername = "bob"\npassword_mode = "none"\n',
                encoding="utf-8",
            )
            cfg, findings = af.load_answer_file(bad)
            self.assertIsNone(cfg)
            self.assertTrue(any("acknowledge_no_password_warning" in f for f in findings), findings)

            good = Path(tmpdir) / "ack.toml"
            good.write_text(
                '[meta]\nschema_version = 1\n[account]\nusername = "bob"\n'
                'password_mode = "none"\nacknowledge_no_password_warning = true\n',
                encoding="utf-8",
            )
            cfg2, findings2 = af.load_answer_file(good)
            self.assertEqual(findings2, [])
            self.assertIsNotNone(cfg2)

    def test_fail_closed_security_privacy_and_offline_rejections(self) -> None:
        cases = [
            (
                "replace_disk without confirm_erase_disk",
                '[meta]\nschema_version = 1\n[install]\ninstall_type = "replace_disk"\n[account]\nusername = "alice"\n',
                "confirm_erase_disk",
            ),
            (
                "offline_mode false rejected",
                '[meta]\nschema_version = 1\n[install]\noffline_mode = false\n[account]\nusername = "alice"\n',
                "offline_mode",
            ),
            (
                "online account rejected",
                '[meta]\nschema_version = 1\n[account]\naccount_type = "online"\nusername = "alice"\n',
                "local",
            ),
            (
                "email key rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\nemail = "a@b.example"\n',
                "unknown or forbidden key",
            ),
            (
                "plaintext password key rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\npassword = "secret"\n',
                "unknown or forbidden key",
            ),
            (
                "reserved username rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "root"\n',
                "reserved",
            ),
            (
                "ads_and_promotions true rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n[privacy]\nads_and_promotions = true\n',
                "ads_and_promotions",
            ),
            (
                "bundled_third_party_apps true rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n[privacy]\nbundled_third_party_apps = true\n',
                "bundled_third_party_apps",
            ),
            (
                "http custom search URL rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n[search]\nchoice = "custom"\ncustom_url = "http://insecure.example/?q={query}"\n',
                "https://",
            ),
            (
                "custom search URL with embedded credentials rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n[search]\nchoice = "custom"\ncustom_url = "https://user:pass@search.example/?q={query}"\n',
                "credentials",
            ),
            (
                "unknown section rejected",
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n[telemetry]\nenabled = true\n',
                "unknown section",
            ),
        ]
        with tempfile.TemporaryDirectory(prefix="wcos-ans-neg-") as tmpdir:
            for idx, (desc, body, expected_substr) in enumerate(cases):
                p = Path(tmpdir) / f"case_{idx}.toml"
                p.write_text(body, encoding="utf-8")
                cfg, findings = af.load_answer_file(p)
                self.assertIsNone(cfg, f"{desc}: expected rejection")
                self.assertTrue(
                    any(expected_substr in f for f in findings),
                    f"{desc}: expected {expected_substr!r} in {findings}",
                )

    def test_require_privacy_defaults_flags_opt_in_sharing_but_allows_update_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "sharing.toml"
            p.write_text(
                '[meta]\nschema_version = 1\n[account]\nusername = "alice"\n'
                "[privacy]\ndiagnostic_reports = true\nanonymous_update_checks = false\n",
                encoding="utf-8",
            )
            # Allowed when require_privacy_defaults=False (explicit user opt-in)
            cfg_opt, findings_opt = af.load_answer_file(p, require_privacy_defaults=False)
            self.assertEqual(findings_opt, [])
            self.assertIsNotNone(cfg_opt)
            assert cfg_opt is not None
            self.assertFalse(cfg_opt.anonymous_update_checks)

            # Rejected when require_privacy_defaults=True
            cfg_strict, findings_strict = af.load_answer_file(p, require_privacy_defaults=True)
            self.assertIsNone(cfg_strict)
            self.assertTrue(any("diagnostic_reports" in f for f in findings_strict))

    def test_malformed_files_never_crash_and_fallback_returns_safe_defaults(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ans-bad-") as tmpdir:
            # Malformed TOML
            bad_toml = Path(tmpdir) / "broken.toml"
            bad_toml.write_text("[meta\nschema_version = ==\n", encoding="utf-8")
            cfg, err = af.load_answer_file_or_defaults(bad_toml)
            self.assertIsNotNone(err)
            assert err is not None
            self.assertNotIn("\n", err)
            self.assertEqual(cfg, af.AnswerConfig())

            # Invalid UTF-8 binary garbage
            bad_bin = Path(tmpdir) / "garbage.toml"
            bad_bin.write_bytes(b"\xff\xfe\x00\x81not-utf8")
            cfg2, err2 = af.load_answer_file_or_defaults(bad_bin)
            self.assertIsNotNone(err2)
            assert err2 is not None
            self.assertNotIn("\n", err2)
            self.assertEqual(cfg2, af.AnswerConfig())

            # Missing file
            cfg3, err3 = af.load_answer_file_or_defaults(Path(tmpdir) / "missing.toml")
            self.assertIsNotNone(err3)
            self.assertEqual(cfg3, af.AnswerConfig())

    def test_file_safety_refuses_symlinks_fifos_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ans-safe-") as tmpdir:
            target = Path(tmpdir) / "real.toml"
            target.write_text(VALID_MINIMAL_TOML, encoding="utf-8")

            sym = Path(tmpdir) / "link.toml"
            os.symlink(target, sym)
            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(sym)

            fifo = Path(tmpdir) / "pipe.toml"
            os.mkfifo(fifo)
            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(fifo)

            big = Path(tmpdir) / "big.toml"
            big.write_text("a" * (af.MAX_INPUT_BYTES + 10), encoding="utf-8")
            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(big)

    def test_shipped_allowlist_covers_real_build_image_packages(self) -> None:
        allowlist = af.load_package_allowlist(ALLOWLIST_PATH)
        build_pkgs = af.extract_build_image_packages(
            REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh",
            REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh",
        )
        self.assertGreater(len(build_pkgs), 25)
        res = af.check_package_allowlist(build_pkgs, allowlist)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["unexpected"], [])
        self.assertEqual(res["forbidden"], [])

    def test_package_allowlist_rejects_third_party_and_bloatware(self) -> None:
        allowlist = af.load_package_allowlist(ALLOWLIST_PATH)
        dirty = ["systemd", "labwc", "popularity-contest", "firefox-esr", "random-trialware"]
        res = af.check_package_allowlist(dirty, allowlist)
        self.assertFalse(res["ok"])
        self.assertEqual(
            res["unexpected"], ["firefox-esr", "popularity-contest", "random-trialware"]
        )
        self.assertEqual(res["forbidden"], ["firefox-esr", "popularity-contest"])

    def test_zero_network_imports_static_ast(self) -> None:
        forbidden_mods = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
        tree = ast.parse(ANSWER_SCRIPT.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, forbidden_mods)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertNotIn(top, forbidden_mods)

    def test_cli_exit_codes(self) -> None:
        # 1) check-build-image -> exit 0
        bi = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(ANSWER_SCRIPT),
                "check-build-image",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bi.returncode, 0, bi.stderr)
        self.assertTrue(json.loads(bi.stdout)["ok"])

        with tempfile.TemporaryDirectory() as tmpdir:
            ok_file = Path(tmpdir) / "ok.toml"
            ok_file.write_text(VALID_MINIMAL_TOML, encoding="utf-8")
            p_ok = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(ANSWER_SCRIPT),
                    "validate-answer",
                    str(ok_file),
                    "--require-privacy-defaults",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertTrue(json.loads(p_ok.stdout)["ok"])

            bad_pkg = Path(tmpdir) / "pkgs.txt"
            bad_pkg.write_text("systemd\npopularity-contest\n", encoding="utf-8")
            p_bad = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(ANSWER_SCRIPT),
                    "check-packages",
                    str(bad_pkg),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad.returncode, 1)
            self.assertIn("popularity-contest", p_bad.stderr)

            # Missing answer file -> exit 2 with one-line error
            p_err = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(ANSWER_SCRIPT),
                    "validate-answer",
                    str(Path(tmpdir) / "does-not-exist.toml"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_err.returncode, 2)
            self.assertEqual(len(p_err.stderr.strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
