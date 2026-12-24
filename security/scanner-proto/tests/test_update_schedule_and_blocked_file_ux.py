# SPDX-License-Identifier: MPL-2.0
"""Host-only invariant tests for Phase 6 Areas 4 & 5:
simple default security update schedule with advanced pause/timing/mirror controls
(offline/quiet by default, no terminal-only knobs) and plain-language, fail-closed,
secret-free blocked-file UX for every scanner block verdict.
"""

from __future__ import annotations

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
SYSTEMD_DIR = SCANNER_DIR / "systemd"

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import secret_leak_audit  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_update_check as uc  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "socket",
        "ftplib",
        "smtplib",
        "aiohttp",
        "httpx",
        "websockets",
    }
)

JARGON_AND_TERMINAL_TOKENS = (
    "traceback",
    "errno",
    "fanotify",
    "d-bus",
    "org.wcos.security1",
    "sudo ",
    "systemctl ",
    "journalctl ",
    "nft ",
)


class TestUpdateScheduleAndBlockedFileUx(unittest.TestCase):
    def test_update_schedule_simple_default_and_advanced_controls(self) -> None:
        # Systemd timer provides simple randomized default schedule; installer stays offline.
        timer_txt = (SYSTEMD_DIR / "wcos-update-check.timer").read_text(encoding="utf-8")
        self.assertIn("OnBootSec=10min", timer_txt)
        self.assertIn("OnUnitActiveSec=4h", timer_txt)
        self.assertIn("RandomizedDelaySec=1h", timer_txt)

        install_svc = (SYSTEMD_DIR / "wcos-update-install.service").read_text(encoding="utf-8")
        self.assertIn("RestrictAddressFamilies=AF_UNIX", install_svc)
        self.assertIn("ProtectSystem=strict", install_svc)
        self.assertIn("ProtectHome=yes", install_svc)

        # Modes expose simple default ("automatic"), manual check, and pause/off.
        self.assertEqual(uc.MODES, ("automatic", "manual", "off"))
        self.assertEqual(uc.OFFICIAL_SOURCE, "")

        def _forbid_network(*_args, **_kwargs):
            raise AssertionError("No network call may occur in offline/off/manual-idle checks")

        with tempfile.TemporaryDirectory() as td:
            setting_dir = Path(td) / "setting"
            store_dir = Path(td) / "store"
            keys_dir = Path(td) / "keys"
            setting_dir.mkdir()
            store_dir.mkdir()
            keys_dir.mkdir()

            # Empty directory defaults cleanly to automatic + no mirror, and stays quiet
            # when OFFICIAL_SOURCE is empty.
            default_setting = uc.read_setting(str(setting_dir))
            self.assertEqual(default_setting, {"mode": "automatic", "mirror": None})
            res_default = uc.check(
                str(setting_dir), str(store_dir), str(keys_dir), pressed=False, get=_forbid_network
            )
            self.assertEqual(res_default["state"], "no_server_chosen")

            # Advanced controls: switch to manual (timer does not fetch; user press can),
            # pause/off (neither timer nor user press fetches), and set/clear HTTPS mirror.
            uc.change_setting(str(setting_dir), mode="manual", mirror="https://mirror.example.invalid/defs")
            self.assertEqual(
                uc.read_setting(str(setting_dir)),
                {"mode": "manual", "mirror": "https://mirror.example.invalid/defs"},
            )
            res_manual = uc.check(
                str(setting_dir), str(store_dir), str(keys_dir), pressed=False, get=_forbid_network
            )
            self.assertEqual(res_manual["state"], "manual")
            self.assertEqual(uc.request_install(str(setting_dir)), {"state": "requested"})
            self.assertTrue(uc.take_request(str(setting_dir)))

            uc.change_setting(str(setting_dir), mode="off")
            res_off = uc.check(
                str(setting_dir), str(store_dir), str(keys_dir), pressed=True, get=_forbid_network
            )
            self.assertEqual(res_off["state"], "off")
            self.assertEqual(uc.request_install(str(setting_dir)), {"state": "off"})

            uc.change_setting(str(setting_dir), mirror="none")
            self.assertIsNone(uc.read_setting(str(setting_dir))["mirror"])

            # Unsafe mirrors fail closed (HTTP, query string, path traversal).
            for bad_url in (
                "http://mirror.example.invalid/defs",
                "https://mirror.example.invalid/defs?id=123",
                "https://mirror.example.invalid/defs/../secret",
                "https://user:pass@mirror.example.invalid/defs",
            ):
                with self.assertRaises(uc.CheckError):
                    uc.parse_source(bad_url)

            # Corrupt setting fails closed (no network) and choosing a mode repairs it cleanly.
            setting_file = setting_dir / uc.SETTING_NAME
            setting_file.write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(uc.CheckError) as ctx:
                uc.read_setting(str(setting_dir))
            self.assertEqual(ctx.exception.code, "setting_unreadable")

            repaired = uc.change_setting(str(setting_dir), mode="automatic")
            self.assertEqual(repaired, {"mode": "automatic", "mirror": None})

            # Symlinked setting file fails closed via O_NOFOLLOW.
            target = Path(td) / "elsewhere.json"
            target.write_text('{"mode":"automatic","mirror":null}\n', encoding="utf-8")
            setting_file.unlink()
            os.symlink(target, setting_file)
            with self.assertRaises(uc.CheckError) as sym_ctx:
                uc.read_setting(str(setting_dir))
            self.assertEqual(sym_ctx.exception.code, "setting_unreadable")

        # Update doc exists and states anonymous/offline guarantees.
        doc = (REPO_ROOT / "docs" / "security" / "UPDATE_CHECK.md").read_text(encoding="utf-8")
        self.assertIn("automatic", doc)
        self.assertIn("manual", doc)
        self.assertIn("off", doc)

    def test_stateless_anonymous_update_request_has_no_identifiers(self) -> None:
        raw = uc.request_bytes("updates.example.invalid", 443, "/defs", "manifest.json").decode("ascii")
        lines = raw.split("\r\n")
        self.assertEqual(lines[0], "GET /defs/manifest.json HTTP/1.1")
        self.assertEqual(lines[1], "Host: updates.example.invalid")
        self.assertEqual(lines[2], f"User-Agent: {uc.USER_AGENT}")
        self.assertEqual(lines[3], "Connection: close")
        self.assertEqual(lines[4:], ["", ""])
        low = raw.lower()
        for forbidden_hdr in ("cookie", "authorization", "if-modified-since", "if-none-match", "x-device"):
            self.assertNotIn(forbidden_hdr, low)

    def test_every_scanner_block_verdict_has_plain_language_reason_and_one_action(self) -> None:
        verdicts = (
            "malicious",
            "infected",
            "threat",
            "blocked",
            "timeout",
            "error",
            "unverified",
            "degraded",
            "suspicious",
            "unknown",
            "",
        )
        for verdict in verdicts:
            for quarantined in (False, True):
                out = scs.explain_blocked_file(
                    "/tmp/sample-installer.exe",
                    verdict,
                    rule_name="WCOS_TEST_BLOCK",
                    quarantined=quarantined,
                    sha256="a" * 64,
                )
                self.assertEqual(out["schema"], "wcos-blocked-file-explanation-v1")
                self.assertTrue(out["file_stays_blocked"])
                self.assertTrue(out["offline_only"])
                self.assertFalse(out["network_io"])
                self.assertFalse(out["telemetry_enabled"])
                self.assertEqual(out["sha256_prefix"], "a" * 16)

                for field in ("headline", "explanation", "next_action"):
                    text = out[field]
                    self.assertIsInstance(text, str)
                    self.assertTrue(text.strip(), f"Empty {field} for verdict={verdict!r}")
                    low = text.lower()
                    self.assertNotIn("http://", low)
                    self.assertNotIn("https://", low)
                    for tok in JARGON_AND_TERMINAL_TOKENS:
                        self.assertNotIn(tok, low, f"Token {tok!r} leaked in {field} for {verdict!r}")

    def test_blocked_file_explanations_never_leak_paths_emails_or_secrets(self) -> None:
        adversarial_paths = (
            "/home/alice/Desktop/invoice.exe",
            "/Users/bob/Downloads/run.msi",
            r"C:\Users\Carol\AppData\Local\Temp\drop.dll",
            "../../../etc/shadow",
        )
        secret_blob = (
            "Bearer " + "ghp_" + "1234567890abcdef1234567890abcdef1234 "
            "alice@example.com " + "AKIA" + "1234567890ABCDEF " + "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5
        )
        for raw_path in adversarial_paths:
            out = scs.explain_blocked_file(
                raw_path,
                "malicious",
                rule_name=secret_blob,
                quarantined=True,
                sha256="not-a-valid-sha",
            )
            self.assertEqual(out["sha256_prefix"], "")
            self.assertNotIn("/", out["file_name"])
            self.assertNotIn("\\", out["file_name"])
            self.assertNotIn("..", out["file_name"])
            for field in ("file_name", "rule_name", "headline", "explanation", "next_action"):
                val = out[field]
                self.assertNotIn("/home/alice", val)
                self.assertNotIn("/Users/bob", val)
                self.assertNotIn(r"C:\Users\Carol", val)
                self.assertNotIn("alice@example.com", val)
                self.assertNotIn("ghp_1234567890", val)
                self.assertNotIn("AKIA1234567890ABCDEF", val)
                self.assertNotIn("BEGIN PRIVATE KEY", val)
                self.assertEqual(secret_leak_audit.scan_text_for_secrets(field, val), [])

    def test_zero_network_imports_in_offline_ux_and_test(self) -> None:
        targets = (
            Path(__file__).resolve(),
            SCANNER_DIR / "security_center_status.py",
            SCANNER_DIR / "wcos_update_install.py",
            SCANNER_DIR / "secret_leak_audit.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(
                            top,
                            FORBIDDEN_NET_MODULES,
                            f"{path.name} imports forbidden network module {top!r}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(
                        top,
                        FORBIDDEN_NET_MODULES,
                        f"{path.name} imports from forbidden network module {top!r}",
                    )


if __name__ == "__main__":
    unittest.main()
