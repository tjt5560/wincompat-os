#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only adversarial & edge-case tests for the Phase 6 Exit 4 outside-tester intake path.

Exercises:
  - compat/apps/compat_report.py (`wcos-compat-report-v1` schema + PII redaction)
  - compat/apps/feedback_triage.py (intake verification, classification, markdown rendering)
  - compat/apps/compat_cli.py (unknown-app triage fallback + alternatives + report preview)
  - compat/apps/tester_bundle.py (offline bundle staging, verification, tamper rejection)

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import compat_cli  # noqa: E402
import compat_report  # noqa: E402
import feedback_triage  # noqa: E402
import tester_bundle  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _valid_report(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": compat_report.SCHEMA,
        "app_id": "putty-0.85",
        "app_version": "0.85",
        "wcos_version": "0.1.0-live",
        "wine_version": "10.0",
        "gpu_tier": "Full",
        "observed_status": "works",
        "failed_checks": [],
        "alternative_installed": False,
        "comment": "Clean launch on Live USB.",
    }
    base.update(overrides)
    return base


class TestPhase6Exit4IntakeAdversarial(unittest.TestCase):
    def test_01_malformed_and_truncated_report_payloads_fail_closed(self) -> None:
        """Malformed, truncated, oversized, symlinked, and schema-invalid reports are rejected."""
        with tempfile.TemporaryDirectory(prefix="wcos-adv-intake-") as td:
            root = Path(td)

            bad_cases: list[tuple[str, bytes]] = [
                ("empty.json", b""),
                ("truncated.json", b'{"schema":"wcos-compat-report-v1","app_id":"putty-0.85"'),
                ("array.json", b'["not-an-object"]'),
                (
                    "wrong-schema.json",
                    json.dumps(_valid_report(schema="wcos-compat-report-v99")).encode("utf-8"),
                ),
                (
                    "extra-key.json",
                    json.dumps({**_valid_report(), "hostname": "secret-box"}).encode("utf-8"),
                ),
                (
                    "bad-app-id.json",
                    json.dumps(_valid_report(app_id="../etc/passwd")).encode("utf-8"),
                ),
                (
                    "bad-status.json",
                    json.dumps(_valid_report(observed_status="exploded")).encode("utf-8"),
                ),
                (
                    "bad-failed-check.json",
                    json.dumps(_valid_report(failed_checks=["arbitrary_check"])).encode("utf-8"),
                ),
                (
                    "oversized.json",
                    json.dumps(_valid_report(comment="A" * (compat_report.MAX_REPORT_BYTES + 256))).encode(
                        "utf-8"
                    ),
                ),
            ]

            for name, payload in bad_cases:
                fp = root / name
                fp.write_bytes(payload)
                report, errs = compat_report.load_and_verify_report_file(fp)
                self.assertTrue(errs, f"Expected verification failure for {name}, got report={report}")
                with self.assertRaises(ValueError, msg=f"triage_feedback should reject {name}"):
                    feedback_triage.triage_feedback([fp])

            # Symlinked report file must be rejected fail-closed.
            real_ok = root / "real_ok.json"
            real_ok.write_text(json.dumps(_valid_report()), encoding="utf-8")
            link_path = root / "linked.json"
            os.symlink(real_ok, link_path)
            with self.assertRaises(ValueError):
                feedback_triage.triage_feedback([link_path])

            # System path (/dev/null) must be refused.
            with self.assertRaises(ValueError):
                feedback_triage.triage_feedback([Path("/dev/null")])

    def test_02_pii_scrubbing_edge_cases_windows_linux_paths_and_env_vars(self) -> None:
        """Windows/Linux paths, Wine double-backslashes, tilde homes, and env vars are scrubbed and blocked."""
        # Assemble synthetic secret tokens at runtime so gitleaks never flags source literals.
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2"
        fake_env_secret = "GITHUB_" + "TOKEN=supersecretvalue123"
        fake_aws_secret = "AWS_SECRET_ACCESS_" + "KEY=wJalr" + "XUtnFEMI/K7MDENG/bPxRfiCY"
        fake_pw = "DB_" + "PASSWORD=hunter2pass"

        raw_comment = (
            r"Crash in C:\Users\alice\AppData\Local\App.exe and "
            r"L\"C:\\Users\\bob\\Documents\\taxes.db\" and C:/Users/carol/Desktop/a.exe "
            r"and \\WORKSTATION01\share\dump.log "
            "plus /home/dave/.wine/drive_c/app.exe ~/Downloads/setup.exe ~erin/.config/app.ini "
            f"env USER=frank USERNAME=grace LOGNAME=heidi COMPUTERNAME=GRACE-PC "
            f"HOME=/home/ivan USERPROFILE=C:\\Users\\judy "
            f"{fake_env_secret} {fake_aws_secret} {fake_pw} {fake_gh} "
            "mailto tester@example.org 192.168.1.44"
        )

        # Build preview via compat_report (which scrubs before verifying).
        preview = compat_report.build_report_preview(
            app_id="putty-0.85",
            app_version="0.85",
            wcos_version="0.1.0-live",
            wine_version="10.0",
            observed_status="works_with_issues",
            failed_checks=["dpi_scaling"],
            gpu_tier="Full",
            comment=raw_comment,
        )
        scrubbed = str(preview["comment"])
        for forbidden in (
            "alice",
            "bob",
            "carol",
            "dave",
            "erin",
            "frank",
            "grace",
            "heidi",
            "ivan",
            "judy",
            "WORKSTATION01",
            "GRACE-PC",
            "supersecretvalue123",
            "wJalrXUtnFEMI",
            "hunter2pass",
            fake_gh,
            "tester@example.org",
            "192.168.1.44",
        ):
            self.assertNotIn(forbidden, scrubbed, f"PII/secret leaked in scrubbed comment: {forbidden!r}")

        # Verify that each unredacted PII pattern is independently caught by verify_report_privacy().
        unredacted_samples = [
            r'Wine err at L"C:\\Users\\alice\\app.exe"',
            "Opened C:/Users/alice/Documents/file.txt",
            "Loaded ~/Documents/private.db",
            "Copied from ~bob/.local/share/app",
            "Env dump USERNAME=jdoe failed",
            "Env dump COMPUTERNAME=JDOE-LAPTOP failed",
            "Env dump HOME=/home/jdoe failed",
            f"Leaked {fake_env_secret}",
            f"Leaked {fake_aws_secret}",
            f"Leaked {fake_pw}",
        ]
        for sample in unredacted_samples:
            errs = compat_report.verify_report_privacy(_valid_report(comment=sample))
            self.assertTrue(
                errs,
                f"verify_report_privacy() failed to reject unredacted PII sample: {sample!r}",
            )

    def test_03_unknown_app_triage_fallback_across_cli_and_feedback_triage(self) -> None:
        """Unknown apps route to unknown_app in feedback_triage and safe fallbacks in compat_cli."""
        with tempfile.TemporaryDirectory(prefix="wcos-adv-unknown-") as td:
            root = Path(td)
            unknown_report = _valid_report(
                app_id="mystery-cad-9.4",
                app_version="9.4.0",
                observed_status="not_working",
                failed_checks=["launch"],
                comment="Third-party CAD viewer exited immediately.",
            )
            rfp = root / "mystery.json"
            rfp.write_text(json.dumps(unknown_report), encoding="utf-8")

            summary = feedback_triage.triage_feedback([rfp])
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["total_reports"], 1)
            self.assertEqual(summary["counts"]["unknown_app"], 1)
            self.assertEqual(summary["counts"]["confirmed_works"], 0)
            self.assertEqual(summary["counts"]["new_regression"], 0)
            self.assertEqual(summary["counts"]["known_unstable"], 0)
            item = summary["buckets"]["unknown_app"][0]
            self.assertEqual(item["app_id"], "mystery-cad-9.4")
            self.assertEqual(item["corpus_status"], "unknown")

            md = feedback_triage.render_triage_markdown(summary)
            self.assertIn("Unknown Apps (Not in Corpus) (1)", md)
            self.assertIn("`mystery-cad-9.4`", md)

            # compat_cli.suggest_alternatives on an unknown category keyword vs completely unknown name
            pdf_alt = compat_cli.suggest_alternatives("UnknownAcrobatPdfViewer")
            self.assertTrue(pdf_alt["ok"])
            self.assertTrue(any(s["id"] == "sumatrapdf-3.6.1-x64" for s in pdf_alt["suggestions"]))

            unknown_alt = compat_cli.suggest_alternatives("zxq-nonexistent-utility-999")
            self.assertTrue(unknown_alt["ok"])
            self.assertEqual(unknown_alt["suggestions"], [])

            # compat_cli.triage_app on an unknown query string falls back cleanly without crashing
            triage_res = compat_cli.triage_target(query="zxq-nonexistent-utility-999")
            self.assertEqual(triage_res["triage_status"], "no_known_gap")
            self.assertIsNone(triage_res["matched_app"])

    def test_04_tester_bundle_stage_verify_and_tamper_rejection(self) -> None:
        """Staged tester bundle verifies offline and fails closed on truncation, tamper, or symlink."""
        with tempfile.TemporaryDirectory(prefix="wcos-adv-bundle-") as td:
            bundle_dir = Path(td) / "tester-bundle"
            stage_res = tester_bundle.stage_tester_bundle(bundle_dir)
            self.assertTrue(stage_res["ok"])

            ver_ok = tester_bundle.verify_tester_bundle(bundle_dir)
            self.assertTrue(ver_ok["ok"], f"Freshly staged bundle failed verification: {ver_ok}")

            cli_ok = tester_bundle.verify_bundled_cli_offline(bundle_dir)
            self.assertTrue(cli_ok["ok"], f"Bundled CLI offline check failed: {cli_ok}")

            # Tamper with bundled compat_center.json -> verify_tester_bundle must fail closed
            cc_path = bundle_dir / "compat_center.json"
            orig_bytes = cc_path.read_bytes()
            cc_path.write_bytes(orig_bytes[:40])  # truncated JSON
            ver_tampered = tester_bundle.verify_tester_bundle(bundle_dir)
            self.assertFalse(ver_tampered["ok"])
            self.assertTrue(ver_tampered["errors"])

            # Restore and inject a symlinked file -> verify_tester_bundle must fail closed
            cc_path.write_bytes(orig_bytes)
            target_file = Path(td) / "outside.txt"
            target_file.write_text("outside", encoding="utf-8")
            cc_path.unlink()
            os.symlink(target_file, cc_path)
            ver_sym = tester_bundle.verify_tester_bundle(bundle_dir)
            self.assertFalse(ver_sym["ok"])
            self.assertTrue(ver_sym["errors"])
            cc_path.unlink()
            cc_path.write_bytes(orig_bytes)

    def test_05_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Keep strict MPL-2.0 SPDX and zero network imports."""
        self_path = Path(__file__)
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
