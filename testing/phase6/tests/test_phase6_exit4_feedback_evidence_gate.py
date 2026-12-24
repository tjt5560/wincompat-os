# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only tests for Phase 6 Exit 4 (--feedback-evidence) fail-closed gate.

Verifies that testing/phase6/check_phase6_exits.py:
- accepts valid anonymized outside-tester evidence (wcos-compat-feedback-triage-v1),
- fails closed on missing, nonexistent, symlink, malformed, or wrong-schema evidence,
- fails closed on incomplete evidence (0 reports, 0 confirmed, regressions > 0,
  or missing/false outside_tester_desktop_reached),
- fails closed on unredacted feedback (personal paths, emails, IPv4, raw PII keys,
  or explicit redacted=false / anonymized=false flags),
- contains zero network imports.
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
CHECK_SCRIPT = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
import check_phase6_exits as p6  # noqa: E402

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


def _make_synthetic_repo(root: Path) -> Path:
    (root / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
    (root / "LICENSES").mkdir(parents=True, exist_ok=True)
    (root / "LICENSES" / "MPL-2.0.txt").write_text("MPL-2.0\n", encoding="utf-8")
    (root / "compat" / "apps").mkdir(parents=True, exist_ok=True)
    apps = [{"id": f"app-{i}", "status": "Works"} for i in range(10)]
    (root / "compat" / "apps" / "compat_center.json").write_text(
        json.dumps({"format": "wcos-compat-center-v1", "apps": apps}),
        encoding="utf-8",
    )
    (root / "installer").mkdir(parents=True, exist_ok=True)
    (root / "installer" / "README.md").write_text("# Outside Tester Guide\n", encoding="utf-8")
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "ok.py").write_text("# SPDX-License-Identifier: MPL-2.0\n", encoding="utf-8")
    demo = root / "demo.json"
    demo.write_text(
        json.dumps(
            {
                "schema": "wcos-phase6-demo-evidence-v1",
                "boot_passed": True,
                "qemu_accel": "kvm",
                "demo_apps_passed": 7,
                "demo_apps_failed": 0,
                "recorded_artifact": "phase6-demo-run.log",
            }
        ),
        encoding="utf-8",
    )
    return demo


def _valid_feedback_payload() -> dict:
    return {
        "schema": "wcos-compat-feedback-triage-v1",
        "redacted": True,
        "total_reports": 3,
        "outside_tester_desktop_reached": True,
        "counts": {
            "confirmed_works": 3,
            "known_unstable": 0,
            "new_regression": 0,
            "unknown_app": 0,
        },
        "testers": [
            {
                "tester_id": "tester-01",
                "username": "[REDACTED]",
                "notes": "Booted Live ISO and reached desktop in 14 seconds.",
            }
        ],
    }


class Phase6Exit4FeedbackEvidenceGateTests(unittest.TestCase):
    def test_accepts_valid_anonymized_outside_tester_evidence_via_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exit4-ok-") as td:
            root = Path(td)
            demo = _make_synthetic_repo(root)
            fb = root / "feedback.json"
            fb.write_text(json.dumps(_valid_feedback_payload()), encoding="utf-8")

            cp = subprocess.run(
                [
                    sys.executable,
                    str(CHECK_SCRIPT),
                    "--repo-root",
                    str(root),
                    "--demo-evidence",
                    str(demo),
                    "--feedback-evidence",
                    str(fb),
                    "--strict-spdx",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
            self.assertIn("Exit 4 (outside_tester_guide_and_feedback): PASS", cp.stdout)
            self.assertIn("PHASE6-EXITS-1-4: PASS (4/4 exits)", cp.stdout)

    def test_missing_nonexistent_symlink_malformed_and_wrong_schema_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exit4-badfile-") as td:
            root = Path(td)
            _make_synthetic_repo(root)

            # Missing evidence in live mode
            r_none = p6.check_exit4_tester_feedback(root, None, dry_run=False)
            self.assertFalse(r_none["passed"])

            # Nonexistent path
            r_missing = p6.check_exit4_tester_feedback(root, root / "does-not-exist.json", dry_run=False)
            self.assertFalse(r_missing["passed"])

            # Symlink rejected
            real = root / "real.json"
            real.write_text(json.dumps(_valid_feedback_payload()), encoding="utf-8")
            sym = root / "link.json"
            os.symlink(real, sym)
            r_sym = p6.check_exit4_tester_feedback(root, sym, dry_run=False)
            self.assertFalse(r_sym["passed"])

            # Malformed JSON
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            r_json = p6.check_exit4_tester_feedback(root, bad_json, dry_run=False)
            self.assertFalse(r_json["passed"])

            # Wrong schema
            wrong = root / "wrong.json"
            wrong.write_text(json.dumps({"schema": "other-v1", "total_reports": 5}), encoding="utf-8")
            r_schema = p6.check_exit4_tester_feedback(root, wrong, dry_run=False)
            self.assertFalse(r_schema["passed"])

    def test_incomplete_feedback_evidence_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exit4-incomplete-") as td:
            root = Path(td)
            _make_synthetic_repo(root)

            cases = [
                ("zero_reports", {**_valid_feedback_payload(), "total_reports": 0}),
                (
                    "zero_confirmed",
                    {
                        **_valid_feedback_payload(),
                        "counts": {"confirmed_works": 0, "new_regression": 0},
                    },
                ),
                (
                    "has_regression",
                    {
                        **_valid_feedback_payload(),
                        "counts": {"confirmed_works": 2, "new_regression": 1},
                    },
                ),
                (
                    "desktop_not_reached",
                    {**_valid_feedback_payload(), "outside_tester_desktop_reached": False},
                ),
                (
                    "desktop_flag_omitted",
                    {
                        k: v
                        for k, v in _valid_feedback_payload().items()
                        if k != "outside_tester_desktop_reached"
                    },
                ),
            ]
            for label, payload in cases:
                fb = root / f"{label}.json"
                fb.write_text(json.dumps(payload), encoding="utf-8")
                res = p6.check_exit4_tester_feedback(root, fb, dry_run=False)
                self.assertFalse(res["passed"], f"Expected fail-closed for {label}: {res}")

    def test_unredacted_feedback_evidence_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exit4-unredacted-") as td:
            root = Path(td)
            _make_synthetic_repo(root)

            unredacted_cases = [
                ("windows_path", {**_valid_feedback_payload(), "notes": "Crash log at C:\\Users\\alice\\Desktop\\log.txt"}),
                ("unix_home", {**_valid_feedback_payload(), "notes": "Saved dump to /home/bob/wcos.log"}),
                ("macos_users", {**_valid_feedback_payload(), "notes": "USB created from /Users/carol/Downloads/iso"}),
                ("email", {**_valid_feedback_payload(), "notes": "Contact tester.one@example.org for logs"}),
                ("ipv4", {**_valid_feedback_payload(), "notes": "Local machine 192.168.1.42 booted cleanly"}),
                ("redacted_false", {**_valid_feedback_payload(), "redacted": False}),
                ("raw_username_key", {**_valid_feedback_payload(), "testers": [{"username": "jdoe"}]}),
                ("raw_hostname_key", {**_valid_feedback_payload(), "testers": [{"hostname": "alice-laptop"}]}),
            ]
            for label, payload in unredacted_cases:
                fb = root / f"{label}.json"
                fb.write_text(json.dumps(payload), encoding="utf-8")
                res = p6.check_exit4_tester_feedback(root, fb, dry_run=False)
                self.assertFalse(res["passed"], f"Expected fail-closed for unredacted case {label}: {res}")
                self.assertIn("unredacted", res["detail"].lower(), f"Expected unredacted detail for {label}: {res}")

    def test_zero_network_imports_ast(self) -> None:
        for path in (CHECK_SCRIPT, Path(__file__)):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            self.assertEqual(sorted(roots & FORBIDDEN_NET_MODULES), [], f"Network import in {path}")


if __name__ == "__main__":
    unittest.main()
