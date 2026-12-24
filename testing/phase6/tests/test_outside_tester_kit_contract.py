# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract test for the Phase 6 outside-tester kit.

Verifies that the offline USB/ISO verification guide, outside-tester guide,
tester bundle staging/verification scripts, feedback triage CLI, and UEFI
hybrid Live ISO workflow are self-contained and free of stale paths or broken
links/commands.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

KIT_DOCS = (
    REPO_ROOT / "docs" / "security" / "LIVE_ISO_VERIFICATION.md",
    REPO_ROOT / "docs" / "security" / "LIVE_USB_TRUST.md",
    REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md",
    REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md",
)

KIT_PY_SCRIPTS = (
    REPO_ROOT / "compat" / "apps" / "tester_bundle.py",
    REPO_ROOT / "compat" / "apps" / "feedback_triage.py",
    REPO_ROOT / "compat" / "apps" / "compat_cli.py",
    REPO_ROOT / "installer" / "live_usb_builder.py",
    REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py",
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]+)?\)")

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


class OutsideTesterKitContractTests(unittest.TestCase):
    def test_kit_docs_exist_have_zero_broken_local_links_and_match_live_iso_workflow(self) -> None:
        for doc in KIT_DOCS:
            self.assertTrue(doc.is_file(), f"Missing kit doc: {doc}")
            text = doc.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"Empty kit doc: {doc}")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link {target!r} in {doc.relative_to(REPO_ROOT)}",
                )

        iso_doc = (REPO_ROOT / "docs" / "security" / "LIVE_ISO_VERIFICATION.md").read_text(encoding="utf-8")
        self.assertIn("wcos-live-x86_64.iso", iso_doc)
        self.assertIn("sha256sum", iso_doc)
        self.assertIn("offline", iso_doc.lower())

        report_doc = (REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
        self.assertIn("wcos-compat-report-v1", report_doc)
        self.assertIn("compat_cli.py", report_doc)
        self.assertIn("100% offline", report_doc.lower())

    def test_kit_cli_scripts_and_live_iso_builder_help_succeed(self) -> None:
        for script in KIT_PY_SCRIPTS:
            self.assertTrue(script.is_file(), f"Missing kit script: {script}")
            res = subprocess.run(
                [sys.executable, str(script), "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, f"{script.name} --help failed: {res.stderr}")

        iso_sh = REPO_ROOT / "installer" / "make_live_iso.sh"
        self.assertTrue(iso_sh.is_file())
        res_iso = subprocess.run(
            ["bash", str(iso_sh), "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(res_iso.returncode, 0, f"make_live_iso.sh --help failed: {res_iso.stderr}")
        self.assertIn("wcos-live-x86_64.iso", res_iso.stdout + res_iso.stderr)

    def test_tester_bundle_stage_verify_and_feedback_triage_dryrun_roundtrip(self) -> None:
        fixture = REPO_ROOT / "compat" / "apps" / "fixtures" / "phase6_feedback_triage_dryrun.json"
        self.assertTrue(fixture.is_file(), f"Missing feedback fixture: {fixture}")

        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td) / "tester-bundle"
            st = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat/apps/tester_bundle.py"), "stage", str(bundle_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(st.returncode, 0, f"tester_bundle stage failed: {st.stdout}\n{st.stderr}")

            vf = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat/apps/tester_bundle.py"), "verify", str(bundle_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(vf.returncode, 0, f"tester_bundle verify failed: {vf.stdout}\n{vf.stderr}")

            fixture_data = json.loads(fixture.read_text(encoding="utf-8"))
            self.assertTrue(fixture_data.get("synthetic_dry_run"))
            self.assertIn("counts", fixture_data)

            sample_report = Path(td) / "sample_report.json"
            sample_report.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-report-v1",
                        "app_id": "7zip-24.09-x64",
                        "app_version": "24.09",
                        "observed_status": "works",
                        "wcos_version": "0.7.0",
                        "wine_version": "10.0",
                        "gpu_tier": "unknown",
                        "failed_checks": [],
                        "alternative_installed": False,
                        "comment": "clean offline launch on Live USB",
                    }
                ),
                encoding="utf-8",
            )
            tr = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat/apps/feedback_triage.py"), "--json", str(sample_report)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(tr.returncode, 0, f"feedback_triage --json failed: {tr.stdout}\n{tr.stderr}")
            parsed = json.loads(tr.stdout)
            self.assertTrue(parsed.get("ok"))
            self.assertEqual(parsed.get("total_reports"), 1)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
