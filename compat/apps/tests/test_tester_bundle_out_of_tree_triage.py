#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests verifying a staged outside-tester bundle runs triage-bundle out-of-tree.

Covers:
  - `tester_bundle.stage_tester_bundle()` stages `triage_bridge.py` + `feedback_triage.py` with
    0755 permissions and deterministic `MANIFEST.sha256`.
  - Copying the staged bundle into an isolated out-of-tree directory and invoking
    `compat_cli.py triage-bundle --compat-report ... [--hw-report ...]` with a scrubbed
    environment (no repo PYTHONPATH, cwd outside repo) succeeds cleanly without touching the repo.
  - `--out-json` / `--out-md` write atomic 0600 files and fail-closed inputs exit 2 out-of-tree.
  - `docs/compat/HOW_TO_REPORT_APP_COMPAT.md` and staged `TESTER_COMPAT_GUIDE.md` document
    `compat_cli.py triage-bundle`.
  - Strict MPL-2.0 SPDX and zero network imports.

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import tester_bundle as tb  # noqa: E402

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


def _sample_compat() -> dict[str, object]:
    return {
        "schema": "wcos-compat-report-v1",
        "app_id": "putty-0.85",
        "app_version": "0.85",
        "wcos_version": "0.1.0-live",
        "wine_version": "10.0",
        "gpu_tier": "Full",
        "observed_status": "works",
        "failed_checks": [],
        "alternative_installed": False,
        "comment": "Clean Live-USB launch.",
    }


def _sample_hw() -> dict[str, object]:
    return {
        "schema": "wcos-hw-report-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "sections": {
            "hwcheck": {"overall": "pass", "gpu": {"tier": "Full", "driver_default": "amdgpu"}},
            "sleep": {"status": "ready"},
            "display": {"connected_count": 1, "outputs": [{"name": "DP-1"}]},
            "ab_rollback": {"active_slot": "A", "rollback_available": True},
            "firmware": {"present": True, "blob_count": 24},
        },
    }


class TestTesterBundleOutOfTreeTriage(unittest.TestCase):
    def test_01_staged_bundle_runs_triage_bundle_completely_out_of_tree(self) -> None:
        """A staged tester bundle copied out-of-tree runs triage-bundle cleanly without repo access."""
        with tempfile.TemporaryDirectory(prefix="wcos-tb-oot-") as td:
            root = Path(td)
            staged = root / "staged"
            isolated = root / "isolated-usb-copy"

            st = tb.stage_tester_bundle(staged)
            self.assertTrue(st["ok"], st["errors"])
            ver = tb.verify_tester_bundle(staged)
            self.assertTrue(ver["ok"], ver["errors"])
            self.assertIn("triage_bridge.py", ver["verified_files"])
            self.assertIn("feedback_triage.py", ver["verified_files"])
            self.assertEqual(stat.S_IMODE(os.lstat(staged / "triage_bridge.py").st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.lstat(staged / "feedback_triage.py").st_mode), 0o755)

            shutil.copytree(staged, isolated)

            cpath = root / "compat.json"
            hpath = root / "hw.json"
            out_json = root / "merged.json"
            out_md = root / "merged.md"
            cpath.write_text(json.dumps(_sample_compat()), encoding="utf-8")
            hpath.write_text(json.dumps(_sample_hw()), encoding="utf-8")

            clean_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(root),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    str(isolated / "compat_cli.py"),
                    "triage-bundle",
                    "--compat-report",
                    str(cpath),
                    "--hw-report",
                    str(hpath),
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                ],
                cwd=str(isolated),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "wcos-compat-triage-bridge-v1")
            self.assertEqual(payload["summary"]["triage_bucket"], "confirmed_works")
            self.assertEqual(payload["summary"]["gpu_tier_match"], "match")
            self.assertEqual(payload["summary"]["hardware"]["gpu_driver"], "amdgpu")
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)

            # Fail-closed check out-of-tree on unredacted PII in hw report
            bad_hw = _sample_hw()
            bad_hw["sections"]["hwcheck"]["note"] = "email tester@example.org"
            bad_hpath = root / "bad_hw.json"
            bad_hpath.write_text(json.dumps(bad_hw), encoding="utf-8")
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    str(isolated / "compat_cli.py"),
                    "triage-bundle",
                    "--compat-report",
                    str(cpath),
                    "--hw-report",
                    str(bad_hpath),
                ],
                cwd=str(isolated),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_bad.returncode, 2)
            self.assertIn("compat-cli:", proc_bad.stderr)

    def test_02_docs_and_staged_guide_document_triage_bundle_flow(self) -> None:
        """HOW_TO_REPORT_APP_COMPAT.md and staged TESTER_COMPAT_GUIDE.md document triage-bundle."""
        doc = (REPO / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
        self.assertIn("compat_cli.py triage-bundle", doc)
        self.assertIn("--compat-report", doc)
        self.assertIn("--hw-report", doc)
        self.assertIn("wcos-hw-report-v1", doc)

        with tempfile.TemporaryDirectory(prefix="wcos-tb-doc-") as td:
            out = Path(td) / "bundle"
            self.assertTrue(tb.stage_tester_bundle(out)["ok"])
            guide = (out / "TESTER_COMPAT_GUIDE.md").read_text(encoding="utf-8")
            self.assertIn("compat_cli.py triage-bundle", guide)
            self.assertIn("--hw-report", guide)

    def test_03_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Keep strict MPL-2.0 SPDX and zero network imports."""
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=str(Path(__file__)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
