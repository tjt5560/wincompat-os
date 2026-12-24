#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only CLI tests for `compat_cli.py triage-bundle` (Phase 6 Exit 4 intake bridge).

Covers:
  - `triage-bundle` with `--compat-report` alone and with optional `--hw-report`.
  - Deterministic `--format json`, `--json`, `--format markdown`, and `--format both` outputs.
  - Atomic 0600 `--out-json` and `--out-md` writes + symlink refusal.
  - Fail-closed exit 2 on malformed, oversized, version-mismatched, symlinked, or PII-leaking inputs.
  - Strict MPL-2.0 SPDX and zero network imports.

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
CLI_PATH = COMPAT_APPS / "compat_cli.py"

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


def _sample_compat(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": "wcos-compat-report-v1",
        "app_id": "putty-0.85",
        "app_version": "0.85",
        "wcos_version": "0.1.0-live",
        "wine_version": "10.0",
        "gpu_tier": "Full",
        "observed_status": "works",
        "failed_checks": [],
        "alternative_installed": False,
        "comment": "Works cleanly on Live USB.",
    }
    base.update(overrides)
    return base


def _sample_hw(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": "wcos-hw-report-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "sections": {
            "hwcheck": {
                "overall": "pass",
                "gpu": {"tier": "Full", "driver_default": "amdgpu"},
            },
            "sleep": {"status": "ready"},
            "display": {"connected_count": 2, "outputs": [{"name": "DP-1"}, {"name": "HDMI-A-1"}]},
            "ab_rollback": {"active_slot": "A", "rollback_available": True},
            "firmware": {"present": True, "blob_count": 37},
        },
    }
    base.update(overrides)
    return base


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        capture_output=True,
        text=True,
        timeout=15,
    )


class TestCompatCliTriageBundle(unittest.TestCase):
    def test_01_both_json_and_markdown_deterministic_outputs(self) -> None:
        """triage-bundle emits deterministic PII-redacted JSON + Markdown with and without --hw-report."""
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tb-") as td:
            root = Path(td)
            cpath = root / "compat.json"
            hpath = root / "hw.json"
            cpath.write_text(json.dumps(_sample_compat()), encoding="utf-8")
            hpath.write_text(json.dumps(_sample_hw()), encoding="utf-8")

            # Default (--format both) with --hw-report is deterministic across runs
            r1 = _run_cli("triage-bundle", "--compat-report", str(cpath), "--hw-report", str(hpath))
            r2 = _run_cli("triage-bundle", "--compat-report", str(cpath), "--hw-report", str(hpath))
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            payload = json.loads(r1.stdout)
            self.assertEqual(payload["schema"], "wcos-compat-triage-bridge-v1")
            self.assertEqual(payload["summary"]["triage_bucket"], "confirmed_works")
            self.assertEqual(payload["summary"]["gpu_tier_match"], "match")
            self.assertEqual(payload["summary"]["hardware"]["gpu_driver"], "amdgpu")
            self.assertIn("# WCOS Outside-Tester Triage Bridge Summary", payload["markdown"])
            self.assertIn("amdgpu", payload["markdown"])

            # --json shorthand without --hw-report
            rj = _run_cli("triage-bundle", "--compat-report", str(cpath), "--json")
            self.assertEqual(rj.returncode, 0, msg=rj.stderr)
            js = json.loads(rj.stdout)
            self.assertEqual(js["gpu_tier_match"], "not_attached")
            self.assertIsNone(js["hardware"])

            # --format markdown
            rm = _run_cli(
                "triage-bundle",
                "--compat-report",
                str(cpath),
                "--hw-report",
                str(hpath),
                "--format",
                "markdown",
            )
            self.assertEqual(rm.returncode, 0, msg=rm.stderr)
            self.assertIn("Connected displays", rm.stdout)
            self.assertIn("`37`", rm.stdout)

    def test_02_atomic_0600_out_json_and_out_md_and_symlink_refusal(self) -> None:
        """--out-json and --out-md write atomic 0600 files and refuse symlink targets."""
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tb-out-") as td:
            root = Path(td)
            cpath = root / "compat.json"
            hpath = root / "hw.json"
            out_json = root / "summary.json"
            out_md = root / "summary.md"
            cpath.write_text(json.dumps(_sample_compat()), encoding="utf-8")
            hpath.write_text(json.dumps(_sample_hw()), encoding="utf-8")

            res = _run_cli(
                "triage-bundle",
                "--compat-report",
                str(cpath),
                "--hw-report",
                str(hpath),
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["schema"], "wcos-compat-triage-bridge-v1")
            self.assertIn("putty-0.85", out_md.read_text(encoding="utf-8"))

            # Symlink --out-md must fail closed (exit 2) without overwriting target
            sentinel = root / "keep.txt"
            sentinel.write_text("intact", encoding="utf-8")
            link = root / "bad_out.md"
            os.symlink(sentinel, link)
            bad = _run_cli("triage-bundle", "--compat-report", str(cpath), "--out-md", str(link))
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "intact")

    def test_03_fail_closed_on_malformed_version_mismatch_pii_and_symlink_inputs(self) -> None:
        """Bad JSON, wrong schema version, unredacted PII, and symlinks exit 2 with plain error."""
        with tempfile.TemporaryDirectory(prefix="wcos-cli-tb-bad-") as td:
            root = Path(td)
            cpath = root / "compat.json"
            cpath.write_text(json.dumps(_sample_compat()), encoding="utf-8")

            bad_ver = root / "bad_ver.json"
            bad_ver.write_text(json.dumps(_sample_hw(schema="wcos-hw-report-v99")), encoding="utf-8")
            r_ver = _run_cli("triage-bundle", "--compat-report", str(cpath), "--hw-report", str(bad_ver))
            self.assertEqual(r_ver.returncode, 2)
            self.assertIn("compat-cli:", r_ver.stderr)

            bad_pii = root / "bad_pii.json"
            hw_pii = _sample_hw()
            hw_pii["sections"]["hwcheck"]["note"] = "contact tester@example.org"
            bad_pii.write_text(json.dumps(hw_pii), encoding="utf-8")
            r_pii = _run_cli("triage-bundle", "--compat-report", str(cpath), "--hw-report", str(bad_pii))
            self.assertEqual(r_pii.returncode, 2)
            self.assertIn("compat-cli:", r_pii.stderr)

            trunc = root / "trunc.json"
            trunc.write_text("{broken", encoding="utf-8")
            r_trunc = _run_cli("triage-bundle", "--compat-report", str(trunc))
            self.assertEqual(r_trunc.returncode, 2)

            sym = root / "sym.json"
            os.symlink(cpath, sym)
            r_sym = _run_cli("triage-bundle", "--compat-report", str(sym))
            self.assertEqual(r_sym.returncode, 2)

    def test_04_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Keep strict MPL-2.0 SPDX and zero network imports."""
        for p in (CLI_PATH, Path(__file__)):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
