#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for Compat CLI, triage fixture, tester bundle, and compat docs.

Covers:
  - compat/apps/compat_cli.py
  - compat/apps/compat_gate.py
  - compat/apps/feedback_triage.py
  - compat/apps/tester_bundle.py
  - compat/apps/demo_smoke_plan.py
  - compat/apps/fixtures/phase6_feedback_triage_dryrun.json
  - docs/compat/{COMPATIBILITY_LIST.md,HOW_TO_REPORT_APP_COMPAT.md,WINE_KNOWN_GAPS.md}

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import py_compile
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
DOCS_COMPAT = REPO / "docs" / "compat"

COMPAT_CLI = COMPAT_APPS / "compat_cli.py"
COMPAT_GATE = COMPAT_APPS / "compat_gate.py"
FEEDBACK_TRIAGE = COMPAT_APPS / "feedback_triage.py"
TESTER_BUNDLE = COMPAT_APPS / "tester_bundle.py"
DEMO_SMOKE_PLAN = COMPAT_APPS / "demo_smoke_plan.py"
COMPAT_CENTER_JSON = COMPAT_APPS / "compat_center.json"
DRYRUN_FIXTURE = COMPAT_APPS / "fixtures" / "phase6_feedback_triage_dryrun.json"

DOC_COMPAT_LIST = DOCS_COMPAT / "COMPATIBILITY_LIST.md"
DOC_HOW_TO_REPORT = DOCS_COMPAT / "HOW_TO_REPORT_APP_COMPAT.md"
DOC_KNOWN_GAPS = DOCS_COMPAT / "WINE_KNOWN_GAPS.md"

PY_SCRIPTS = (
    COMPAT_CLI,
    COMPAT_GATE,
    FEEDBACK_TRIAGE,
    TESTER_BUNDLE,
    DEMO_SMOKE_PLAN,
)
DOCS = (DOC_COMPAT_LIST, DOC_HOW_TO_REPORT, DOC_KNOWN_GAPS)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestFeedbackTriageFixtureAndCompatCliContract(unittest.TestCase):
    def test_cli_scripts_executable_syntax_help_and_fail_closed_checks(self) -> None:
        for script in PY_SCRIPTS:
            self.assertTrue(script.is_file(), f"missing {script}")
            self.assertTrue(_is_executable(script), f"{script.name} must be executable")
            py_compile.compile(str(script), doraise=True)
            r_help = subprocess.run(
                [sys.executable, str(script), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r_help.returncode, 0, f"{script.name} --help failed: {r_help.stderr}")

        # Live offline compat_cli search --json
        r_search = subprocess.run(
            [sys.executable, str(COMPAT_CLI), "search", "putty", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_search.returncode, 0, r_search.stderr)
        search_payload = json.loads(r_search.stdout)
        self.assertIn("putty-0.85", json.dumps(search_payload))

        # Fail-closed report --save without --opt-in: must refuse write and redact PII in preview.
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "should-not-exist.json"
            r_rep = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_CLI),
                    "report",
                    "--app",
                    "putty-0.85",
                    "--status",
                    "works",
                    "--comment",
                    "Contact alice@example.com about /home/alice/secret.exe",
                    "--save",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(r_rep.returncode, 0, "report --save without --opt-in must fail closed")
            self.assertFalse(out_path.exists(), "report file must not be written without --opt-in")
            combined = r_rep.stdout + r_rep.stderr
            self.assertNotIn("alice@example.com", combined)
            self.assertNotIn("/home/alice/secret.exe", combined)
            self.assertNotIn("Traceback", combined)

        # Fail-closed triage with no inputs & check on system device path (no tracebacks).
        r_tri = subprocess.run(
            [sys.executable, str(COMPAT_CLI), "triage"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(r_tri.returncode, 0)
        self.assertNotIn("Traceback", r_tri.stdout + r_tri.stderr)

        r_dev = subprocess.run(
            [sys.executable, str(COMPAT_CLI), "check", "/dev/null"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(r_dev.returncode, 0)
        self.assertNotIn("Traceback", r_dev.stdout + r_dev.stderr)

        # Live compat_gate.py passes on committed repo state.
        r_gate = subprocess.run(
            [sys.executable, str(COMPAT_GATE)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r_gate.returncode, 0, r_gate.stdout + r_gate.stderr)

        # feedback_triage.py refuses system path fail-closed.
        r_ft = subprocess.run(
            [sys.executable, str(FEEDBACK_TRIAGE), "/dev/null"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(r_ft.returncode, 0)

    def test_phase6_feedback_triage_dryrun_fixture_schema_and_redaction(self) -> None:
        self.assertTrue(DRYRUN_FIXTURE.is_file(), f"missing {DRYRUN_FIXTURE}")
        ft = _load_module("wcos_feedback_triage_contract", FEEDBACK_TRIAGE)

        self.assertEqual(ft.SCHEMA_VERSION, "wcos-compat-feedback-triage-v1")
        self.assertEqual(ft.MAX_REPORT_BYTES, 16 * 1024)
        self.assertEqual(ft.FORBIDDEN_SYSTEM_PREFIXES, ("/dev", "/proc", "/sys"))
        self.assertIn("O_NOFOLLOW", FEEDBACK_TRIAGE.read_text(encoding="utf-8"))

        raw = DRYRUN_FIXTURE.read_text(encoding="utf-8")
        data = json.loads(raw)

        self.assertEqual(data.get("schema"), ft.SCHEMA_VERSION)
        self.assertIs(data.get("fixture"), True)
        self.assertIs(data.get("synthetic_dry_run"), True)
        self.assertIn("NOT real outside-tester feedback", str(data.get("note", "")))
        self.assertIs(data.get("ok"), True)
        self.assertEqual(data.get("errors"), [])

        buckets = data.get("buckets", {})
        self.assertEqual(set(buckets.keys()), set(ft.BUCKETS))
        counts = data.get("counts", {})
        total = 0
        for bname in ft.BUCKETS:
            self.assertEqual(counts.get(bname), len(buckets[bname]), f"count mismatch for {bname}")
            total += len(buckets[bname])
        self.assertEqual(counts.get("total"), total)
        self.assertEqual(data.get("total_reports"), total)
        self.assertGreaterEqual(total, 2)

        # Every confirmed_works app_id in the fixture must be a verified Works entry in compat_center.json.
        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        by_id = {a["id"]: a for a in cc["apps"]}
        for item in buckets["confirmed_works"]:
            aid = item["app_id"]
            self.assertIn(aid, by_id, f"fixture app_id {aid!r} missing from compat_center.json")
            self.assertEqual(by_id[aid]["status"], "works")

        # Redaction hygiene: zero emails, IPv4s, or personal host paths in fixture.
        self.assertIsNone(EMAIL_RE.search(raw), "fixture must not contain email addresses")
        self.assertIsNone(IPV4_RE.search(raw), "fixture must not contain IPv4 addresses")
        for forbidden_path in ("/home/", "/Users/", "C:\\Users\\"):
            self.assertNotIn(forbidden_path, raw)

    def test_tester_bundle_demo_plan_and_compat_docs_parity(self) -> None:
        tb = _load_module("wcos_tester_bundle_contract", TESTER_BUNDLE)
        dsp = _load_module("wcos_demo_smoke_plan_contract", DEMO_SMOKE_PLAN)

        self.assertEqual(tb.MAX_BUNDLE_FILE_BYTES, 2 * 1024 * 1024)
        self.assertIn("O_NOFOLLOW", TESTER_BUNDLE.read_text(encoding="utf-8"))
        for fname in (
            "HOW_TO_REPORT_APP_COMPAT.md",
            "QUICKSTART.md",
            "TESTER_COMPAT_GUIDE.md",
            "compat_center.json",
            "compat_cli.py",
            "compat_report.py",
            "installer_preflight.py",
        ):
            self.assertIn(fname, tb.BUNDLE_PAYLOAD_FILES, f"tester_bundle missing {fname}")

        # Every graceful alternative in demo_smoke_plan.py must be a verified Works corpus app.
        self.assertEqual(dsp.SCHEMA_VERSION, "wcos-demo-smoke-plan-v1")
        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        by_id = {a["id"]: a for a in cc["apps"]}
        works_ids = {a["id"] for a in cc["apps"] if a["status"] == "works"}
        unstable_ids = {a["id"] for a in cc["apps"] if a["status"] == "unstable"}
        for mapping in dsp.GRACEFUL_ALTERNATIVE_MAPPINGS:
            for alt_id in mapping["alternative_ids"]:
                self.assertIn(alt_id, works_ids, f"alternative {alt_id!r} must be Works")
                self.assertNotIn(alt_id, unstable_ids)

        # docs/compat/COMPATIBILITY_LIST.md parity with compat_center.json
        cl_text = DOC_COMPAT_LIST.read_text(encoding="utf-8")
        self.assertIn(f"**{len(works_ids)} Works**", cl_text)
        self.assertIn(f"**{len(unstable_ids)} Unstable**", cl_text)
        for wid in sorted(works_ids):
            self.assertIn(f"`{wid}`", cl_text, f"COMPATIBILITY_LIST.md missing Works app {wid}")
        self.assertIn("`sqlitebrowser-3.13.1-x86`", cl_text)
        self.assertIn("`sqlite-tools-3.55.0`", cl_text)
        self.assertIn("--opt-in", cl_text)

        # docs/compat/HOW_TO_REPORT_APP_COMPAT.md parity & local relative links
        hr_text = DOC_HOW_TO_REPORT.read_text(encoding="utf-8")
        for token in (
            "wcos-compat-report-v1",
            "compat_cli.py alternatives",
            "compat_cli.py check",
            "compat_cli.py triage",
            "compat_cli.py report",
            "--opt-in",
            "0600",
            "feedback_triage.py",
            "GAP-001",
            "msi-unsupported",
        ):
            self.assertIn(token, hr_text, f"HOW_TO_REPORT_APP_COMPAT.md missing {token!r}")

        for doc in DOCS:
            dtext = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(dtext):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists() and str(resolved).startswith(str(REPO.resolve())),
                    f"{doc.name}: broken relative link {target!r}",
                )

        # docs/compat/WINE_KNOWN_GAPS.md parity (GAP-001..GAP-007 + clean-room rule)
        kg_text = DOC_KNOWN_GAPS.read_text(encoding="utf-8")
        for token in (
            "GAP-001",
            "GAP-002",
            "GAP-003",
            "GAP-004",
            "GAP-005",
            "GAP-006",
            "GAP-007",
            "icuuc.dll",
            "SetWindowDisplayAffinity",
            "vcruntime140.dll",
            "mscoree.dll",
            "WebView2Loader.dll",
            "d3d12.dll",
            "ntoskrnl.exe",
            "never copy Microsoft DLLs",
        ):
            self.assertIn(token, kg_text, f"WINE_KNOWN_GAPS.md missing {token!r}")

    def test_spdx_headers_and_zero_hardcoded_urls_or_secrets(self) -> None:
        for path in (*PY_SCRIPTS, Path(__file__)):
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )

        for path in (*PY_SCRIPTS, DRYRUN_FIXTURE, *DOCS):
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertNotIn(
                    scheme, lower, f"{path.relative_to(REPO)} contains URL scheme {scheme!r}"
                )
            self.assertNotIn("BEGIN PRIVATE KEY", text, path.name)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", text, path.name)

    def test_zero_network_ast_invariants(self) -> None:
        for py_path in (*PY_SCRIPTS, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(
                            root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(
                        root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}"
                    )


if __name__ == "__main__":
    unittest.main()
