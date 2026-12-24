#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for testing/smoke/corpus/{criterion2.txt,
signoff-image.txt} and testing/regression/RUN_*.md evidence integrity.

Verifies fixed Phase 2 criterion-2 app parity against corpus.toml and
compat_center.json, pinned sign-off image digest parity with PHASE2_SIGNOFF.md
and sign-off regression logs, RUN_*.md structure/markers, zero secrets/PII,
SPDX headers, and zero-network AST hygiene. Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_DIR = REPO_ROOT / "testing" / "smoke" / "corpus"
CRITERION2_TXT = CORPUS_DIR / "criterion2.txt"
SIGNOFF_IMAGE_TXT = CORPUS_DIR / "signoff-image.txt"
REGRESSION_DIR = REPO_ROOT / "testing" / "regression"
CORPUS_TOML = REPO_ROOT / "compat" / "apps" / "corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"
PHASE2_SIGNOFF_MD = REPO_ROOT / "docs" / "roadmap" / "PHASE2_SIGNOFF.md"
CORPUS_SIGNOFF_PY = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
TREND_REPORT_PY = REPO_ROOT / "testing" / "smoke" / "trend_report.py"

for _d in (
    REPO_ROOT / "testing" / "smoke",
    REPO_ROOT / "testing" / "privacy",
    REPO_ROOT / "security" / "scanner-proto",
):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import corpus_signoff  # noqa: E402
import privacy_lint as pl  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import trend_report  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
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

SHA256_IMAGE_RE = re.compile(r"^([0-9a-f]{64})  (wcos-systemd-wine\.img)$")
RUN_FILENAME_RE = re.compile(r"^RUN_\d{8}-[A-Za-z0-9._-]+\.md$")
EVIDENCE_MARKER_RE = re.compile(
    r"\b(PASS|FAIL|SKIP|OK|PASSED|FAILED|SHA-?256|QEMU|KVM|TCG|smoke|corpus|commit)\b",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _non_comment_lines(path: Path) -> list[str]:
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


class TestSmokeCorpusAndRegressionEvidenceContract(unittest.TestCase):
    def test_criterion2_fixed_ten_apps_and_corpus_parity(self) -> None:
        lines = _non_comment_lines(CRITERION2_TXT)
        self.assertEqual(len(lines), 10, f"criterion2.txt must list exactly 10 apps, got {len(lines)}")
        self.assertEqual(len(set(lines)), 10, "criterion2.txt contains duplicate app IDs")
        self.assertEqual(list(corpus_signoff.wanted_apps(CRITERION2_TXT)), lines)
        self.assertIsNone(URL_RE.search(CRITERION2_TXT.read_text(encoding="utf-8")))

        corpus_data = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        corpus_by_id = {entry["id"]: entry for entry in (*corpus_data.get("app", []), *corpus_data.get("bundle", []))}
        center_data = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        center_by_id = {entry["id"]: entry for entry in center_data.get("apps", [])}

        for app_id in lines:
            with self.subTest(app_id=app_id):
                self.assertIn(app_id, corpus_by_id, f"{app_id} missing from compat/apps/corpus.toml")
                self.assertTrue(
                    str(corpus_by_id[app_id].get("status", "")).startswith("passes-in-guest"),
                    f"{app_id} must start with passes-in-guest in corpus.toml",
                )
                self.assertIn(app_id, center_by_id, f"{app_id} missing from compat_center.json")
                self.assertEqual(
                    center_by_id[app_id].get("status"),
                    "works",
                    f"{app_id} must have status='works' in compat_center.json",
                )

        self.assertIn("criterion2.txt", PHASE2_SIGNOFF_MD.read_text(encoding="utf-8"))

    def test_signoff_image_pin_and_phase2_evidence_parity(self) -> None:
        lines = _non_comment_lines(SIGNOFF_IMAGE_TXT)
        self.assertEqual(len(lines), 1, f"signoff-image.txt must pin exactly 1 image, got {len(lines)}")
        m = SHA256_IMAGE_RE.match(lines[0])
        self.assertIsNotNone(m, f"invalid signoff-image.txt line: {lines[0]!r}")
        assert m is not None
        digest = m.group(1)

        self.assertEqual(trend_report.signoff_image(), digest)
        self.assertIsNone(URL_RE.search(SIGNOFF_IMAGE_TXT.read_text(encoding="utf-8")))
        self.assertIn(digest, PHASE2_SIGNOFF_MD.read_text(encoding="utf-8"))

        for signoff_run in (
            "RUN_20261222-minipc-kvm-signoff-24of24.md",
            "RUN_20261222-box-tcg-signoff-23of24.md",
        ):
            run_path = REGRESSION_DIR / signoff_run
            self.assertTrue(run_path.is_file(), f"missing sign-off regression report: {signoff_run}")
            self.assertIn(digest, run_path.read_text(encoding="utf-8"))

    def test_regression_run_reports_inventory_and_markers(self) -> None:
        runs = sorted(REGRESSION_DIR.glob("RUN_*.md"))
        self.assertGreaterEqual(len(runs), 29, f"expected >= 29 RUN_*.md reports, got {len(runs)}")

        for run_path in runs:
            with self.subTest(report=run_path.name):
                self.assertFalse(run_path.is_symlink(), f"{run_path.name} must not be a symlink")
                self.assertIsNotNone(
                    RUN_FILENAME_RE.match(run_path.name),
                    f"unexpected RUN filename format: {run_path.name}",
                )
                text = run_path.read_text(encoding="utf-8")
                self.assertGreater(len(text.strip()), 100, f"{run_path.name} is unexpectedly short")
                first_non_empty = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
                self.assertTrue(
                    first_non_empty.startswith("# "),
                    f"{run_path.name} must start with a Markdown H1 title",
                )
                self.assertIsNotNone(
                    EVIDENCE_MARKER_RE.search(text),
                    f"{run_path.name} missing recognizable test/evidence markers",
                )

    def test_corpus_and_regression_zero_secrets_and_zero_pii(self) -> None:
        targets = [CRITERION2_TXT, SIGNOFF_IMAGE_TXT, *sorted(REGRESSION_DIR.glob("RUN_*.md"))]
        patterns = pl.load_patterns(REPO_ROOT / 'testing/privacy/patterns.txt')
        compiled_pii = [(label, re.compile(pat)) for label, pat in patterns]

        for path in targets:
            with self.subTest(file=str(path.relative_to(REPO_ROOT))):
                text = path.read_text(encoding="utf-8")
                secret_findings = sla.scan_text_for_secrets(text, str(path.relative_to(REPO_ROOT)))
                self.assertEqual(
                    secret_findings,
                    [],
                    f"secret_leak_audit found hits in {path.name}: {[f.rule_id for f in secret_findings]}",
                )
                for label, rx in compiled_pii:
                    self.assertIsNone(
                        rx.search(text),
                        f"privacy_lint pattern '{label}' matched in {path.name}",
                    )

    def test_spdx_headers_and_zero_network_ast(self) -> None:
        for py_path in (Path(__file__).resolve(), CORPUS_SIGNOFF_PY, TREND_REPORT_PY):
            with self.subTest(file=py_path.name):
                head = "\n".join(py_path.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier:", head)

        src = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(Path(__file__)))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
