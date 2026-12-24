#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 public extension-point doc, test-coverage, and cross-reference regression gate."""

import ast
import hashlib
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing/smoke/suite.toml"
TESTER_BUNDLE = REPO_ROOT / "compat/apps/tester_bundle.py"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
    "xmlrpc",
})

# Each public Phase 6 extension point must have a live doc, backing fast suite.toml tests,
# and zero broken local Markdown cross-references.
EXTENSION_POINTS = {
    "theme_authoring": {
        "doc": "docs/shell/THEME_AUTHORING.md",
        "required_tokens": ("Aurora", "Glass Silk", "Dusk Ridges"),
        "suite_tests": ("shell.native.theme-pack-validation-unit",),
    },
    "contributing": {
        "doc": "CONTRIBUTING.md",
        "required_tokens": ("Mozilla Public License 2.0", "SPDX", "Signed-off-by:"),
        "suite_tests": ("testing.phase6.exits-unit",),
    },
    "app_compat_reporting": {
        "doc": "docs/compat/HOW_TO_REPORT_APP_COMPAT.md",
        "required_tokens": ("compat_cli.py", "wcos-compat-report-v1", "feedback_triage.py"),
        "suite_tests": (
            "compat.tester-guide-links-unit",
            "compat.compat-cli-triage-unit",
            "compat.reporting-pipeline-e2e-unit",
        ),
    },
    "live_iso_verification": {
        "doc": "docs/security/LIVE_ISO_VERIFICATION.md",
        "required_tokens": ("SHA-256", "phase5_security_verify.py"),
        "suite_tests": (
            "security.release-security-audit-unit",
            "security.redistribution-and-privacy-parity-unit",
        ),
    },
    "tester_bundle": {
        "doc": "installer/README.md",
        "required_tokens": ("make_live_iso.sh", "LIVE_ISO_VERIFICATION.md", "SHA-256"),
        "suite_tests": (
            "installer.phase6-image-consistency-unit",
            "security.secret-leak-audit-unit",
        ),
    },
}


def _broken_local_links(doc_path: Path) -> list[str]:
    text = doc_path.read_text(encoding="utf-8")
    broken: list[str] = []
    for raw in LINK_RE.findall(text):
        target = raw.strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = target.split("#", 1)[0].strip()
        if not rel:
            continue
        resolved = (doc_path.parent / rel).resolve()
        if not resolved.exists():
            broken.append(f"{doc_path.relative_to(REPO_ROOT)} -> {target}")
    return broken


class Phase6ExtensionPointTests(unittest.TestCase):
    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), TESTER_BUNDLE):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_MODULES:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_MODULES:
                        found.append(node.module)
            self.assertEqual(found, [], f"Forbidden network imports in {path.relative_to(REPO_ROOT)}: {found}")

    def test_all_extension_point_docs_exist_with_zero_broken_links(self) -> None:
        for name, spec in EXTENSION_POINTS.items():
            doc_path = REPO_ROOT / spec["doc"]
            self.assertTrue(doc_path.is_file(), f"{name}: missing doc {spec['doc']}")
            text = doc_path.read_text(encoding="utf-8")
            self.assertGreater(len(text.strip()), 100, f"{name}: doc {spec['doc']} looks empty")
            for tok in spec["required_tokens"]:
                self.assertIn(tok, text, f"{name}: {spec['doc']} missing token {tok!r}")
            broken = _broken_local_links(doc_path)
            self.assertEqual(broken, [], f"{name}: broken local links: {broken}")

    def test_all_extension_points_backed_by_registered_fast_tests(self) -> None:
        suite = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        by_name = {t["name"]: t for t in suite.get("test", [])}
        for name, spec in EXTENSION_POINTS.items():
            for test_name in spec["suite_tests"]:
                self.assertIn(test_name, by_name, f"{name}: missing suite.toml test {test_name}")
                self.assertIn(
                    "fast",
                    by_name[test_name].get("tags", []),
                    f"{name}: {test_name} must carry the 'fast' tag",
                )

    def test_tester_bundle_stages_cleanly_with_valid_sha256_manifest(self) -> None:
        self.assertTrue(TESTER_BUNDLE.is_file(), "compat/apps/tester_bundle.py missing")
        with tempfile.TemporaryDirectory(prefix="wcos-ext-bundle-") as td:
            out_dir = Path(td) / "tester-bundle"
            res = subprocess.run(
                [sys.executable, "-B", str(TESTER_BUNDLE), "stage", str(out_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.returncode, 0)
            manifest = out_dir / "MANIFEST.sha256"
            self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing from staged tester-bundle")
            entries: dict[str, str] = {}
            for line in manifest.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                digest, fname = line.split(None, 1)
                entries[fname.strip().lstrip("*")] = digest
            self.assertGreaterEqual(len(entries), 7)
            for fname in ("QUICKSTART.md", "HOW_TO_REPORT_APP_COMPAT.md", "compat_cli.py", "compat_report.py"):
                self.assertIn(fname, entries, f"Missing {fname} in tester-bundle MANIFEST.sha256")
            for fname, expected_sha in entries.items():
                fpath = out_dir / fname
                self.assertTrue(fpath.is_file(), f"Manifest file missing: {fname}")
                actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
                self.assertEqual(actual_sha, expected_sha, f"SHA-256 mismatch for {fname}")


if __name__ == "__main__":
    unittest.main()
