#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only parity tests for Compat M1 spec, clean-room PE loader README,
and ADR-0002 (Wine-derived compatibility layer) against live compat/peloader/,
compat/launcher/, and compat/apps/corpus.toml.

Verifies:
  1. compat/M1_SPEC.md <-> compat/apps/corpus.toml (Notepad++, 7-Zip, PuTTY,
     WinSCP pinned), compat/launcher/wcos-run + wcos_scan.py (fail-closed D-Bus
     scan hook, --json), and compat/peloader/fixtures/bin/.
  2. compat/peloader/README.md <-> compat/peloader/{src,tests,tools}/ (file
     inventory, MAP_FIXED_NOREPLACE, ms_abi, wcos-binfmt, report-v1 rev 2,
     parser limits 65536/4096/256, and corpus-coverage-v1).
  3. docs/adr/0002-wine-derived-compat.md <-> compat/M1_SPEC.md,
     compat/peloader/README.md, and docs/compat/WINE_INTEGRATION.md.
  4. Zero broken relative Markdown links across all three documents.
  5. Static AST zero-network import check across this test,
     compat/peloader/tools/corpus_coverage.py, and compat/launcher/wcos-run.

Fast (<1 s), host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

M1_SPEC_DOC = REPO_ROOT / "compat/M1_SPEC.md"
PELOADER_README = REPO_ROOT / "compat/peloader/README.md"
ADR0002_DOC = REPO_ROOT / "docs/adr/0002-wine-derived-compat.md"
WINE_INTEGRATION_DOC = REPO_ROOT / "docs/compat/WINE_INTEGRATION.md"

PELOADER_DIR = REPO_ROOT / "compat/peloader"
CORPUS_COVERAGE_PY = PELOADER_DIR / "tools/corpus_coverage.py"
WCOS_RUN = REPO_ROOT / "compat/launcher/wcos-run"
WCOS_SCAN_PY = REPO_ROOT / "compat/launcher/wcos_scan.py"
CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "socket",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "websocket",
    "websockets",
}

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class CompatM1PeloaderAndAdr0002ParityTests(unittest.TestCase):
    def test_compat_m1_spec_matches_corpus_launcher_and_scan_hook(self) -> None:
        """compat/M1_SPEC.md bring-up order, fixtures, and fail-closed D-Bus scan hook match live files."""
        doc = M1_SPEC_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        wcos_run = WCOS_RUN.read_text(encoding="utf-8")
        wcos_scan = WCOS_SCAN_PY.read_text(encoding="utf-8")

        for token in (
            "ADR-0002",
            "compat/peloader",
            "wcos-peload --coverage",
            "wcos-run --json",
            "Notepad++ 8.9.9.1",
            "7-Zip 26.06",
            "PuTTY 0.85",
            "WinSCP 6.7.2",
            "**D-Bus**",
            "**fail-closed**",
            "docs/compat/SCAN_HOOK.md",
        ):
            self.assertIn(token, doc)

        all_ids = {e["id"] for e in corpus.get("app", [])} | {e["id"] for e in corpus.get("bundle", [])}
        for pinned_id in (
            "notepadpp-x64-8.9.9.1",
            "7zip-7zr-26.06",
            "7zip-7za-x64-26.06",
            "7zip-x64-installer-26.06",
            "putty-0.85",
            "plink-0.85",
            "psftp-0.85",
            "winscp-portable-6.7.2",
        ):
            self.assertIn(pinned_id, all_ids)

        # Committed peloader fixtures referenced in section 5 exist.
        for fixture in ("hello_min.exe", "msgbox.exe", "hello_crt.exe"):
            self.assertTrue((PELOADER_DIR / "fixtures/bin" / fixture).is_file(), f"missing fixture {fixture}")

        # Launcher --json and fail-closed D-Bus scan hook tokens match live code.
        self.assertIn("--json", wcos_run)
        self.assertIn("wcos-run: blocked:", wcos_run)
        self.assertIn("org.wcos.Security1", wcos_scan)

    def test_peloader_readme_matches_sources_limits_and_schemas(self) -> None:
        """compat/peloader/README.md inventory, report-v1 rev 2 schema, and parser limits match live code."""
        readme = PELOADER_README.read_text(encoding="utf-8")

        for rel in (
            "src/pe.c",
            "src/pe.h",
            "src/loader.c",
            "src/win32.c",
            "src/main.c",
            "tests/test_pe.c",
            "tests/test_pe_dirs.c",
            "tests/cli_tests.sh",
            "tools/corpus_coverage.py",
        ):
            self.assertIn(f"`{rel}`", readme)
            self.assertTrue((PELOADER_DIR / rel).is_file(), f"missing compat/peloader/{rel}")

        loader_c = (PELOADER_DIR / "src/loader.c").read_text(encoding="utf-8")
        win32_c = (PELOADER_DIR / "src/win32.c").read_text(encoding="utf-8")
        main_c = (PELOADER_DIR / "src/main.c").read_text(encoding="utf-8")
        pe_h = (PELOADER_DIR / "src/pe.h").read_text(encoding="utf-8")
        pe_c = (PELOADER_DIR / "src/pe.c").read_text(encoding="utf-8")
        cov_py = CORPUS_COVERAGE_PY.read_text(encoding="utf-8")

        self.assertIn("MAP_FIXED_NOREPLACE", loader_c)
        self.assertIn("__attribute__((ms_abi))", win32_c)
        self.assertIn("wcos-binfmt", main_c)
        self.assertIn("wcos-peload/report-v1", main_c)
        self.assertIn(r'\"schema_revision\": 2', main_c)
        self.assertIn("#define PE_MAX_EXPORTS 65536", pe_h)
        self.assertIn("#define PE_MAX_TLS_CALLBACKS 256", pe_h)
        self.assertIn("i < 4096", pe_c)
        self.assertIn("j < 65536", pe_c)
        self.assertIn("wcos-peload/corpus-coverage-v1", cov_py)
        self.assertIn("--all-images", cov_py)

    def test_adr0002_matches_wine_policy_and_peloader_role(self) -> None:
        """ADR-0002 accepted Wine-derived policy and wcos-peload diagnostic role align across docs."""
        adr = ADR0002_DOC.read_text(encoding="utf-8")
        m1 = M1_SPEC_DOC.read_text(encoding="utf-8")
        peloader = PELOADER_README.read_text(encoding="utf-8")
        wine_doc = WINE_INTEGRATION_DOC.read_text(encoding="utf-8")

        for token in (
            "Status: accepted, Dec 14, 2026",
            "LGPL-2.1-or-later",
            "wcos-peload",
            "test/diagnostic tool",
            "WINE_INTEGRATION.md",
        ):
            self.assertIn(token, adr)

        self.assertIn("test and\ndiagnostic tool", m1)
        self.assertIn("test/diagnostic tool;\nthe product loader comes from Wine (ADR-0002).", peloader)
        self.assertIn("LGPL", wine_doc)

    def test_relative_markdown_links_resolve(self) -> None:
        """Zero broken relative Markdown links across M1_SPEC.md, peloader/README.md, and ADR-0002."""
        for doc_path in (M1_SPEC_DOC, PELOADER_README, ADR0002_DOC):
            text = doc_path.read_text(encoding="utf-8")
            for target in _MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc_path.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc_path.relative_to(REPO_ROOT)}",
                )

    def test_zero_network_imports(self) -> None:
        """Static AST check confirms zero network imports in this test, corpus_coverage.py, and wcos-run."""
        for py_path in (Path(__file__).resolve(), CORPUS_COVERAGE_PY, WCOS_RUN):
            bad = sorted(_imported_roots(py_path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")


if __name__ == "__main__":
    unittest.main()
