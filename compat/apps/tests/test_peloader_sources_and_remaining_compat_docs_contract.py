#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for compat/peloader C sources/Makefile/README and remaining docs/compat notes.

Covers:
  - compat/peloader/{Makefile,README.md,src/{loader.c,main.c,pe.c,pe.h,win32.c,win32.h}}
  - docs/compat/{AGE_GUEST_RUN_20261216.md,BROWSER_AND_PDF_FEASIBILITY.md,PE_COVERAGE_REPORT.md,WINE_NTDLL_DIAGNOSIS.md}

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO / "compat" / "peloader"
PELOADER_SRC = PELOADER_DIR / "src"
PELOADER_MAKEFILE = PELOADER_DIR / "Makefile"
PELOADER_README = PELOADER_DIR / "README.md"
DOCS_COMPAT = REPO / "docs" / "compat"
SECRET_AUDIT_PY = REPO / "security" / "scanner-proto" / "secret_leak_audit.py"

C_SOURCES = (
    PELOADER_SRC / "pe.c",
    PELOADER_SRC / "loader.c",
    PELOADER_SRC / "win32.c",
    PELOADER_SRC / "main.c",
)
C_HEADERS = (
    PELOADER_SRC / "pe.h",
    PELOADER_SRC / "win32.h",
)
ALL_C_FILES = C_SOURCES + C_HEADERS

DOC_AGE = DOCS_COMPAT / "AGE_GUEST_RUN_20261216.md"
DOC_BROWSER_PDF = DOCS_COMPAT / "BROWSER_AND_PDF_FEASIBILITY.md"
DOC_PE_COVERAGE = DOCS_COMPAT / "PE_COVERAGE_REPORT.md"
DOC_WINE_NTDLL = DOCS_COMPAT / "WINE_NTDLL_DIAGNOSIS.md"
REMAINING_DOCS = (DOC_AGE, DOC_BROWSER_PDF, DOC_PE_COVERAGE, DOC_WINE_NTDLL)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
FORBIDDEN_C_NET_INCLUDES = (
    "<sys/socket.h>",
    "<netinet/in.h>",
    "<arpa/inet.h>",
    "<netdb.h>",
    "<curl/curl.h>",
)
FORBIDDEN_C_UNSAFE_CALLS = (
    "gets(",
    "strcpy(",
    "strcat(",
    "sprintf(",
    "system(",
    "popen(",
)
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
EICAR_PREFIX = "".join(("X5O!P%@", "AP[4\\PZX54(P^)", "7CC)7}$EICAR"))


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPeloaderSourcesAndRemainingCompatDocsContract(unittest.TestCase):
    def test_peloader_c_sources_headers_spdx_cleanroom_and_zero_network(self) -> None:
        for path in ALL_C_FILES:
            self.assertTrue(path.is_file(), f"missing {path}")
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200], f"{path.name} missing MPL-2.0 SPDX")
            for inc in FORBIDDEN_C_NET_INCLUDES:
                self.assertNotIn(inc, text, f"{path.name} includes forbidden network header {inc}")
            for call in FORBIDDEN_C_UNSAFE_CALLS:
                self.assertNotIn(call, text, f"{path.name} contains banned unsafe call {call!r}")

        pe_h = (PELOADER_SRC / "pe.h").read_text(encoding="utf-8")
        self.assertIn("WCOS_PE_H", pe_h)
        self.assertIn("docs/LEGAL_CLEANROOM.md", pe_h)

        win32_h = (PELOADER_SRC / "win32.h").read_text(encoding="utf-8")
        for sym in ("WCOS_WIN32_H", "win32_resolve", "win32_run_exe", "win32_export_count", "win32_export_name"):
            self.assertIn(sym, win32_h, f"win32.h missing {sym}")

        loader_c = (PELOADER_SRC / "loader.c").read_text(encoding="utf-8")
        self.assertIn("MAP_FIXED_NOREPLACE", loader_c)
        self.assertIn("PE_MIN_PREFERRED_BASE", loader_c)

        main_c = (PELOADER_SRC / "main.c").read_text(encoding="utf-8")
        self.assertIn("wcos-peload/report-v1", main_c)
        self.assertIn("wcos-binfmt", main_c)

        win32_c = (PELOADER_SRC / "win32.c").read_text(encoding="utf-8")
        self.assertIn("ms_abi", win32_c)
        self.assertIn("ExitProcess", win32_c)

    def test_peloader_c_sources_gcc_syntax_and_makefile_readme_contract(self) -> None:
        gcc = shutil.which("gcc")
        if gcc:
            res = subprocess.run(
                [
                    gcc,
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Wno-unused-parameter",
                    "-fsyntax-only",
                    *[str(p) for p in C_SOURCES],
                ],
                cwd=str(PELOADER_DIR),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"gcc syntax check failed:\n{res.stderr}")
            self.assertEqual(res.stderr.strip(), "", f"unexpected gcc warnings:\n{res.stderr}")

        makefile = PELOADER_MAKEFILE.read_text(encoding="utf-8")
        for tok in ("-std=c11", "-Wall -Wextra", "SAN =", "wcos-peload", "test_pe", "src/pe.c", "src/loader.c", "src/win32.c"):
            self.assertIn(tok, makefile, f"Makefile missing {tok!r}")

        readme = PELOADER_README.read_text(encoding="utf-8")
        for tok in ("docs/LEGAL_CLEANROOM.md", "src/pe.c", "src/loader.c", "src/win32.c", "src/main.c", "wcos-peload", "wcos-binfmt"):
            self.assertIn(tok, readme, f"README.md missing {tok!r}")
        for target in MD_LINK_RE.findall(readme):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (PELOADER_README.parent / target).resolve()
            self.assertTrue(
                resolved.exists() and str(resolved).startswith(str(REPO.resolve())),
                f"README.md: broken relative Markdown link {target!r}",
            )

    def test_remaining_four_compat_docs_invariants_and_relative_links(self) -> None:
        required_tokens = {
            DOC_AGE: ("age 1.4.0", "SHA-256", "compat/apps/fetch-apps.sh", "e2fsck -fn"),
            DOC_BROWSER_PDF: ("sumatrapdf-3.6.1-x64", "compat/apps/corpus.toml", "compat/apps/compat_center.json", "offline"),
            DOC_PE_COVERAGE: ("compat/peloader/tools/corpus_coverage.py", "wcos-peload", "compat/apps/corpus.toml", "Entries parsed:"),
            DOC_WINE_NTDLL: ("ntdll.so", "7zr.exe", "wineboot", "/proc/meminfo"),
        }
        for doc, tokens in required_tokens.items():
            self.assertTrue(doc.is_file(), f"missing {doc}")
            text = doc.read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, text, f"{doc.name} missing required token {tok!r}")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists() and str(resolved).startswith(str(REPO.resolve())),
                    f"{doc.name}: broken relative Markdown link {target!r}",
                )

    def test_zero_secrets_personal_paths_and_spdx(self) -> None:
        self.assertIn("SPDX-License-Identifier: MPL-2.0", Path(__file__).read_text(encoding="utf-8")[:300])
        secret_audit = _load_module("wcos_secret_audit_peloader_docs", SECRET_AUDIT_PY)

        covered = (PELOADER_MAKEFILE, PELOADER_README) + ALL_C_FILES + REMAINING_DOCS
        for path in covered:
            text = path.read_text(encoding="utf-8")
            findings = secret_audit.scan_text_for_secrets(str(path.relative_to(REPO)), text)
            self.assertEqual(findings, [], f"{path.relative_to(REPO)} secret_leak_audit hits: {findings}")
            for bad in ("/home/box", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", EICAR_PREFIX):
                self.assertNotIn(bad, text, f"{path.relative_to(REPO)} contains forbidden string {bad!r}")
            self.assertIsNone(re.search(r"/Users/[A-Za-z0-9._-]+", text), f"{path.relative_to(REPO)} contains personal /Users/<user> path")
            self.assertIsNone(re.search(r"C:\\Users\\[A-Za-z0-9._-]+", text), f"{path.relative_to(REPO)} contains personal C:\\Users\\<user> path")

    def test_peloader_fuzz_quiet_mode_suppresses_stderr_flood(self) -> None:
        pe_h = (REPO / "compat/peloader/src/pe.h").read_text(encoding="utf-8")
        loader_c = (REPO / "compat/peloader/src/loader.c").read_text(encoding="utf-8")
        fuzz_c = (REPO / "compat/peloader/tests/fuzz_pe.c").read_text(encoding="utf-8")
        self.assertIn("int quiet;", pe_h)
        self.assertIn("if (!c->o->quiet)", loader_c)
        self.assertIn(".quiet = 1", fuzz_c)

    def test_zero_network_ast_invariants(self) -> None:
        py_path = Path(__file__)
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}")


if __name__ == "__main__":
    unittest.main()
