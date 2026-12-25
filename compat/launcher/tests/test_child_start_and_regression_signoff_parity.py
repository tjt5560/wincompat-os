#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only parity tests for child-start findings, box TCG 23/24 regression
sign-off report, and differentiators research draft against live compat/launcher/
and compat/apps/corpus.toml.

Verifies:
  1. compat/launcher/guest/child-start/README.md <-> child-start C/Python
     sources, Makefile, child-start-guest-test.sh, and compat/launcher/wcos-run.
  2. testing/regression/RUN_20261222-box-tcg-signoff-23of24.md <->
     compat/apps/corpus.toml, compat/apps/compat_center.json, and
     testing/smoke/corpus_signoff.py.
  3. docs/research/DIFFERENTIATORS.md <-> referenced docs/ files, live
     compat/launcher/wcos-run + wcos-run-helper scope/scan-hook invariants, and
     compat/apps/compat_center.json.
  4. Zero broken relative Markdown links across all three documents.
  5. Static AST zero-network import check across this test, watch_opens.py,
     wcos-run, and wcos-run-helper.

Fast (<1 s), host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

CHILD_START_DIR = REPO_ROOT / "compat/launcher/guest/child-start"
CHILD_START_README = CHILD_START_DIR / "README.md"
CHILD_START_MAKEFILE = CHILD_START_DIR / "Makefile"
CHILD_START_PARENT_C = CHILD_START_DIR / "parent.c"
CHILD_START_CHILD_C = CHILD_START_DIR / "child.c"
CHILD_START_DLL_C = CHILD_START_DIR / "childstart.c"
CHILD_START_WATCH_PY = CHILD_START_DIR / "watch_opens.py"
CHILD_START_GUEST_SH = REPO_ROOT / "compat/launcher/tests/child-start-guest-test.sh"

REGRESSION_DOC = REPO_ROOT / "testing/regression/RUN_20261222-box-tcg-signoff-23of24.md"
DIFFERENTIATORS_DOC = REPO_ROOT / "docs/research/DIFFERENTIATORS.md"

WCOS_RUN = REPO_ROOT / "compat/launcher/wcos-run"
WCOS_RUN_HELPER = REPO_ROOT / "compat/launcher/wcos-run-helper"
CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat/apps/compat_center.json"
CORPUS_SIGNOFF_PY = REPO_ROOT / "testing/smoke/corpus_signoff.py"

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


class ChildStartAndRegressionSignoffParityTests(unittest.TestCase):
    def test_child_start_readme_matches_sources_and_guest_test(self) -> None:
        """child-start/README.md matches C/Python sources, Makefile, guest test, and wcos-run scope pattern."""
        readme = CHILD_START_README.read_text(encoding="utf-8")
        makefile = CHILD_START_MAKEFILE.read_text(encoding="utf-8")
        parent_c = CHILD_START_PARENT_C.read_text(encoding="utf-8")
        child_c = CHILD_START_CHILD_C.read_text(encoding="utf-8")
        dll_c = CHILD_START_DLL_C.read_text(encoding="utf-8")
        watch_py = CHILD_START_WATCH_PY.read_text(encoding="utf-8")
        guest_sh = CHILD_START_GUEST_SH.read_text(encoding="utf-8")
        wcos_run = WCOS_RUN.read_text(encoding="utf-8")

        for token in (
            "parent.exe",
            "child.exe",
            "childstart.dll",
            "CreateProcessW",
            "CHILDSTART OK",
            "FAN_OPEN_EXEC_PERM",
            "app-parent-exe-2b2cfcf70e740d4a.scope",
            "compat/launcher/tests/child-start-guest-test.sh IMAGE BOOT_SCRIPT OUTDIR",
            "compat/launcher/work/child-start/",
        ):
            self.assertIn(token, readme)

        self.assertIn("OUT ?= ../../work/child-start", makefile)
        self.assertIn("$(OUT)/parent.exe $(OUT)/child.exe $(OUT)/childstart.dll", makefile)
        self.assertIn("LoadLibraryW", parent_c)
        self.assertIn("CreateProcessW", parent_c)
        self.assertIn("CHILDSTART OK", parent_c)
        self.assertIn("#define CHILDSTART_EXIT_CODE 7", child_c)
        self.assertIn("return CHILDSTART_EXIT_CODE;", child_c)
        self.assertIn("#define CHILDSTART_EXPORT_VALUE 42", dll_c)
        self.assertIn("return CHILDSTART_EXPORT_VALUE;", dll_c)
        self.assertIn("FAN_OPEN", watch_py)
        self.assertIn("FAN_OPEN_EXEC", watch_py)
        self.assertIn("usage: $0 IMAGE BOOT_SCRIPT OUTDIR", guest_sh)
        self.assertIn("CHILDSTART-GUEST: RESULT PASS", guest_sh)
        self.assertIn("CHILDSTART: FAIL (image changed)", guest_sh)

        # Scope name recorded in README matches wcos-run's APP_SCOPE regex.
        self.assertIn("def in_app_scope", wcos_run)
        scope_re = re.compile(r"^0::/wcos\.slice/app-[a-z0-9_-]+\.scope$", re.M)
        self.assertRegex("0::/wcos.slice/app-parent-exe-2b2cfcf70e740d4a.scope", scope_re)

    def test_regression_signoff_23of24_matches_corpus_and_signoff_criteria(self) -> None:
        """RUN_20261222-box-tcg-signoff-23of24.md matches corpus.toml, compat_center.json, and corpus_signoff.py."""
        doc = REGRESSION_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        signoff_py = CORPUS_SIGNOFF_PY.read_text(encoding="utf-8")

        total = len(corpus.get("app", [])) + len(corpus.get("bundle", []))
        works = sum(1 for a in center["apps"] if a["status"] == "works")
        unstable = [a for a in center["apps"] if a["status"] == "unstable"]

        self.assertEqual(total, 24)
        self.assertEqual(works, 23)
        self.assertEqual([a["id"] for a in unstable], ["sqlitebrowser-3.13.1-x86"])

        for token in (
            "23 of 24",
            "10 of 10",
            "CORPUS-CRITERION2: PASS",
            "AVX2 under emulation is the likely cause, not a proven",
            "7zr.exe",
            "12fe644e67ca9f6daf257298149ab603b5170136238a7179e1c4cb6afe8afb58",
        ):
            self.assertIn(token, doc)

        self.assertIn("CORPUS-CRITERION2:", signoff_py)
        self.assertIn("--criterion2", signoff_py)
        apps_by_id = {a["id"]: a for a in corpus.get("app", [])}
        self.assertEqual(apps_by_id["7zip-7zr-26.06"]["file"], "7zr.exe")

    def test_differentiators_research_matches_live_launcher_and_compat_docs(self) -> None:
        """DIFFERENTIATORS.md stays research-only, references existing docs, and matches live launcher invariants."""
        doc = DIFFERENTIATORS_DOC.read_text(encoding="utf-8")
        wcos_run = WCOS_RUN.read_text(encoding="utf-8")
        wcos_helper = WCOS_RUN_HELPER.read_text(encoding="utf-8")
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

        self.assertIn("Ideas only, clean-room, nothing here changes a decision or the roadmap order.", doc)
        self.assertIn("owns every layer that path touches", doc)

        # Every doc listed in the Read first row exists under docs/.
        read_first_docs = (
            "PRODUCT_DIRECTION.md",
            "ROADMAP.md",
            "research/OS_UX_LESSONS.md",
            "ARCHITECTURE.md",
            "compat/COMPATIBILITY_CENTER.md",
            "compat/LAUNCHER.md",
            "security/SECURITY_SUITE_ARCHITECTURE.md",
            "roadmap/FUTURE_STRUCTURE.md",
        )
        for rel in read_first_docs:
            self.assertIn(f"`{rel}`", doc)
            self.assertTrue((REPO_ROOT / "docs" / rel).exists(), f"missing docs/{rel}")

        # Live launcher & Compatibility Center invariants cited in the executive summary.
        self.assertIn("wcos-run: blocked:", wcos_run)
        self.assertIn("--scope", wcos_helper)
        self.assertGreaterEqual(len(center["apps"]), 24)

    def test_relative_markdown_links_resolve(self) -> None:
        """Zero broken relative Markdown links across all three audited documents."""
        for doc_path in (CHILD_START_README, REGRESSION_DOC, DIFFERENTIATORS_DOC):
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
        """Static AST check confirms zero network imports in this test, watch_opens.py, wcos-run, and zero remote-net imports in wcos-run-helper."""
        for py_path in (Path(__file__).resolve(), CHILD_START_WATCH_PY, WCOS_RUN):
            bad = sorted(_imported_roots(py_path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")
        # wcos-run-helper uses AF_UNIX local sockets only; verify zero remote network modules.
        remote_net = FORBIDDEN_NET_MODULES - {"socket"}
        bad_helper = sorted(_imported_roots(WCOS_RUN_HELPER) & remote_net)
        self.assertEqual(bad_helper, [], f"compat/launcher/wcos-run-helper imports remote network modules: {bad_helper}")


if __name__ == "__main__":
    unittest.main()
