#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for AppDB generator/checks, CI fuzz wrappers, and PR template.

Covers:
  - testing/appdb/checks.toml
  - testing/appdb/gen_list.py
  - testing/ci/fuzz.sh
  - testing/ci/python_fuzz.sh
  - .github/pull_request_template.md
"""

from __future__ import annotations

import ast
import json
import py_compile
import re
import stat
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECKS_TOML = REPO_ROOT / "testing" / "appdb" / "checks.toml"
GEN_LIST_PY = REPO_ROOT / "testing" / "appdb" / "gen_list.py"
FUZZ_SH = REPO_ROOT / "testing" / "ci" / "fuzz.sh"
PYTHON_FUZZ_SH = REPO_ROOT / "testing" / "ci" / "python_fuzz.sh"
PR_TEMPLATE = REPO_ROOT / ".github" / "pull_request_template.md"
CORPUS_TOML = REPO_ROOT / "compat" / "apps" / "corpus.toml"

EXEC_TARGETS = (GEN_LIST_PY, FUZZ_SH, PYTHON_FUZZ_SH)
ALL_TARGETS = (CHECKS_TOML, GEN_LIST_PY, FUZZ_SH, PYTHON_FUZZ_SH, PR_TEMPLATE)

FORBIDDEN_NETWORK_MODULES = frozenset(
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

URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestAppdbFuzzAndPrTemplateContract(unittest.TestCase):
    def test_executable_bits_syntax_spdx_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        for path in (*EXEC_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(executable=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                self.assertTrue(
                    path.stat().st_mode & stat.S_IXUSR,
                    f"{rel} must be executable",
                )

        spdx_map = {
            GEN_LIST_PY: "MIT",
            FUZZ_SH: "MIT",
            PYTHON_FUZZ_SH: "MIT",
            this_file: "MPL-2.0",
        }
        for path, spdx_id in spdx_map.items():
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(spdx=rel):
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
                self.assertIn(
                    f"SPDX-License-Identifier: {spdx_id}",
                    head,
                    f"Expected SPDX-License-Identifier: {spdx_id} in {rel}",
                )

        for sh_path in (FUZZ_SH, PYTHON_FUZZ_SH):
            rel = str(sh_path.relative_to(REPO_ROOT))
            with self.subTest(bash_syntax=rel):
                cp = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)

        for py_path in (GEN_LIST_PY, this_file):
            rel = str(py_path.relative_to(REPO_ROOT))
            with self.subTest(py=rel):
                py_compile.compile(str(py_path), doraise=True)
                net = _imported_roots(py_path) & FORBIDDEN_NETWORK_MODULES
                self.assertEqual(net, set(), f"Forbidden network imports in {rel}: {net}")

    def test_appdb_checks_toml_and_gen_list_contract(self) -> None:
        with CHECKS_TOML.open("rb") as fh:
            checks_data = tomllib.load(fh)
        mapping = checks_data.get("map", {})
        self.assertIsInstance(mapping, dict)
        self.assertGreaterEqual(len(mapping), 10)

        with CORPUS_TOML.open("rb") as fh:
            corpus_data = tomllib.load(fh)
        corpus_ids = {
            entry["id"]
            for entry in corpus_data.get("app", []) + corpus_data.get("bundle", [])
            if "id" in entry
        }
        for app_id, check_names in mapping.items():
            self.assertIn(app_id, corpus_ids, f"Mapped app {app_id!r} not found in corpus.toml")
            self.assertIsInstance(check_names, list)
            self.assertTrue(check_names and all(isinstance(c, str) and c for c in check_names))

        cp_help = subprocess.run(
            [sys.executable, str(GEN_LIST_PY), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(cp_help.returncode, 0, msg=cp_help.stdout + cp_help.stderr)
        for flag in ("--corpus", "--map", "--results-dir", "--run", "--json", "--out", "--check"):
            self.assertIn(flag, cp_help.stdout)

        cp_json = subprocess.run(
            [sys.executable, str(GEN_LIST_PY), "--results-dir", "/nonexistent/wcos-appdb-empty", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(cp_json.returncode, 0, msg=cp_json.stdout + cp_json.stderr)
        doc = json.loads(cp_json.stdout)
        self.assertIsNone(doc["source"])
        self.assertGreaterEqual(len(doc["apps"]), 10)

        cp_missing = subprocess.run(
            [
                sys.executable,
                str(GEN_LIST_PY),
                "--results-dir",
                "/nonexistent/wcos-appdb-empty",
                "--run",
                "nonexistent-run",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(cp_missing.returncode, 2, msg=cp_missing.stdout + cp_missing.stderr)

    def test_fuzz_and_python_fuzz_scripts_contract(self) -> None:
        fuzz_text = FUZZ_SH.read_text(encoding="utf-8")
        pyfuzz_text = PYTHON_FUZZ_SH.read_text(encoding="utf-8")
        for text, name in ((fuzz_text, "fuzz.sh"), (pyfuzz_text, "python_fuzz.sh")):
            self.assertIn("#!/usr/bin/env bash", text, name)
            self.assertIn("set -euo pipefail", text, name)
            self.assertIn("exit 77", text, name)
            self.assertIn("exit 2", text, name)

        cp_f_bad = subprocess.run(
            ["bash", str(FUZZ_SH), "notanumber"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_f_bad.returncode, 2, msg=cp_f_bad.stdout + cp_f_bad.stderr)

        cp_p_bad = subprocess.run(
            ["bash", str(PYTHON_FUZZ_SH), "notanumber"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(cp_p_bad.returncode, 2, msg=cp_p_bad.stdout + cp_p_bad.stderr)

        cp_p_skip = subprocess.run(
            ["bash", str(PYTHON_FUZZ_SH), "1"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={"PATH": "/usr/bin:/bin", "WCOS_FUZZ_VENV": "/nonexistent/wcos-fuzz-venv"},
        )
        self.assertEqual(cp_p_skip.returncode, 77, msg=cp_p_skip.stdout + cp_p_skip.stderr)
        self.assertIn("SKIP:", cp_p_skip.stdout)

        self.assertTrue((REPO_ROOT / "compat" / "peloader").is_dir())
        self.assertTrue((REPO_ROOT / "testing" / "ci" / "hypothesis_check.py").is_file())
        targets_block = re.search(r"TARGETS=\((.*?)\)", pyfuzz_text, re.S)
        self.assertIsNotNone(targets_block, "Missing TARGETS array in python_fuzz.sh")
        target_paths = targets_block.group(1).split()
        self.assertGreaterEqual(len(target_paths), 8)
        for rel in target_paths:
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing fuzz target referenced by python_fuzz.sh: {rel}")

    def test_pr_template_clean_room_dco_and_provenance_contract(self) -> None:
        self.assertTrue((REPO_ROOT / "docs" / "CLEAN_ROOM_AND_IP_GUIDELINES.md").is_file())
        text = PR_TEMPLATE.read_text(encoding="utf-8")
        for marker in (
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
            "## What and why",
            "## Areas touched",
            "## Test evidence",
            "`make test`",
            "`make smoke`",
            "`make smoke-all`",
            "## Provenance",
            "## Certifications",
            "Signed-off-by:",
            "Developer Certificate of Origin 1.1",
            "**Originality:**",
            "**Taint:**",
            "No Microsoft assets",
            "## Reviewer checks",
        ):
            self.assertIn(marker, text, f"Missing {marker!r} in .github/pull_request_template.md")

    def test_zero_secrets_pii_and_url_hygiene(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            with self.subTest(hygiene=rel):
                self.assertEqual(
                    secret_leak_audit.scan_text_for_secrets(text, rel),
                    [],
                    f"Secret finding in {rel}",
                )
                for label, rx in patterns:
                    self.assertIsNone(
                        re.search(rx, text, re.IGNORECASE),
                        f"Privacy lint pattern {label!r} matched in {rel}",
                    )
                if path != this_file:
                    self.assertIsNone(URL_SCHEME_RE.search(text), f"Hardcoded URL found in {rel}")


if __name__ == "__main__":
    unittest.main()
