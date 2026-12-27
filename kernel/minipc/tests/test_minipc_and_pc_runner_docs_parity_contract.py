#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity & SPDX contract for kernel/minipc/, docs/MINI_PC_TESTING.md, and docs/pc-runner/."""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MINIPC_DIR = REPO_ROOT / "kernel/minipc"
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
    "socket",
})
FORBIDDEN_SH_NET_RE = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b")
HOST_BOX_RE = re.compile(r"/home/" + r"box\b")
DOC_PII_RE = re.compile(
    r"""(?:/home/(?!wcos-user\b|wcos-app\b|wcos\b)[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)


def _doc_repo_path_valid(ref: str) -> bool:
    """Require source paths to exist; allow absent generated output under ignored work directories."""
    parts = ref.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if "work" in parts[1:]:
        idx = parts.index("work", 1)
        parent = REPO_ROOT.joinpath(*parts[:idx])
        if not parent.is_dir():
            return False
        generated = "/".join(parts[:idx + 1]) + "/"
        if (REPO_ROOT / ".git").exists():
            ignored = subprocess.run(
                ["git", "check-ignore", "-q", "--", generated],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            return ignored.returncode == 0
        # Source archives have no Git metadata; read the same ignore files directly.
        for directory in [REPO_ROOT, *[REPO_ROOT.joinpath(*parts[:i]) for i in range(1, idx + 1)]]:
            ignore = directory / ".gitignore"
            if ignore.is_file():
                relative = "/".join(parts[len(directory.relative_to(REPO_ROOT).parts):idx + 1]) + "/"
                rules = ignore.read_text(encoding="utf-8").splitlines()
                if any(rule.strip() in ("work/", relative, "/" + relative) for rule in rules):
                    return True
        return False
    return (REPO_ROOT / ref).exists()


class TestMinipcAndPcRunnerDocsParityContract(unittest.TestCase):
    def test_minipc_scripts_and_tests_spdx_syntax_offline_and_zero_net(self) -> None:
        sh_files = (
            MINIPC_DIR / "make-bundle.sh",
            MINIPC_DIR / "run-wcos.sh",
            MINIPC_DIR / "tests/test-run-wcos.sh",
        )
        for p in sh_files:
            rel = p.relative_to(REPO_ROOT).as_posix()
            txt = p.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], rel)
            self.assertTrue(os.access(p, os.X_OK), f"{rel}: must be 0755")
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{rel}: bash -n failed: {res.stderr}")
            self.assertIsNone(FORBIDDEN_SH_NET_RE.search(txt), f"{rel}: outbound network command")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")

        for name in ("make-bundle.sh", "run-wcos.sh"):
            txt = (MINIPC_DIR / name).read_text(encoding="utf-8")
            self.assertIn("#gI'", txt, f"{name}: must use case-insensitive #gI PII scrub")
        self.assertIn("-nic none", (MINIPC_DIR / "run-wcos.sh").read_text(encoding="utf-8"))

        for name in ("run-wcos.ps1", "setup-check.ps1"):
            p = MINIPC_DIR / name
            txt = p.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], name)
            self.assertIn("Set-StrictMode", txt, f"{name}: missing Set-StrictMode")
            self.assertIsNone(FORBIDDEN_SH_NET_RE.search(txt), f"{name}: outbound network command")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{name}: leaked host path")
        self.assertRegex(
            (MINIPC_DIR / "run-wcos.ps1").read_text(encoding="utf-8"),
            r"""['"]-nic['"],\s*['"]none['"]""",
        )

        self.assertIn(
            "# SPDX-License-Identifier: MPL-2.0",
            (MINIPC_DIR / ".gitignore").read_text(encoding="utf-8")[:200],
        )

        py_tests = sorted((MINIPC_DIR / "tests").glob("test_*.py"))
        self.assertGreaterEqual(len(py_tests), 2)
        for p in py_tests:
            rel = p.relative_to(REPO_ROOT).as_posix()
            txt = p.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], rel)
            if txt.startswith("#!"):
                self.assertTrue(os.access(p, os.X_OK), f"{rel}: must be 0755")
            py_compile.compile(str(p), doraise=True)
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        self.assertNotIn(a.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)

    def test_minipc_shell_scripts_fail_closed_and_scrub_user_paths_offline(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        secret_dir = "/home/alice/private-bundle"
        res = subprocess.run(
            ["bash", str(MINIPC_DIR / "run-wcos.sh"), "--bundle", secret_dir, "boot"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertNotEqual(res.returncode, 0, "run-wcos.sh must fail closed on missing bundle")
        combined = res.stdout + res.stderr
        self.assertNotIn("alice", combined, f"run-wcos.sh leaked username: {combined}")

    def test_minipc_and_pc_runner_docs_spdx_links_and_privacy_parity(self) -> None:
        docs = (
            MINIPC_DIR / "README.md",
            REPO_ROOT / "docs/MINI_PC_TESTING.md",
            REPO_ROOT / "docs/pc-runner/INSTALL_LOG.md",
            REPO_ROOT / "docs/pc-runner/QUEUE.md",
        )
        for doc in docs:
            rel = doc.relative_to(REPO_ROOT).as_posix()
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:250], f"{rel}: missing SPDX")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")
            self.assertIsNone(DOC_PII_RE.search(txt), f"{rel}: hardcoded user-profile path")
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if link.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = link.split("#", 1)[0]
                if target:
                    self.assertTrue((doc.parent / target).exists(), f"{rel}: broken link {link}")
            for ref in re.findall(
                r"`((?:kernel|compat|security|shell|testing|docs|drivers)/[A-Za-z0-9._/\-]+)`",
                txt,
            ):
                self.assertTrue(_doc_repo_path_valid(ref), f"{rel}: broken repo path {ref}")

        readme = (MINIPC_DIR / "README.md").read_text(encoding="utf-8")
        for token in ("make-bundle.sh", "run-wcos.sh", "run-wcos.ps1", "setup-check.ps1"):
            self.assertIn(token, readme)


if __name__ == "__main__":
    unittest.main()
