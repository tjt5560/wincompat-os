#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity and SPDX contract for kernel/sysext/, kernel/M1_SPEC.md, and kernel/PHASE1_CLOSEOUT.md."""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSEXT_DIR = REPO_ROOT / "kernel/sysext"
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
DOC_PII_RE = re.compile(
    r"""(?:/home/(?!wcos-user\b|wcos-app\b)[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)
# Intentional future/runtime paths mentioned as not-yet-created in kernel/M1_SPEC.md
ALLOWED_FUTURE_REFS = frozenset({
    "kernel/patches/",
    "kernel/boot/work/VERSION",
})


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
    if parts[:2] == ["testing", "results"] and (REPO_ROOT / "testing").is_dir():
        if (REPO_ROOT / ".git").exists():
            ignored = subprocess.run(
                ["git", "check-ignore", "-q", "--", "testing/results/"],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            return ignored.returncode == 0
        ignore = REPO_ROOT / ".gitignore"
        return ignore.is_file() and any(
            rule.strip() in ("results/", "testing/results/", "/testing/results/")
            for rule in ignore.read_text(encoding="utf-8").splitlines()
        )
    return (REPO_ROOT / ref).exists()


class TestSysextM1SpecAndPhase1CloseoutParityContract(unittest.TestCase):
    def test_sysext_python_scripts_and_tests_spdx_mode_compile_and_zero_net(self) -> None:
        scripts = (
            SYSEXT_DIR / "build-gpu-sysext.py",
            SYSEXT_DIR / "verify-gpu-sysext.py",
        )
        tests = sorted((SYSEXT_DIR / "tests").glob("test_*.py"))
        self.assertGreaterEqual(len(tests), 4)

        for path in (*scripts, *tests):
            rel = path.relative_to(REPO_ROOT).as_posix()
            txt = path.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], f"{rel}: missing SPDX")
            if txt.startswith("#!"):
                self.assertTrue(os.access(path, os.X_OK), f"{rel}: shebang file must be 0755")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)

    def test_sysext_scripts_fail_closed_and_redact_user_paths_offline(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        secret_path = "/home/alice/private-gpu-dir"

        for script_name, extra in (
            ("build-gpu-sysext.py", ["--driver-family", "nvidia-open", "--kernel-release", "7.3.9-wcos", "--modules-dir", secret_path, "--out", "/tmp/nonexistent-wcos-sysext.raw"]),
            ("verify-gpu-sysext.py", ["--expected-kernel-release", "7.3.9-wcos", secret_path]),
        ):
            res = subprocess.run(
                ["python3", str(SYSEXT_DIR / script_name), *extra],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(res.returncode, 0, f"{script_name} must fail closed on missing path")
            combined = res.stdout + res.stderr
            self.assertNotIn("alice", combined, f"{script_name} leaked username in output: {combined}")

    def test_sysext_readme_m1_spec_and_phase1_closeout_spdx_links_and_parity(self) -> None:
        docs = (
            SYSEXT_DIR / "README.md",
            REPO_ROOT / "kernel/M1_SPEC.md",
            REPO_ROOT / "kernel/PHASE1_CLOSEOUT.md",
        )
        for doc in docs:
            rel = doc.relative_to(REPO_ROOT).as_posix()
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"{rel}: missing SPDX")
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
                if ref in ALLOWED_FUTURE_REFS:
                    continue
                self.assertTrue(_doc_repo_path_valid(ref), f"{rel}: broken repo path {ref}")

        readme = (SYSEXT_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("build-gpu-sysext.py", readme)
        self.assertIn("verify-gpu-sysext.py", readme)

        m1 = (REPO_ROOT / "kernel/M1_SPEC.md").read_text(encoding="utf-8")
        for token in ("kernel/config/wcos.config", "/dev/ntsync", "WCOS-BOOT-OK"):
            self.assertIn(token, m1)

        closeout = (REPO_ROOT / "kernel/PHASE1_CLOSEOUT.md").read_text(encoding="utf-8")
        self.assertIn("Phase 1", closeout)


if __name__ == "__main__":
    unittest.main()
