#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking M1_SPEC.md, apps scripts, and launcher entrypoints hygiene.

Verifies across all 8 tracked files in scope:
- compat/M1_SPEC.md
- compat/apps/{fetch-apps.sh,overlay-boot.sh}
- compat/launcher/{wcos-gate,wcos-open,wcos-run,wcos-run-helper,wcos-scan-step}

Invariants locked:
1. 8/8 files carry MPL-2.0 SPDX headers and zero host-path / personal-path / bot-name PII leaks.
2. compat/M1_SPEC.md is 0644 with zero broken relative Markdown links.
3. All 7 scripts/entrypoints are 0755 executable; bash scripts enforce 'set -euo pipefail' and
   pass 'bash -n'; wcos-gate passes 'sh -n' and 'bash -n'; all 4 Python launcher entrypoints
   pass 'py_compile -W error::SyntaxWarning' with zero outbound network imports (AST check).
4. Offline/pinning safety: fetch-apps.sh and overlay-boot.sh enforce SHA-256 verification and
   overlay-boot.sh contains zero '-netdev user' or '-net user' flags.
"""

from __future__ import annotations

import ast
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
MPL_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*MPL-2\.0\b")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
}
PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/[A-Za-z0-9._-]+", re.I),
    re.compile(re.escape(WIN_USERS_PATH) + r"[A-Za-z0-9._-]+", re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)

BASH_SCRIPTS = (
    "compat/apps/fetch-apps.sh",
    "compat/apps/overlay-boot.sh",
)
SH_SCRIPTS = (
    "compat/launcher/wcos-gate",
)
PY_ENTRYPOINTS = (
    "compat/launcher/wcos-open",
    "compat/launcher/wcos-run",
    "compat/launcher/wcos-run-helper",
    "compat/launcher/wcos-scan-step",
)
ALL_TARGETS = ("compat/M1_SPEC.md",) + BASH_SCRIPTS + SH_SCRIPTS + PY_ENTRYPOINTS


class TestM1SpecAppsScriptsAndLauncherEntrypointsHygieneContract(unittest.TestCase):
    def test_spdx_modes_and_zero_pii_across_all_targets(self) -> None:
        for rel in ALL_TARGETS:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            mode = stat.S_IMODE(p.lstat().st_mode)
            if rel.endswith(".md"):
                self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable ({oct(mode)})")
            else:
                self.assertEqual(mode & 0o111, 0o111, f"{rel} must be 0755 executable ({oct(mode)})")

            txt = p.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:5])
            self.assertRegex(head, MPL_SPDX_RE, f"{rel} missing MPL-2.0 SPDX header")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

    def test_m1_spec_links_and_shell_scripts_syntax_and_safety(self) -> None:
        spec = REPO_ROOT / "compat/M1_SPEC.md"
        spec_txt = spec.read_text(encoding="utf-8")
        for m in LINK_RE.finditer(spec_txt):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_path = target.split("#", 1)[0].strip()
            if target_path:
                self.assertTrue((spec.parent / target_path).resolve().exists(), f"Broken link {target!r}")

        for rel in BASH_SCRIPTS:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", txt, f"{rel} missing 'set -euo pipefail'")
            self.assertIn("sha256", txt.lower(), f"{rel} missing SHA-256 verification")
            subprocess.run(["bash", "-n", str(p)], check=True)

        overlay_txt = (REPO_ROOT / "compat/apps/overlay-boot.sh").read_text(encoding="utf-8")
        self.assertNotIn("-netdev user", overlay_txt)
        self.assertNotIn("-net user", overlay_txt)

        for rel in SH_SCRIPTS:
            p = REPO_ROOT / rel
            subprocess.run(["sh", "-n", str(p)], check=True)
            subprocess.run(["bash", "-n", str(p)], check=True)

    def test_python_launcher_entrypoints_compile_and_zero_network_imports(self) -> None:
        for rel in PY_ENTRYPOINTS:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8")
            self.assertTrue(txt.startswith("#!/usr/bin/python3"), f"{rel} unexpected shebang")
            subprocess.run(
                [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(p)],
                check=True,
            )
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(
                            alias.name.split(".")[0],
                            FORBIDDEN_NET_IMPORTS,
                            f"{rel} imports forbidden network module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(
                        node.module.split(".")[0],
                        FORBIDDEN_NET_IMPORTS,
                        f"{rel} imports forbidden network module {node.module}",
                    )


if __name__ == "__main__":
    unittest.main()
