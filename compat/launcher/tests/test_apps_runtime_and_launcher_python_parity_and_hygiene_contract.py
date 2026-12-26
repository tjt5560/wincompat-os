#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/apps/ runtime and compat/launcher/ Python parity & hygiene.

Verifies:
1. 100% SPDX coverage across all comment-capable tracked files in compat/apps/
   (excl. tests/) and compat/launcher/ (excl. tests/) (MPL-2.0, or one of the
   12 approved legacy MIT files).
2. Clean py_compile -W error::SyntaxWarning across all Python modules/scripts,
   clean bash -n / sh -n across all shell scripts, and 0755 mode on every
   shebang script.
3. Zero outbound network imports in Python, zero leaked box host paths or
   broken relative Markdown links, and exact 24-app cross-reference parity
   across corpus.toml, compat_center.json, gen_compat_center.py --check,
   docs/compat/COMPATIBILITY_LIST.md, and docs/compat/COMPATIBILITY_STATUS.md.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

APPROVED_LEGACY_MIT = frozenset({
    "compat/apps/desktop/guest_npp.py",
    "compat/apps/desktop/npp_desktop_test.py",
    "compat/apps/gate_installer/guest_installer_gate.py",
    "compat/apps/gate_installer/installer_gate_test.py",
    "compat/launcher/guest/child-start/Makefile",
    "compat/launcher/guest/child-start/child.c",
    "compat/launcher/guest/child-start/childstart.c",
    "compat/launcher/guest/child-start/guest-root/usr/local/sbin/wcos-child-start",
    "compat/launcher/guest/child-start/parent.c",
    "compat/launcher/guest/child-start/watch_opens.py",
    "compat/launcher/guest/launch-scan-units/usr/local/sbin/wcos-launch-scan",
    "compat/launcher/guest/phase1-scopes-units/usr/local/sbin/wcos-phase1-scopes",
})

FORBIDDEN_NET_TOP = frozenset({
    "urllib3", "http", "requests", "httpx", "aiohttp",
    "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc", "ssl",
})

HOST_BOX_PATH = "/home/" + "box"


def _list_runtime_files() -> list[str]:
    if (REPO_ROOT / ".git").exists():
        raw = subprocess.check_output(
            ["git", "ls-files", "compat/apps", "compat/launcher"],
            cwd=REPO_ROOT,
            text=True,
        ).splitlines()
        return sorted(
            f for f in raw
            if not f.startswith("compat/apps/tests/")
            and not f.startswith("compat/launcher/tests/")
        )
    found: list[str] = []
    for base_rel in ("compat/apps", "compat/launcher"):
        base = REPO_ROOT / base_rel
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or "__pycache__" in p.parts:
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(("compat/apps/tests/", "compat/launcher/tests/")):
                continue
            found.append(rel)
    return sorted(found)


class TestAppsRuntimeAndLauncherPythonParityContract(unittest.TestCase):
    def test_spdx_syntax_and_executable_modes(self) -> None:
        files = _list_runtime_files()
        self.assertGreaterEqual(len(files), 70)

        py_files: list[str] = []
        sh_files: list[tuple[str, str]] = []

        for rel in files:
            if rel.endswith((".exe", ".png", ".jpg", ".bin", ".zip")):
                continue
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            head = "\n".join(txt.splitlines()[:10])

            if not rel.endswith((".json", ".sha256")):
                m = re.search(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-]+)", head)
                self.assertIsNotNone(m, f"{rel} missing SPDX-License-Identifier")
                lic = m.group(1)
                if rel in APPROVED_LEGACY_MIT:
                    self.assertIn(lic, ("MIT", "MPL-2.0"), f"{rel} unexpected SPDX {lic}")
                else:
                    self.assertEqual(lic, "MPL-2.0", f"{rel} must use MPL-2.0 (got {lic})")

            first = txt.splitlines()[0] if txt.splitlines() else ""
            if first.startswith("#!"):
                self.assertTrue(
                    bool(p.stat().st_mode & 0o111),
                    f"{rel} has shebang {first!r} but is not executable",
                )

            is_py = rel.endswith(".py") or ("python" in first and first.startswith("#!"))
            is_sh = rel.endswith(".sh") or ("sh" in first and first.startswith("#!") and not is_py)
            if is_py:
                py_files.append(rel)
            elif is_sh:
                sh_files.append((rel, "bash" if "bash" in first else "sh"))

        self.assertGreaterEqual(len(py_files), 39)
        self.assertGreaterEqual(len(sh_files), 6)

        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HOME"] = "/nonexistent"
        r = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *py_files],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"py_compile failed: {r.stderr}")

        for rel, shell_bin in sh_files:
            sr = subprocess.run(
                [shell_bin, "-n", str(REPO_ROOT / rel)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sr.returncode, 0, f"{shell_bin} -n failed for {rel}: {sr.stderr}")

    def test_zero_outbound_network_zero_pii_and_markdown_links(self) -> None:
        files = _list_runtime_files()

        for rel in files:
            if rel.endswith((".exe", ".png", ".jpg", ".bin", ".zip")):
                continue
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            self.assertNotIn(HOST_BOX_PATH, txt, f"{rel} contains leaked box host path")

            first = txt.splitlines()[0] if txt.splitlines() else ""
            if rel.endswith(".py") or ("python" in first and first.startswith("#!")):
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertNotIn(
                                top, FORBIDDEN_NET_TOP,
                                f"{rel}:{node.lineno} imports forbidden network module {alias.name}",
                            )
                            self.assertNotEqual(
                                alias.name, "urllib.request",
                                f"{rel}:{node.lineno} imports urllib.request",
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(
                            top, FORBIDDEN_NET_TOP,
                            f"{rel}:{node.lineno} imports from forbidden network module {node.module}",
                        )
                        self.assertFalse(
                            node.module.startswith("urllib.request"),
                            f"{rel}:{node.lineno} imports from urllib.request",
                        )

            if rel.endswith(".md"):
                for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                    if lnk.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target = lnk.split("#", 1)[0]
                    if target:
                        self.assertTrue(
                            (p.parent / target).exists(),
                            f"{rel} has broken relative link: {lnk}",
                        )

    def test_corpus_and_compatibility_list_cross_reference_parity(self) -> None:
        corpus_path = REPO_ROOT / "compat/apps/corpus.toml"
        center_path = REPO_ROOT / "compat/apps/compat_center.json"
        list_doc = REPO_ROOT / "docs/compat/COMPATIBILITY_LIST.md"
        status_doc = REPO_ROOT / "docs/compat/COMPATIBILITY_STATUS.md"

        for req in (corpus_path, center_path, list_doc, status_doc):
            self.assertTrue(req.is_file(), f"Missing required compat artifact: {req}")

        with corpus_path.open("rb") as fh:
            corpus = tomllib.load(fh)
        apps = corpus.get("app", [])
        bundles = corpus.get("bundle", [])
        all_entries = [*apps, *bundles]
        self.assertEqual(len(apps), 15)
        self.assertEqual(len(bundles), 9)
        self.assertEqual(len(all_entries), 24)

        corpus_ids = {e["id"] for e in all_entries}
        center = json.loads(center_path.read_text(encoding="utf-8"))
        center_entries = center.get("apps", [])
        self.assertEqual({e["id"] for e in center_entries}, corpus_ids)

        list_txt = list_doc.read_text(encoding="utf-8")
        status_txt = status_doc.read_text(encoding="utf-8")
        for app_id in sorted(corpus_ids):
            self.assertIn(app_id, list_txt, f"{app_id} missing from docs/compat/COMPATIBILITY_LIST.md")
            self.assertIn(app_id, status_txt, f"{app_id} missing from docs/compat/COMPATIBILITY_STATUS.md")

        # Offline gen_compat_center.py --check under HOME=/nonexistent env -u PYTHONPATH
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "compat/apps/gen_compat_center.py"), "--check"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"gen_compat_center.py --check failed: {r.stdout} {r.stderr}")


if __name__ == "__main__":
    unittest.main()
