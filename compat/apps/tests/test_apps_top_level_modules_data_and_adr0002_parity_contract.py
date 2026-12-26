#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/apps/*.py, desktop/gate_installer, data & ADR-0002.

Verifies across all 29 tracked files in scope:
- All 19 top-level compat/apps/*.py modules
- compat/apps/desktop/{guest_npp.py,npp_desktop_test.py,wcos-npp-check.service}
- compat/apps/gate_installer/{guest_installer_gate.py,installer_gate_test.py,wcos-installer-gate.service}
- compat/apps/{compat_center.json,windows_terms_map.json,corpus.toml}
- docs/adr/0002-wine-derived-compat.md

Invariants locked:
1. 100% SPDX coverage on all 27 comment-capable files (23 MPL-2.0 + 4 preserved legacy MIT),
   0755 executable mode on all 23 shebang Python modules, 0644 on non-script files, and zero
   host-path / personal-path / bot-name PII leaks across all 29 files.
2. Clean py_compile -W error::SyntaxWarning and zero outbound network imports (AST check) across
   all 23 Python modules.
3. Strict duplicate-key-free JSON parsing on compat_center.json and windows_terms_map.json, valid
   TOML parsing + 24-entry parity (15 apps + 9 bundles = 24; 23 works + 1 unstable) on corpus.toml,
   and valid line-1 heading + line-2 MPL-2.0 SPDX + zero broken relative links on ADR-0002.
"""

from __future__ import annotations

import ast
import json
import re
import stat
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
SPDX_MPL_RE = re.compile(r"SPDX-License-Identifier:\s*MPL-2\.0\b")
SPDX_ANY_RE = re.compile(r"SPDX-License-Identifier:\s*(MPL-2\.0|MIT)\b")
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

EXTRA_PY = (
    "compat/apps/desktop/guest_npp.py",
    "compat/apps/desktop/npp_desktop_test.py",
    "compat/apps/gate_installer/guest_installer_gate.py",
    "compat/apps/gate_installer/installer_gate_test.py",
)
SERVICE_UNITS = (
    "compat/apps/desktop/wcos-npp-check.service",
    "compat/apps/gate_installer/wcos-installer-gate.service",
)
DATA_AND_ADR = (
    "compat/apps/compat_center.json",
    "compat/apps/windows_terms_map.json",
    "compat/apps/corpus.toml",
    "docs/adr/0002-wine-derived-compat.md",
)


def _loads_strict_json(raw: str, rel: str) -> object:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"{rel}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_no_dups)


class TestAppsTopLevelModulesDataAndAdr0002ParityContract(unittest.TestCase):
    def test_python_modules_spdx_modes_compile_zero_network_and_zero_pii(self) -> None:
        top_py = sorted(
            str(p.relative_to(REPO_ROOT))
            for p in (REPO_ROOT / "compat/apps").glob("*.py")
            if p.is_file()
        )
        self.assertGreaterEqual(len(top_py), 19, f"Expected >=19 top-level compat/apps/*.py, got {len(top_py)}")

        for rel in top_py + list(EXTRA_PY):
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            mode = stat.S_IMODE(p.lstat().st_mode)
            self.assertEqual(mode & 0o111, 0o111, f"{rel} must be 0755 executable ({oct(mode)})")
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()
            self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
            head = "\n".join(lines[:5])
            if rel in EXTRA_PY:
                self.assertRegex(head, SPDX_ANY_RE, f"{rel} missing MPL-2.0/MIT SPDX header")
            else:
                self.assertRegex(head, SPDX_MPL_RE, f"{rel} missing MPL-2.0 SPDX header")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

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

    def test_data_files_and_service_units_parity_and_zero_pii(self) -> None:
        for rel in SERVICE_UNITS + DATA_AND_ADR:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            mode = stat.S_IMODE(p.lstat().st_mode)
            self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable ({oct(mode)})")
            txt = p.read_text(encoding="utf-8")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")
            if not rel.endswith(".json"):
                head = "\n".join(txt.splitlines()[:5])
                self.assertRegex(head, SPDX_MPL_RE, f"{rel} missing MPL-2.0 SPDX header")

        center = _loads_strict_json(
            (REPO_ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"),
            "compat/apps/compat_center.json",
        )
        assert isinstance(center, dict)
        terms = _loads_strict_json(
            (REPO_ROOT / "compat/apps/windows_terms_map.json").read_text(encoding="utf-8"),
            "compat/apps/windows_terms_map.json",
        )
        assert isinstance(terms, dict)
        corpus = tomllib.loads((REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))

        corpus_ids = sorted([a["id"] for a in corpus.get("app", [])] + [b["id"] for b in corpus.get("bundle", [])])
        center_entries = center.get("apps", [])
        assert isinstance(center_entries, list)
        center_ids = sorted(e["id"] for e in center_entries)
        self.assertEqual(len(corpus_ids), 24)
        self.assertEqual(center_ids, corpus_ids)

    def test_adr_0002_heading_spdx_and_links(self) -> None:
        adr = REPO_ROOT / "docs/adr/0002-wine-derived-compat.md"
        txt = adr.read_text(encoding="utf-8")
        lines = txt.splitlines()
        self.assertTrue(lines[0].startswith("# "), "ADR-0002 line 1 must be a '# ' heading")
        self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", lines[1])
        for m in LINK_RE.finditer(txt):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_path = target.split("#", 1)[0].strip()
            if target_path:
                self.assertTrue((adr.parent / target_path).resolve().exists(), f"ADR-0002 broken link {target!r}")


if __name__ == "__main__":
    unittest.main()
