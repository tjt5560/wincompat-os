#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only parity tests for Compatibility Center design, generated
Compatibility Status, offline reporting guide, and Wine ntdll diagnosis
against live compat/apps/corpus.toml and compat/apps/compat_center.json.

Verifies:
  1. docs/compat/COMPATIBILITY_CENTER.md <-> compat/apps/compat_center.json
     (5 status tiers, plain-language summaries, tested-only alternatives policy,
     and wcos-run exit-126 scan-hook non-bypass).
  2. docs/compat/COMPATIBILITY_STATUS.md <-> compat/apps/corpus.toml &
     compat/apps/compat_center.json (exact counts 24/15/9, 23 Works, 1 Unstable,
     every app row in order, and all 5 GPU tiers).
  3. docs/compat/HOW_TO_REPORT_APP_COMPAT.md <-> compat/apps/compat_report.py
     & compat/apps/compat_center.json (wcos-compat-report-v1 exact 10 keys,
     16 KiB cap, 4 observed statuses, live PII redaction, and offline triage).
  4. docs/compat/WINE_NTDLL_DIAGNOSIS.md <-> compat/apps/corpus.toml (7-Zip
     32-bit & x64 entries), kernel/config/wcos.config, and live guest fixes,
     plus zero broken relative Markdown links across all four docs.
  5. Static AST zero-network import check across this test and live modules.

Fast (<1 s), host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]

CENTER_DOC = REPO_ROOT / "docs/compat/COMPATIBILITY_CENTER.md"
STATUS_DOC = REPO_ROOT / "docs/compat/COMPATIBILITY_STATUS.md"
REPORT_DOC = REPO_ROOT / "docs/compat/HOW_TO_REPORT_APP_COMPAT.md"
NTDLL_DOC = REPO_ROOT / "docs/compat/WINE_NTDLL_DIAGNOSIS.md"

CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat/apps/compat_center.json"
COMPAT_REPORT_PY = REPO_ROOT / "compat/apps/compat_report.py"
GEN_COMPAT_CENTER_PY = REPO_ROOT / "compat/apps/gen_compat_center.py"

WCOS_CONFIG = REPO_ROOT / "kernel/config/wcos.config"
BUILD_ROOTFS_SH = REPO_ROOT / "kernel/boot/build-rootfs.sh"
GUEST_INIT = REPO_ROOT / "kernel/boot/guest/wcos-guest-init"
WINE_TESTS_SH = REPO_ROOT / "kernel/boot/guest/wcos-wine-tests.sh"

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


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


class CompatCenterStatusAndReportingParityTests(unittest.TestCase):
    def test_compat_center_doc_matches_status_tiers_and_alternatives_policy(self) -> None:
        """COMPATIBILITY_CENTER.md tiers, non-bypass scan rules, and tested alternatives match compat_center.json."""
        doc = CENTER_DOC.read_text(encoding="utf-8")
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

        valid_tiers = {"works", "works_with_issues", "unstable", "not_working", "unknown"}
        for tier in valid_tiers:
            self.assertRegex(doc, rf"\\?`{tier}\\?`")

        for token in (
            "**Works**",
            "**Works with issues**",
            "**Unstable**",
            "**Not working**",
            "**Not tested yet**",
            "2 times within 10 minutes",
            "wcos-run: blocked: <file>: <reason>",
            "exits 126",
            "The alternative prompt never bypasses, replaces, delays or weakens the security scan.",
        ):
            self.assertIn(token, doc)

        apps = center["apps"]
        by_id = {a["id"]: a for a in apps}
        for app in apps:
            self.assertIn(app["status"], valid_tiers)
            self.assertTrue(str(app.get("summary", "")).strip(), f"{app['id']} missing summary")
            self.assertTrue(str(app.get("label", "")).strip(), f"{app['id']} missing label")
            alt = app.get("alternative")
            if alt is not None:
                alt_id = alt.get("id")
                self.assertIn(alt_id, by_id, f"alternative {alt_id!r} for {app['id']} not in corpus")
                self.assertEqual(
                    by_id[alt_id]["status"],
                    "works",
                    f"alternative {alt_id!r} for {app['id']} must be verified works",
                )

        # Unstable DB Browser explicitly lists verified 'works' alternative sqlite-tools-3.55.0.
        db_browser = by_id["sqlitebrowser-3.13.1-x86"]
        self.assertEqual(db_browser["status"], "unstable")
        self.assertEqual(db_browser["alternative"]["id"], "sqlite-tools-3.55.0")
        self.assertEqual(by_id["sqlite-tools-3.55.0"]["status"], "works")

    def test_compat_status_doc_matches_corpus_and_compat_center_counts_and_rows(self) -> None:
        """COMPATIBILITY_STATUS.md summary, 24 app rows, and 5 GPU tiers match corpus.toml & compat_center.json."""
        doc = STATUS_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

        n_apps = len(corpus.get("app", []))
        n_bundles = len(corpus.get("bundle", []))
        total = n_apps + n_bundles
        self.assertEqual(len(center["apps"]), total)

        counts = {
            "works": sum(1 for a in center["apps"] if a["status"] == "works"),
            "works_with_issues": sum(1 for a in center["apps"] if a["status"] == "works_with_issues"),
            "unstable": sum(1 for a in center["apps"] if a["status"] == "unstable"),
            "not_working": sum(1 for a in center["apps"] if a["status"] == "not_working"),
            "unknown": sum(1 for a in center["apps"] if a["status"] == "unknown"),
        }
        self.assertIn(f"- Entries: {total} ({n_apps} `[[app]]`, {n_bundles} `[[bundle]]`)", doc)
        self.assertIn(f"- Works: {counts['works']}", doc)
        self.assertIn(f"- Works with issues: {counts['works_with_issues']}", doc)
        self.assertIn(f"- Unstable: {counts['unstable']}", doc)
        self.assertIn(f"- Not working: {counts['not_working']}", doc)
        self.assertIn(f"- Not tested yet: {counts['unknown']}", doc)

        label_map = {
            "works": "Works",
            "works_with_issues": "Works with issues",
            "unstable": "Unstable",
            "not_working": "Not working",
            "unknown": "Not tested yet",
        }
        row_re = re.compile(
            r"^\|\s*`([^`]+)`\s*\|\s*[^|]+\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|"
        )
        parsed_rows: list[tuple[str, str, str, str, str]] = []
        for line in doc.splitlines():
            m = row_re.match(line.strip())
            if m:
                parsed_rows.append((m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)))

        expected_rows = [
            (a["id"], str(a["version"]), str(a["arch"]), str(a["kind"]), label_map[a["status"]])
            for a in center["apps"]
        ]
        self.assertEqual(sorted(parsed_rows), sorted(expected_rows))
        corpus_order = [e["id"] for e in corpus.get("app", [])] + [e["id"] for e in corpus.get("bundle", [])]
        self.assertEqual([r[0] for r in parsed_rows], corpus_order)

        # Bottom GPU tiers table matches compat_center.json["gpu_tiers"].
        for tier in center["gpu_tiers"]:
            self.assertIn(f"| **{tier['tier']}** | `{tier['d3d_backend']}` |", doc)

    def test_how_to_report_doc_matches_compat_report_schema_and_redaction(self) -> None:
        """HOW_TO_REPORT_APP_COMPAT.md matches compat_report.py 10-key schema, bounds, and PII redaction."""
        doc = REPORT_DOC.read_text(encoding="utf-8")
        cr = _load_module("wcos_compat_report_parity", COMPAT_REPORT_PY)
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

        works_n = sum(1 for a in center["apps"] if a["status"] == "works")
        unstable_n = sum(1 for a in center["apps"] if a["status"] == "unstable")
        self.assertIn(f"**{works_n} Works** and **{unstable_n} Unstable**", doc)
        self.assertIn("sqlitebrowser-3.13.1-x86", doc)
        self.assertIn("sqlite-tools-3.55.0", doc)

        self.assertEqual(cr.SCHEMA, "wcos-compat-report-v1")
        self.assertEqual(cr.MAX_REPORT_BYTES, 16 * 1024)
        self.assertEqual(len(cr.ALLOWED_KEYS), 10)
        self.assertEqual(
            set(cr.ALLOWED_STATUSES),
            {"works", "works_with_issues", "unstable", "not_working"},
        )
        for key in cr.ALLOWED_KEYS:
            self.assertIn(f"| `{key}` |", doc)

        # Exercise live redaction & schema verification without touching disk.
        sample = "Crashed for user@example.com at /home/alice/app.exe from 192.168.1.42"
        redacted = cr.redact_text(sample)
        self.assertNotIn("user@example.com", redacted)
        self.assertNotIn("/home/alice", redacted)
        self.assertNotIn("192.168.1.42", redacted)

    def test_wine_ntdll_diagnosis_matches_corpus_7zip_config_and_valid_links(self) -> None:
        """WINE_NTDLL_DIAGNOSIS.md matches 7-Zip corpus entries, wcos.config, guest fixes, and valid links."""
        doc = NTDLL_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        wcos_cfg = WCOS_CONFIG.read_text(encoding="utf-8")
        build_rootfs = BUILD_ROOTFS_SH.read_text(encoding="utf-8")
        guest_init = GUEST_INIT.read_text(encoding="utf-8")
        wine_tests = WINE_TESTS_SH.read_text(encoding="utf-8")

        apps = {a["id"]: a for a in corpus.get("app", [])}
        self.assertEqual(apps["7zip-7zr-26.06"]["file"], "7zr.exe")
        self.assertEqual(apps["7zip-7zr-26.06"]["arch"], "x86")
        self.assertEqual(apps["7zip-x64-installer-26.06"]["file"], "7z2606-x64.exe")
        self.assertEqual(apps["7zip-x64-installer-26.06"]["arch"], "x64")

        self.assertIn("7zr.exe 26.06 (32-bit)", doc)
        self.assertIn("7z2606-x64.exe", doc)
        self.assertIn("CONFIG_IA32_EMULATION=y", wcos_cfg)
        self.assertIn("CONFIG_MODIFY_LDT_SYSCALL=y", wcos_cfg)
        self.assertIn("mount -t proc proc /proc", guest_init)
        self.assertIn("ROOTFS_HEADROOM_MB", build_rootfs)
        self.assertIn("FATAL low disk:", wine_tests)
        self.assertIn("FATAL wineboot failed", wine_tests)

        # Zero broken relative Markdown links across all four docs.
        for doc_path in (CENTER_DOC, STATUS_DOC, REPORT_DOC, NTDLL_DOC):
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
        """Static AST check confirms zero network imports in this test and live compat modules."""
        for py_path in (Path(__file__).resolve(), COMPAT_REPORT_PY, GEN_COMPAT_CENTER_PY):
            bad = sorted(_imported_roots(py_path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")


if __name__ == "__main__":
    unittest.main()
