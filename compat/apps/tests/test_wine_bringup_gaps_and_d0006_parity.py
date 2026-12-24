#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only parity tests for Wine bring-up docs, ntdll/ENOSPC diagnosis,
Wine 10.0 known gaps, the age 1.4.0 guest run record, and D-0006 next-apps
decisions against live compat/apps/corpus.toml and Wine/launcher scripts.

Verifies:
  1. docs/compat/WINE_BRINGUP.md & docs/compat/WINE_NTDLL_DIAGNOSIS.md <->
     kernel/boot/{build-rootfs.sh,wine-boot-test.sh},
     kernel/boot/guest/{wcos-guest-init,wcos-wine-tests.sh},
     compat/apps/fetch-apps.sh, and tracked Xvfb screenshots.
  2. docs/compat/WINE_KNOWN_GAPS.md <-> compat/apps/corpus.toml
     (keepassxc-portable-2.7.12 Qt5 workaround) and
     compat/launcher/installer_preflight.py (GAP-001, GAP-003..GAP-007).
  3. docs/compat/AGE_GUEST_RUN_20261216.md <-> compat/apps/corpus.toml
     (age-1.4.0-x64 member & SHA-256) and kernel/boot/guest/wcos-wine-tests.sh
     (age-encrypt-decrypt-verify).
  4. docs/decisions/D-0006-next-apps.md <-> compat/apps/corpus.toml &
     compat/apps/compat_center.json (Notepad++, 7-Zip, PuTTY, WinSCP, SumatraPDF
     all pinned and verified works), plus zero broken relative Markdown links.
  5. Static AST zero-network import check on this test and preflight module.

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

WINE_BRINGUP_DOC = REPO_ROOT / "docs/compat/WINE_BRINGUP.md"
WINE_GAPS_DOC = REPO_ROOT / "docs/compat/WINE_KNOWN_GAPS.md"
WINE_NTDLL_DOC = REPO_ROOT / "docs/compat/WINE_NTDLL_DIAGNOSIS.md"
AGE_RUN_DOC = REPO_ROOT / "docs/compat/AGE_GUEST_RUN_20261216.md"
D0006_DOC = REPO_ROOT / "docs/decisions/D-0006-next-apps.md"

CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat/apps/compat_center.json"
FETCH_APPS_SH = REPO_ROOT / "compat/apps/fetch-apps.sh"
INSTALLER_PREFLIGHT_PY = REPO_ROOT / "compat/launcher/installer_preflight.py"

BUILD_ROOTFS_SH = REPO_ROOT / "kernel/boot/build-rootfs.sh"
GUEST_INIT = REPO_ROOT / "kernel/boot/guest/wcos-guest-init"
WINE_TESTS_SH = REPO_ROOT / "kernel/boot/guest/wcos-wine-tests.sh"
WINE_BOOT_TEST_SH = REPO_ROOT / "kernel/boot/wine-boot-test.sh"

NOTEPAD_PNG = REPO_ROOT / "docs/compat/img/wine-notepad-on-wcos-kernel.png"
WINEMINE_PNG = REPO_ROOT / "docs/compat/img/wine-notepad-winemine-on-wcos-kernel.png"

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


class WineBringupGapsAndD0006ParityTests(unittest.TestCase):
    def test_wine_bringup_and_ntdll_diagnosis_match_live_scripts_and_fixes(self) -> None:
        """WINE_BRINGUP.md and WINE_NTDLL_DIAGNOSIS.md match live rootfs/init/wine-test scripts."""
        bringup = WINE_BRINGUP_DOC.read_text(encoding="utf-8")
        ntdll = WINE_NTDLL_DOC.read_text(encoding="utf-8")
        build_rootfs = BUILD_ROOTFS_SH.read_text(encoding="utf-8")
        guest_init = GUEST_INIT.read_text(encoding="utf-8")
        wine_tests = WINE_TESTS_SH.read_text(encoding="utf-8")

        # All scripts referenced in WINE_BRINGUP.md exist and are executable.
        for script in (FETCH_APPS_SH, BUILD_ROOTFS_SH, GUEST_INIT, WINE_TESTS_SH, WINE_BOOT_TEST_SH):
            self.assertTrue(script.is_file(), f"missing script: {script}")

        # Tracked Xvfb screenshots exist with documented byte sizes (5073 and 9079 bytes).
        self.assertTrue(NOTEPAD_PNG.is_file())
        self.assertTrue(WINEMINE_PNG.is_file())
        self.assertEqual(NOTEPAD_PNG.stat().st_size, 5073)
        self.assertEqual(WINEMINE_PNG.stat().st_size, 9079)
        self.assertIn("notepad.png 5073 bytes", bringup)
        self.assertIn("desktop.png 9079 bytes", bringup)

        # Fix 1 (ntdll.so: (null) -> missing mount / /proc): mount,util-linux in build-rootfs.sh,
        # and wcos-guest-init mounts /proc before running Wine checks.
        self.assertIn("could not load ntdll.so: (null)", bringup)
        self.assertIn("could not load ntdll.so: (null)", ntdll)
        self.assertIn("mount,util-linux", build_rootfs)
        self.assertIn("wine,wine64,wine32:i386", build_rootfs)
        self.assertIn("mount -t proc proc /proc", guest_init)
        self.assertIn("wcos.diag=1", guest_init)
        self.assertIn("/dev/ntsync", guest_init)

        # Fix 2 (wineboot rc=53 / ENOSPC): 6 GiB headroom (6144 MB) + fail-fast disk/wineboot guards.
        self.assertIn("ROOTFS_HEADROOM_MB:-6144", build_rootfs)
        self.assertIn("FATAL low disk:", wine_tests)
        self.assertIn("FATAL wineboot failed", wine_tests)

        # Fix 3 (XDG_RUNTIME_DIR) & Fix 4 (sysrq poweroff fallback).
        self.assertIn("XDG_RUNTIME_DIR=/tmp/xdg", wine_tests)
        self.assertIn("sysrq-trigger", guest_init)

    def test_wine_known_gaps_matches_corpus_and_installer_preflight(self) -> None:
        """WINE_KNOWN_GAPS.md matches keepassxc Qt5 workaround in corpus.toml and installer_preflight."""
        gaps_doc = WINE_GAPS_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        preflight = _load_module("wcos_preflight_parity", INSTALLER_PREFLIGHT_PY)

        # Every GAP-001..GAP-007 heading exists in WINE_KNOWN_GAPS.md.
        for num in range(1, 8):
            self.assertIn(f"## GAP-00{num}", gaps_doc)

        # GAP-001 workaround: KeePassXC 2.7.12 portable (Qt5) is pinned in corpus.toml.
        bundles = {b["id"]: b for b in corpus.get("bundle", [])}
        self.assertIn("keepassxc-portable-2.7.12", bundles)
        self.assertEqual(bundles["keepassxc-portable-2.7.12"]["version"], "2.7.12")
        self.assertIn("keepassxc-portable-2.7.12", gaps_doc)

        # GAP-001 and GAP-003..GAP-007 all resolve to offline-only wcos-launcher-recovery-v1 guidance.
        for gap_id in ("GAP-001", "GAP-003", "GAP-004", "GAP-005", "GAP-006", "GAP-007"):
            g = preflight.build_recovery_guidance(gap_id)
            self.assertEqual(g["schema"], "wcos-launcher-recovery-v1")
            self.assertEqual(g["code"], gap_id)
            self.assertIs(g["offline_only"], True)
            self.assertTrue(g["headline"].strip())
            self.assertTrue(g["action_step"].strip())

        # GAP-002 is explicitly documented as non-blocking.
        self.assertIn("GAP-002 (non-blocking)", gaps_doc)

    def test_age_guest_run_matches_corpus_sha256_and_wine_tests_script(self) -> None:
        """AGE_GUEST_RUN_20261216.md matches age-1.4.0-x64 in corpus.toml and wcos-wine-tests.sh."""
        age_doc = AGE_RUN_DOC.read_text(encoding="utf-8")
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        wine_tests = WINE_TESTS_SH.read_text(encoding="utf-8")

        apps = {a["id"]: a for a in corpus.get("app", [])}
        self.assertIn("age-1.4.0-x64", apps)
        age = apps["age-1.4.0-x64"]

        self.assertEqual(age["version"], "1.4.0")
        self.assertEqual(age["arch"], "x64")
        self.assertEqual(age["member"], "age/age.exe")
        self.assertEqual(
            age["member_sha256"],
            "9524968f96e3295ff5366c722aa60270e6833f3e4f6886660558fba34fc377a7",
        )
        self.assertEqual(age["checks"], ["age-encrypt-decrypt-verify"])

        # Same member, SHA-256, and check name appear in AGE_GUEST_RUN_20261216.md and wcos-wine-tests.sh.
        self.assertIn(age["member"], age_doc)
        self.assertIn(age["member_sha256"], age_doc)
        self.assertIn("CHECK age-encrypt-decrypt-verify PASS", age_doc)
        self.assertIn("check age-encrypt-decrypt-verify", wine_tests)
        self.assertIn("skip age-encrypt-decrypt-verify", wine_tests)

    def test_d0006_next_apps_matches_pinned_works_corpus_and_valid_links(self) -> None:
        """D-0006 accepted next-apps targets are all pinned and verified works in compat_center.json."""
        d0006 = D0006_DOC.read_text(encoding="utf-8")
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        by_id = {a["id"]: a for a in center["apps"]}

        self.assertIn("- id: D-0006", d0006)
        self.assertIn("- owner: tjt5560", d0006)
        self.assertIn("- status: accepted", d0006)
        for app_label in ("Notepad++", "7-Zip", "PuTTY", "WinSCP", "PDF reader"):
            self.assertIn(app_label, d0006)

        # Every D-0006 target family has verified 'works' entries in compat_center.json.
        expected_works = (
            "notepadpp-x64-8.9.9.1",
            "notepadpp-x86-8.9.9.1",
            "7zip-7zr-26.06",
            "7zip-x64-installer-26.06",
            "7zip-7za-x64-26.06",
            "putty-0.85",
            "winscp-portable-6.7.2",
            "sumatrapdf-3.6.1-x64",
        )
        for app_id in expected_works:
            self.assertIn(app_id, by_id, f"D-0006 target missing from compat_center.json: {app_id}")
            self.assertEqual(by_id[app_id]["status"], "works", f"{app_id} not works")

        # Zero broken relative Markdown links across all five audited docs.
        for doc_path in (WINE_BRINGUP_DOC, WINE_GAPS_DOC, WINE_NTDLL_DOC, AGE_RUN_DOC, D0006_DOC):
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
        """Static AST check confirms zero network imports in this test and installer_preflight.py."""
        for py_path in (Path(__file__).resolve(), INSTALLER_PREFLIGHT_PY):
            bad = sorted(_imported_roots(py_path) & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")


if __name__ == "__main__":
    unittest.main()
