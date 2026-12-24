#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-document and script parity tests for WCOS Wine integration.

Covers:
  - docs/compat/WINE_INTEGRATION.md
  - docs/compat/WINE_BRINGUP.md
  - docs/compat/WINE_WAYLAND_READINESS.md
  - kernel/systemd-image/wine/wcos-wine.binfmt.conf
  - kernel/config/wcos.config (read-only: CONFIG_NTSYNC, CONFIG_BINFMT_MISC)
  - compat/launcher/{firstboot_migrate.py,live_compat_check.py}

Complements existing compat/apps/tests/ suites without duplicating
test_bundle_file_manifests_contract.py, test_wine_bringup_gaps_and_d0006_parity.py,
or test_gpu_tier_wayland_and_pe_coverage_parity.py.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
WINE_INTEGRATION = REPO / "docs" / "compat" / "WINE_INTEGRATION.md"
WINE_BRINGUP = REPO / "docs" / "compat" / "WINE_BRINGUP.md"
WINE_WAYLAND = REPO / "docs" / "compat" / "WINE_WAYLAND_READINESS.md"
BINFMT_CONF = REPO / "kernel" / "systemd-image" / "wine" / "wcos-wine.binfmt.conf"
WCOS_KCONFIG = REPO / "kernel" / "config" / "wcos.config"
FIRSTBOOT_MIGRATE = REPO / "compat" / "launcher" / "firstboot_migrate.py"
LIVE_COMPAT_CHECK = REPO / "compat" / "launcher" / "live_compat_check.py"

WINE_DOCS = (WINE_INTEGRATION, WINE_BRINGUP, WINE_WAYLAND)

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
    }
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


class TestWineDocsAndIntegrationParityContract(unittest.TestCase):
    def test_wine_integration_doc_license_ntsync_and_clean_room_contract(self) -> None:
        text = WINE_INTEGRATION.read_text(encoding="utf-8")
        for token in (
            "LGPL-2.1-or-later",
            "LGPL-2.1+",
            "/usr/share/licenses/wine",
            "clean-room",
            "/dev/ntsync",
            "wcos.config",
            "Syscall",
            "winex11.drv",
            "winewayland.drv",
            "../OPEN_SOURCE.md",
        ):
            self.assertIn(token, text, f"WINE_INTEGRATION.md missing {token!r}")

        self.assertTrue((REPO / "docs" / "OPEN_SOURCE.md").is_file())

        # Kernel config read-only parity with WINE_INTEGRATION.md and WINE_BRINGUP.md.
        kcfg = WCOS_KCONFIG.read_text(encoding="utf-8")
        self.assertIn("CONFIG_NTSYNC=y", kcfg)
        self.assertIn("CONFIG_BINFMT_MISC=y", kcfg)

    def test_wine_10_0_pin_parity_across_docs(self) -> None:
        bringup = WINE_BRINGUP.read_text(encoding="utf-8")
        wayland = WINE_WAYLAND.read_text(encoding="utf-8")

        self.assertIn("wine-10.0 (Debian 10.0~repack-6)", bringup)
        self.assertIn("no Microsoft code is involved", bringup)
        self.assertIn("10.0~repack-6", wayland)
        self.assertIn("winewayland.so", wayland)
        self.assertIn("winewayland.drv", wayland)
        self.assertIn("DN-0003", wayland)

    def test_binfmt_misc_wcos_run_parity(self) -> None:
        lines = [
            ln.strip()
            for ln in BINFMT_CONF.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(lines, [":wcos-wine:M::MZ::/usr/bin/wcos-run:F"])

        live_src = LIVE_COMPAT_CHECK.read_text(encoding="utf-8")
        self.assertIn("wcos-wine.binfmt.conf", live_src)
        self.assertIn("/usr/bin/wcos-run", live_src)

        wayland_text = WINE_WAYLAND.read_text(encoding="utf-8")
        self.assertIn("wcos-run", wayland_text)

        bringup_text = WINE_BRINGUP.read_text(encoding="utf-8")
        self.assertIn("binfmt_misc", bringup_text)

    def test_offline_wine_prefix_and_zero_network_invariants(self) -> None:
        # Offline Wine DLL download suppression must stay enforced in compat/launcher/.
        fbm_src = FIRSTBOOT_MIGRATE.read_text(encoding="utf-8")
        for dll in ("mscoree", "mshtml", "winemenubuilder.exe"):
            self.assertIn(dll, fbm_src, f"firstboot_migrate.py missing offline suppression for {dll}")

        # Zero network imports across this test and the checked compat/launcher Python modules.
        for py_path in (Path(__file__), FIRSTBOOT_MIGRATE, LIVE_COMPAT_CHECK):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")

        # None of the 3 Wine docs should contain outbound download commands or insecure http:// URLs,
        # and any https:// URL cited in WINE_BRINGUP.md must be pinned in compat/apps/corpus.toml.
        corpus_text = (REPO / "compat" / "apps" / "corpus.toml").read_text(encoding="utf-8")
        url_re = re.compile(r"https://[^\s)<>\"'`]+")
        for doc in WINE_DOCS:
            text = doc.read_text(encoding="utf-8")
            lower = text.lower()
            for forbidden in ("curl ", "wget ", "http://"):
                self.assertNotIn(forbidden, lower, f"{doc.name}: unexpected {forbidden!r}")
            for url in url_re.findall(text):
                clean_url = url.rstrip(".,;:")
                self.assertEqual(doc, WINE_BRINGUP, f"{doc.name}: unexpected external URL {clean_url}")
                self.assertIn(
                    clean_url,
                    corpus_text,
                    f"{doc.name}: external URL {clean_url!r} is not pinned in corpus.toml",
                )

    def test_doc_relative_markdown_links_resolve(self) -> None:
        for doc in WINE_DOCS:
            text = doc.read_text(encoding="utf-8")
            for match in MD_LINK_RE.finditer(text):
                raw_target = match.group(1).strip()
                if not raw_target or raw_target.startswith(("mailto:", "http://", "https://")):
                    continue
                resolved = (doc.parent / raw_target).resolve()
                self.assertTrue(
                    resolved.is_relative_to(REPO),
                    f"{doc.name}: link escapes repo: {raw_target}",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"{doc.name}: broken relative link {raw_target!r} -> {resolved}",
                )


if __name__ == "__main__":
    unittest.main()
