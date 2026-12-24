# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only parity guard verifying key invariants across docs/ARCHITECTURE.md
and docs/adr/0001..0006 against live repo layout and registered fast smoke gates.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ARCH_MD = REPO_ROOT / "docs" / "ARCHITECTURE.md"
ADR_DIR = REPO_ROOT / "docs" / "adr"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

ADR_FILES: dict[str, str] = {
    "0001": "0001-linux-base-kernel.md",
    "0002": "0002-wine-derived-compat.md",
    "0003": "0003-shell-on-wayland.md",
    "0004": "0004-reliability-and-fault-isolation.md",
    "0005": "0005-privacy-defaults.md",
    "0006": "0006-owner-decisions-2026-12-14.md",
}

ADR_LIVE_INVARIANTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "0001": (
        ("kernel/config/wcos.config", "kernel/systemd-image/build-image.sh"),
        ("kernel.ab-update-rollback-boot-bless-edges-unit",),
    ),
    "0002": (
        ("compat/apps/corpus.toml", "compat/launcher/wcos_firstboot.py"),
        ("compat.corpus-regression-alternative-parity-unit",),
    ),
    "0003": (
        ("shell/native/Cargo.toml", "shell/native/src/theme.rs"),
        ("shell.native.theme-authoring-perf-budget-parity-unit",),
    ),
    "0004": (
        ("testing/smoke/smoke.py", "testing/smoke/suite.toml"),
        ("testing.phase6.fast-suite-hygiene-budgets-unit",),
    ),
    "0005": (
        ("testing/privacy/privacy_lint.py",),
        (
            "testing.phase6.offline-telemetry-invariants-unit",
            "security.privacy-defaults-firewall-quiet-unit",
        ),
    ),
    "0006": (
        ("installer/repart.d/40-data.conf", "docs/research/OS_UX_LESSONS.md"),
        (
            "shell.native.ux-anti-patterns-firstboot-neutrality-unit",
            "testing.phase6.public-roadmap-ux-lessons-parity-unit",
        ),
    ),
}

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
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

PERSONAL_PATH_RE = re.compile(r"(?i)(?:C:\\Users\\|/Users/|/home/box\b)")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")


class AdrAndArchitectureInvariantsParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.arch_text = ARCH_MD.read_text(encoding="utf-8")
        with SUITE_TOML.open("rb") as fh:
            cls.suite_by_name = {e["name"]: e for e in tomllib.load(fh).get("test", [])}

    def test_architecture_overview_matches_live_layer_directories(self) -> None:
        self.assertIn("# Architecture overview", self.arch_text)
        self.assertIn("## Layer responsibilities", self.arch_text)
        self.assertIn("## Reliability model", self.arch_text)
        for rel in ("kernel", "compat", "security", "shell", "installer", "testing"):
            self.assertTrue((REPO_ROOT / rel).is_dir(), f"Missing top-level layer dir: {rel}")

    def test_all_six_adrs_are_accepted_and_backed_by_live_paths_and_fast_suites(self) -> None:
        for num, fname in ADR_FILES.items():
            path = ADR_DIR / fname
            with self.subTest(adr=num):
                self.assertTrue(path.is_file(), f"Missing ADR file: {path}")
                txt = path.read_text(encoding="utf-8")
                self.assertIn(f"# ADR-{num}:", txt)
                self.assertRegex(txt, r"(?i)Status:.*accepted")
                self.assertIsNone(
                    PERSONAL_PATH_RE.search(txt),
                    f"Personal path leak found in {path.relative_to(REPO_ROOT)}",
                )

                paths, suites = ADR_LIVE_INVARIANTS[num]
                for rel in paths:
                    self.assertTrue(
                        (REPO_ROOT / rel).exists(),
                        f"ADR-{num} live invariant path missing: {rel}",
                    )
                for suite_name in suites:
                    self.assertIn(
                        suite_name,
                        self.suite_by_name,
                        f"ADR-{num} smoke gate missing from suite.toml: {suite_name}",
                    )
                    self.assertIn(
                        "fast",
                        self.suite_by_name[suite_name].get("tags", []),
                        f"ADR-{num} smoke gate must carry 'fast' tag: {suite_name}",
                    )

    def test_zero_broken_relative_links_in_architecture_and_adrs(self) -> None:
        docs = [ARCH_MD] + [ADR_DIR / fname for fname in ADR_FILES.values()]
        for doc in docs:
            txt = doc.read_text(encoding="utf-8")
            self.assertIsNone(
                PERSONAL_PATH_RE.search(txt),
                f"Personal path leak found in {doc.relative_to(REPO_ROOT)}",
            )
            for target in MD_LINK_RE.findall(txt):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link in {doc.relative_to(REPO_ROOT)}: {target!r}",
                )

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(
            Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__))
        )
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(sorted(roots & FORBIDDEN_NET_MODULES), [])


if __name__ == "__main__":
    unittest.main()
