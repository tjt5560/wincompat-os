# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fast host-only coverage guard mapping all 6 FUTURE_STRUCTURE.md areas to suite.toml."""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FUTURE_STRUCTURE = REPO_ROOT / "docs" / "roadmap" / "FUTURE_STRUCTURE.md"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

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

# Each key matches the exact numbered heading in docs/roadmap/FUTURE_STRUCTURE.md.
FUTURE_STRUCTURE_AREA_TESTS: dict[str, tuple[str, ...]] = {
    "1. Information architecture and discoverability": (
        "shell.native.single-home-theme-fallback-unit",
        "shell.native.start-search-progressive-disclosure-unit",
        "compat.app-discovery-shortcuts-unit",
    ),
    "2. Resilience and recovery": (
        "installer.recovery-diagnostics-unit",
        "installer.safe-mode-ab-rollback-unit",
        "kernel.service-supervision-restore-points-unit",
        "security.fail-closed-recovery-explanations-unit",
    ),
    "3. Consistency and muscle memory": (
        "compat.launcher.runtime-blocker-preflight-unit",
        "compat.launcher.recovery-guidance-unit",
        "shell.native.single-home-theme-fallback-unit",
    ),
    "4. Progressive disclosure": (
        "security.progressive-disclosure-views-unit",
        "shell.native.start-search-progressive-disclosure-unit",
        "compat.app-discovery-shortcuts-unit",
    ),
    "5. Contextual help and guidance": (
        "compat.launcher.recovery-guidance-unit",
        "security.fail-closed-recovery-explanations-unit",
        "installer.recovery-diagnostics-unit",
    ),
    "6. Long-term maintainability": (
        "testing.phase6.exits-unit",
        "testing.phase6.signoff-sync-unit",
        "testing.phase6.extension-points-unit",
        "testing.phase6.offline-telemetry-invariants-unit",
        "testing.phase6.future-structure-coverage-unit",
        "testing.ci.phase6-parity-unit",
        "testing.appdb.phase6-parity-unit",
        "testing.privacy.lint-unit",
        "security.secret-leak-audit-unit",
        "security.redistribution-and-privacy-parity-unit",
    ),
}

PY_PATH_RE = re.compile(r"([A-Za-z0-9_./-]+\.py)\b")


class FutureStructureCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.future_text = FUTURE_STRUCTURE.read_text(encoding="utf-8")
        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        cls.suite_by_name = {entry["name"]: entry for entry in suite_data.get("test", [])}

    def test_all_six_future_structure_headings_exist(self) -> None:
        self.assertEqual(len(FUTURE_STRUCTURE_AREA_TESTS), 6)
        for heading in FUTURE_STRUCTURE_AREA_TESTS:
            with self.subTest(heading=heading):
                self.assertIn(
                    f"## {heading}",
                    self.future_text,
                    f"Missing heading '## {heading}' in docs/roadmap/FUTURE_STRUCTURE.md",
                )

    def test_every_area_has_registered_fast_smoke_tests_on_disk(self) -> None:
        for area, test_names in FUTURE_STRUCTURE_AREA_TESTS.items():
            with self.subTest(area=area):
                self.assertGreaterEqual(
                    len(test_names),
                    2,
                    f"Area '{area}' should have at least two fast smoke tests",
                )
                for name in test_names:
                    self.assertIn(
                        name,
                        self.suite_by_name,
                        f"Mapped test '{name}' for '{area}' is missing from suite.toml",
                    )
                    entry = self.suite_by_name[name]
                    tags = set(entry.get("tags", []))
                    self.assertIn(
                        "fast",
                        tags,
                        f"Mapped test '{name}' for '{area}' must carry the 'fast' tag",
                    )
                    cmd = str(entry.get("cmd", ""))
                    py_paths = PY_PATH_RE.findall(cmd)
                    self.assertTrue(
                        py_paths,
                        f"Could not find a .py test file path in cmd for '{name}': {cmd}",
                    )
                    for rel in py_paths:
                        full = REPO_ROOT / rel
                        self.assertTrue(
                            full.is_file(),
                            f"Referenced test file '{rel}' for '{name}' does not exist",
                        )
                        head = "\n".join(full.read_text(encoding="utf-8").splitlines()[:5])
                        self.assertIn(
                            "SPDX-License-Identifier:",
                            head,
                            f"Referenced test file '{rel}' is missing an SPDX header",
                        )

    def test_zero_network_imports(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
