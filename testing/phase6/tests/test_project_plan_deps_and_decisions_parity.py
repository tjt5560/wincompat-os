#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity guard for docs/PROJECT_PLAN.md, docs/DEPENDENCIES.md,
docs/TRIED_AND_DROPPED.md, docs/OPEN_SOURCE.md, and D-0030..D-0036 against
testing/smoke/suite.toml and live repo tooling.
"""

from __future__ import annotations

import ast
import hashlib
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

DOC_PATHS = [
    REPO_ROOT / "docs" / "PROJECT_PLAN.md",
    REPO_ROOT / "docs" / "DEPENDENCIES.md",
    REPO_ROOT / "docs" / "TRIED_AND_DROPPED.md",
    REPO_ROOT / "docs" / "OPEN_SOURCE.md",
]

DECISION_PATHS = {
    "D-0030": REPO_ROOT / "docs" / "decisions" / "D-0030-rust-approved.md",
    "D-0031": REPO_ROOT / "docs" / "decisions" / "D-0031-rust-vendoring-and-corpora.md",
    "D-0032": REPO_ROOT / "docs" / "decisions" / "D-0032-verifier-verdicts-broker-store.md",
    "D-0033": REPO_ROOT / "docs" / "decisions" / "D-0033-verifier-exit-codes.md",
    "D-0034": REPO_ROOT / "docs" / "decisions" / "D-0034-ci-host.md",
    "D-0035": REPO_ROOT / "docs" / "decisions" / "D-0035-gitleaks-config-owner.md",
    "D-0036": REPO_ROOT / "docs" / "decisions" / "D-0036-licence-allowlist.md",
}

NETWORK_MODULES = frozenset(
    {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl"}
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _check_relative_links(md_path: Path) -> list[str]:
    text = md_path.read_text(encoding="utf-8")
    broken: list[str] = []
    for raw_target in MD_LINK_RE.findall(text):
        target = raw_target.strip().split()[0]
        if (
            not target
            or target.startswith("#")
            or "://" in target
            or target.startswith("mailto:")
        ):
            continue
        rel = target.split("#", 1)[0]
        if not rel:
            continue
        resolved = (md_path.parent / rel).resolve()
        if not resolved.exists():
            broken.append(f"{md_path.relative_to(REPO_ROOT)} -> {raw_target}")
    return broken


def _load_suite_names() -> set[str]:
    data = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
    return {t["name"] for t in data.get("test", [])}


class ProjectPlanDepsAndDecisionsParityTests(unittest.TestCase):
    def test_project_plan_and_open_source_charter_parity(self) -> None:
        plan = (REPO_ROOT / "docs" / "PROJECT_PLAN.md").read_text(encoding="utf-8")
        oss = (REPO_ROOT / "docs" / "OPEN_SOURCE.md").read_text(encoding="utf-8")

        for doc in DOC_PATHS:
            self.assertTrue(doc.is_file(), f"missing doc: {doc}")
            self.assertEqual(
                _check_relative_links(doc),
                [],
                f"broken relative links in {doc.relative_to(REPO_ROOT)}",
            )

        # Core charter & architecture pillars in PROJECT_PLAN.md
        for needle in (
            "Linux",
            "Wine",
            "QEMU",
            "Built-in security suite",
            "Explicit non-goals",
        ):
            self.assertIn(needle, plan, f"PROJECT_PLAN.md missing {needle!r}")

        # OPEN_SOURCE.md decided license/DCO/privacy/upstream parity
        for needle in (
            "MPL-2.0",
            "DCO",
            "Signed-off-by",
            "LGPL-2.1-or-later",
            "GPL-2.0-only",
            "ADR-0004",
            "ADR-0005",
            "no ads",
        ):
            self.assertIn(needle, oss, f"OPEN_SOURCE.md missing {needle!r}")

        # Live LICENSE matches LICENSES/MPL-2.0.txt byte-for-byte
        lic_sha = hashlib.sha256((REPO_ROOT / "LICENSE").read_bytes()).hexdigest()
        mpl_sha = hashlib.sha256(
            (REPO_ROOT / "LICENSES" / "MPL-2.0.txt").read_bytes()
        ).hexdigest()
        self.assertEqual(lic_sha, mpl_sha)
        self.assertTrue((REPO_ROOT / "CONTRIBUTING.md").is_file())
        self.assertIn(
            "Signed-off-by",
            (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8"),
        )

    def test_dependencies_and_tried_and_dropped_parity(self) -> None:
        deps = (REPO_ROOT / "docs" / "DEPENDENCIES.md").read_text(encoding="utf-8")
        dropped = (REPO_ROOT / "docs" / "TRIED_AND_DROPPED.md").read_text(
            encoding="utf-8"
        )
        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")

        # DEPENDENCIES.md test tooling table matches Makefile and CI requirements files
        for needle in (
            "make fuzz-libfuzzer",
            "make tsan",
            "shellcheck",
            "hypothesis",
            "atheris",
            "actionlint-py",
        ):
            self.assertIn(needle, deps, f"DEPENDENCIES.md missing {needle!r}")
        self.assertRegex(makefile, r"(?m)^fuzz-libfuzzer:")
        self.assertRegex(makefile, r"(?m)^tsan:")
        self.assertTrue((REPO_ROOT / "testing" / "ci" / "requirements-ci.txt").is_file())
        self.assertTrue(
            (REPO_ROOT / "testing" / "ci" / "requirements-fuzz.txt").is_file()
        )

        # TRIED_AND_DROPPED.md entries remain honored in live repo
        for needle in (
            "serde, serde_json and base64",
            "Moving A/B updates forward",
            "Full ClamAV integration",
        ):
            self.assertIn(needle, dropped, f"TRIED_AND_DROPPED.md missing {needle!r}")

        cargo_toml = (
            REPO_ROOT / "security" / "rust-verifier" / "Cargo.toml"
        ).read_text(encoding="utf-8")
        vendor_names = {
            p.name.split("-")[0]
            for p in (REPO_ROOT / "security" / "rust-verifier" / "vendor").iterdir()
            if p.is_dir()
        }
        for forbidden in ("serde", "serde_json", "base64"):
            self.assertNotIn(
                f"{forbidden} =",
                cargo_toml,
                f"dropped crate {forbidden} found in rust-verifier Cargo.toml",
            )
            self.assertNotIn(
                forbidden,
                vendor_names,
                f"dropped crate {forbidden} found in rust-verifier/vendor/",
            )

    def test_decisions_d0030_to_d0033_rust_verifier_parity(self) -> None:
        readme = (REPO_ROOT / "docs" / "decisions" / "README.md").read_text(
            encoding="utf-8"
        )
        suite_names = _load_suite_names()

        for dec_id in ("D-0030", "D-0031", "D-0032", "D-0033"):
            path = DECISION_PATHS[dec_id]
            self.assertTrue(path.is_file(), f"missing {dec_id}")
            text = path.read_text(encoding="utf-8")
            self.assertIn(f"- id: {dec_id}", text)
            self.assertIn("- status: accepted", text)
            self.assertIn(f"[{dec_id}]", readme)
            self.assertEqual(_check_relative_links(path), [])

        # D-0030 / D-0031: wcos-verify crate + Rust gates in suite.toml
        cargo_toml = (
            REPO_ROOT / "security" / "rust-verifier" / "Cargo.toml"
        ).read_text(encoding="utf-8")
        for needle in (
            'name = "wcos-verify"',
            'license = "MPL-2.0"',
            "publish = false",
            "overflow-checks = true",
        ):
            self.assertIn(needle, cargo_toml)
        self.assertTrue((REPO_ROOT / "testing" / "ci" / "rust_check.py").is_file())
        for gate in ("testing.rust-check", "security.rust-verifier.parity"):
            self.assertIn(gate, suite_names, f"missing suite.toml gate {gate}")

        # D-0032 / D-0033: verdict-only + 0/1/2 exit codes in contract and contract test
        contract = (
            REPO_ROOT / "docs" / "contracts" / "verifier-cli.md"
        ).read_text(encoding="utf-8")
        for needle in (
            "D-0032",
            "D-0033",
            "| 0 | verified |",
            "| 1 | rejected |",
            "| 2 | usage or operational error |",
            "installs nothing",
        ):
            self.assertIn(needle, contract)
        self.assertTrue(
            (
                REPO_ROOT / "testing" / "contracts" / "test_verifier_cli_contract.py"
            ).is_file()
        )

    def test_decisions_d0034_to_d0036_ci_gitleaks_and_license_parity(self) -> None:
        readme = (REPO_ROOT / "docs" / "decisions" / "README.md").read_text(
            encoding="utf-8"
        )
        suite_names = _load_suite_names()

        for dec_id in ("D-0034", "D-0035", "D-0036"):
            path = DECISION_PATHS[dec_id]
            self.assertTrue(path.is_file(), f"missing {dec_id}")
            text = path.read_text(encoding="utf-8")
            self.assertIn(f"- id: {dec_id}", text)
            self.assertIn("- status: accepted", text)
            self.assertIn(f"[{dec_id}]", readme)
            self.assertEqual(_check_relative_links(path), [])

        # D-0034: GitHub Actions workflow exists and CI unit gate is registered
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file())
        self.assertIn("testing.ci.unit", suite_names)

        # D-0035: .gitleaks.toml exists and privacy lint + vendor allowlist test exist
        self.assertTrue((REPO_ROOT / ".gitleaks.toml").is_file())
        self.assertTrue((REPO_ROOT / "testing" / "privacy" / "privacy_lint.py").is_file())
        self.assertTrue(
            (REPO_ROOT / "testing" / "ci" / "test_gitleaks_vendor_allowlist.py").is_file()
        )
        for gate in ("repo.privacy-lint", "testing.privacy.lint-unit"):
            self.assertIn(gate, suite_names, f"missing suite.toml gate {gate}")

        # D-0036: LICENSE_ALLOWLIST.md matches allowed/denied policy and gates are registered
        allowlist = (REPO_ROOT / "docs" / "LICENSE_ALLOWLIST.md").read_text(
            encoding="utf-8"
        )
        for lic in (
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "Unicode-3.0",
            "MPL-2.0",
            "NCSA",
            "LGPL",
            "GPL",
            "AGPL",
            "SSPL",
        ):
            self.assertIn(lic, allowlist, f"LICENSE_ALLOWLIST.md missing {lic!r}")
        for gate in (
            "testing.phase6.clean-room-license-allowlist-parity-unit",
            "security.license-inventory-unit",
        ):
            self.assertIn(gate, suite_names, f"missing suite.toml gate {gate}")

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(
            imported & NETWORK_MODULES,
            set(),
            f"unexpected network imports: {sorted(imported & NETWORK_MODULES)}",
        )


if __name__ == "__main__":
    unittest.main()
