#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract guard for root .gitignore, Makefile, ci.yml, NEXT_ACTIONS.md, and WORKBOARD.md."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GITIGNORE = REPO_ROOT / ".gitignore"
MAKEFILE = REPO_ROOT / "Makefile"
CI_YML = REPO_ROOT / ".github/workflows/ci.yml"
NEXT_ACTIONS = REPO_ROOT / "docs/NEXT_ACTIONS.md"
WORKBOARD = REPO_ROOT / "docs/WORKBOARD.md"
LICENSE_FILE = REPO_ROOT / "LICENSE"

HOST_PATH_RE = re.compile(
    r"(?:"
    + "/" + "home/" + r"[a-zA-Z0-9._-]+"
    + r"|" + "/" + "Users/" + r"[a-zA-Z0-9._-]+"
    + r"|" + r"[A-Za-z]:\\" + "Users" + r"\\"
    + r"|" + r"[A-Za-z]:/" + "Users/"
    + r")"
)
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


class RootGitignoreMakefileCiAndOpsDocsParityContractTest(unittest.TestCase):
    def test_gitignore_spdx_secret_artifact_rules_and_hygiene(self) -> None:
        raw = GITIGNORE.read_text(encoding="utf-8")
        lines = raw.splitlines()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:3]))
        self.assertIsNone(HOST_PATH_RE.search(raw), "Host path leak in .gitignore")
        entries = {ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")}
        required = {
            ".env",
            "*.pem",
            "*.key",
            "id_rsa*",
            "id_ed25519*",
            "testing/results/",
            "*.img",
            "*.iso",
            "*.qcow2",
            ".venv-fuzz/",
            "!compat/peloader/fixtures/bin/*.exe",
        }
        missing = sorted(required - entries)
        self.assertEqual(missing, [], f".gitignore missing required entries: {missing}")

    def test_makefile_and_ci_yml_spdx_parity_and_hygiene(self) -> None:
        mk_raw = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(mk_raw.splitlines()[:5]))
        self.assertIsNone(HOST_PATH_RE.search(mk_raw), "Host path leak in Makefile")
        targets = {
            ln.split(":", 1)[0].strip()
            for ln in mk_raw.splitlines()
            if ":" in ln and not ln.startswith(("\t", "#", " ", "."))
        }
        for req_target in (
            "test",
            "smoke",
            "smoke-all",
            "boot",
            "ci-local",
            "change-gate",
            "phase2-check",
            "phase7-check",
            "rust-check",
            "test-ci",
            "test-contracts",
        ):
            self.assertIn(req_target, targets, f"Makefile missing target {req_target!r}")

        ci_raw = CI_YML.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(ci_raw.splitlines()[:5]))
        self.assertIsNone(HOST_PATH_RE.search(ci_raw), "Host path leak in .github/workflows/ci.yml")
        for job in ("build-test:", "boot:", "change-gate:", "fuzz:", "tsan:", "rust:"):
            self.assertIn(f"  {job}", ci_raw, f"ci.yml missing job {job!r}")
        for ref in (
            "testing/ci/container/Dockerfile",
            "testing/ci/container/run-job.sh",
            "testing/ci/requirements-ci.txt",
        ):
            self.assertIn(ref, ci_raw, f"ci.yml missing reference to {ref!r}")
            self.assertTrue((REPO_ROOT / ref).is_file(), f"ci.yml referenced path missing: {ref!r}")

    def test_ops_docs_spdx_links_and_license_untouched(self) -> None:
        for path in (NEXT_ACTIONS, WORKBOARD):
            raw = path.read_text(encoding="utf-8")
            lines = raw.splitlines()
            self.assertGreaterEqual(len(lines), 5)
            self.assertTrue(lines[0].startswith("# "), f"{path} line 1 must be a # heading")
            self.assertEqual(lines[1].strip(), "<!-- SPDX-License-Identifier: MPL-2.0 -->")
            self.assertIsNone(HOST_PATH_RE.search(raw), f"Host path leak in {path}")
            for match in MD_LINK_RE.finditer(raw):
                target = match.group(1).split("#", 1)[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (path.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"Broken relative link {target!r} in {path}")

        wb_raw = WORKBOARD.read_text(encoding="utf-8")
        self.assertIn("## Default ownership", wb_raw)
        for team in ("Kernel:", "Compat:", "Security:", "Shell:", "Testing:"):
            self.assertIn(team, wb_raw, f"WORKBOARD.md missing default ownership entry for {team}")

        lic_raw = LICENSE_FILE.read_text(encoding="utf-8")
        self.assertIn("Mozilla Public License Version 2.0", lic_raw)
        self.assertNotIn("SPDX-License-Identifier:", lic_raw)


if __name__ == "__main__":
    unittest.main()
