#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only top-level, ADR, roadmap sign-off, and testing doc parity contract.

Locks offline invariants across:
  - README.md, CONTRIBUTING.md
  - docs/{ARCHITECTURE,PRODUCT_DIRECTION,PROJECT_PLAN,DEPENDENCIES,ROADMAP}.md
  - docs/adr/0001..0006.md
  - docs/roadmap/{PHASES,FUTURE_STRUCTURE,PHASE2_SIGNOFF..PHASE7_SIGNOFF,PHASE7_PLAN}.md
  - testing/{M1_SPEC.md,README.md,ci_local.sh}
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

HAND_AUTHORED_MD_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "docs/ARCHITECTURE.md",
    "docs/PRODUCT_DIRECTION.md",
    "docs/PROJECT_PLAN.md",
    "docs/DEPENDENCIES.md",
    "docs/ROADMAP.md",
    "docs/adr/0001-linux-base-kernel.md",
    "docs/adr/0002-wine-derived-compat.md",
    "docs/adr/0003-shell-on-wayland.md",
    "docs/adr/0004-reliability-and-fault-isolation.md",
    "docs/adr/0005-privacy-defaults.md",
    "docs/adr/0006-owner-decisions-2026-12-14.md",
    "docs/roadmap/FUTURE_STRUCTURE.md",
    "docs/roadmap/PHASE2_SIGNOFF.md",
    "docs/roadmap/PHASE3_SIGNOFF.md",
    "docs/roadmap/PHASE4_SIGNOFF.md",
    "docs/roadmap/PHASE5_SIGNOFF.md",
    "docs/roadmap/PHASE6_SIGNOFF.md",
    "docs/roadmap/PHASE7_PLAN.md",
    "docs/roadmap/PHASES.md",
    "testing/M1_SPEC.md",
    "testing/README.md",
)

ALL_AUDITED_MD_DOCS = HAND_AUTHORED_MD_DOCS + ("docs/roadmap/PHASE7_SIGNOFF.md",)

EXPECTED_ADRS = (
    ("0001", "0001-linux-base-kernel.md"),
    ("0002", "0002-wine-derived-compat.md"),
    ("0003", "0003-shell-on-wayland.md"),
    ("0004", "0004-reliability-and-fault-isolation.md"),
    ("0005", "0005-privacy-defaults.md"),
    ("0006", "0006-owner-decisions-2026-12-14.md"),
)

MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FORBIDDEN_HOST_PII_RE = re.compile(
    r"(?:"
    + "/" + "home/" + "box"
    + r"|"
    + "C:" + r"\\" + "Users" + r"\\"
    + r")",
    re.IGNORECASE,
)


def _iter_unquoted_md_lines(text: str):
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield lineno, line


class TopLevelAdrRoadmapAndTestingDocsParityContract(unittest.TestCase):
    def test_spdx_headers_relative_links_and_pii_hygiene(self) -> None:
        missing_spdx: list[str] = []
        broken_links: list[str] = []
        pii_hits: list[str] = []

        for rel in HAND_AUTHORED_MD_DOCS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing audited doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"Empty audited doc: {rel}")
            head = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier: MPL-2.0" not in head:
                missing_spdx.append(rel)

        for rel in ALL_AUDITED_MD_DOCS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing audited doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"Empty audited doc: {rel}")

            for lineno, line in _iter_unquoted_md_lines(text):
                for m in MD_LINK_RE.finditer(line):
                    href = m.group(1).strip().split()[0]
                    if href.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target_part = href.split("#", 1)[0]
                    if not target_part:
                        continue
                    resolved = (path.parent / target_part).resolve()
                    if not resolved.exists():
                        broken_links.append(f"{rel}:{lineno} -> {href}")

            for lineno, line in enumerate(text.splitlines(), 1):
                if FORBIDDEN_HOST_PII_RE.search(line):
                    pii_hits.append(f"{rel}:{lineno}")

        self.assertEqual(missing_spdx, [], f"Docs missing MPL-2.0 SPDX: {missing_spdx}")
        self.assertEqual(broken_links, [], f"Broken relative Markdown links: {broken_links}")
        self.assertEqual(pii_hits, [], f"Forbidden host/PII path hits: {pii_hits}")

    def test_adr_numbering_and_accepted_status_parity(self) -> None:
        adr_dir = REPO_ROOT / "docs" / "adr"
        actual = sorted(p.name for p in adr_dir.glob("*.md"))
        expected = [name for _, name in EXPECTED_ADRS]
        self.assertEqual(actual, expected, "docs/adr/*.md inventory mismatch")

        for num, name in EXPECTED_ADRS:
            text = (adr_dir / name).read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:18])
            self.assertRegex(
                head,
                rf"(?m)^#\s+ADR-{num}:",
                f"{name} must open with '# ADR-{num}:'",
            )
            self.assertRegex(
                head,
                r"(?i)status:.*accepted",
                f"{name} must record accepted status in header",
            )

    def test_roadmap_and_phase_signoff_status_parity(self) -> None:
        roadmap_text = (REPO_ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        roadmap_dir = REPO_ROOT / "docs" / "roadmap"

        for phase in (2, 3, 4, 5):
            row_m = re.search(rf"^\|\s*{phase}\s*\|.*$", roadmap_text, re.M)
            self.assertIsNotNone(row_m, f"Phase {phase} row missing from docs/ROADMAP.md")
            assert row_m is not None
            self.assertRegex(row_m.group(0), r"(?i)closed")

            signoff = (roadmap_dir / f"PHASE{phase}_SIGNOFF.md").read_text(encoding="utf-8")
            head = "\n".join(signoff.splitlines()[:15])
            self.assertRegex(head, r"(?i)signed off")
            self.assertNotIn("PENDING", head)

        p6_head = "\n".join(
            (roadmap_dir / "PHASE6_SIGNOFF.md").read_text(encoding="utf-8").splitlines()[:15]
        )
        self.assertIn("PENDING", p6_head, "PHASE6_SIGNOFF.md must stay fail-closed PENDING")

        p7_text = (roadmap_dir / "PHASE7_SIGNOFF.md").read_text(encoding="utf-8")
        self.assertIn("VERIFIED (5/5 exits PASS, strict SPDX, live mode)", p7_text)
        self.assertIn("**Strict SPDX:** `True`", p7_text)

    def test_testing_ci_local_sh_and_docs_consistency_offline_contract(self) -> None:
        ci_local = REPO_ROOT / "testing" / "ci_local.sh"
        self.assertTrue(ci_local.is_file(), "testing/ci_local.sh missing")
        mode = ci_local.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "testing/ci_local.sh must be executable")

        text = ci_local.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
        self.assertIn("set -euo pipefail", text)
        self.assertIn("umask 077", text)
        self.assertIn("_scrub_pii", text)
        self.assertIn("--allow-qemu", text)
        self.assertIn("docs/WORKBOARD.md", text)
        self.assertIsNone(FORBIDDEN_HOST_PII_RE.search(text), "testing/ci_local.sh contains host/PII path")

        for forbidden_net in ("curl ", "wget ", "git push", "pip install", "apt-get "):
            self.assertNotIn(forbidden_net, text, f"Unexpected network command {forbidden_net!r} in ci_local.sh")

        for ref in (
            "testing/smoke/smoke.py",
            "testing/ci/check_change_ships_test.py",
            "testing/ci/tsan.sh",
            "testing/ci/fuzz.sh",
            "kernel/boot/boot-test.sh",
        ):
            self.assertIn(ref, text, f"testing/ci_local.sh should reference {ref}")
            self.assertTrue((REPO_ROOT / ref).is_file(), f"Referenced script missing: {ref}")

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"

        syntax = subprocess.run(
            ["bash", "-n", str(ci_local)],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, f"bash -n testing/ci_local.sh failed: {syntax.stderr}")

        consistency = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"), "--strict"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            consistency.returncode,
            0,
            f"check_docs_consistency.py --strict failed: {consistency.stdout}\n{consistency.stderr}",
        )
        self.assertIn("0 finding(s)", consistency.stdout)


if __name__ == "__main__":
    unittest.main()
