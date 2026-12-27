#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only decisions, reviews, research docs, and evidence SHA-256 parity contract.

Locks offline invariants across:
  - docs/decisions/ (README.md + D-0001..D-0038 = 39 files)
  - docs/TRIED_AND_DROPPED.md
  - docs/reviews/README.md
  - docs/research/ (excluding security-references.md and OS_UX_LESSONS.md)
  - testing/evidence/*.sha256 (all 6 manifests, 141 cryptographic digests)
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

DECISIONS_DIR = REPO_ROOT / "docs" / "decisions"
RESEARCH_DIR = REPO_ROOT / "docs" / "research"
EVIDENCE_DIR = REPO_ROOT / "testing" / "evidence"

EXPECTED_RESEARCH_DOCS = (
    "docs/research/DIFFERENTIATORS.md",
    "docs/research/LOCAL_MODELS.md",
    "docs/research/coordinator-references.md",
    "docs/research/kernel-references.md",
    "docs/research/testing-references.md",
    "docs/research/weekly-2026-12-21.md",
)

EXPECTED_EVIDENCE_MANIFESTS = (
    "20261215-081157-box-0217.sha256",
    "20261215-182452-box-f2f3.sha256",
    "20261215-minipc-kvm-slot3.sha256",
    "20261216-155041-box-compat-age.sha256",
    "20261217-165806-box-phase2-3x-ccb315dc.sha256",
    "20261217-181931-minipc-kvm-phase2-3x-ccb315dc.sha256",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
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


class DecisionsReviewsResearchAndEvidenceManifestsParityContract(unittest.TestCase):
    def _assert_md_docs_clean(self, rel_paths: list[str]) -> None:
        missing_spdx: list[str] = []
        broken_links: list[str] = []
        pii_hits: list[str] = []

        for rel in rel_paths:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing audited doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"Empty audited doc: {rel}")
            head = "\n".join(text.splitlines()[:6])
            if "SPDX-License-Identifier: MPL-2.0" not in head:
                missing_spdx.append(rel)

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

    def test_decisions_directory_spdx_links_and_consistency(self) -> None:
        decision_files = sorted(str(p.relative_to(REPO_ROOT)) for p in DECISIONS_DIR.glob("*.md"))
        self.assertGreaterEqual(len(decision_files), 39, "Expected README.md + >=38 decision notes")
        self.assertIn("docs/decisions/README.md", decision_files)
        self._assert_md_docs_clean(decision_files)

        readme_text = (DECISIONS_DIR / "README.md").read_text(encoding="utf-8")
        for p in sorted(DECISIONS_DIR.glob("D-*.md")):
            self.assertIn(p.stem, readme_text, f"Decision {p.stem} missing from docs/decisions/README.md")

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"), "--strict"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, f"check_docs_consistency.py --strict failed: {r.stdout}\n{r.stderr}")
        self.assertIn("0 finding(s)", r.stdout)

    def test_tried_and_dropped_reviews_and_research_docs_parity(self) -> None:
        docs = [
            "docs/TRIED_AND_DROPPED.md",
            "docs/reviews/README.md",
            *EXPECTED_RESEARCH_DOCS,
        ]
        self._assert_md_docs_clean(docs)

    def test_testing_evidence_sha256_manifests_cryptographic_integrity(self) -> None:
        # Historical run evidence is intentionally git-ignored. A clean checkout
        # has no evidence directory; a present directory must still be complete.
        if not EVIDENCE_DIR.exists() and not EVIDENCE_DIR.is_symlink():
            self.skipTest("local git-ignored testing/evidence/ is not present")
        self._verify_evidence_manifests(EVIDENCE_DIR, EXPECTED_EVIDENCE_MANIFESTS, 141)

    def test_synthetic_evidence_manifests_detect_tampering_and_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evidence = Path(td)
            bundle = evidence / "synthetic-run"
            bundle.mkdir()
            target = bundle / "report.txt"
            target.write_bytes(b"synthetic evidence\n")
            manifest = evidence / "synthetic-run.sha256"
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            manifest.write_text(f"{digest}  report.txt\n", encoding="utf-8")
            expected = ("synthetic-run.sha256",)
            self._verify_evidence_manifests(evidence, expected, 1)

            target.write_bytes(b"changed evidence\n")
            with self.assertRaisesRegex(AssertionError, "SHA-256 mismatch"):
                self._verify_evidence_manifests(evidence, expected, 1)

            target.unlink()
            with self.assertRaisesRegex(AssertionError, "Missing evidence file"):
                self._verify_evidence_manifests(evidence, expected, 1)

            manifest.unlink()
            with self.assertRaisesRegex(AssertionError, "Missing evidence manifest"):
                self._verify_evidence_manifests(evidence, expected, 1)

    def _verify_evidence_manifests(self, evidence_dir: Path, expected_manifests: tuple[str, ...], minimum: int) -> None:
        actual_manifests = sorted(p.name for p in evidence_dir.glob("*.sha256"))
        for expected in expected_manifests:
            self.assertIn(expected, actual_manifests, f"Missing evidence manifest: {expected}")

        total_verified = 0
        for manifest_name in actual_manifests:
            manifest = evidence_dir / manifest_name
            bundle_dir = evidence_dir / manifest.stem
            self.assertTrue(bundle_dir.is_dir(), f"Missing evidence bundle dir for {manifest_name}")

            lines = [l.strip() for l in manifest.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertGreater(len(lines), 0, f"Empty evidence manifest: {manifest_name}")

            for lineno, line in enumerate(lines, 1):
                parts = line.split(None, 1)
                self.assertEqual(len(parts), 2, f"Malformed SHA-256 line in {manifest_name}:{lineno}")
                digest, rel = parts[0], parts[1].strip().lstrip("*")
                self.assertRegex(digest, HEX64_RE, f"Invalid SHA-256 digest in {manifest_name}:{lineno}")

                target = (
                    (evidence_dir / rel).resolve()
                    if rel.startswith(manifest.stem + "/")
                    else (bundle_dir / rel).resolve()
                )
                self.assertTrue(
                    str(target).startswith(str(evidence_dir.resolve()) + os.sep),
                    f"Manifest path escapes testing/evidence/: {manifest_name}:{lineno} -> {rel}",
                )
                self.assertTrue(target.is_file(), f"Missing evidence file {rel} referenced by {manifest_name}:{lineno}")
                actual = hashlib.sha256(target.read_bytes()).hexdigest()
                self.assertEqual(
                    actual,
                    digest,
                    f"SHA-256 mismatch for {rel} in {manifest_name}:{lineno}",
                )
                total_verified += 1

        self.assertGreaterEqual(total_verified, minimum, f"Expected >={minimum} verified evidence SHA-256 digests")


if __name__ == "__main__":
    unittest.main()
