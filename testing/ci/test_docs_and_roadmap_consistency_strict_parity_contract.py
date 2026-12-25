# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for roadmap docs and testing/smoke/suite.toml.

Asserts zero broken internal repo links, structural integrity, and SPDX parity
across docs/ROADMAP.md, docs/roadmap/PHASES.md, docs/roadmap/PHASE7_SIGNOFF.md,
and testing/smoke/suite.toml.
"""

from __future__ import annotations

import pathlib
import re
import shlex
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ROADMAP_DOC = REPO_ROOT / "docs" / "ROADMAP.md"
PHASES_DOC = REPO_ROOT / "docs" / "roadmap" / "PHASES.md"
PHASE7_SIGNOFF_DOC = REPO_ROOT / "docs" / "roadmap" / "PHASE7_SIGNOFF.md"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
BACKTICK_REPO_PATH_RE = re.compile(
    r"`((?:docs|testing|kernel|compat|security|shell)/[A-Za-z0-9._/\-]+)`"
)
REPO_PATH_PREFIXES = (
    "docs/",
    "testing/",
    "kernel/",
    "compat/",
    "security/",
    "shell/",
    ".github/",
)
FORBIDDEN_SUITE_CMD_PATTERNS = (
    re.compile(r"\bcurl\b"),
    re.compile(r"\bwget\b"),
    re.compile(r"\bpip3?\s+install\b"),
    re.compile(r"\bapt(?:-get)?\s+install\b"),
    re.compile(r"\bgit\s+push\b"),
)
# Git-ignored build/runtime output directory segments that are legitimately absent
# on a fresh git checkout (such as the CI change-gate job before compilation/boot).
BUILD_ARTIFACT_DIR_PARTS = frozenset({"build", "work", "target", "out", "results"})


def _build_artifact_source_parent(rel_path: str) -> pathlib.Path | None:
    """Return the owning source directory above a build-artifact segment, or None."""
    parts = pathlib.PurePosixPath(rel_path).parts
    for idx, part in enumerate(parts):
        if part in BUILD_ARTIFACT_DIR_PARTS and idx > 0:
            return REPO_ROOT.joinpath(*parts[:idx])
    return None


def _strip_fenced_code(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _resolve_internal_link(doc_path: pathlib.Path, target: str) -> pathlib.Path | None:
    raw = target.strip().split()[0].strip("<>")
    if not raw or raw.startswith(("http://", "https://", "mailto:", "#")):
        return None
    path_part = raw.split("#", 1)[0]
    if not path_part:
        return None
    cand_rel = (doc_path.parent / path_part).resolve()
    if cand_rel.exists():
        return cand_rel
    cand_root = (REPO_ROOT / path_part).resolve()
    return cand_root


class DocsAndRoadmapConsistencyStrictParityContractTest(unittest.TestCase):
    def test_roadmap_and_phases_docs_have_zero_broken_internal_links(self) -> None:
        for doc in (ROADMAP_DOC, PHASES_DOC, PHASE7_SIGNOFF_DOC):
            self.assertTrue(doc.is_file(), f"Missing doc: {doc}")
            text = _strip_fenced_code(doc.read_text(encoding="utf-8"))
            broken: list[str] = []
            for raw_target in MD_LINK_RE.findall(text):
                resolved = _resolve_internal_link(doc, raw_target)
                if resolved is None:
                    continue
                try:
                    resolved.relative_to(REPO_ROOT.resolve())
                except ValueError:
                    broken.append(f"{raw_target} (escapes repo root)")
                    continue
                if not resolved.exists():
                    broken.append(raw_target)
            self.assertEqual(
                broken,
                [],
                f"Broken internal Markdown links in {doc.relative_to(REPO_ROOT)}: {broken}",
            )

    def test_roadmap_phases_and_phase7_signoff_structure(self) -> None:
        roadmap_text = ROADMAP_DOC.read_text(encoding="utf-8")
        self.assertTrue(roadmap_text.lstrip().startswith("# WCOS roadmap"))

        phases_text = PHASES_DOC.read_text(encoding="utf-8")
        self.assertTrue(phases_text.lstrip().startswith("# WCOS phased plan"))
        for phase_num in range(1, 8):
            self.assertIn(
                f"Phase {phase_num}",
                phases_text,
                f"docs/roadmap/PHASES.md missing Phase {phase_num}",
            )

        signoff_text = PHASE7_SIGNOFF_DOC.read_text(encoding="utf-8")
        self.assertTrue(signoff_text.lstrip().startswith("# Phase 7 Sign-Off"))
        self.assertIn("**Strict SPDX:** `True`", signoff_text)
        for exit_id in (
            "plan_and_inventory_parity",
            "tier1_polish_and_privacy_indicators",
            "tier2_compat_security_and_reliability",
            "tier3_ecosystem_and_portability",
            "hardware_driver_matrix_and_spdx",
        ):
            self.assertIn(f"`{exit_id}` | PASS |", signoff_text)

        missing_paths: list[str] = []
        for rel in BACKTICK_REPO_PATH_RE.findall(signoff_text):
            if not (REPO_ROOT / rel).exists():
                missing_paths.append(rel)
        self.assertEqual(
            missing_paths,
            [],
            f"Broken backticked repo paths in PHASE7_SIGNOFF.md: {missing_paths}",
        )

    def test_suite_toml_spdx_structure_links_and_referenced_test_spdx(self) -> None:
        raw = SUITE_TOML.read_text(encoding="utf-8")
        head = "\n".join(raw.splitlines()[:5])
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            head,
            "testing/smoke/suite.toml missing MPL-2.0 SPDX header",
        )

        parsed = tomllib.loads(raw)
        tests = parsed.get("test")
        self.assertIsInstance(tests, list)
        self.assertGreater(len(tests), 0)

        seen_names: set[str] = set()
        missing_targets: list[str] = []
        missing_spdx: list[str] = []
        forbidden_hits: list[str] = []

        for entry in tests:
            name = entry.get("name", "")
            cmd = entry.get("cmd", "")
            tags = entry.get("tags", [])
            timeout = entry.get("timeout")

            self.assertTrue(isinstance(name, str) and name.strip(), "Empty test name")
            self.assertNotIn(name, seen_names, f"Duplicate suite.toml test name: {name}")
            seen_names.add(name)
            self.assertTrue(isinstance(cmd, str) and cmd.strip(), f"{name}: empty cmd")
            self.assertTrue(isinstance(tags, list) and len(tags) > 0, f"{name}: empty tags")
            if timeout is not None:
                self.assertTrue(isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0, f"{name}: invalid timeout")

            for pat in FORBIDDEN_SUITE_CMD_PATTERNS:
                if pat.search(cmd):
                    forbidden_hits.append(f"{name}: matches {pat.pattern}")

            try:
                tokens = shlex.split(cmd)
            except ValueError:
                tokens = cmd.split()

            for tok in tokens:
                clean = tok.strip("\"'(),;")
                if not any(clean.startswith(pref) for pref in REPO_PATH_PREFIXES):
                    continue
                if any(ch in clean for ch in "*?[]$<>{}|=()"):
                    continue
                candidate = (REPO_ROOT / clean).resolve()
                try:
                    candidate.relative_to(REPO_ROOT.resolve())
                except ValueError:
                    missing_targets.append(f"{name}: {clean} (escapes repo root)")
                    continue
                if not candidate.exists():
                    artifact_parent = _build_artifact_source_parent(clean)
                    if artifact_parent is not None and artifact_parent.is_dir():
                        continue
                    missing_targets.append(f"{name}: {clean}")
                    continue
                if candidate.is_file() and candidate.suffix == ".py":
                    py_head = "\n".join(
                        candidate.read_text(encoding="utf-8", errors="replace").splitlines()[:5]
                    )
                    if "SPDX-License-Identifier:" not in py_head:
                        missing_spdx.append(f"{name}: {clean}")

        self.assertEqual(forbidden_hits, [], f"Forbidden commands in suite.toml: {forbidden_hits}")
        self.assertEqual(missing_targets, [], f"Broken repo paths in suite.toml: {missing_targets}")
        self.assertEqual(missing_spdx, [], f"Referenced Python files missing SPDX: {missing_spdx}")

    def test_build_artifact_path_classification_fresh_checkout_parity(self) -> None:
        for artifact_rel, expected_parent in (
            ("compat/peloader/build/wcos-peload", REPO_ROOT / "compat" / "peloader"),
            ("kernel/boot/work/VERSION", REPO_ROOT / "kernel" / "boot"),
            ("kernel/boot/work/bzImage-wcos", REPO_ROOT / "kernel" / "boot"),
            ("kernel/systemd-image/work/wcos-systemd.img", REPO_ROOT / "kernel" / "systemd-image"),
        ):
            parent = _build_artifact_source_parent(artifact_rel)
            self.assertEqual(parent, expected_parent)
            self.assertTrue(parent is not None and parent.is_dir())
        self.assertIsNone(_build_artifact_source_parent("testing/smoke/nonexistent.py"))
        self.assertIsNone(_build_artifact_source_parent("docs/nonexistent.md"))


if __name__ == "__main__":
    unittest.main()
