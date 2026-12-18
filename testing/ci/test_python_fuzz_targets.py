#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Guard against security Python fuzz targets drifting out of testing/ci/python_fuzz.sh.

Every standalone atheris-capable security/scanner-proto/tests/fuzz_*.py (and
security/firewall/tests/fuzz_*.py) target must be listed in TARGETS=(...) inside
testing/ci/python_fuzz.sh so CI exercises it automatically.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PYTHON_FUZZ_SH = ROOT / "testing" / "ci" / "python_fuzz.sh"

# Explicitly non-atheris / shared helper modules under security/**/tests/fuzz_*.py.
# If any exempt file later gains --atheris or fuzz_common support, the test fails
# so it gets promoted into TARGETS=(...) in python_fuzz.sh.
EXEMPT_FUZZ_FILES: dict[str, str] = {
    "security/scanner-proto/tests/fuzz_common.py": "shared fuzz helper module, not a standalone target",
    "security/scanner-proto/tests/fuzz_rules.py": "seeded standalone driver with no --atheris mode",
}

SCAN_GLOBS = (
    "security/scanner-proto/tests/fuzz_*.py",
    "security/firewall/tests/fuzz_*.py",
)

TARGETS_BLOCK_RE = re.compile(r"(?m)^TARGETS=\(\s*\n(.*?)\n\)", re.DOTALL)


def parse_targets(script_text: str) -> list[str]:
    """Extract target paths from TARGETS=(...) in python_fuzz.sh."""
    m = TARGETS_BLOCK_RE.search(script_text)
    if not m:
        raise ValueError("TARGETS=(...) array not found in python_fuzz.sh")
    targets: list[str] = []
    for raw_line in m.group(1).splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        targets.append(line.strip('"').strip("'"))
    return targets


def discover_security_fuzz_files(repo_root: Path) -> list[str]:
    """Return sorted repo-relative paths matching SCAN_GLOBS."""
    found: set[str] = set()
    for pattern in SCAN_GLOBS:
        for path in repo_root.glob(pattern):
            if path.is_file():
                found.add(path.relative_to(repo_root).as_posix())
    return sorted(found)


def supports_atheris(path: Path) -> bool:
    """Return True if a fuzz target imports fuzz_common or handles --atheris."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return bool(re.search(r"\bimport\s+fuzz_common\b|\bfrom\s+fuzz_common\b|--atheris", text))


def check_fuzz_targets(
    repo_root: Path,
    script_text: str,
    exempt: dict[str, str] = EXEMPT_FUZZ_FILES,
) -> list[str]:
    """Return a list of human-readable drift/integrity errors (empty == clean)."""
    errors: list[str] = []
    try:
        targets = parse_targets(script_text)
    except ValueError as exc:
        return [str(exc)]

    if not targets:
        errors.append("TARGETS=(...) in python_fuzz.sh is empty")

    seen: set[str] = set()
    for rel in targets:
        if rel in seen:
            errors.append(f"duplicate target in python_fuzz.sh: {rel}")
        seen.add(rel)
        full = repo_root / rel
        if not full.is_file():
            errors.append(f"listed target does not exist: {rel}")
        elif not supports_atheris(full):
            errors.append(f"listed target does not appear to support --atheris/fuzz_common: {rel}")

    discovered = discover_security_fuzz_files(repo_root)
    for rel in discovered:
        full = repo_root / rel
        if rel in exempt:
            if rel in seen:
                errors.append(f"exempt file should not also be listed in TARGETS: {rel}")
            if rel != "security/scanner-proto/tests/fuzz_common.py" and supports_atheris(full):
                errors.append(
                    f"exempt file now supports --atheris and should be wired into python_fuzz.sh: {rel}"
                )
            continue
        if rel not in seen:
            errors.append(f"security fuzz target missing from testing/ci/python_fuzz.sh: {rel}")

    return errors


class TestPythonFuzzTargets(unittest.TestCase):
    def test_repo_targets_match_security_fuzz_files(self) -> None:
        script_text = PYTHON_FUZZ_SH.read_text(encoding="utf-8")
        errors = check_fuzz_targets(ROOT, script_text)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_new_m2_security_targets_are_wired(self) -> None:
        targets = set(parse_targets(PYTHON_FUZZ_SH.read_text(encoding="utf-8")))
        for expected in (
            "security/scanner-proto/tests/fuzz_event_consumer.py",
            "security/scanner-proto/tests/fuzz_amsi_stub.py",
            "security/scanner-proto/tests/fuzz_offline_bundle.py",
        ):
            self.assertIn(expected, targets)

    def test_missing_scanner_proto_target_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = root / "security" / "scanner-proto" / "tests"
            tdir.mkdir(parents=True)
            (tdir / "fuzz_alpha.py").write_text("import fuzz_common\n", encoding="utf-8")
            (tdir / "fuzz_beta.py").write_text("import fuzz_common\n", encoding="utf-8")
            script = "TARGETS=(\n  security/scanner-proto/tests/fuzz_alpha.py\n)\n"
            errors = check_fuzz_targets(root, script, exempt={})
            self.assertEqual(len(errors), 1)
            self.assertIn("fuzz_beta.py", errors[0])

    def test_duplicate_and_missing_on_disk_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = root / "security" / "scanner-proto" / "tests"
            tdir.mkdir(parents=True)
            (tdir / "fuzz_alpha.py").write_text("import fuzz_common\n", encoding="utf-8")
            script = (
                "TARGETS=(\n"
                "  security/scanner-proto/tests/fuzz_alpha.py\n"
                "  security/scanner-proto/tests/fuzz_alpha.py\n"
                "  security/scanner-proto/tests/fuzz_ghost.py\n"
                ")\n"
            )
            errors = check_fuzz_targets(root, script, exempt={})
            self.assertTrue(any("duplicate target" in e for e in errors), errors)
            self.assertTrue(any("does not exist" in e and "fuzz_ghost.py" in e for e in errors), errors)

    def test_exempt_target_gaining_atheris_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = root / "security" / "scanner-proto" / "tests"
            tdir.mkdir(parents=True)
            (tdir / "fuzz_alpha.py").write_text("import fuzz_common\n", encoding="utf-8")
            (tdir / "fuzz_rules.py").write_text("import fuzz_common\n", encoding="utf-8")
            script = "TARGETS=(\n  security/scanner-proto/tests/fuzz_alpha.py\n)\n"
            errors = check_fuzz_targets(
                root,
                script,
                exempt={"security/scanner-proto/tests/fuzz_rules.py": "no atheris"},
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("now supports --atheris", errors[0])


if __name__ == "__main__":
    unittest.main()
