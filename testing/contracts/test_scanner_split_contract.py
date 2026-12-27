#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The registered scanner smoke entries must match Security's complete smoke script."""

from __future__ import annotations

import copy
import difflib
import os
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "security/scanner-proto/tests/smoke.sh"
SPLIT = "testing/smoke/scanner_split.sh"
PREFIX = "security.scanner-proto."
SOURCE_CD = 'cd "$(dirname "$0")/.."'
SPLIT_CD = 'cd "$(dirname "$0")/../../security/scanner-proto"'
DEMO_START = 'TMP=$(mktemp -d "${TMPDIR:-/tmp}/wcos-sec-smoke.XXXXXX")'
INTRO = "# One unique marker per sub-suite, printed only if that sub-suite exited 0 (set -e)."
DESCRIPTION = "# Split security scanner smoke tests. Security's original script still runs the complete suite."
SUBSUITE = re.compile(
    r'^(?:WCOS_VERIFY_NO_BUILD=1 )?(?:python3|bash) \S+'
    r'(?: && (?:WCOS_VERIFY_NO_BUILD=1 )?(?:python3|bash) \S+)*'
    r' && echo "([^"]+ OK)" \|\| \{ rc=\$\?; exit "\$rc"; \}$'
)
DEMO_MARKERS = ["security.scanner-proto smoke OK", "WCOS_EICAR_Test_File"]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def parse_source(source: str):
    lines = source.splitlines()
    for anchor in (SOURCE_CD, INTRO, DEMO_START):
        require(lines.count(anchor) == 1, f"{SOURCE}: expected one occurrence of {anchor!r}")
    cd = lines.index(SOURCE_CD)
    require(cd + 1 < len(lines) and lines[cd + 1] == INTRO, f"{SOURCE}: unexpected preamble")
    demo = lines.index(DEMO_START)
    require(cd + 1 < demo, f"{SOURCE}: unexpected demo location")
    blocks: dict[str, list[str]] = {}
    pending: list[str] = []
    for line in lines[cd + 2:demo]:
        if line.startswith("#"):
            pending.append(line)
            continue
        match = SUBSUITE.fullmatch(line)
        require(match is not None, f"{SOURCE}: unrecognized sub-suite line: {line!r}")
        marker = match.group(1)
        require(marker not in blocks, f"{SOURCE}: duplicate marker {marker!r}")
        blocks[marker] = pending + [line]
        pending = []
    require(not pending, f"{SOURCE}: trailing comments before the EICAR demo")
    require(bool(blocks), f"{SOURCE}: no sub-suites")
    return lines[:cd], blocks, lines[demo:]


def parse_split(split: str) -> dict[str, list[str]]:
    marker = SPLIT_CD + "\n" + INTRO + '\ncase "$1" in\n'
    require(split.count(marker) == 1, f"{SPLIT}: missing or duplicate dispatch")
    body = split.split(marker, 1)[1].splitlines()
    require(bool(body) and body[-1] == "esac", f"{SPLIT}: missing end of dispatch")
    parts: dict[str, list[str]] = {}
    current = None
    for line in body[:-1]:
        if current is None:
            match = re.fullmatch(r"([a-z][a-z0-9-]*)\)", line)
            require(match is not None, f"{SPLIT}: unexpected line: {line!r}")
            current = match.group(1)
            require(current not in parts, f"{SPLIT}: duplicate part {current!r}")
            parts[current] = []
        elif line == ";;":
            current = None
        else:
            parts[current].append(line)
    require(current is None, f"{SPLIT}: unterminated part")
    return parts


def check(source: str, split: str, suite: dict) -> None:
    preamble, blocks, demo = parse_source(source)
    parts = parse_split(split)
    require(len(parts) > 1, f"{SPLIT}: expected several parts")
    require("eicar" in parts, f"{SPLIT}: missing EICAR demo")

    seen: list[str] = []
    expected_markers: dict[str, list[str]] = {}
    for part, body in parts.items():
        if part == "eicar":
            require(body == demo, f"{SPLIT}: EICAR demo differs from {SOURCE}")
            expected_markers[part] = list(DEMO_MARKERS)
            continue
        markers = []
        for line in body:
            match = SUBSUITE.fullmatch(line)
            if match:
                markers.append(match.group(1))
            elif not line.startswith("#"):
                raise AssertionError(f"{SPLIT}: unexpected line in {part}: {line!r}")
        require(bool(markers), f"{SPLIT}: empty part {part}")
        for marker in markers:
            require(marker in blocks, f"{SPLIT}: {marker!r} is not in {SOURCE}")
        rebuilt = [line for marker in markers for line in blocks[marker]]
        require(body == rebuilt, f"{SPLIT}: sub-suites in {part} differ from {SOURCE}")
        order = list(blocks)
        require(markers == sorted(markers, key=order.index), f"{SPLIT}: sub-suites in {part} are out of order")
        seen.extend(markers)
        expected_markers[part] = markers

    missing = [m for m in blocks if m not in seen]
    duplicates = sorted({m for m in seen if seen.count(m) > 1})
    require(not missing, f"{SPLIT}: missing sub-suites: {missing}")
    require(not duplicates, f"{SPLIT}: duplicate sub-suites: {duplicates}")

    preamble = list(preamble)
    require(len(preamble) > 2, f"{SOURCE}: missing header")
    preamble[2] = DESCRIPTION
    head = "\n".join(preamble) + "\n"
    original_args = 'if [ "$#" -ne 0 ]; then\n  echo "smoke.sh: unexpected arguments" >&2'
    require(head.count(original_args) == 1, f"{SOURCE}: argument handling changed")
    head = head.replace(
        original_args,
        'if [ "$#" -ne 1 ]; then\n  echo "scanner_split.sh: expected one part" >&2',
    )
    expected = head
    expected += 'case "$1" in\n' + "|".join(parts) + ") ;;\n*)\n"
    expected += '  echo "scanner_split.sh: unknown part" >&2\n  exit 2\n  ;;\nesac\n'
    expected += SPLIT_CD + "\n" + INTRO + '\ncase "$1" in\n'
    for part, body in parts.items():
        expected += part + ")\n" + "\n".join(body) + "\n;;\n"
    expected += "esac\n"
    if split != expected:
        diff = "\n".join(difflib.unified_diff(
            expected.splitlines(), split.splitlines(),
            fromfile="expected from " + SOURCE, tofile=SPLIT, lineterm="",
        ))
        raise AssertionError(f"{SPLIT} differs from {SOURCE}:\n{diff}")

    tests = suite.get("test", [])
    relevant = [
        t for t in tests
        if t.get("name") == "security.scanner-proto"
        or str(t.get("name", "")).startswith(PREFIX)
        or SPLIT in str(t.get("cmd", ""))
        or SOURCE in str(t.get("cmd", ""))
    ]
    expected_entries = []
    for part in parts:
        expected_entries.append({
            "name": PREFIX + part,
            "cmd": f"{SPLIT} {part}",
            "requires": ["python3"],
            "expect_stdout": expected_markers[part],
            "tags": ["fast", "security"],
            "timeout": 180,
        })
    require(
        relevant == expected_entries,
        "testing/smoke/suite.toml: scanner entries differ from the split script; "
        f"expected {expected_entries!r}, got {relevant!r}",
    )


class ScannerSplitContractTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / SOURCE).read_text(encoding="utf-8")
        self.split = (ROOT / SPLIT).read_text(encoding="utf-8")
        with (ROOT / "testing/smoke/suite.toml").open("rb") as fh:
            self.suite = tomllib.load(fh)

    def test_registered_entries_match_complete_security_script(self):
        check(self.source, self.split, self.suite)
        self.assertTrue(os.access(ROOT / SPLIT, os.X_OK))
        proc = subprocess.run(["bash", "-n", str(ROOT / SPLIT)], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_source_drift_is_detected(self):
        line = next(l for l in self.source.splitlines() if 'echo "scanner_unit OK"' in l)
        mutations = {
            "removed": self.source.replace(line + "\n", "", 1),
            "changed command": self.source.replace("python3 tests/test_scanner.py", "python3 tests/test_scanner_changed.py", 1),
            "changed marker": self.source.replace('echo "scanner_unit OK"', 'echo "scanner_changed OK"', 1),
            "added": self.source.replace(line, line + '\npython3 tests/test_added.py && echo "added OK" || { rc=$?; exit "$rc"; }', 1),
            "unknown command": self.source.replace(line, "export EXTRA=1\n" + line, 1),
            "preamble": self.source.replace("umask 077", "umask 022", 1),
            "demo": self.source.replace('echo "clean text"', 'echo "changed text"', 1),
        }
        for label, changed in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(changed, self.source)
                with self.assertRaises(AssertionError):
                    check(changed, self.split, self.suite)

    def test_split_and_registration_drift_are_detected(self):
        line = next(l for l in self.split.splitlines() if 'echo "scanner_unit OK"' in l)
        mutations = {
            "removed": self.split.replace(line + "\n", "", 1),
            "duplicated": self.split.replace(line, line + "\n" + line, 1),
            "disabled": self.split.replace(line, "# " + line, 1),
            "early exit": self.split.replace('case "$1" in\n', 'exit 0\ncase "$1" in\n', 1),
            "demo": self.split.replace("python3 wcos_scan.py quarantine list", "true # python3 wcos_scan.py quarantine list", 1),
        }
        for label, changed in mutations.items():
            with self.subTest(label=label):
                self.assertNotEqual(changed, self.split)
                with self.assertRaises(AssertionError):
                    check(self.source, changed, self.suite)

        for change in ("remove entry", "remove marker", "change command", "remove fast tag", "expected failure"):
            with self.subTest(change=change):
                suite = copy.deepcopy(self.suite)
                entry = next(t for t in suite["test"] if t["name"] == PREFIX + "eicar")
                if change == "remove entry":
                    suite["test"].remove(entry)
                elif change == "remove marker":
                    entry["expect_stdout"].remove("WCOS_EICAR_Test_File")
                elif change == "change command":
                    entry["cmd"] = "true"
                elif change == "remove fast tag":
                    entry["tags"].remove("fast")
                else:
                    entry["expected_failure"] = "ignored"
                with self.assertRaises(AssertionError):
                    check(self.source, self.split, suite)

    def test_invalid_arguments_fail_closed(self):
        for args in ([], ["unknown"], ["eicar", "extra"]):
            with self.subTest(args=args):
                proc = subprocess.run(
                    [str(ROOT / SPLIT), *args], cwd=ROOT,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
