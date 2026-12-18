#!/usr/bin/env python3
"""Lint testing/smoke/suite.toml (offline, stdlib only).

  python3 testing/ci/test_suite_lint.py            run the unit tests (make test-ci, smoke entry)
  python3 testing/ci/test_suite_lint.py --lint [SUITE]   print findings for SUITE (default testing/smoke/suite.toml)

Checks
  - no duplicate [[test]] names
  - every test has a non-empty string name and cmd, a non-empty list of tags, and, when given, a
    positive integer timeout (smoke.py uses 120 s when timeout is omitted)
  - every tag is in KNOWN_TAGS
  - expected_failure, when present, is a non-empty string
  - no brittle pinned-count expect_stdout / expect_stderr strings, i.e. strings matching
    PINNED_PATTERNS, unless the (test name, string) pair is in LEGACY_PINNED_COUNTS. That list holds
    the pinned expects that were already in suite.toml when the lint was added; do not add to it,
    make the expect count-free instead (for example " passed, 0 failed").
"""
import pathlib
import re
import sys
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SUITE = ROOT / "testing" / "smoke" / "suite.toml"

KNOWN_TAGS = frozenset({
    "app-corpus", "boot", "compat", "fast", "fuzz", "kernel", "kvm", "launch-scan", "launch-scan-7zip",
    "needs-image", "phase1", "privacy", "qemu", "rust", "rust-fuzz", "sanitizer", "security", "shell",
    "slow", "testing",
})

PINNED_PATTERNS = (
    re.compile(r"\b\d+ passed"),
    re.compile(r"\bRan \d+ tests?\b"),
)

# (test name, exact expect string) pairs that pinned a count before this lint existed.
LEGACY_PINNED_COUNTS = frozenset({
    ("boot.qemu.distro-kernel", "boot-test: 5 passed, 0 failed"),
    ("boot.qemu.wcos-kernel", "boot-test: 5 passed, 0 failed"),
    ("boot.qemu.wine-7zip", "wine-boot-test: 6 passed, 0 failed"),
    ("boot.qemu.wine-7zip", "WCOS-WINE: summary 25 passed, 0 failed"),
    ("compat.launcher-scan-step", "test_scan_step cases: 21 passed, 0 skipped, 0 failed"),
    ("kernel.minipc.run-wcos-unit", "test-run-wcos: 25 passed, 0 failed"),
    ("kernel.initramfs.no-stale-ko", "test-initramfs-no-stale-ko: 5 passed, 0 failed"),
    ("kernel.boot.console-check", "test-boot-test-console: 7 passed, 0 failed"),
    ("kernel.boot.initrd-line", "test-boot-test-initrd-line: 5 passed, 0 failed"),
    ("kernel.systemd-image.wine-image-unit", "test_wine_image: 50 passed, 0 failed"),
    ("boot.qemu.systemd-image", "systemd-boot-test: 13 passed, 0 failed"),
    ("boot.qemu.slot3-security", "systemd-boot-test: 13 passed, 0 failed"),
    ("boot.qemu.slot3-security", "WCOS-SEC: summary 13 passed, 0 failed"),
    ("boot.qemu.slot3-security.kvm", "systemd-boot-test: 13 passed, 0 failed"),
    ("boot.qemu.slot3-security.kvm", "WCOS-SEC: summary 13 passed, 0 failed"),
    ("boot.qemu.pstore", "pstore-test: 4 passed, 0 failed"),
    ("boot.qemu.fwcheck", "FWCHECK summary: 53 passed, 0 failed"),
})


def is_pinned(s):
    return any(p.search(s) for p in PINNED_PATTERNS)


def lint_suite(data, known_tags=KNOWN_TAGS, legacy=LEGACY_PINNED_COUNTS):
    """Return a list of finding strings for a parsed suite (empty = clean)."""
    findings = []
    tests = data.get("test") if isinstance(data, dict) else None
    if not isinstance(tests, list) or not tests:
        return ["suite has no [[test]] entries"]
    seen = {}
    for i, t in enumerate(tests):
        if not isinstance(t, dict):
            findings.append(f"entry {i}: not a table")
            continue
        name = t.get("name")
        label = name if isinstance(name, str) and name.strip() else f"entry {i}"
        if not isinstance(name, str) or not name.strip():
            findings.append(f"{label}: missing or empty name")
        elif name in seen:
            findings.append(f"{label}: duplicate test name (first at entry {seen[name]})")
        else:
            seen[name] = i
        cmd = t.get("cmd")
        if not isinstance(cmd, str) or not cmd.strip():
            findings.append(f"{label}: missing or empty cmd")
        tags = t.get("tags")
        if not isinstance(tags, list) or not tags:
            findings.append(f"{label}: missing or empty tags")
        else:
            for tag in tags:
                if not isinstance(tag, str) or tag not in known_tags:
                    findings.append(f"{label}: unknown tag {tag!r}")
        if "timeout" in t:
            to = t["timeout"]
            if isinstance(to, bool) or not isinstance(to, int) or to <= 0:
                findings.append(f"{label}: timeout must be a positive integer, got {to!r}")
        if "expected_failure" in t:
            xf = t["expected_failure"]
            if not isinstance(xf, str) or not xf.strip():
                findings.append(f"{label}: expected_failure must be a non-empty string")
        for key in ("expect_stdout", "expect_stderr"):
            vals = t.get(key, [])
            if not isinstance(vals, list):
                findings.append(f"{label}: {key} must be a list")
                continue
            for s in vals:
                if isinstance(s, str) and is_pinned(s) and (name, s) not in legacy:
                    findings.append(f"{label}: pinned-count {key} {s!r}; use a count-free expect")
    return findings


def load(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def entry(name="a.one", **kw):
    t = {"name": name, "cmd": "true", "tags": ["fast", "testing"], "timeout": 60}
    t.update(kw)
    return t


class SuiteLint(unittest.TestCase):
    def test_real_suite_is_clean(self):
        findings = lint_suite(load(SUITE))
        self.assertEqual(findings, [], "\n".join(findings))
        print(f"suite-lint: OK ({len(load(SUITE)['test'])} entries)")

    def test_legacy_allow_list_entries_still_exist(self):
        tests = {t["name"]: t for t in load(SUITE)["test"]}
        stale = [(n, s) for n, s in LEGACY_PINNED_COUNTS
                 if n not in tests or s not in tests[n].get("expect_stdout", []) + tests[n].get("expect_stderr", [])]
        self.assertEqual(stale, [], "remove unpinned legacy entries from LEGACY_PINNED_COUNTS")

    def test_known_tags_cover_suite(self):
        used = {tag for t in load(SUITE)["test"] for tag in t.get("tags", [])}
        self.assertTrue(used <= KNOWN_TAGS, used - KNOWN_TAGS)

    def test_valid_synthetic_suite(self):
        data = {"test": [entry("a.one"), entry("a.two", expected_failure="known bug",
                                               expect_stdout=["x: ", " passed, 0 failed"])]}
        data["test"][1].pop("timeout")
        self.assertEqual(lint_suite(data), [])

    def test_duplicate_names_fail(self):
        f = lint_suite({"test": [entry("dup"), entry("dup")]})
        self.assertTrue(any("duplicate test name" in x for x in f), f)

    def test_unknown_tag_fails(self):
        f = lint_suite({"test": [entry("t", tags=["fast", "no-such-tag"])]})
        self.assertTrue(any("unknown tag 'no-such-tag'" in x for x in f), f)

    def test_pinned_count_expects_fail(self):
        for s in ("foo: 8 passed, 0 failed", "Ran 12 tests", "Ran 1 test", "21 passed, 0 skipped, 0 failed"):
            f = lint_suite({"test": [entry("new.test", expect_stdout=[s])]})
            self.assertTrue(any("pinned-count" in x for x in f), (s, f))
        f = lint_suite({"test": [entry("new.test", expect_stderr=["Ran 3 tests"])]})
        self.assertTrue(any("pinned-count expect_stderr" in x for x in f), f)

    def test_legacy_pinned_count_allowed_only_for_same_test(self):
        legacy = frozenset({("old.test", "old: 5 passed, 0 failed")})
        self.assertEqual(lint_suite({"test": [entry("old.test", expect_stdout=["old: 5 passed, 0 failed"])]},
                                    legacy=legacy), [])
        f = lint_suite({"test": [entry("other.test", expect_stdout=["old: 5 passed, 0 failed"])]}, legacy=legacy)
        self.assertTrue(any("pinned-count" in x for x in f), f)

    def test_count_free_expects_pass(self):
        for s in (" passed, 0 failed", "Ran ", "0 failed", "test: OK"):
            self.assertEqual(lint_suite({"test": [entry("t", expect_stdout=[s])]}), [], s)

    def test_missing_fields_and_bad_timeout(self):
        f = lint_suite({"test": [{"name": "", "cmd": " ", "tags": []}]})
        self.assertEqual(sum(1 for x in f if "missing or empty" in x), 3, f)
        for bad in (0, -5, "60", 1.5, True):
            f = lint_suite({"test": [entry("t", timeout=bad)]})
            self.assertTrue(any("timeout must be a positive integer" in x for x in f), (bad, f))

    def test_expected_failure_must_be_non_empty_string(self):
        for bad in ("", "   ", True, 1, ["x"]):
            f = lint_suite({"test": [entry("t", expected_failure=bad)]})
            self.assertTrue(any("expected_failure must be a non-empty string" in x for x in f), (bad, f))

    def test_empty_suite_fails(self):
        self.assertEqual(lint_suite({"test": []}), ["suite has no [[test]] entries"])


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--lint":
        path = sys.argv[2] if len(sys.argv) > 2 else SUITE
        found = lint_suite(load(path))
        for x in found:
            print(f"suite-lint: {x}")
        print("suite-lint: OK" if not found else f"suite-lint: {len(found)} finding(s)")
        sys.exit(1 if found else 0)
    unittest.main()
