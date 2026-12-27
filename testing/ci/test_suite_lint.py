#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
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
    PINNED_PATTERNS, unless the (test name, string) pair is in LEGACY_PINNED_COUNTS. That list is
    empty now; make the expect count-free instead (for example " passed, 0 failed").
"""
import os
import pathlib
import re
import stat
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
# All 17 were made count-free, so the list is empty: every pinned-count expect is a finding.
LEGACY_PINNED_COUNTS = frozenset()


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


MAX_SUITE_BYTES = 16 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _assert_safe_suite_path(path) -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("suite path: empty, NUL, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts:
        raise ValueError(f"suite path: parent traversal refused ({_scrub_pii(raw)})")
    norm = os.path.normpath(raw)
    if any(norm == pref or norm.startswith(pref + "/") for pref in _FORBIDDEN_SYS_PREFIXES):
        raise ValueError(f"suite path: virtual filesystem path refused ({_scrub_pii(raw)})")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for node in (cur, *cur.parents):
        try:
            st = os.lstat(node)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"suite path: symlink refused ({_scrub_pii(str(node))})")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"suite path: special file refused ({_scrub_pii(str(node))})")
    return p


def load(path):
    p = _assert_safe_suite_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"suite path: non-regular file refused ({_scrub_pii(str(p))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"suite path: file has no read permission bits ({_scrub_pii(str(p))})")
        if st.st_size > MAX_SUITE_BYTES:
            raise ValueError(f"suite path: exceeds {MAX_SUITE_BYTES} byte limit ({_scrub_pii(str(p))})")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SUITE_BYTES:
                raise ValueError(f"suite path: exceeds {MAX_SUITE_BYTES} byte limit ({_scrub_pii(str(p))})")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return tomllib.loads(b"".join(chunks).decode("utf-8"))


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
        try:
            found = lint_suite(load(path))
        except (ValueError, OSError, tomllib.TOMLDecodeError) as exc:
            print(f"suite-lint: ERROR {_scrub_pii(str(exc))}", file=sys.stderr)
            sys.exit(2)
        for x in found:
            print(f"suite-lint: {x}")
        print("suite-lint: OK" if not found else f"suite-lint: {len(found)} finding(s)")
        sys.exit(1 if found else 0)
    unittest.main()
