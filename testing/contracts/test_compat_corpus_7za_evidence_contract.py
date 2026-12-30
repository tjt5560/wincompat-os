#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Compat corpus evidence contract for the pinned 7za under the clean-room loader.

The record in testing/regression/ may only list a run that a journal commit recorded:
every row's journal commit must exist, must change docs/JOURNAL.md, and its added
journal lines must contain the row's quoted text. PASS rows must quote a PASS, and
N/M rows must quote "N passed and M-N failed". The host, guest and overall verdicts
are recomputed from the rows, so the record can't claim PASS for an untested or
failing run. The host is only PASS once its latest repeat run is a clean N/N with
N >= 30; until then the record must keep the known failure signatures. The app pin must match compat/apps/corpus.toml, the image SHA-256 must
appear in the cited image journal commit, and the host contract must be registered.
Host-only; reads git history and never runs the app.
"""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import tomllib
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "testing/regression/RUN_20261229-7za-peloader-host-and-guest.md"
CORPUS = ROOT / "compat/apps/corpus.toml"
SUITE = ROOT / "testing/smoke/suite.toml"
APP_ID = "7zip-7za-x64-26.06"
HOST_CONTRACT = "contracts.peloader-7za-archive-roundtrip"
STABLE_RUNS = 30
SIGNATURES = ("SIGSEGV", "Data Error : #0", "invalid or freed MSVCRT allocation")
ROW = re.compile(r"^\| ([a-z0-9-]+) \| (host|guest) \| (PASS|FAIL|\d+/\d+) \| `([0-9a-f]{7,40})` \| `([^`]+)` \|$")


class Missing(Exception):
    """A cited commit is absent, which is only acceptable in a shallow clone."""


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=60)


def journal_added_text(commit: str) -> str:
    if git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        raise Missing(commit)
    diff = git("show", "--format=", "--unified=0", commit, "--", "docs/JOURNAL.md").stdout
    return "\n".join(l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))


def verdict(results: list[str]) -> str:
    def passed(r: str) -> tuple[int, int]:
        if r == "PASS":
            return 1, 1
        if r == "FAIL":
            return 0, 1
        n, m = (int(x) for x in r.split("/"))
        return n, m
    if not results:
        return "NO RUNS"
    counts = [passed(r) for r in results]
    if all(n == m for n, m in counts):
        return "PASS"
    if any(n > 0 for n, _ in counts):
        return "INTERMITTENT"
    return "FAIL"


def host_verdict(results: list[str]) -> str:
    """Latest repeat (N/M) run decides; PASS needs a clean N/N with N >= 30 and no later failure."""
    counts = [i for i, r in enumerate(results) if "/" in r]
    if not counts:
        return "UNPROVEN"
    last = counts[-1]
    n, m = (int(x) for x in results[last].split("/"))
    if n == 0:
        return "FAIL"
    if n < m:
        return "INTERMITTENT"
    if m < STABLE_RUNS:
        return "UNPROVEN"
    later = verdict(results[last + 1:]) if results[last + 1:] else "PASS"
    return "PASS" if later == "PASS" else "INTERMITTENT"


def validate(text: str) -> list[str]:
    errors: list[str] = []
    rows = [ROW.match(l) for l in text.splitlines() if l.startswith("| ") and not l.startswith("| run ") and not l.startswith("|---")]
    if not rows or any(r is None for r in rows):
        return ["runs table missing or malformed"]
    by_where: dict[str, list[str]] = {"host": [], "guest": []}
    for m in rows:
        run, where, result, commit, quote = m.groups()
        if "/" in result:
            n, total = (int(x) for x in result.split("/"))
            if not 0 <= n <= total or total == 0:
                errors.append(f"{run}: bad count {result}")
                continue
            if f"{n} passed and {total - n} failed" not in quote:
                errors.append(f"{run}: count {result} not backed by its quote")
        elif result == "PASS" and "PASS" not in quote and "passed" not in quote:
            errors.append(f"{run}: PASS row quotes no pass")
        if quote not in journal_added_text(commit):
            errors.append(f"{run}: journal commit does not record {quote!r}")
        by_where[where].append(result)
    host = host_verdict(by_where["host"])
    guest = verdict(by_where["guest"])
    overall = next((v for v in (host, guest) if v != "PASS"), "PASS")
    for label, want in (("Host", host), ("Guest", guest), ("Overall", overall)):
        if f"- {label} verdict: {want}\n" not in text:
            errors.append(f"{label} verdict must be {want}")
    if host != "PASS":
        for sig in SIGNATURES:
            if sig not in text:
                errors.append(f"host not stable, so the record must keep the failure signature {sig!r}")
    pin = re.search(r"member SHA-256 `([0-9a-f]{64})`", text)
    app = next((a for a in tomllib.loads(CORPUS.read_text(encoding="utf-8"))["app"] if a["id"] == APP_ID), None)
    if not pin or app is None or pin.group(1) != app["member_sha256"]:
        errors.append("app pin does not match compat/apps/corpus.toml")
    image = re.search(r"Image SHA-256: `([0-9a-f]{64})` .*journal `([0-9a-f]{7,40})`", text)
    if not image or image.group(1) not in journal_added_text(image.group(2)):
        errors.append("image SHA-256 not recorded in the cited journal commit")
    return errors


class Compat7zaEvidenceContract(unittest.TestCase):
    def setUp(self) -> None:
        self.text = RECORD.read_text(encoding="utf-8")

    def unstable(self) -> str:
        """The record as it stood before any clean 30-of-30: host rows end at the 24/30 batch, verdicts below PASS."""
        lines = self.text.splitlines(keepends=True)
        start = next(i for i, l in enumerate(lines) if l.startswith("| host-30x |"))
        end = next(i for i, l in enumerate(lines) if l.startswith("| guest-1x |"))
        text = "".join(lines[:start + 1] + lines[end:])
        for label in ("Host", "Overall"):
            text = re.sub(rf"- {label} verdict: \w+\n", f"- {label} verdict: INTERMITTENT\n", text)
        return text

    def check(self, text: str) -> list[str]:
        try:
            return validate(text)
        except Missing as exc:
            if git("rev-parse", "--is-shallow-repository").stdout.strip() == "true":
                self.skipTest(f"shallow clone lacks cited commit {exc}")
            raise AssertionError(f"cited commit {exc} does not exist")

    def test_record_is_backed_by_recorded_runs(self) -> None:
        self.assertEqual(self.check(self.text), [])

    def test_host_contract_is_registered(self) -> None:
        self.assertIn(f"`{HOST_CONTRACT}`", self.text)
        names = [t["name"] for t in tomllib.loads(SUITE.read_text(encoding="utf-8"))["test"]]
        self.assertIn(HOST_CONTRACT, names)
        self.assertTrue((ROOT / "testing/contracts/test_peloader_7za_archive_roundtrip_contract.py").is_file())

    def test_overall_pass_with_a_failing_row_is_refused(self) -> None:
        self.assertEqual(self.check(self.unstable()), [])
        bad = self.unstable().replace("- Overall verdict: INTERMITTENT", "- Overall verdict: PASS")
        self.assertIn("Overall verdict must be INTERMITTENT", self.check(bad))

    def test_pass_without_recorded_run_is_refused(self) -> None:
        row = "| guest-2x | guest | PASS | `{}` | `7ZA-ROUNDTRIP: RESULT GUEST PASS` |"
        anchor = self.text.index("| guest-1x |")
        guest_commit = ROW.match(self.text[anchor:self.text.index("\n", anchor)]).group(4)
        image_commit = re.search(r"journal `([0-9a-f]{7,40})`\)", self.text).group(1)
        wrong_commit = self.text.replace("| guest-1x |", row.format(image_commit) + "\n| guest-1x |")
        self.assertTrue(any("guest-2x: journal commit does not record" in e for e in self.check(wrong_commit)))
        missing = self.text.replace("| guest-1x |", row.format("0" * 40) + "\n| guest-1x |")
        with self.assertRaises(Missing):
            validate(missing)
        self.assertNotEqual(guest_commit, image_commit)

    def test_inflated_count_and_bad_pin_are_refused(self) -> None:
        inflated = self.text.replace("| host-30x | host | 24/30 |", "| host-30x | host | 30/30 |")
        self.assertTrue(any("host-30x: count 30/30 not backed" in e for e in self.check(inflated)))
        bad_pin = self.text.replace("member SHA-256 `dd", "member SHA-256 `ee")
        self.assertIn("app pin does not match compat/apps/corpus.toml", self.check(bad_pin))
        bad_image = self.text.replace("Image SHA-256: `ec", "Image SHA-256: `fc")
        self.assertIn("image SHA-256 not recorded in the cited journal commit", self.check(bad_image))

    def test_host_needs_a_clean_thirty_of_thirty(self) -> None:
        self.assertEqual(host_verdict(["PASS"]), "UNPROVEN")
        self.assertEqual(host_verdict(["PASS", "24/30"]), "INTERMITTENT")
        self.assertEqual(host_verdict(["PASS", "24/30", "29/29"]), "UNPROVEN")
        self.assertEqual(host_verdict(["PASS", "24/30", "30/30"]), "PASS")
        self.assertEqual(host_verdict(["PASS", "24/30", "30/30", "FAIL"]), "INTERMITTENT")
        self.assertEqual(host_verdict(["0/30"]), "FAIL")

    def test_stable_claims_are_refused_until_clean_thirty(self) -> None:
        stable = (self.unstable().replace("- Host verdict: INTERMITTENT", "- Host verdict: PASS")
                  .replace("- Overall verdict: INTERMITTENT", "- Overall verdict: PASS"))
        errors = self.check(stable)
        self.assertIn("Host verdict must be INTERMITTENT", errors)
        self.assertIn("Overall verdict must be INTERMITTENT", errors)
        no_sig = self.unstable().replace("Data Error : #0", "data problem")
        self.assertTrue(any("failure signature 'Data Error : #0'" in e for e in self.check(no_sig)))

    def test_verdict_rules(self) -> None:
        self.assertEqual(verdict(["PASS", "3/3"]), "PASS")
        self.assertEqual(verdict(["PASS", "24/30"]), "INTERMITTENT")
        self.assertEqual(verdict(["FAIL", "0/5"]), "FAIL")
        self.assertEqual(verdict([]), "NO RUNS")


if __name__ == "__main__":
    unittest.main()
