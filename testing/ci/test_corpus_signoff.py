#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/smoke/corpus_signoff.py and its guest script. No boot, temp dirs only."""
import hashlib
import pathlib
import sys
import tempfile
import tomllib
import unittest

SMOKE = pathlib.Path(__file__).resolve().parents[1] / "smoke"
sys.path[:0] = [str(SMOKE), str(SMOKE / "corpus")]
import corpus_signoff as cs  # noqa: E402
import guest_corpus as guest  # noqa: E402

CORPUS = {"app": [{"id": "a", "file": "a.exe", "sha256": hashlib.sha256(b"a").hexdigest(), "checks": ["a-one", "a-two"]}],
          "bundle": [{"id": "b", "install_dir": "b", "exe": "x/b.exe", "exe_sha256": hashlib.sha256(b"b").hexdigest(),
                      "checks": ["b-one"]}]}
GOOD = """[    1.0] wcos-selftest[9]: WCOS-SELFTEST: loader=systemd-boot entry=a\r
WCOS-BOOTCHECK: OK\r
CORPUS-GUEST: 7zr.exe in the image matches the corpus: yes\r
PHASE1-NONROOT: uid 1001 PASS\r
[    2.0] python3[8]: WCOS-WINE: CHECK a-one PASS (1s)\r
WCOS-WINE: CHECK a-two PASS (1s)\r
WCOS-WINE: CHECK b-one PASS (1s) - ok\r
WCOS-WINE: CHECK notepad-close PASS (1s)\r
CORPUS-GUEST: DONE rc=0\r
[    3.0] wcos-selftest[9]: WCOS-SYSTEMD-OK\r
[    4.0] reboot: Power down\r
"""


class Judge(unittest.TestCase):
    def problems(self, log, corpus=CORPUS):
        return cs.judge(corpus, log)[0]

    def test_good_log_passes(self):
        self.assertEqual(self.problems(GOOD), [])

    def test_app_that_never_ran_fails(self):
        found = self.problems(GOOD.replace("WCOS-WINE: CHECK b-one PASS (1s) - ok\r\n", ""))
        self.assertEqual(found, ["b: b-one did not run"])

    def test_skipped_app_fails(self):
        self.assertEqual(self.problems(GOOD.replace("b-one PASS", "b-one SKIP")), ["b: b-one SKIP"])

    def test_fail_wins_over_a_repeated_pass(self):
        self.assertEqual(self.problems(GOOD + "WCOS-WINE: CHECK a-one FAIL (1s)\n"), ["a: a-one FAIL/PASS"])

    def test_failed_check_outside_the_corpus_fails(self):
        self.assertEqual(self.problems(GOOD.replace("notepad-close PASS", "notepad-close FAIL")), ["notepad-close: FAIL"])

    def test_each_marker_is_required(self):
        for text in ("loader=systemd-boot", "WCOS-BOOTCHECK: OK", "corpus: yes", "uid 1001", "DONE rc=0", "WCOS-SYSTEMD-OK",
                     "Power down"):
            with self.subTest(text):
                self.assertEqual(len(self.problems(GOOD.replace(text, "x"))), 1)

    def test_app_without_checks_and_empty_corpus_fail(self):
        self.assertIn("c: the corpus names no check for it", self.problems(GOOD, {"app": [{"id": "c"}]}))
        self.assertIn("the corpus lists no apps", self.problems(GOOD, {}))

    def test_real_corpus_names_a_check_for_every_app(self):
        corpus = tomllib.loads((cs.ROOT / "compat/apps/corpus.toml").read_text())
        self.assertEqual([a["id"] for a in cs.entries(corpus) if not a.get("checks")], [])


class Files(unittest.TestCase):
    def test_missing_and_changed_files(self):
        with tempfile.TemporaryDirectory() as d:
            apps, dirs = pathlib.Path(d, "apps"), pathlib.Path(d, "dirs")
            apps.mkdir()
            (dirs / "b/x").mkdir(parents=True)
            (apps / "a.exe").write_bytes(b"a")
            self.assertEqual(cs.missing_files(CORPUS, apps, dirs), ["b: file missing"])
            (dirs / "b/x/b.exe").write_bytes(b"other")
            self.assertEqual(cs.missing_files(CORPUS, apps, dirs), ["b: file does not match its pinned hash"])
            (dirs / "b/x/b.exe").write_bytes(b"b")
            self.assertEqual(cs.missing_files(CORPUS, apps, dirs), [])


def status(*pkgs):
    return "\n\n".join(f"Package: {n}\nStatus: install ok installed\nDepends: {d}" for n, d in pkgs)


class GuestPackages(unittest.TestCase):
    def test_only_the_closure_the_image_lacks(self):
        image = status(("libc6", ""))
        donor = status(("xvfb", "libc6 (>= 2.4), libfoo:amd64 | libbar"), ("libfoo", "libc6"), ("libc6", ""), ("passwd", ""))
        self.assertEqual(guest.missing_packages(image, donor, ("xvfb",)), ["libfoo", "xvfb"])

    def test_age_check_gets_the_openssl_command(self):
        self.assertIn("openssl genpkey", cs.GUEST_TESTS.read_text())
        self.assertIn("openssl", guest.WANT_PKGS)

    def test_wanted_package_nowhere_is_an_error(self):
        with self.assertRaises(SystemExit):
            guest.missing_packages(status(("libc6", "")), status(("libc6", "")), ("xvfb",))


if __name__ == "__main__":
    unittest.main()
