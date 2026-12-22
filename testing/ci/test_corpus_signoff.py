#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/smoke/corpus_signoff.py and its guest script. No boot, temp dirs only."""
import contextlib
import hashlib
import io
import json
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


class Criterion2(unittest.TestCase):
    """Five listed apps, plus one outside the list."""
    WANTED = [f"w{i}" for i in range(5)]
    CORPUS = {"app": [{"id": i, "checks": [i + "-c"]} for i in WANTED + ["extra"]]}
    LOG = GOOD.replace("a-one", "x-one") + "".join(f"WCOS-WINE: CHECK {i}-c PASS (1s)\n" for i in WANTED + ["extra"])

    def judge(self, edit=lambda d: None, use=("1", "2", "3"), wanted=None):
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            for n in ("1", "2", "3"):
                (root / n).mkdir()
                (root / n / "serial.log").write_text(self.LOG)
                (root / n / "run.json").write_text(json.dumps({"image_sha256": "aa", "accel": "kvm", "image_unchanged": True}))
            edit(root)
            with contextlib.redirect_stdout(io.StringIO()) as self.out:
                return cs.criterion2(self.CORPUS, wanted or self.WANTED, [root / n for n in use])

    def set(self, root, **kw):
        f = root / "2/run.json"
        f.write_text(json.dumps({**json.loads(f.read_text()), **kw}))

    def swap(self, root, old, new):
        f = root / "2/serial.log"
        f.write_text(f.read_text().replace(old, new))

    def test_three_good_runs_pass(self):
        self.assertEqual(self.judge(), [])

    def test_app_outside_the_list_is_shown_but_does_not_count(self):
        self.assertEqual(self.judge(lambda r: self.swap(r, "extra-c PASS", "extra-c FAIL")), [])
        self.assertIn("failed outside the list: extra", self.out.getvalue())

    def test_listed_app_failing_once_fails(self):
        self.assertEqual(self.judge(lambda r: self.swap(r, "w3-c PASS", "w3-c FAIL")), ["2: w3: w3-c FAIL"])

    def test_unhealthy_boot_fails(self):
        self.assertEqual(len(self.judge(lambda r: self.swap(r, "Power down", "x"))), 1)

    def test_run_left_out_or_repeated_fails(self):
        self.assertIn("2: ran in between but was left out", self.judge(use=("1", "3")))
        self.assertEqual(self.judge(use=("1", "1", "2")), ["2 different runs given, 3 needed"])

    def test_killed_run_different_image_and_mixed_mode_fail(self):
        for kw in ({"image_unchanged": None}, {"image_unchanged": False}, {"image_sha256": "bb"}, {"accel": "tcg"}):
            with self.subTest(kw):
                self.assertEqual(len(self.judge(lambda r: self.set(r, **kw))), 1)
        self.assertEqual(self.judge(lambda r: (r / "2/serial.log").unlink()), ["2: unreadable (FileNotFoundError)"])

    def test_list_size_and_unknown_app(self):
        self.assertEqual(len(self.judge(wanted=self.WANTED[:4])), 1)
        self.assertIn("nope: not in the corpus", self.judge(wanted=self.WANTED + ["nope"]))

    def test_real_list(self):
        corpus = tomllib.loads((cs.ROOT / "compat/apps/corpus.toml").read_text())
        apps = {a["id"]: a for a in cs.entries(corpus)}
        wanted = cs.wanted_apps()
        self.assertTrue(5 <= len(set(wanted)) == len(wanted) <= 10)
        self.assertLessEqual({("gui", "x86"), ("console", "x86")}, {(apps[w]["kind"], apps[w]["arch"]) for w in wanted})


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
