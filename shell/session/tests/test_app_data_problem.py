#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The app data message must fit a bare 80x25 text screen that has no special fonts."""
import pathlib
import unittest

TEXT = pathlib.Path(__file__).resolve().parents[1] / "app-data-problem.txt"


class AppDataProblem(unittest.TestCase):
    def test_fits_a_plain_text_screen(self):
        text = TEXT.read_bytes().decode("ascii")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 24)
        self.assertLessEqual(max(map(len, lines)), 76)
        self.assertTrue(all(c == "\n" or c.isprintable() for c in text))

    def test_says_what_to_do_and_names_the_log_line(self):
        text = TEXT.read_text(encoding="ascii")
        self.assertIn("What to do:", text)
        self.assertIn("WCOS-DATA: ERROR", text)


if __name__ == "__main__":
    unittest.main()
