#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for shell/spike/gtk-rs/licence_check.py: approvals cover one exact crate and version."""
import os
import sys
import unittest

SPIKE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SPIKE, "gtk-rs"))
import licence_check as lc  # noqa: E402

LLVM = "Apache-2.0 WITH LLVM-exception"


class LicenceCheck(unittest.TestCase):
    def test_approved_crate(self):
        self.assertEqual(lc.status("target-lexicon", "0.13.5", LLVM), "Approved exception")

    def test_approval_does_not_spread(self):
        for name, version, lic in (("target-lexicon", "0.13.6", LLVM), ("other", "0.13.5", LLVM),
                                   ("target-lexicon", "0.13.5", "GPL-3.0-only")):
            self.assertEqual(lc.status(name, version, lic), "OUTSIDE")

    def test_expressions(self):
        self.assertEqual(lc.status("a", "1", "GPL-2.0 OR MIT"), "Allowed")
        self.assertEqual(lc.status("a", "1", "MIT AND LGPL-2.1"), "OUTSIDE")
        self.assertEqual(lc.status("a", "1", None), "OUTSIDE")

    def test_approvals_are_in_the_allow_list(self):
        doc = os.path.join(SPIKE, "..", "..", "docs", "LICENSE_ALLOWLIST.md")
        with open(doc, encoding="utf-8") as f:
            text = f.read()
        for name, version, lic in lc.APPROVED:
            self.assertIn(f"| {name} {version} | {lic} | Coordinator", text)


if __name__ == "__main__":
    unittest.main()
