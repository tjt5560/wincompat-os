#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline tests of the maximised-window decision in live_shell_test.py, on made-up pixels."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_shell_test as live  # noqa: E402

DESK = (0, 0, 0)
WIN = (200, 200, 200)
BAR = (30, 40, 90)


def synth(height, bar_top, window_end, over_bar=False):
    """Synthetic column: desktop before; after, window rows up to window_end."""
    before = [DESK] * height
    for y in range(bar_top, height):
        before[y] = BAR
    after = list(before)
    for y in range(0, window_end + 1):
        if y < bar_top or over_bar:
            after[y] = WIN
    return before, after


class EdgeTests(unittest.TestCase):
    def test_correct_1280x720(self):
        b, a = synth(720, 672, 671)
        self.assertEqual(live.window_bottom_edge(b, a, 672)[0], 671)
        self.assertTrue(live.maximised_edge_ok(b, a, 672))

    def test_window_over_bar_fails(self):
        b, a = synth(720, 672, 719, over_bar=True)
        self.assertFalse(live.maximised_edge_ok(b, a, 672))

    def test_window_short_fails(self):
        b, a = synth(720, 672, 660)
        self.assertFalse(live.maximised_edge_ok(b, a, 672))

    def test_no_window_fails(self):
        b, _ = synth(720, 672, 671)
        self.assertFalse(live.maximised_edge_ok(b, list(b), 672))

    def test_one_row_into_gap_fails(self):
        b, a = synth(720, 672, 670)
        self.assertFalse(live.maximised_edge_ok(b, a, 672))

    def test_52px_bar(self):
        b, a = synth(720, 668, 667)
        self.assertTrue(live.maximised_edge_ok(b, a, 668))
        b, a = synth(720, 668, 719, over_bar=True)
        # window drawn over the 52 px bar, which starts at row 668
        self.assertFalse(live.maximised_edge_ok(b, a, 668))
        b, a = synth(720, 668, 671)
        # window stops at 671: rows 668..671 are bar, so its edge is 667 and it passes
        self.assertTrue(live.maximised_edge_ok(b, a, 668))

    def test_hidden_under_opaque_bar_is_indistinguishable(self):
        # Documented limit: covered rows keep the bar colour, so this looks correct.
        b, a = synth(720, 672, 719, over_bar=False)
        self.assertTrue(live.maximised_edge_ok(b, a, 672))


class SizeTests(unittest.TestCase):
    def test_exact_size_passes(self):
        self.assertTrue(live.maximised_size_ok("bottom", (1280, 668), (0, 668, 1280, 52), 1280, 720))
        self.assertTrue(live.maximised_size_ok("left", (1216, 720), (0, 0, 64, 720), 1280, 720))

    def test_window_under_the_bar_fails(self):
        self.assertFalse(live.maximised_size_ok("bottom", (1280, 720), (0, 668, 1280, 52), 1280, 720))
        self.assertFalse(live.maximised_size_ok("right", (1280, 720), (1216, 0, 64, 720), 1280, 720))

    def test_no_report_fails(self):
        self.assertFalse(live.maximised_size_ok("bottom", None, (0, 668, 1280, 52), 1280, 720))


if __name__ == "__main__":
    unittest.main()
