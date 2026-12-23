#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for testing/smoke/explorer_desktop.py (live Files guest harness)."""
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/smoke"))
import desktop_window as dw  # noqa: E402
import explorer_desktop as ed  # noqa: E402

W, H = 320, 200
BAR = (0, 176, W, 24)
GOOD_LOG = "WCOS-SHELL-READY 0 176 320 24\nWCOS-SYSTEMD-OK\n"


def _make_ppm(draw_fn=None):
    buf = bytearray(W * H * 3)

    def fill(x0, y0, w, h, rgb):
        r, g, b = rgb
        for y in range(max(0, y0), min(H, y0 + h)):
            row = (y * W + max(0, x0)) * 3
            for x in range(max(0, x0), min(W, x0 + w)):
                buf[row:row + 3] = bytes((r, g, b))
                row += 3

    # Dark desktop + navy taskbar + Start cluster (10..42) + pinned Files cluster (60..92).
    fill(0, 0, W, H - 24, (10, 12, 16))
    fill(*BAR, (18, 30, 52))
    fill(10, 182, 32, 12, (220, 230, 240))
    fill(60, 182, 32, 12, (200, 215, 235))
    if draw_fn:
        draw_fn(fill)
    return f"P6\n{W} {H}\n255\n".encode() + bytes(buf)


def _draw_explorer_window(fill):
    # Multi-colour non-blank Files window (>= 5% of screen, >= 16 distinct colours) + taskbar button.
    for i in range(20):
        fill(40 + i * 8, 20, 8, 120, (30 + i * 5, 45 + i * 4, 70 + i * 3))
    fill(120, 180, 48, 16, (50, 120, 170))


def _good_pics():
    desk = _make_ppm()
    opened = _make_ppm(_draw_explorer_window)
    return {
        "desktop": desk,
        "pinned_open": opened,
        "pinned_closed": desk,
        "shortcut_open": opened,
        "shortcut_closed": desk,
    }


class ExplorerDesktopTests(unittest.TestCase):
    def test_pinned_files_point_from_log_and_pixels(self):
        desk = dw.Picture(_make_ppm())
        # Explicit log marker wins.
        x, y = ed.pinned_files_point(desk, BAR, "WCOS-SHELL-PINNED-FILES 80 176 40 24\n")
        self.assertEqual((x, y), (100, 188))
        # Pixel cluster fallback locates cluster #1 (60..92 -> center ~75).
        px, py = ed.pinned_files_point(desk, BAR, GOOD_LOG)
        self.assertTrue(60 <= px <= 92, f"expected pinned Files x in 60..92, got {px}")
        self.assertEqual(py, 188)

    def test_judge_passes_on_valid_run(self):
        self.assertEqual(ed.judge(GOOD_LOG, _good_pics()), [])

    def test_judge_catches_missing_window_and_unclosed_window(self):
        pics = _good_pics()
        pics["pinned_open"] = pics["desktop"]
        probs = ed.judge(GOOD_LOG, pics)
        self.assertTrue(any("pinned_open:" in p for p in probs), probs)

        pics2 = _good_pics()
        pics2["shortcut_closed"] = pics2["shortcut_open"]
        probs2 = ed.judge(GOOD_LOG, pics2)
        self.assertTrue(any("shortcut_closed:" in p for p in probs2), probs2)

    def test_judge_catches_crash_and_missing_selftest(self):
        probs = ed.judge("WCOS-SHELL-READY 0 176 320 24\n", _good_pics())
        self.assertTrue(any("self-test" in p for p in probs), probs)

        crash_log = GOOD_LOG + "wcos-explorer[412]: panicked at 'boom'\n"
        probs2 = ed.judge(crash_log, _good_pics())
        self.assertTrue(any("crash" in p for p in probs2), probs2)

    def test_cli_verdict_only_and_skip_without_image(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ed.main([])
        self.assertEqual(rc, 77)
        self.assertIn("SKIP:", buf.getvalue())

        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            (td_p / "serial.log").write_text(GOOD_LOG, encoding="utf-8")
            for k, v in _good_pics().items():
                (td_p / f"{k}.ppm").write_bytes(v)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = ed.main(["--verdict-only", str(td_p)])
            self.assertEqual(rc2, 0)
            self.assertIn("EXPLORER-DESKTOP: PASS", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
