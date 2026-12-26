#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline tests for wcos-shell that need no compiler and no display.

Checks that the ready-line format written by shell/native/src/ready.rs is the one parsed by
testing/smoke/desktop_screenshot.py, and that the product crate declares no unsafe code and
the dependency versions named for it.

    python3 shell/native/tests/test_ready_format.py
"""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
NATIVE = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(NATIVE))
PARSER = os.path.join(ROOT, "testing", "smoke", "desktop_screenshot.py")


def parser_regex():
    with open(PARSER, encoding="utf-8") as f:
        src = f.read()
    m = re.search(r'^LINE = re\.compile\(r"(.*)"(?:, re\.M)?\)', src, re.M)
    if not m:
        raise AssertionError("LINE regex not found in desktop_screenshot.py")
    return re.compile(m.group(1), re.M)


def rust_ready_line(part, x, y, w, h):
    """Mirrors ready_line() in src/ready.rs."""
    name = {"taskbar": "WCOS-SHELL-READY", "start": "WCOS-SHELL-START-OPEN"}[part]
    return f"{name} {x} {y} {w} {h}"


class TestReadyFormat(unittest.TestCase):
    def test_rust_source_uses_the_same_format(self):
        with open(os.path.join(NATIVE, "src", "ready.rs"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn('Part::Taskbar => "WCOS-SHELL-READY"', src)
        self.assertIn('Part::StartOpen => "WCOS-SHELL-START-OPEN"', src)
        self.assertIn('Part::CloseItem => "WCOS-SHELL-CLOSE-ITEM"', src)
        self.assertIn('format!("{name} {} {} {} {}", r.x, r.y, r.w, r.h)', src)

    def test_lines_are_parsed(self):
        rx = parser_regex()
        log = "noise\n" + rust_ready_line("taskbar", 0, 748, 1280, 52) + "\n" + \
            rust_ready_line("start", 6, 182, 420, 560) + "\n"
        got = {m[1]: tuple(int(v) for v in m.groups()[1:]) for m in rx.finditer(log)}
        self.assertEqual(got, {"READY": (0, 748, 1280, 52), "START-OPEN": (6, 182, 420, 560)})

    def test_close_item_line_is_the_one_testing_reads(self):
        with open(os.path.join(ROOT, "testing", "smoke", "desktop_window.py"), encoding="utf-8") as f:
            m = re.search(r'^CLOSE_ITEM = re\.compile\(r"(.*)", re\.M\)', f.read(), re.M)
        self.assertIsNotNone(m)
        self.assertEqual(re.findall(m.group(1), "WCOS-SHELL-CLOSE-ITEM 100 628 120 32\n", re.M),
                         [("100", "628", "120", "32")])

    def test_serial_console_carriage_returns(self):
        rx = parser_regex()
        line = rust_ready_line("taskbar", 0, 722, 1280, 78) + "\r\n"
        self.assertIsNotNone(rx.search(line.replace("\r", "")))

    def test_negative_or_missing_values_are_not_accepted(self):
        rx = parser_regex()
        self.assertIsNone(rx.search("WCOS-SHELL-READY -1 0 10 10\n"))
        self.assertIsNone(rx.search("WCOS-SHELL-READY 0 0 10\n"))


class TestCrateRules(unittest.TestCase):
    def test_no_unsafe_code(self):
        src_dir = os.path.join(NATIVE, "src")
        files = [os.path.join(src_dir, f) for f in os.listdir(src_dir) if f.endswith(".rs")]
        with open(os.path.join(src_dir, "main.rs"), encoding="utf-8") as f:
            self.assertIn("#![forbid(unsafe_code)]", f.read())
        for path in files:
            with open(path, encoding="utf-8") as f:
                code = "\n".join(l for l in f.read().splitlines() if not l.strip().startswith("//"))
            self.assertIsNone(re.search(r"\bunsafe\b", code), path)

    def test_json_reader_is_securitys(self):
        # A copy of the reviewed strict reader. If Security changes theirs, copy it again.
        with open(os.path.join(NATIVE, "src", "json.rs"), encoding="utf-8") as ours, \
                open(os.path.join(ROOT, "security", "rust-verifier", "src", "json.rs"), encoding="utf-8") as theirs:
            self.assertEqual(ours.read(), theirs.read())

    def test_pinned_dependencies(self):
        with open(os.path.join(NATIVE, "Cargo.toml"), encoding="utf-8") as f:
            toml = f.read()
        for dep in ('gtk4 = { version = "=0.10.3"', 'gtk4-layer-shell = "=0.7.1"',
                    'gdk4-wayland = { version = "=0.10.3"', 'wayland-client = "=0.31.15"',
                    'wayland-protocols-wlr = { version = "=0.3.12"'):
            self.assertIn(dep, toml)


if __name__ == "__main__":
    unittest.main(verbosity=1)
