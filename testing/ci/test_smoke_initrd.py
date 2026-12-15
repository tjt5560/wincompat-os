#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for booted_initrd recording in summary.json (smoke.py).

Throw-away suites in a temp results dir: no QEMU, nothing under testing/results/ is touched.
"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SMOKE = HERE.parent / "smoke" / "smoke.py"
sys.path.insert(0, str(SMOKE.parent))
import smoke  # noqa: E402

SHA_A = "ddeb99f1cb58869d0ba4fd0d55e699da7b60d9ae5413bcdda93dc626d8883936"
SHA_B = "0bb1f805fbc9d7b7248f389f8233ad72b40c3cb6ce8d48e4301f38eb04eb4964"


class Parse(unittest.TestCase):
    def test_one_line(self):
        out = f"initrd /w/kernel/boot/work/initramfs-distro.cpio.gz sha256 {SHA_A}\nbooting x\n"
        self.assertEqual(smoke.booted_initrd(out),
                         [{"path": "/w/kernel/boot/work/initramfs-distro.cpio.gz", "sha256": SHA_A}])

    def test_crlf_and_two_boots(self):
        out = f"initrd /w/a.cpio.gz sha256 {SHA_A}\r\ninitrd /w/b.cpio.gz sha256 {SHA_B}\r\n"
        self.assertEqual([b["sha256"] for b in smoke.booted_initrd(out)], [SHA_A, SHA_B])

    def test_ignores_other_lines(self):
        out = f"  | initrd /w/a sha256 {SHA_A}\ninitrd /w/a sha256 ddeb99f1\ninitramfs: /w/a (1.4M)\n"
        self.assertEqual(smoke.booted_initrd(out), [])


class EndToEnd(unittest.TestCase):
    def test_recorded_per_entry_only_when_present(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "suite.toml").write_text(
                '[[test]]\nname = "boot"\ntags = ["fast"]\n'
                f'cmd = "echo initrd /w/initramfs-distro.cpio.gz sha256 {SHA_A}; echo boot-test: 5 passed, 0 failed"\n'
                '[[test]]\nname = "plain"\ncmd = "echo hello"\ntags = ["fast"]\n')
            p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(d / "suite.toml"),
                                "--results-dir", str(d / "results")], capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            run = [r for r in (d / "results").iterdir() if r.is_dir()][0]
            s = json.loads((run / "summary.json").read_text())
            by = {r["name"]: r for r in s["results"]}
            self.assertEqual(by["boot"]["booted_initrd"],
                             [{"path": "/w/initramfs-distro.cpio.gz", "sha256": SHA_A}])
            self.assertNotIn("booted_initrd", by["plain"])
            self.assertEqual(s["schema"], 3)


if __name__ == "__main__":
    unittest.main()
