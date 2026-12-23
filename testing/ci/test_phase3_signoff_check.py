#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-side unit tests for testing/smoke/phase3_signoff_check.py."""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/smoke"))
import phase3_signoff_check as p3  # noqa: E402

GOOD_PIC = "DESKTOP-SCREENSHOT: PASS\n"
GOOD_WIN = "DESKTOP-WINDOW: PASS\n"
GOOD_SCROLL_KVM = (
    "SHELL-LIVE-THEMES: PASS\n"
    "  measured: frames 600, fps 59.8, median_ms 16.67, p95_ms 16.67, over_33ms 0, longest_ms 20.0\n"
    "  on: QEMU kvm, -vga none -device virtio-gpu-gl-pci, hardware graphics\n"
    "SHELL-LIVE-SCROLL: PASS\n"
)
BOX_SCROLL_TCG = (
    "SHELL-LIVE-THEMES: PASS\n"
    "  measured: frames 384, fps 32.1, median_ms 26.67, p95_ms 40.0, over_33ms 130, longest_ms 66.67\n"
    "  on: QEMU tcg, -vga none -device virtio-gpu-pci, software graphics\n"
    "SHELL-LIVE-SCROLL: RECORDED, not proof of 60 fps: this isn't the reference machine\n"
)
GOOD_NET = (
    "NETWORK-QUIET: recording and logs in testing/results/network-quiet/run1\n"
    "  early: 0 packet(s)\n"
    "  off: 0 packet(s)\n"
    "  default: 0 packet(s)\n"
    "  manual: 0 packet(s)\n"
    "  control-name: 4 packet(s) ['a name lookup']\n"
    "  control-address: 1 packet(s) ['TCP']\n"
    "  end: 0 packet(s)\n"
    "NETWORK-QUIET: PASS\n"
)
GOOD_MACHINE = (
    "commit: deadbeef\n"
    "image: " + "a" * 64 + "\n"
    "accel: kvm\n"
    "display: -vga none -device virtio-gpu-gl-pci -display egl-headless\n"
)


class Phase3SignoffCheckTests(unittest.TestCase):
    def _make_ref_dir(self, tmp):
        d = pathlib.Path(tmp)
        (d / "machine.txt").write_text(GOOD_MACHINE, encoding="utf-8")
        (d / "picture.log").write_text(GOOD_PIC, encoding="utf-8")
        (d / "window.log").write_text(GOOD_WIN, encoding="utf-8")
        for i in (1, 2, 3):
            (d / f"themes-scroll-{i}.log").write_text(GOOD_SCROLL_KVM, encoding="utf-8")
        (d / "network_quiet.log").write_text(GOOD_NET, encoding="utf-8")
        return d

    def test_reference_all_pass_cli_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = self._make_ref_dir(tmp)
            res = subprocess.run(
                [sys.executable, str(ROOT / "testing/smoke/phase3_signoff_check.py"), "--ref-dir", str(d)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PHASE3-SIGNOFF: PASS (5/5 exits)", res.stdout)

            res_json = subprocess.run(
                [sys.executable, str(ROOT / "testing/smoke/phase3_signoff_check.py"), "--ref-dir", str(d), "--json"],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(res_json.returncode, 0)
            data = json.loads(res_json.stdout)
            self.assertTrue(data["all_passed"])
            self.assertEqual(data["machine"]["accel"], "kvm")
            self.assertEqual(data["exits"]["exit4"]["count"], "3/3")

    def test_rejects_tcg_even_if_fast_and_pass_verdict(self):
        fake_fast_tcg = GOOD_SCROLL_KVM.replace("QEMU kvm", "QEMU tcg")
        r = p3.eval_exit4([("r1", fake_fast_tcg), ("r2", fake_fast_tcg), ("r3", fake_fast_tcg)])
        self.assertFalse(r["passed"])
        self.assertIn("accel=tcg", r["detail"])

    def test_rejects_recorded_scroll_on_kvm(self):
        recorded_kvm = GOOD_SCROLL_KVM.replace(
            "SHELL-LIVE-SCROLL: PASS",
            "SHELL-LIVE-SCROLL: RECORDED, not proof of 60 fps: not reference",
        )
        r = p3.eval_exit4([("r1", recorded_kvm), ("r2", recorded_kvm), ("r3", recorded_kvm)])
        self.assertFalse(r["passed"])
        self.assertIn("RECORDED", r["detail"])

    def test_rejects_single_slow_run_among_three(self):
        slow = GOOD_SCROLL_KVM.replace("fps 59.8", "fps 54.0")
        r = p3.eval_exit4([("r1", GOOD_SCROLL_KVM), ("r2", slow), ("r3", GOOD_SCROLL_KVM)])
        self.assertFalse(r["passed"])
        self.assertEqual(r["count"], "2/3")
        self.assertIn("fps=54.0 < 57.0", r["detail"])

    def test_rejects_high_p95_or_longest_gap(self):
        high_p95 = GOOD_SCROLL_KVM.replace("p95_ms 16.67", "p95_ms 25.0")
        self.assertFalse(p3.eval_exit4([("r1", high_p95)] * 3)["passed"])
        high_max = GOOD_SCROLL_KVM.replace("longest_ms 20.0", "longest_ms 120.0")
        self.assertFalse(p3.eval_exit4([("r1", high_max)] * 3)["passed"])

    def test_rejects_network_quiet_leak_or_unfired_control(self):
        leaked = GOOD_NET.replace("off: 0 packet(s)", "off: 2 packet(s)")
        self.assertFalse(p3.eval_exit5(leaked)["passed"])
        no_ctrl = GOOD_NET.replace("control-name: 4 packet(s)", "control-name: 0 packet(s)")
        self.assertFalse(p3.eval_exit5(no_ctrl)["passed"])

    def test_box_dir_passes_1235_and_fails_exit4(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "desktop_screenshot.log").write_text(GOOD_PIC, encoding="utf-8")
            (d / "desktop_window.log").write_text(GOOD_WIN, encoding="utf-8")
            (d / "shell_live.log").write_text(BOX_SCROLL_TCG, encoding="utf-8")
            (d / "network_quiet.log").write_text(GOOD_NET, encoding="utf-8")
            r = p3.evaluate_box_dir(d)
            self.assertFalse(r["all_passed"])
            self.assertEqual(r["passed"], 4)
            self.assertTrue(r["exits"]["exit1"]["passed"])
            self.assertTrue(r["exits"]["exit2"]["passed"])
            self.assertTrue(r["exits"]["exit3"]["passed"])
            self.assertFalse(r["exits"]["exit4"]["passed"])
            self.assertTrue(r["exits"]["exit5"]["passed"])


if __name__ == "__main__":
    unittest.main()
