#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-side unit tests for testing/smoke/desktop_reference.sh (no QEMU)."""
import hashlib
import os
import pathlib
import stat
import subprocess
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "testing/smoke/desktop_reference.sh"


def _write_stub_python(path, fail_on_call=None):
    """Create an executable stub replacing python3 that logs invocations and returns 0 (or 1 on fail_on_call)."""
    fail_expr = repr(fail_on_call)
    code = f"""#!/usr/bin/env python3
import os, pathlib, sys
count_file = pathlib.Path(os.environ["STUB_CALL_LOG"])
with count_file.open("a", encoding="utf-8") as f:
    f.write(os.environ.get("QEMU_ACCEL", "") + "|" + " ".join(sys.argv[1:]) + "\\n")
n = len(count_file.read_text(encoding="utf-8").splitlines())
script = pathlib.Path(sys.argv[1]).name if len(sys.argv) > 1 else ""
if {fail_expr} is not None and n == {fail_expr}:
    print(f"STUB-FAIL on call {{n}} ({{script}})")
    sys.exit(1)
if script == "desktop_screenshot.py":
    print("DESKTOP-SCREENSHOT: PASS")
elif script == "desktop_window.py":
    print("DESKTOP-WINDOW: PASS")
elif script == "shell_live.py":
    print("SHELL-LIVE-THEMES: PASS")
    print("  measured: frames 600, fps 60.0, median_ms 16.67, p95_ms 16.67, over_33ms 0, longest_ms 20.0")
    print("  on: QEMU kvm, -vga none -device virtio-gpu-gl-pci, hardware graphics")
    print("SHELL-LIVE-SCROLL: PASS")
sys.exit(0)
"""
    path.write_text(code, encoding="utf-8")
    path.chmod(0o755)


class DesktopReferenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.img = self.tmp / "fake-desktop.img"
        self.img.write_bytes(b"wcos-desktop-image-test-bytes")
        self.sha = hashlib.sha256(self.img.read_bytes()).hexdigest()
        self.kvm = self.tmp / "fake-kvm"
        self.kvm.write_text("", encoding="utf-8")
        self.kvm.chmod(0o600)
        self.call_log = self.tmp / "calls.log"
        self.stub_py = self.tmp / "stub_python.py"
        _write_stub_python(self.stub_py)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, args, cwd=None, extra_env=None):
        env = os.environ.copy()
        env["WCOS_KVM_DEVICE"] = str(self.kvm)
        env["WCOS_PYTHON"] = str(self.stub_py)
        env["STUB_CALL_LOG"] = str(self.call_log)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=str(cwd or ROOT),
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_rejects_unusable_kvm(self):
        res = self._run([str(self.img), self.sha, str(self.tmp / "out")], extra_env={"WCOS_KVM_DEVICE": str(self.tmp / "missing-kvm")})
        self.assertEqual(res.returncode, 1)
        self.assertIn("DESKTOP-REFERENCE: FAIL", res.stdout)
        self.assertIn("isn't usable", res.stdout)

    def test_rejects_invalid_sha256_format(self):
        res = self._run([str(self.img), "not-a-sha256", str(self.tmp / "out")])
        self.assertEqual(res.returncode, 1)
        self.assertIn("invalid SHA-256", res.stdout)

    def test_rejects_wrong_sha256(self):
        res = self._run([str(self.img), "0" * 64, str(self.tmp / "out")])
        self.assertEqual(res.returncode, 1)
        self.assertIn("wrong image", res.stdout)

    def test_rejects_missing_image(self):
        res = self._run([str(self.tmp / "missing.img"), self.sha, str(self.tmp / "out")])
        self.assertEqual(res.returncode, 1)
        self.assertIn("image not found", res.stdout)

    def test_happy_path_from_external_cwd_with_relative_paths(self):
        display = "-vga none -device virtio-gpu-gl-pci -display egl-headless"
        res = self._run(
            ["fake-desktop.img", self.sha, "rel-out"],
            cwd=self.tmp,
            extra_env={"WCOS_TEST_DISPLAY": display},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        out = self.tmp / "rel-out"
        self.assertTrue((out / "machine.txt").is_file())
        self.assertTrue((out / "summary.txt").is_file())
        self.assertTrue((out / "results.tgz").is_file())

        machine = (out / "machine.txt").read_text(encoding="utf-8")
        self.assertIn(f"image: {self.sha}", machine)
        self.assertIn("accel: kvm", machine)
        self.assertIn(f"display: {display}", machine)

        summary = (out / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("DESKTOP-REFERENCE: PASS", summary)

        calls = self.call_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 5)
        self.assertTrue(all(c.startswith("kvm|") for c in calls))
        self.assertIn("desktop_screenshot.py", calls[0])
        for idx in (1, 2, 3):
            self.assertIn("shell_live.py", calls[idx])
            self.assertIn("--reference", calls[idx])
        self.assertIn("desktop_window.py", calls[4])

        with tarfile.open(out / "results.tgz", "r:gz") as tf:
            names = set(tf.getnames())
        for expected in (
            "machine.txt",
            "summary.txt",
            "picture.log",
            "themes-scroll-1.log",
            "themes-scroll-2.log",
            "themes-scroll-3.log",
            "window.log",
        ):
            self.assertIn(expected, names)

    def test_step_failure_packs_logs_and_reports_failed_step(self):
        _write_stub_python(self.stub_py, fail_on_call=3)
        out = self.tmp / "fail-out"
        res = self._run([str(self.img), self.sha, str(out)])
        self.assertEqual(res.returncode, 1)
        summary = (out / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("themes-scroll-2 exit=1", summary)
        self.assertIn("DESKTOP-REFERENCE: FAIL ( themes-scroll-2 )", summary)
        with tarfile.open(out / "results.tgz", "r:gz") as tf:
            names = set(tf.getnames())
        self.assertIn("themes-scroll-2.log", names)
        self.assertIn("summary.txt", names)


if __name__ == "__main__":
    unittest.main()
