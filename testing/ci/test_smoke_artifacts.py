#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for reproducibility records in summary.json (smoke.py): build_artifacts, booted_images
and the implicit-image mapping. Throw-away files only: no QEMU, testing/results/ runs are not touched."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SMOKE = HERE.parent / "smoke" / "smoke.py"
sys.path.insert(0, str(SMOKE.parent))
import smoke  # noqa: E402

SHA_A = "ddeb99f1cb58869d0ba4fd0d55e699da7b60d9ae5413bcdda93dc626d8883936"
SHA_B = "0bb1f805fbc9d7b7248f389f8233ad72b40c3cb6ce8d48e4301f38eb04eb4964"


class BootedImages(unittest.TestCase):
    def test_kernel_initrd_rootfs(self):
        out = (f"kernel /w/bzImage-wcos sha256 {SHA_A}\r\ninitrd /w/initramfs.cpio.gz sha256 {SHA_B}\n"
               f"rootfs /w/rootfs-wine.ext4 sha256 {SHA_A}\nbooting\n")
        self.assertEqual([(b["kind"], b["path"]) for b in smoke.booted_images(out)],
                         [("kernel", "/w/bzImage-wcos"), ("initrd", "/w/initramfs.cpio.gz"),
                          ("rootfs", "/w/rootfs-wine.ext4")])
        self.assertEqual(smoke.booted_initrd(out), [{"path": "/w/initramfs.cpio.gz", "sha256": SHA_B}])

    def test_ignores_short_or_indented(self):
        self.assertEqual(smoke.booted_images(f"  rootfs /w/r sha256 {SHA_A}\nrootfs /w/r sha256 abc\n"), [])


class ImplicitImages(unittest.TestCase):
    def test_wine_boot_test_is_not_boot_test(self):
        self.assertTrue(smoke.script_used("kernel/boot/boot-test.sh k", "boot-test.sh"))
        self.assertFalse(smoke.script_used("kernel/boot/wine-boot-test.sh k", "boot-test.sh"))
        self.assertTrue(smoke.script_used("test -e x && kernel/boot/wine-boot-test.sh k", "wine-boot-test.sh"))


class BuildArtifacts(unittest.TestCase):
    def test_present_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "k").write_bytes(b"kernel")
            with mock.patch.object(smoke, "ROOT", d), \
                 mock.patch.object(smoke, "BUILD_ARTIFACTS", {"bzImage": "k", "rootfs": "r.ext4"}):
                a = smoke.build_artifacts(d)
            self.assertEqual(a["bzImage"]["status"], "present")
            self.assertEqual(a["bzImage"]["sha256"], hashlib.sha256(b"kernel").hexdigest())
            self.assertEqual(a["bzImage"]["bytes"], 6)
            self.assertEqual(a["rootfs"], {"path": "r.ext4", "status": "missing"})

    def test_summary_has_build_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "suite.toml").write_text('[[test]]\nname = "plain"\ncmd = "echo hello"\ntags = ["fast"]\n')
            p = subprocess.run([sys.executable, str(SMOKE), "--suite", str(d / "suite.toml"),
                                "--results-dir", str(d / "results")], capture_output=True, text=True, timeout=600)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            run = [r for r in (d / "results").iterdir() if r.is_dir()][0]
            s = json.loads((run / "summary.json").read_text())
            self.assertEqual(set(s["build_artifacts"]), {"bzImage", "initramfs", "rootfs"})
            for v in s["build_artifacts"].values():
                self.assertIn(v["status"], ("present", "missing"))
                if v["status"] == "present":
                    self.assertRegex(v["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(s["git"])
            self.assertEqual(s["schema"], 3)


class Phase1Scaffolds(unittest.TestCase):
    def test_skip_until_hook_exists(self):
        script = HERE.parent / "smoke" / "phase1" / "pending.sh"
        hooks = {"scopes": "compat/launcher/tests/two-scope-test.sh",
                 "firewall": "security/firewall/tests/boot-firewall-test.sh"}
        for check, hook in hooks.items():
            if (HERE.parents[1] / hook).exists():
                continue  # feature landed; the real check runs in the slow suite
            p = subprocess.run([str(script), check], capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 77, p.stdout + p.stderr)
            self.assertIn(hook, p.stdout)
        self.assertEqual(subprocess.run([str(script), "bogus"], capture_output=True).returncode, 2)
        # nonroot reads the newest wine-7zip log (no boot): skip without the line, print it when present
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "testing/smoke/phase1").mkdir(parents=True)
            copy = d / "testing/smoke/phase1/pending.sh"
            copy.write_bytes(script.read_bytes())
            copy.chmod(0o755)
            self.assertEqual(subprocess.run([str(copy), "nonroot"], capture_output=True).returncode, 77)
            run = d / "testing/results/29990101-000000-box-0000"
            run.mkdir(parents=True)
            log = run / "boot.qemu.wine-7zip.log"
            log.write_text("WCOS-WINE: summary 23 passed, 0 failed\n")
            self.assertEqual(subprocess.run([str(copy), "nonroot"], capture_output=True).returncode, 77)
            log.write_text("WCOS-WINE: PHASE1-NONROOT: uid 1000 PASS\r\n")
            p = subprocess.run([str(copy), "nonroot"], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0)
            self.assertIn("PHASE1-NONROOT: uid 1000 PASS", p.stdout)

    def test_suite_entries_are_slow(self):
        import tomllib
        doc = tomllib.loads((HERE.parent / "smoke" / "suite.toml").read_text())
        p1 = {t["name"]: t for t in doc["test"] if t["name"].startswith("phase1.")}
        self.assertEqual(set(p1), {"phase1.nonroot", "phase1.launcher-scopes", "phase1.boot-firewall"})
        for t in p1.values():
            self.assertIn("slow", t["tags"])
            self.assertNotIn("fast", t["tags"])


if __name__ == "__main__":
    unittest.main()
