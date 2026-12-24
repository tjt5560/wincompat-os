#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Packaging must refuse an image marked test-only. Offline, no root, no QEMU boot."""
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

PREVIEW = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PREVIEW))
import check_test_only as c  # noqa: E402

MIB = 1 << 20


def image(path, label, part=c.ROOT_PARTITION, magic=b"\x53\xef", root_at=3 * MIB):
    """A small GPT disk with an ESP entry, a root entry and just enough of an ext4 superblock."""
    d = bytearray(6 * MIB)
    d[512:520] = b"EFI PART"
    struct.pack_into("<QII", d, 512 + 72, 2, 128, 128)
    for i, (name, start) in enumerate((("ESP", 1 * MIB), (part, root_at))):
        e = 1024 + i * 128
        struct.pack_into("<QQ", d, e + 32, start // 512, start // 512 + 100)
        d[e + 56:e + 56 + 2 * len(name)] = name.encode("utf-16-le")
    d[root_at + 1024 + 56:root_at + 1024 + 58] = magic
    d[root_at + 1024 + 120:root_at + 1024 + 120 + len(label)] = label.encode()
    path.write_bytes(d)
    return path


class TestOnlyCheck(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = pathlib.Path(t.name)

    def package(self, img, variant="wine", *extra):
        return subprocess.run([str(PREVIEW / "package-vm-preview.sh"), "--variant", variant, "--image", str(img),
                               "--out-dir", str(self.d / "out"), "--version", "0.0.1-test", "--compress", "none",
                               *extra], capture_output=True, text=True)

    def qcow2(self, raw):
        if not shutil.which("qemu-img"):
            self.skipTest("qemu-img not installed")
        out = raw.with_suffix(".qcow2")
        subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", "-c", str(raw), str(out)], check=True)
        return out

    def test_label_fits_ext4(self):
        self.assertLessEqual(len(c.TEST_ONLY_LABEL), 16)

    def test_normal_image_passes(self):
        self.assertEqual(c.main([str(image(self.d / "a.img", "wcosroot"))]), 0)

    def test_marked_image_refused(self):
        self.assertEqual(c.main([str(image(self.d / "a.img", c.TEST_ONLY_LABEL))]), 1)

    def test_unaligned_root_partition(self):
        self.assertEqual(c.main([str(image(self.d / "a.img", c.TEST_ONLY_LABEL, root_at=4 * MIB - 1024))]), 1)

    def test_marked_qcow2_refused_and_normal_qcow2_passes(self):
        self.assertEqual(c.main([str(self.qcow2(image(self.d / "a.img", c.TEST_ONLY_LABEL)))]), 1)
        self.assertEqual(c.main([str(self.qcow2(image(self.d / "b.img", "wcosroot")))]), 0)

    def test_unknown_layout_refused(self):
        self.assertEqual(c.main([str(image(self.d / "a.img", "wcosroot", part="other"))]), 2)
        self.assertEqual(c.main([str(image(self.d / "b.img", "wcosroot", magic=b"\0\0"))]), 2)
        self.assertEqual(c.main([str(self.d / "missing.img")]), 2)

    def test_packager_refuses_renamed_image_and_leaves_no_bundle(self):
        img = image(self.d / "wcos-systemd-wine.img", c.TEST_ONLY_LABEL)
        for extra in ((), ("--dry-run",), ("--raw",)):
            r = self.package(img, "wine", *extra)
            self.assertNotEqual(r.returncode, 0, extra)
            self.assertIn("test-only image", r.stderr)
        self.assertEqual(list((self.d / "out").glob("*")), [])

    def test_packager_accepts_normal_image(self):
        extra = () if shutil.which("qemu-img") else ("--raw",)
        r = self.package(image(self.d / "a.img", "wcosroot"), "wine", *extra)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_verifiers_refuse_a_bundle_that_holds_a_marked_image(self):
        if not shutil.which("qemu-img"):
            self.skipTest("qemu-img not installed")
        self.assertEqual(self.package(image(self.d / "a.img", "wcosroot")).returncode, 0)
        b = next((self.d / "out").glob("wcos-vm-preview-*"))
        q = b / "wcos-wine.qcow2"
        shutil.copy(self.qcow2(image(self.d / "bad.img", c.TEST_ONLY_LABEL)), q)
        # Correct sizes and checksums, so only the mark can fail the verifiers.
        manifest = json.loads((b / "MANIFEST.json").read_text())
        for entry in manifest["files"]:
            if entry["name"] == q.name:
                entry["bytes"] = q.stat().st_size
                entry["sha256"] = hashlib.sha256(q.read_bytes()).hexdigest()
        (b / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
        names = [line.split("  ")[1] for line in (b / "SHA256SUMS").read_text().splitlines()]
        sums = subprocess.run(["sha256sum", *names], cwd=b, capture_output=True, text=True, check=True).stdout
        (b / "SHA256SUMS").write_text(sums)
        for cmd in ([str(PREVIEW / "package-vm-preview.sh"), "--verify", str(b)],
                    ["bash", str(PREVIEW / "verify-preview-release.sh"), "--skip-launcher-check", str(b)]):
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("is a test-only image", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
