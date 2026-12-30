#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for the injectable --extra-units guest bundle that round-trips
pinned 7za.exe (.zip and .7z) under wcos-peload."""

import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
BUNDLE = REPO / "compat" / "peloader" / "guest_7za_roundtrip"
SCRIPT = BUNDLE / "verify_7za_roundtrip.py"
UNIT = BUNDLE / "wcos-7za-roundtrip-test.service"
GUEST_DIR = pathlib.PurePosixPath("usr/local/lib/wcos-7za-roundtrip-test")
APP = REPO / "kernel" / "boot" / "work" / "apps" / "7za.exe"
APP_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
STEPS = [
    "bundle-integrity", "app-pin",
    "zip-create", "zip-list", "zip-test", "zip-extract", "zip-cmp",
    "7z-create", "7z-list", "7z-test", "7z-extract", "7z-cmp",
]


def _run(args, **kw):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LANG": "C"}
    return subprocess.run([sys.executable, "-B", *args], capture_output=True, text=True, env=env, timeout=900, **kw)


def _app_pinned() -> bool:
    return APP.is_file() and hashlib.sha256(APP.read_bytes()).hexdigest() == APP_SHA256


class Guest7zaRoundtripBundleContractTest(unittest.TestCase):
    def test_static_shape(self) -> None:
        for path in (SCRIPT, UNIT):
            self.assertTrue(path.read_text(encoding="utf-8").splitlines()[1 if path == SCRIPT else 0]
                            .endswith("SPDX-License-Identifier: MPL-2.0"), path.name)
        self.assertEqual(stat.S_IMODE(SCRIPT.stat().st_mode), 0o755)
        unit = UNIT.read_text(encoding="utf-8")
        self.assertIn(f"ExecStart=/usr/bin/python3 -u -I -B /{GUEST_DIR}/verify_7za_roundtrip.py --guest", unit)
        self.assertIn("Type=oneshot", unit)
        self.assertIn("StandardOutput=journal+console", unit)
        self.assertIn("test-only, injected with --extra-units", unit)
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(APP_SHA256, text)
        self.assertIn('"cmp"', text)
        self.assertNotIn("shell=True", text)
        for banned in ("os.system(", "popen(", "/home/", "/workspace/"):
            self.assertNotIn(banned, text)

    def test_guest_mode_refuses_unstaged_tree(self) -> None:
        r = _run([str(SCRIPT), "--guest"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("7ZA-ROUNDTRIP: RESULT FAIL: --guest needs a staged bundle", r.stdout)

    def test_stage_refuses_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-7za-stage-") as td:
            r = _run([str(SCRIPT), "--stage", td])
            self.assertEqual(r.returncode, 1)
            self.assertIn("RESULT FAIL", r.stdout)

    def test_staged_bundle_layout_runs_and_detects_tampering(self) -> None:
        if not _app_pinned():
            self.skipTest("pinned 7za.exe is not staged on this host")
        with tempfile.TemporaryDirectory(prefix="wcos-7za-stage-") as td:
            dest = pathlib.Path(td) / "extra"
            r = _run([str(SCRIPT), "--stage", str(dest)])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("STAGED", r.stdout)
            lib = dest / GUEST_DIR
            names = sorted(p.name for p in lib.iterdir())
            self.assertEqual(names, ["7za.exe", "manifest.json", "verify_7za_roundtrip.py", "wcos-peload"])
            self.assertEqual(stat.S_IMODE((lib / "wcos-peload").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((lib / "verify_7za_roundtrip.py").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((lib / "7za.exe").stat().st_mode), 0o644)
            # The script runs under umask 077, but every staged directory stays 0755.
            for d in [dest, *[p for p in dest.rglob("*") if p.is_dir()]]:
                self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o755, str(d))
            self.assertIn("os.umask(0o077)", SCRIPT.read_text(encoding="utf-8"))
            manifest = json.loads((lib / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "wcos.guest_7za_roundtrip.manifest.v1")
            for name, digest in manifest["files"].items():
                self.assertEqual(hashlib.sha256((lib / name).read_bytes()).hexdigest(), digest, name)
            self.assertEqual(manifest["files"]["7za.exe"], APP_SHA256)
            wants = dest / "etc/systemd/system/multi-user.target.wants/wcos-7za-roundtrip-test.service"
            self.assertTrue(wants.is_symlink())
            self.assertEqual(os.readlink(wants), "/etc/systemd/system/wcos-7za-roundtrip-test.service")
            self.assertEqual((dest / "etc/systemd/system/wcos-7za-roundtrip-test.service").read_bytes(), UNIT.read_bytes())
            total = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file() and not p.is_symlink())
            self.assertLess(total, 16 * 1024 * 1024)
            for p in dest.rglob("*"):
                self.assertNotIn("..", p.relative_to(dest).parts)

            r = _run(["-u", "-I", str(lib / "verify_7za_roundtrip.py")])
            self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
            for step in STEPS:
                self.assertRegex(r.stdout, rf"(?m)^7ZA-ROUNDTRIP: PASS {step}\b")
            self.assertTrue(r.stdout.rstrip().endswith("7ZA-ROUNDTRIP: RESULT HOST PASS"))

            bad = pathlib.Path(td) / "tampered"
            shutil.copytree(dest, bad, symlinks=True)
            with (bad / GUEST_DIR / "7za.exe").open("ab") as fh:
                fh.write(b"\0")
            r = _run(["-u", "-I", str(bad / GUEST_DIR / "verify_7za_roundtrip.py"), "--guest"])
            self.assertEqual(r.returncode, 1)
            self.assertIn("RESULT FAIL: sha256 mismatch for 7za.exe", r.stdout)
            self.assertNotIn("PASS zip-create", r.stdout)


if __name__ == "__main__":
    unittest.main()
