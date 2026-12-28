#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the self-contained monitoring recovery verification bundle."""
from __future__ import annotations

import configparser
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
SCRIPT = PROTO / "guest_monitoring_recovery" / "verify_monitoring_recovery.py"
GUEST = Path("usr/local/lib/wcos-monitoring-recovery-test")
UNIT = Path("etc/systemd/system/wcos-monitoring-recovery-test.service")


class GuestMonitoringRecoveryContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-gate-events-contract-", dir="/tmp")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        os.chmod(self.root, 0o755)
        self.inject = self.root / "inject"
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update(HOME="/nonexistent", PYTHONDONTWRITEBYTECODE="1")

    def run_script(self, script, *args, unprivileged=False):
        kwargs = {}
        if unprivileged and os.geteuid() == 0:
            nobody = pwd.getpwnam("nobody")
            kwargs = dict(user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[])
        return subprocess.run(
            [sys.executable, "-I", "-B", "-W", "error::ResourceWarning", str(script), *map(str, args)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=180, **kwargs)

    def stage(self):
        r = self.run_script(SCRIPT, "--stage", self.inject)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return self.inject / GUEST

    def test_staged_bundle_runs_without_checkout(self):
        self.stage()
        moved = self.root / "moved"
        self.inject.rename(moved)
        bundle = moved / GUEST
        manifest = json.loads((bundle / "manifest.json").read_text())
        for name, expected in manifest.items():
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), expected)
        config = json.loads((bundle / "open-gate.json").read_text())
        self.assertIs(config["enabled"], False)
        self.assertFalse(config.get("events_out"))
        r = self.run_script(bundle / "verify_monitoring_recovery.py", unprivileged=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        for name in ("bundle-integrity", "default-guest-config", "disabled-gate-creates-nothing"):
            self.assertIn(f"MONITORING-RECOVERY: CHECK {name} PASS", r.stdout)
        self.assertIn("MONITORING-RECOVERY: RESULT PARTIAL", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)
        self.assertNotIn("ResourceWarning", r.stderr)
        self.assertEqual(list(moved.rglob("__pycache__")), [])

    @unittest.skipUnless(os.geteuid() == 0, "real fanotify permission events require root")
    def test_staged_bundle_with_real_fanotify(self):
        self.stage()
        moved = self.root / "moved"
        self.inject.rename(moved)
        bundle = moved / GUEST
        r = self.run_script(bundle / "verify_monitoring_recovery.py", "--guest")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in (
            "bundle-integrity", "default-guest-config", "disabled-gate-creates-nothing",
            "monitoring-disabled-by-default", "rotation-ordered-without-loss",
            "rotation-loss-degraded", "dropped-events-degraded",
            "full-output-degraded", "unavailable-output-degraded", "write-error-output-degraded",
            "other-user-access-denied", "recovery-before-cursor", "recovery-after-receipts",
            "output-and-scanner-failure-blocks-eicar", "installed-guest-config-unchanged",
        ):
            self.assertIn(f"MONITORING-RECOVERY: CHECK {name} PASS", r.stdout)
        self.assertEqual(r.stdout.count("MONITORING-RECOVERY: RESULT PASS"), 1)
        self.assertNotIn("ResourceWarning", r.stderr)
        self.assertEqual(list(moved.rglob("__pycache__")), [])

    def test_staging_layout_permissions_and_no_overwrite(self):
        bundle = self.stage()
        top = {p.relative_to(self.inject).parts[0] for p in self.inject.rglob("*")}
        self.assertEqual(top, {"usr", "etc"})
        units = [p.relative_to(self.inject) for p in (self.inject / "etc").rglob("*") if p.is_file()]
        self.assertEqual(units, [UNIT])
        for p in [self.inject, *self.inject.rglob("*")]:
            self.assertFalse(p.is_symlink())
            mode = stat.S_IMODE(p.stat().st_mode)
            if p.is_dir():
                self.assertEqual(mode, 0o755, str(p))
            elif p == bundle / "verify_monitoring_recovery.py":
                self.assertEqual(mode, 0o755)
            else:
                self.assertEqual(mode, 0o644, str(p))
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(self.inject / UNIT)
        self.assertEqual(
            unit["Service"]["ExecStart"],
            "/usr/bin/python3 -u -I -B /usr/local/lib/wcos-monitoring-recovery-test/verify_monitoring_recovery.py --guest")
        self.assertIn("wcos-selftest.service", unit["Unit"]["Before"])
        sentinel = self.inject / "keep"
        sentinel.write_text("unchanged")
        r = self.run_script(SCRIPT, "--stage", self.inject)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(sentinel.read_text(), "unchanged")
        link = self.root / "link"
        link.symlink_to(self.inject, target_is_directory=True)
        r = self.run_script(SCRIPT, "--stage", link)
        self.assertEqual(r.returncode, 1)
        self.assertTrue(link.is_symlink())

    def test_changed_or_missing_bundle_file_fails(self):
        bundle = self.stage()
        target = bundle / "event_consumer.py"
        original = target.read_bytes()
        target.write_bytes(original + b"\n# changed\n")
        r = self.run_script(bundle / "verify_monitoring_recovery.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("staged file changed: event_consumer.py", r.stdout)
        target.unlink()
        r = self.run_script(bundle / "verify_monitoring_recovery.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("RESULT FAIL", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)

    def test_enabled_default_configuration_fails(self):
        bundle = self.stage()
        config = bundle / "open-gate.json"
        original = json.loads(config.read_text())
        manifest_path = bundle / "manifest.json"
        for change, message in (
            ({"events_out": str(self.root / "unexpected.jsonl")}, "enables event output"),
            ({"enabled": True}, "enables the gate"),
            ({"events_health": str(self.root / "health.json")}, "enables monitoring health"),
            ({"events_rotation": True}, "enables event rotation"),
            ({"receipts_store": str(self.root / "receipts.jsonl")}, "enables receipts"),
        ):
            with self.subTest(change=change):
                config.write_text(json.dumps({**original, **change}))
                manifest = json.loads(manifest_path.read_text())
                manifest["open-gate.json"] = hashlib.sha256(config.read_bytes()).hexdigest()
                manifest_path.write_text(json.dumps(manifest))
                r = self.run_script(bundle / "verify_monitoring_recovery.py", unprivileged=True)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(message, r.stdout)
                self.assertFalse((self.root / "unexpected.jsonl").exists())

    def test_guest_mode_requires_staged_bundle(self):
        r = self.run_script(SCRIPT, "--guest")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--guest requires a staged bundle", r.stdout)


if __name__ == "__main__":
    unittest.main()
