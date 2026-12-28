#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the self-contained broker receipts verification bundle."""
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
SCRIPT = PROTO / "guest_broker_receipts" / "verify_broker_receipts.py"
GUEST = Path("usr/local/lib/wcos-broker-receipts-test")
UNIT = Path("etc/systemd/system/wcos-broker-receipts-test.service")


class GuestBrokerReceiptsContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-receipts-contract-", dir="/tmp")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        os.chmod(self.root, 0o755)
        self.inject = self.root / "inject"
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update(HOME="/nonexistent", PYTHONDONTWRITEBYTECODE="1")

    def run_script(self, script, *args):
        kwargs = {}
        if os.geteuid() == 0 and "--stage" not in args and "--guest" not in args:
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
        bundle = self.stage()
        moved = self.root / "moved"
        self.inject.rename(moved)
        bundle = moved / GUEST
        manifest = json.loads((bundle / "manifest.json").read_text())
        for name, expected in manifest.items():
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), expected)
        self.assertFalse(json.loads((bundle / "broker.guest.json").read_text()).get("receipts_store"))
        r = self.run_script(bundle / "verify_broker_receipts.py")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in (
            "bundle-integrity", "default-guest-config",
            "scan-disabled-by-default", "scan-enabled-local-redacted-permissions",
            "scan-disabled-again", "scan-symlink-rejected",
            "serve-disabled-by-default", "serve-enabled-local-redacted-permissions",
            "serve-disabled-again", "serve-symlink-rejected",
            "dbus-disabled-by-default", "dbus-enabled-local-redacted-permissions",
            "dbus-disabled-again", "no-broker-network-access",
        ):
            self.assertIn(f"BROKER-RECEIPTS: CHECK {name} PASS", r.stdout)
        self.assertIn("BROKER-RECEIPTS: RESULT PASS", r.stdout)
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
            elif p == bundle / "verify_broker_receipts.py":
                self.assertEqual(mode, 0o755)
            else:
                self.assertEqual(mode, 0o644, str(p))
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(self.inject / UNIT)
        self.assertEqual(
            unit["Service"]["ExecStart"],
            "/usr/bin/python3 -u -I -B /usr/local/lib/wcos-broker-receipts-test/verify_broker_receipts.py --guest")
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
        target = bundle / "app_receipts.py"
        original = target.read_bytes()
        target.write_bytes(original + b"\n# changed\n")
        r = self.run_script(bundle / "verify_broker_receipts.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("staged file changed: app_receipts.py", r.stdout)
        target.unlink()
        r = self.run_script(bundle / "verify_broker_receipts.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("RESULT FAIL", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)

    def test_enabled_default_configuration_fails(self):
        bundle = self.stage()
        config = bundle / "broker.guest.json"
        data = json.loads(config.read_text())
        data["receipts_store"] = str(self.root / "unexpected.jsonl")
        config.write_text(json.dumps(data))
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["broker.guest.json"] = hashlib.sha256(config.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        r = self.run_script(bundle / "verify_broker_receipts.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("default guest broker configuration enables receipts", r.stdout)
        self.assertFalse((self.root / "unexpected.jsonl").exists())

    @unittest.skipUnless(os.geteuid() == 0, "requires root to verify dropping privileges")
    def test_guest_mode_drops_privileges(self):
        bundle = self.stage()
        r = self.run_script(bundle / "verify_broker_receipts.py", "--guest")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK other-user-access-denied PASS", r.stdout)
        self.assertEqual(r.stdout.count("BROKER-RECEIPTS: RESULT PASS"), 1)


if __name__ == "__main__":
    unittest.main()
