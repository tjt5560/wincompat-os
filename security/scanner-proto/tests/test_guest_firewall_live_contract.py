#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the self-contained loaded firewall verification bundle."""
from __future__ import annotations

import configparser
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
SCRIPT = PROTO / "guest_firewall_live" / "verify_firewall_live.py"
GUEST = Path("usr/local/lib/wcos-firewall-live-test")
UNIT = Path("etc/systemd/system/wcos-firewall-live-test.service")
CHECKS = (
    "bundle-integrity", "isolated-network-namespace", "missing-table", "matching",
    "default-report-unchanged", "builtin-fallback", "last-resort-fallback",
    "fallback-with-invalid-policy", "missing-rule", "empty-table", "changed-extra-rule",
    "changed-chain-policy", "unknown-unprivileged", "unknown-invalid-policy",
    "unknown-missing-policy", "unknown-nft-unavailable", "restored-matching",
    "outer-firewall-unchanged",
)


def load():
    spec = importlib.util.spec_from_file_location("guest_firewall_live_verification", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GuestFirewallLiveContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-firewall-contract-", dir="/tmp")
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

    def test_staging_layout_permissions_and_no_overwrite(self):
        bundle = self.stage()
        self.assertEqual({p.relative_to(self.inject).parts[0] for p in self.inject.rglob("*")}, {"usr", "etc"})
        units = [p.relative_to(self.inject) for p in (self.inject / "etc").rglob("*") if p.is_file()]
        self.assertEqual(units, [UNIT])
        manifest = json.loads((bundle / "manifest.json").read_text())
        for name, expected in manifest.items():
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), expected)
        for p in [self.inject, *self.inject.rglob("*")]:
            self.assertFalse(p.is_symlink())
            mode = stat.S_IMODE(p.stat().st_mode)
            if p.is_dir() or p == bundle / "verify_firewall_live.py":
                self.assertEqual(mode, 0o755, str(p))
            else:
                self.assertEqual(mode, 0o644, str(p))
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(self.inject / UNIT)
        self.assertEqual(unit["Service"]["ExecStart"],
                         "/usr/bin/python3 -u -I -B /usr/local/lib/wcos-firewall-live-test/verify_firewall_live.py --guest")
        self.assertIn("wcos-selftest.service", unit["Unit"]["Before"])
        self.assertFalse(unit.has_section("Install"))
        sentinel = self.inject / "keep"
        sentinel.write_text("unchanged")
        self.assertEqual(self.run_script(SCRIPT, "--stage", self.inject).returncode, 1)
        self.assertEqual(sentinel.read_text(), "unchanged")
        link = self.root / "link"
        link.symlink_to(self.inject, target_is_directory=True)
        self.assertEqual(self.run_script(SCRIPT, "--stage", link).returncode, 1)

    def test_unprivileged_run_is_partial(self):
        bundle = self.stage()
        r = self.run_script(bundle / "verify_firewall_live.py", unprivileged=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("FIREWALL-LIVE: CHECK bundle-integrity PASS", r.stdout)
        self.assertIn("FIREWALL-LIVE: RESULT PARTIAL", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)

    def test_changed_missing_or_extra_bundle_file_fails(self):
        bundle = self.stage()
        target = bundle / "wcos_fw.py"
        original = target.read_bytes()
        target.write_bytes(original + b"\n# changed\n")
        r = self.run_script(bundle / "verify_firewall_live.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("staged file changed: wcos_fw.py", r.stdout)
        target.unlink()
        r = self.run_script(bundle / "verify_firewall_live.py")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("RESULT PASS", r.stdout)
        target.write_bytes(original)
        (bundle / "extra").write_text("extra")
        r = self.run_script(bundle / "verify_firewall_live.py")
        self.assertEqual(r.returncode, 1)
        self.assertIn("unexpected or missing files", r.stdout)

    def test_guest_mode_requires_staged_bundle(self):
        r = self.run_script(SCRIPT, "--guest")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--guest requires a staged bundle", r.stdout)

    def test_namespace_failure_never_runs_firewall_checks(self):
        v = load()
        libc = mock.Mock()
        libc.unshare.return_value = -1
        with mock.patch.object(v.os, "geteuid", return_value=0), \
             mock.patch.object(v.ctypes, "CDLL", return_value=libc), \
             mock.patch.object(v, "Verification") as verification:
            with self.assertRaisesRegex(v.CheckFailed, "cannot create an isolated network namespace"):
                v.inner("net:[1]")
            verification.assert_not_called()
        libc.unshare.return_value = 0
        with mock.patch.object(v.os, "geteuid", return_value=0), \
             mock.patch.object(v.ctypes, "CDLL", return_value=libc), \
             mock.patch.object(v, "namespace", return_value="net:[1]"), \
             mock.patch.object(v, "Verification") as verification:
            with self.assertRaisesRegex(v.CheckFailed, "network namespace isolation failed"):
                v.inner("net:[1]")
            verification.assert_not_called()

    def test_counter_normalization_preserves_rule_changes(self):
        v = load()
        a = [{"rule": {"handle": 1, "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}}]
        b = [{"rule": {"handle": 1, "expr": [{"counter": {"packets": 4, "bytes": 80}}, {"drop": None}]}}]
        c = [{"rule": {"handle": 2, "expr": [{"counter": {"packets": 4, "bytes": 80}}, {"drop": None}]}}]
        self.assertEqual(v.clean_rules(a), v.clean_rules(b))
        self.assertNotEqual(v.clean_rules(a), v.clean_rules(c))

    @unittest.skipUnless(os.geteuid() == 0, "real nftables verification requires root")
    def test_staged_bundle_with_real_nftables(self):
        self.stage()
        moved = self.root / "moved"
        self.inject.rename(moved)
        r = self.run_script(moved / GUEST / "verify_firewall_live.py", "--guest")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in CHECKS:
            self.assertIn(f"FIREWALL-LIVE: CHECK {name} PASS", r.stdout)
        self.assertEqual(r.stdout.count("FIREWALL-LIVE: RESULT PASS"), 1)
        self.assertNotIn("ResourceWarning", r.stderr)
        self.assertEqual(list(moved.rglob("__pycache__")), [])
        for secret in ("192.0.2.44", "2001:db8::44", "private-test-comment"):
            self.assertNotIn(secret, r.stdout + r.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "real nftables verification requires root")
    def test_detects_diagnostic_that_changes_rules(self):
        bundle = self.stage()
        target = bundle / "wcos_fw.py"
        source = target.read_text()
        marker = "def diagnose_loaded(nft: Nft, policy_data: bytes | None, cgroup_root: str = DEFAULT_CGROUP_ROOT) -> dict:\n"
        self.assertIn(marker, source)
        # Mutate only inside the verifier's isolated namespace.
        injection = '    nft._exec(["add", "table", "inet", "wcos_test_mutation"])\n'
        target.write_text(source.replace(marker, marker + injection, 1))
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["wcos_fw.py"] = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        r = self.run_script(bundle / "verify_firewall_live.py", "--guest")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("diagnostic ran an unexpected nft command", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
