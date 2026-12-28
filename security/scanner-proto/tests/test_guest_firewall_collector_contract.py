#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the injectable firewall collector verification bundle."""
from __future__ import annotations

import configparser
import contextlib
import hashlib
import importlib.util
import io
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
ROOT = PROTO.parents[1]
SCRIPT = PROTO / "guest_firewall_collector" / "verify_firewall_collector.py"
GUEST = Path("usr/local/lib/wcos-firewall-collector-test")
UNIT = Path("etc/systemd/system/wcos-firewall-collector-test.service")
CHECKS = (
    "bundle-integrity", "desktop-service-restrictions", "system-network-namespace",
    "disabled-by-default", "missing-result", "fresh-result", "protected-result",
    "atomic-replacement-with-limited-capabilities", "stale-result", "stale-boot-clock",
    "other-boot-result", "untrusted-result", "removed-result", "recovered-fresh-result",
    "isolated-collector", "firewall-unchanged", "desktop-service-unchanged",
)


def load(path=SCRIPT):
    spec = importlib.util.spec_from_file_location("guest_firewall_collector_verification", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GuestFirewallCollectorContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-collector-contract-", dir="/tmp")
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

    def mutate(self, bundle, name, old, new):
        target = bundle / name
        source = target.read_text(encoding="utf-8")
        self.assertIn(old, source)
        target.write_text(source.replace(old, new, 1), encoding="utf-8")
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest[name] = hashlib.sha256(target.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest))

    def test_staging_layout_permissions_and_no_overwrite(self):
        bundle = self.stage()
        self.assertEqual({p.relative_to(self.inject).parts[0] for p in self.inject.rglob("*")}, {"usr", "etc"})
        units = [p.relative_to(self.inject) for p in (self.inject / "etc").rglob("*") if p.is_file()]
        self.assertEqual(units, [UNIT])
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual(set(manifest), {p.name for p in bundle.iterdir()} - {"manifest.json"})
        for name, expected in manifest.items():
            self.assertEqual(hashlib.sha256((bundle / name).read_bytes()).hexdigest(), expected)
        for name in ("firewall_live_collector.py", "security_center_status.py"):
            self.assertEqual((bundle / name).read_bytes(), (PROTO / name).read_bytes())
        for p in [self.inject, *self.inject.rglob("*")]:
            self.assertFalse(p.is_symlink())
            mode = stat.S_IMODE(p.stat().st_mode)
            expected = 0o755 if p.is_dir() or p == bundle / SCRIPT.name else 0o644
            self.assertEqual(mode, expected, str(p))
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(self.inject / UNIT)
        self.assertEqual(
            unit["Service"]["ExecStart"],
            "/usr/bin/python3 -u -I -B /usr/local/lib/wcos-firewall-collector-test/verify_firewall_collector.py --guest")
        self.assertIn("wcos-selftest.service", unit["Unit"]["Before"])
        self.assertIn("wcos-security-status.service", unit["Unit"]["After"])
        self.assertNotEqual(unit["Service"].get("PrivateNetwork", "no"), "yes")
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
        r = self.run_script(bundle / SCRIPT.name, unprivileged=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("FIREWALL-COLLECTOR: CHECK bundle-integrity PASS", r.stdout)
        self.assertIn("FIREWALL-COLLECTOR: RESULT PARTIAL", r.stdout)
        self.assertNotIn("RESULT PASS", r.stdout)
        self.assertNotIn("RESULT HOST PASS", r.stdout)

    def test_changed_missing_or_extra_bundle_file_fails(self):
        bundle = self.stage()
        target = bundle / "firewall_live_collector.py"
        original = target.read_bytes()
        target.write_bytes(original + b"\n# changed\n")
        r = self.run_script(bundle / SCRIPT.name)
        self.assertEqual(r.returncode, 1)
        self.assertIn("staged file changed: firewall_live_collector.py", r.stdout)
        target.unlink()
        r = self.run_script(bundle / SCRIPT.name)
        self.assertEqual(r.returncode, 1)
        target.write_bytes(original)
        (bundle / "extra").write_text("extra")
        r = self.run_script(bundle / SCRIPT.name)
        self.assertEqual(r.returncode, 1)
        self.assertIn("unexpected or missing files", r.stdout)

    def test_guest_mode_requires_staged_bundle(self):
        r = self.run_script(SCRIPT, "--guest")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--guest requires a staged bundle", r.stdout)

    def test_desktop_reference_matches_image_service(self):
        v = load()
        reference = (SCRIPT.parent / "desktop-status.reference").read_text()
        installed = (ROOT / "kernel/systemd-image/desktop/wcos-security-status.service").read_text()
        self.assertEqual(reference, installed)
        v.check_unit_values(v.parse_unit([reference]))
        dropin = "[Service]\nExecStart=\nExecStart=/usr/bin/python3 -B /usr/libexec/wcos/publisher.py run\n"
        v.check_unit_values(v.parse_unit([reference, dropin]))
        for change in (
            "PrivateNetwork=no",
            "RestrictAddressFamilies=AF_NETLINK",
            "RestrictAddressFamilies=",
            "NetworkNamespacePath=/run/netns/other",
            "NoNewPrivileges=no",
            "PrivateTmp=no",
        ):
            with self.subTest(change=change):
                with self.assertRaises(v.CheckFailed):
                    v.check_unit_values(v.parse_unit([reference, "[Service]\n" + change + "\n"]))

    def test_guest_desktop_service_runtime_checks(self):
        v = load()
        unit = self.root / "desktop.service"
        unit.write_text((SCRIPT.parent / "desktop-status.reference").read_text())
        props = {
            "LoadState": "loaded", "ActiveState": "active", "MainPID": "12345",
            "FragmentPath": str(unit), "DropInPaths": "", "NeedDaemonReload": "no",
            "NetworkNamespacePath": "", "PrivateTmpEx": "disconnected",
            **v.EXPECTED_SERVICE, "PrivateTmp": "yes",
        }
        state = {"namespace": "net:[2]", "seccomp": "2"}
        original_readlink = os.readlink
        original_read_text = Path.read_text

        def readlink(path, *args, **kwargs):
            if str(path) == "/proc/12345/ns/net":
                return state["namespace"]
            if str(path) == "/proc/1/ns/net":
                return "net:[1]"
            return original_readlink(path, *args, **kwargs)

        def read_text(path, *args, **kwargs):
            if str(path) == "/proc/12345/status":
                return f"Uid:\t0\t0\t0\t0\nNoNewPrivs:\t1\nSeccomp:\t{state['seccomp']}\n"
            return original_read_text(path, *args, **kwargs)

        def run(args, **kwargs):
            self.assertEqual(args[1:3], ["show", "wcos-security-status.service"])
            return subprocess.CompletedProcess(args, 0, "".join(f"{k}={val}\n" for k, val in props.items()), "")

        with mock.patch.object(v, "run", side_effect=run), \
             mock.patch.object(v.shutil, "which", return_value="/usr/bin/systemctl"), \
             mock.patch.object(v.os, "readlink", side_effect=readlink), \
             mock.patch.object(Path, "read_text", read_text):
            snapshot = v.desktop_snapshot(True)
            self.assertEqual(snapshot["namespace"], "net:[2]")

            for key, value in (
                ("PrivateNetwork", "no"),
                ("RestrictAddressFamilies", "AF_UNIX AF_NETLINK"),
                ("PrivateTmpEx", "yes"),
                ("ActiveState", "inactive"),
                ("NeedDaemonReload", "yes"),
            ):
                previous = props[key]
                props[key] = value
                with self.subTest(key=key), self.assertRaises(v.CheckFailed):
                    v.desktop_snapshot(True)
                props[key] = previous

            state["namespace"] = "net:[1]"
            with self.assertRaisesRegex(v.CheckFailed, "shares the system's network namespace"):
                v.desktop_snapshot(True)
            state["namespace"] = "net:[2]"
            state["seccomp"] = "0"
            with self.assertRaisesRegex(v.CheckFailed, "seccomp"):
                v.desktop_snapshot(True)

    def test_detects_changes_after_verification(self):
        v = load()
        cases = (
            ("firewall", "firewall rules changed during verification"),
            ("desktop", "desktop status service changed during verification"),
        )
        for kind, message in cases:
            rules = [[], [{"table": {"name": "changed"}}]] if kind == "firewall" else [[], []]
            desktop = [{"a": 1}, {"a": 2}] if kind == "desktop" else [{"a": 1}, {"a": 1}]
            out = io.StringIO()
            with self.subTest(kind=kind), \
                 mock.patch.object(v.os, "geteuid", return_value=0), \
                 mock.patch.object(v, "find_nft", return_value="/usr/sbin/nft"), \
                 mock.patch.object(v, "ruleset", side_effect=rules), \
                 mock.patch.object(v, "installed_snapshot", return_value={}), \
                 mock.patch.object(v, "desktop_snapshot", side_effect=desktop), \
                 mock.patch.object(v, "Verification"), \
                 mock.patch.object(v.signal, "signal"), \
                 mock.patch.object(v.signal, "alarm"), \
                 contextlib.redirect_stdout(out):
                self.assertEqual(v.main([]), 1)
            self.assertIn(message, out.getvalue())
            self.assertNotIn("RESULT HOST PASS", out.getvalue())

    @unittest.skipUnless(os.geteuid() == 0, "real nftables verification requires root")
    def test_staged_bundle_with_real_nftables(self):
        self.stage()
        moved = self.root / "moved"
        self.inject.rename(moved)
        r = self.run_script(moved / GUEST / SCRIPT.name)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in CHECKS:
            self.assertIn(f"FIREWALL-COLLECTOR: CHECK {name} PASS", r.stdout)
        self.assertEqual(r.stdout.count("FIREWALL-COLLECTOR: RESULT HOST PASS"), 1)
        self.assertNotIn("FIREWALL-COLLECTOR: RESULT PASS", r.stdout)
        self.assertNotIn("ResourceWarning", r.stderr)
        self.assertEqual(list(moved.rglob("__pycache__")), [])

    @unittest.skipUnless(os.geteuid() == 0, "real nftables verification requires root")
    def test_detects_reader_that_accepts_stale_results(self):
        bundle = self.stage()
        self.mutate(bundle, "firewall_live_collector.py", "MAX_AGE_SECONDS = 300", "MAX_AGE_SECONDS = 100000")
        r = self.run_script(bundle / SCRIPT.name)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("stale-result: expected unknown/collector_stale", r.stdout)
        self.assertIn("FIREWALL-COLLECTOR: CHECK firewall-unchanged PASS", r.stdout)
        self.assertNotIn("RESULT HOST PASS", r.stdout)

    @unittest.skipUnless(os.geteuid() == 0, "real nftables verification requires root")
    def test_blocks_unexpected_firewall_command(self):
        bundle = self.stage()
        marker = "        if _system_namespace():\n"
        # The wrapper blocks this command before it reaches nft.
        injection = (
            "        import subprocess\n"
            "        subprocess.run(['nft', 'add', 'table', 'inet', 'wcos_test_mutation'], check=False)\n"
        )
        self.mutate(bundle, "firewall_live_collector.py", marker, injection + marker)
        r = self.run_script(bundle / SCRIPT.name)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("collector ran an unexpected nft command", r.stdout)
        self.assertIn("FIREWALL-COLLECTOR: CHECK firewall-unchanged PASS", r.stdout)
        self.assertNotIn("RESULT HOST PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
