# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: staged desktop firewall collector and status publisher pipeline."""
from __future__ import annotations

import configparser
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
STAGER = DESKTOP / "stage_security_status.py"
SCANNER_PROTO = ROOT / "security/scanner-proto"
FIREWALL_DIR = ROOT / "security/firewall"

POLICY = """version = 1
[inbound]
allow_icmpv6_nd = true
allow_dhcp_client = true
[outbound]
default = "deny"
[wineserver]
network = "deny"
[[app]]
id = "privateapp"
action = "deny"
"""


def parse_unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="utf-8"))
    return parser


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def render_nft_listing(script: str) -> str:
    """Format generated nftables script like `nft list table inet wcos_fw`."""
    lines = [
        line for line in script.splitlines()
        if not line.startswith("#")
        and line not in ("add table inet wcos_fw", "delete table inet wcos_fw")
    ]
    text = "\n".join(lines) + "\n"
    text = text.replace("priority 0;", "priority filter;")
    text = re.sub(r"\bcounter\b", "counter packets 4 bytes 512", text)
    text = text.replace("reject with icmpx type admin-prohibited",
                        "reject with icmpx admin-prohibited")
    text = text.replace("meta nfproto ipv6 icmpv6", "icmpv6")
    text = text.replace("meta nfproto ipv6 ip6 daddr", "ip6 daddr")
    return text


class StagedDesktopFirewallCollectorIntegration(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-staged-fw-collector-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()

        gid = os.getgid()
        app_gid = gid + 1
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{app_gid}:\n",
            encoding="utf-8",
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{app_gid}::/:/bin/false\n",
            encoding="utf-8",
        )
        shutil.copyfile(
            SCANNER_PROTO / "dbus/broker.guest.json",
            self.root / "etc/wcos/security/broker.json",
        )
        launcher = self.root / "usr/libexec/wcos/wcos_scan.py"
        launcher.parent.mkdir(parents=True)
        launcher.write_bytes(b"separate launcher client\n")

        self.canary_log = self.tmp / "nft-called.log"
        self.canary_bin = self.tmp / "canary-bin"
        self.canary_bin.mkdir(mode=0o755)
        nft_canary = self.canary_bin / "nft"
        nft_canary.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{self.canary_log}"\n'
            "exit 99\n",
            encoding="utf-8",
        )
        nft_canary.chmod(0o755)

        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        self.env = {
            "PATH": f"{self.canary_bin}:{base_path}",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.publisher = self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"
        self.collector = self.root / "usr/libexec/wcos/firewall_live_collector.py"
        self.center = self.root / "usr/lib/wcos/security/security_center_status.py"
        self.output = self.root / "run/wcos/security-status/status.json"
        self.collected_dir = self.root / "run/wcos-firewall-collector"
        self.collected_file = self.collected_dir / "result.json"

    def run_python(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", *args],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def stage_desktop(self) -> None:
        res = self.run_python(str(STAGER), str(self.root))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def publish_once(self, *extra: str) -> dict:
        res = self.run_python(
            str(self.publisher), "run", "--once", "--test-root", str(self.root), *extra
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return json.loads(self.output.read_text(encoding="utf-8"))

    def write_collected(self, **overrides) -> Path:
        self.collected_dir.mkdir(mode=0o700, exist_ok=True)
        self.collected_dir.chmod(0o700)
        doc = {
            "schema": "wcos.security_firewall_collected.v1",
            "collected_at": time.time(),
            "collected_boottime": time.clock_gettime(time.CLOCK_BOOTTIME),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip(),
            "firewall_live": {
                "schema": "wcos.security_firewall_live.v1",
                "status": "warn",
                "state": "missing",
                "reason": "table_missing",
            },
        }
        doc.update(overrides)
        self.collected_file.write_text(json.dumps(doc), encoding="utf-8")
        self.collected_file.chmod(0o600)
        return self.collected_file

    def assert_nft_not_called(self) -> None:
        self.assertFalse(
            self.canary_log.exists(),
            f"unexpected nft invocation: {self.canary_log.read_text(encoding='utf-8') if self.canary_log.exists() else ''}",
        )

    def test_staged_defaults_disabled_and_service_network_isolated(self) -> None:
        self.stage_desktop()

        systemd = self.root / "etc/systemd/system"
        symlinks = sorted(str(p.relative_to(systemd)) for p in systemd.rglob("*") if p.is_symlink())
        self.assertEqual(symlinks, ["multi-user.target.wants/wcos-security-status.service"])
        self.assertFalse((systemd / "wcos-security-status.service.d").exists())
        self.assertFalse(self.collected_dir.exists())

        desktop_unit = parse_unit(systemd / "wcos-security-status.service")["Service"]
        self.assertEqual(desktop_unit["PrivateNetwork"], "yes")
        self.assertEqual(desktop_unit["RestrictAddressFamilies"], "AF_UNIX")
        self.assertEqual(desktop_unit["ReadWritePaths"], "/run/wcos")
        self.assertTrue(desktop_unit["ExecStart"].endswith("wcos_security_status_publisher.py run"))
        self.assertNotIn("--firewall-collected", desktop_unit["ExecStart"])
        self.assertNotIn("--firewall-live", desktop_unit["ExecStart"])

        dropin_path = self.root / "usr/lib/wcos/optional/wcos-security-status-firewall.conf"
        self.assertTrue(dropin_path.is_file())
        dropin_lines = [
            line for line in dropin_path.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        ]
        self.assertEqual(dropin_lines, [
            "[Service]",
            "ExecStart=",
            "ExecStart=" + desktop_unit["ExecStart"] + " --firewall-collected",
        ])

        collector_unit = parse_unit(systemd / "wcos-firewall-collector.service")
        self.assertNotIn("Install", collector_unit)
        collector_svc = collector_unit["Service"]
        self.assertEqual(collector_svc["Type"], "oneshot")
        self.assertEqual(
            collector_svc["ExecStart"],
            "/usr/bin/python3 -B -E /usr/libexec/wcos/firewall_live_collector.py --enable",
        )
        self.assertEqual(collector_svc["RuntimeDirectoryMode"], "0700")
        self.assertEqual(collector_svc["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK")

        # Running the staged collector without --enable is a no-op and touches nothing.
        collector_run = self.run_python(str(self.collector))
        self.assertEqual(collector_run.returncode, 0, collector_run.stdout + collector_run.stderr)
        self.assertIn("disabled", collector_run.stderr.lower())
        self.assertFalse(self.collected_dir.exists())

        # Even when a fresh collected result is present, default publisher omits firewall_live.
        path = self.write_collected()
        before = path.read_bytes()
        default_report = self.publish_once()
        self.assertNotIn("firewall_live", default_report)
        self.assertEqual(path.read_bytes(), before)
        self.assert_nft_not_called()

    def test_opted_in_publisher_reads_fresh_missing_and_stale_without_running_nft(self) -> None:
        self.stage_desktop()

        # Verify the installed Security Center carries the /usr/libexec/wcos fallback,
        # and place a local copy beside it for this temporary non-/ rootfs.
        center_src = self.center.read_text(encoding="utf-8")
        self.assertIn('/usr/libexec/wcos/firewall_live_collector.py', center_src)
        shutil.copyfile(self.collector, self.center.parent / "firewall_live_collector.py")

        # Stage the firewall diagnostic helpers beside the collector in usr/libexec/wcos
        # so the staged collector itself generates the fresh result.json.
        libexec = self.root / "usr/libexec/wcos"
        for helper in ("security_system_check.py", "installer_image_verify.py", "live_usb_trust.py", "definitions.py"):
            shutil.copyfile(SCANNER_PROTO / helper, libexec / helper)
        shutil.copyfile(FIREWALL_DIR / "wcos_fw.py", libexec / "wcos_fw.py")
        shutil.copyfile(FIREWALL_DIR / "fw_policy.py", libexec / "fw_policy.py")

        policy_path = self.tmp / "firewall.toml"
        policy_path.write_text(POLICY, encoding="utf-8")
        cgroup_root = self.tmp / "cgroup"
        (cgroup_root / "wcos.slice").mkdir(parents=True)

        wcos_fw = load_module("staged_fw_integration_wcos_fw", libexec / "wcos_fw.py")
        fw_policy = load_module("staged_fw_integration_fw_policy", libexec / "fw_policy.py")
        parsed = fw_policy.load_policy(str(policy_path))
        expected_script, _, _, _ = wcos_fw.generate_for_root(parsed, str(cgroup_root))
        simulated_listing = render_nft_listing(expected_script)

        def simulated_nft(argv, **_kwargs):
            self.assertEqual(list(argv)[1:], ["list", "table", "inet", "wcos_fw"])
            return subprocess.CompletedProcess(argv, 0, simulated_listing, "")

        self.collected_dir.mkdir(mode=0o700, exist_ok=True)
        self.collected_dir.chmod(0o700)
        staged_collector = load_module("staged_fw_integration_collector", self.collector)
        with mock.patch.object(staged_collector, "_system_namespace", return_value=True):
            collected = staged_collector.collect(
                self.collected_file,
                policy_path=policy_path,
                cgroup_root=cgroup_root,
                nft_run=simulated_nft,
            )
        self.assertEqual(collected["state"], "matching", repr(collected))
        self.assertEqual(collected["reason"], "policy_matches")
        self.assertEqual(stat.S_IMODE(self.collected_file.stat().st_mode), 0o600)

        # 1. Fresh collected result via opted-in publisher.
        before = self.collected_file.read_bytes()
        fresh_report = self.publish_once("--firewall-collected")
        self.assertIn("firewall_live", fresh_report)
        fw = fresh_report["firewall_live"]
        self.assertEqual(fw["status"], "pass")
        self.assertEqual(fw["state"], "matching")
        self.assertEqual(fw["reason"], "policy_matches")
        self.assertGreater(fw["counts"]["expected_rules"], 0)
        self.assertEqual(fw["counts"]["expected_rules"], fw["counts"]["loaded_rules"])
        encoded = json.dumps(fresh_report)
        for private in ("collected_at", "collected_boottime", "boot_id", str(self.collected_file)):
            self.assertNotIn(private, encoded)
        self.assertEqual(self.collected_file.read_bytes(), before)

        # Direct Security Center CLI check with --firewall-collected also avoids nft.
        cli_res = self.run_python(
            str(self.center), "--firewall-collected", str(self.collected_file)
        )
        self.assertEqual(cli_res.returncode, 0, cli_res.stdout + cli_res.stderr)
        cli_report = json.loads(cli_res.stdout)
        self.assertEqual(cli_report["firewall_live"]["state"], "matching")
        self.assertEqual(cli_report["firewall_live"]["reason"], "policy_matches")

        # 2. Missing collected result.
        self.collected_file.unlink()
        missing_report = self.publish_once("--firewall-collected")
        self.assertEqual(missing_report["firewall_live"]["status"], "unknown")
        self.assertEqual(missing_report["firewall_live"]["state"], "unknown")
        self.assertEqual(missing_report["firewall_live"]["reason"], "collector_missing")
        self.assertEqual(missing_report["overall"], "degraded")

        # 3. Stale collected result (age beyond MAX_AGE_SECONDS).
        self.write_collected(collected_at=time.time() - (staged_collector.MAX_AGE_SECONDS + 120))
        stale_age_report = self.publish_once("--firewall-collected")
        self.assertEqual(stale_age_report["firewall_live"]["status"], "unknown")
        self.assertEqual(stale_age_report["firewall_live"]["state"], "unknown")
        self.assertEqual(stale_age_report["firewall_live"]["reason"], "collector_stale")
        self.assertEqual(stale_age_report["overall"], "degraded")

        # 4. Stale collected result (different boot_id).
        self.write_collected(boot_id="00000000-0000-4000-8000-000000000000")
        stale_boot_report = self.publish_once("--firewall-collected")
        self.assertEqual(stale_boot_report["firewall_live"]["status"], "unknown")
        self.assertEqual(stale_boot_report["firewall_live"]["state"], "unknown")
        self.assertEqual(stale_boot_report["firewall_live"]["reason"], "collector_stale")
        self.assertEqual(stale_boot_report["overall"], "degraded")

        # 5. Default publisher omits firewall_live again.
        default_again = self.publish_once()
        self.assertNotIn("firewall_live", default_again)

        # Confirm canary nft was never called in any publisher or Security Center run.
        self.assert_nft_not_called()


if __name__ == "__main__":
    unittest.main()
