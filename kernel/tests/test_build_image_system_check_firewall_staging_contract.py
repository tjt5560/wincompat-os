# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for System Check firewall staging in build-image.sh."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "kernel/systemd-image/build-image.sh"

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


def render_nft(script: str) -> str:
    """Format generated nft rules similarly to `nft list table inet wcos_fw`."""
    lines = [
        line for line in script.splitlines()
        if not line.startswith("#")
        and line not in ("add table inet wcos_fw", "delete table inet wcos_fw")
    ]
    text = "\n".join(lines) + "\n"
    text = text.replace("priority 0;", "priority filter;")
    text = re.sub(r"\bcounter\b", "counter packets 4 bytes 512", text)
    text = text.replace(
        "reject with icmpx type admin-prohibited",
        "reject with icmpx admin-prohibited",
    )
    text = text.replace("meta nfproto ipv6 icmpv6", "icmpv6")
    text = text.replace("meta nfproto ipv6 ip6 daddr", "ip6 daddr")
    return text


class BuildImageSystemCheckFirewallStagingContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-fw-stage-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stage = self.root / "rootfs"
        self.stage.mkdir()
        self.lib = self.stage / "usr/libexec/wcos"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.cgroups = self.root / "cgroups"
        (self.cgroups / "wcos.slice" / "app-privateapp.scope").mkdir(parents=True)
        (self.cgroups / "wcos.slice" / "wineserver.scope").mkdir()
        self.policy = self.root / "policy.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.compat = self.root / "compat.py"
        self.compat.write_text('print(\'{"status": "pass"}\')\n', encoding="utf-8")
        self.nft_fixture = self.root / "nft.json"
        self.nft_log = self.root / "nft-calls.jsonl"
        nft = self.bin / "nft"
        nft.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"with open({str(self.nft_log)!r}, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"with open({str(self.nft_fixture)!r}, 'r', encoding='utf-8') as f:\n"
            "    data = json.load(f)\n"
            "if sys.argv[1:] != ['list', 'table', 'inet', 'wcos_fw']:\n"
            "    sys.exit(99)\n"
            "sys.stdout.write(data.get('stdout', ''))\n"
            "sys.stderr.write(data.get('stderr', ''))\n"
            "sys.exit(data.get('code', 0))\n",
            encoding="utf-8",
        )
        nft.chmod(0o755)
        self.env = {
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def run_stage(self):
        return subprocess.run(
            ["bash", str(BUILD), "--stage-system-check-only", str(self.stage)],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_stage_system_check_only_runs_firewall_live_without_extra_copies(self):
        staged = self.run_stage()
        self.assertEqual(staged.returncode, 0, staged.stderr)

        for name, expected_mode in (("wcos_fw.py", 0o755), ("fw_policy.py", 0o644)):
            installed = self.lib / name
            self.assertTrue(installed.is_file(), name)
            self.assertFalse(installed.is_symlink(), name)
            self.assertEqual(installed.stat().st_mode & 0o777, expected_mode, name)
            self.assertEqual(
                installed.read_bytes(),
                (ROOT / "security/firewall" / name).read_bytes(),
                name,
            )

        gen = subprocess.run(
            [
                sys.executable, "-B", str(self.lib / "wcos_fw.py"),
                "--cgroup-root", str(self.cgroups),
                "generate", str(self.policy),
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)
        self.nft_fixture.write_text(
            json.dumps({"stdout": render_nft(gen.stdout), "stderr": "", "code": 0}),
            encoding="utf-8",
        )

        hook = self.lib / "security_system_check.py"
        system_check = self.stage / "usr/bin/wcos_system_check.py"

        default_out = self.root / "default"
        default_out.mkdir()
        default_run = subprocess.run(
            [
                sys.executable, "-B", str(system_check),
                "--out-dir", str(default_out),
                "--tmp-dir", str(default_out),
                "--desktop-dir", str(default_out / "desktop"),
                "--no-live-dmesg",
                "--compat-hook", str(self.compat),
                "--security-hook", str(hook),
                "--json",
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(default_run.returncode, 0, default_run.stdout + default_run.stderr)
        default_report = json.loads(default_run.stdout)
        self.assertNotIn("firewall_live", default_report)
        self.assertFalse(self.nft_log.exists(), "default run should not invoke nft")

        live_out = self.root / "live"
        live_out.mkdir()
        live_run = subprocess.run(
            [
                sys.executable, "-B", str(system_check),
                "--out-dir", str(live_out),
                "--tmp-dir", str(live_out),
                "--desktop-dir", str(live_out / "desktop"),
                "--no-live-dmesg",
                "--compat-hook", str(self.compat),
                "--security-hook", str(hook),
                "--firewall-live",
                "--firewall-policy", str(self.policy),
                "--firewall-cgroup-root", str(self.cgroups),
                "--json",
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(live_run.returncode, 0, live_run.stdout + live_run.stderr)
        live_report = json.loads(live_run.stdout)
        fw_live = live_report["firewall_live"]
        self.assertEqual(fw_live["status"], "pass")
        self.assertEqual(fw_live["state"], "matching")
        calls = [
            json.loads(line)
            for line in self.nft_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(calls, [["list", "table", "inet", "wcos_fw"]])

    def test_symlinked_firewall_destination_is_refused(self):
        for name in ("wcos_fw.py", "fw_policy.py"):
            with self.subTest(name=name):
                stage = self.root / f"stage-{name}"
                lib = stage / "usr/libexec/wcos"
                lib.mkdir(parents=True)
                outside = self.root / f"outside-{name}"
                outside.write_text("unchanged\n", encoding="utf-8")
                (lib / name).symlink_to(outside)
                res = subprocess.run(
                    ["bash", str(BUILD), "--stage-system-check-only", str(stage)],
                    cwd=self.root,
                    env=self.env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(name, res.stderr)
                self.assertEqual(outside.read_text(encoding="utf-8"), "unchanged\n")

    def test_full_build_avoids_duplicate_firewall_module_installs(self):
        text = BUILD.read_text(encoding="utf-8")
        self.assertEqual(
            len(re.findall(r'(?:_inst|install)[^\n]*security/firewall/wcos_fw\.py', text)),
            1,
        )
        self.assertEqual(
            len(re.findall(r'(?:_inst|install)[^\n]*security/firewall/fw_policy\.py', text)),
            1,
        )


if __name__ == "__main__":
    unittest.main()
