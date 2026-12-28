#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the optional read-only loaded firewall diagnostic."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / "security_system_check.py"
FIREWALL = MODULE.parents[1] / "firewall" / "wcos_fw.py"
spec = importlib.util.spec_from_file_location("security_system_check_firewall_live", MODULE)
assert spec and spec.loader
ssc = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = ssc
spec.loader.exec_module(ssc)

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

LAST_RESORT = """table inet wcos_fw {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ct state established,related accept
	}
}
"""


def rendered(script: str) -> str:
    """Approximate the formatting nft uses when listing loaded rules."""
    lines = [line for line in script.splitlines()
             if not line.startswith("#") and line not in ("add table inet wcos_fw", "delete table inet wcos_fw")]
    text = "\n".join(lines) + "\n"
    text = text.replace("priority 0;", "priority filter;")
    text = re.sub(r"\bcounter\b", "counter packets 12 bytes 3456", text)
    text = text.replace("reject with icmpx type admin-prohibited", "reject with icmpx admin-prohibited")
    text = text.replace("meta nfproto ipv6 icmpv6", "icmpv6")
    text = text.replace("meta nfproto ipv6 ip6 daddr", "ip6 daddr")
    return text


class FirewallLiveContract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="wcos-firewall-live-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.policy = self.base / "policy.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.cgroups = self.base / "cgroups"
        (self.cgroups / "wcos.slice" / "app-privateapp.scope").mkdir(parents=True)
        (self.cgroups / "wcos.slice" / "wineserver.scope").mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.nft = self.bin / "nft"
        self.fixture = self.base / "fixture.json"
        self.log = self.base / "calls.jsonl"
        self.nft.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"with open({str(self.fixture)!r}) as f:\n"
            "    data = json.load(f)\n"
            "if sys.argv[1:] != ['list', 'table', 'inet', 'wcos_fw']:\n"
            "    sys.exit(99)\n"
            "sys.stdout.write(data.get('stdout', ''))\n"
            "sys.stderr.write(data.get('stderr', ''))\n"
            "sys.exit(data.get('code', 0))\n",
            encoding="utf-8",
        )
        self.nft.chmod(0o755)
        self.expected = self.generate("generate", str(self.policy))
        self.set_live(self.expected)

    def env(self) -> dict:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("WCOS_DATA", None)
        env.pop("WCOS_FW_CGROUP_ROOT", None)
        env.pop("WCOS_FW_STATE", None)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def run_cmd(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", *args], cwd=self.base, env=self.env(),
                              capture_output=True, text=True, timeout=30, check=False)

    def generate(self, command: str, *args: str) -> str:
        result = self.run_cmd(str(FIREWALL), command, *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return rendered(result.stdout)

    def set_live(self, stdout: str = "", stderr: str = "", code: int = 0) -> None:
        self.fixture.write_text(json.dumps({"stdout": stdout, "stderr": stderr, "code": code}), encoding="utf-8")

    def fake_run(self, args, **kwargs):
        self.assertEqual(args[1:], ["list", "table", "inet", "wcos_fw"])
        self.assertIsNone(kwargs.get("input"))
        data = json.loads(self.fixture.read_text(encoding="utf-8"))
        return subprocess.CompletedProcess(args, data["code"], data["stdout"], data["stderr"])

    def diagnose(self, policy=None) -> dict:
        return ssc.check_firewall_live(
            self.policy if policy is None else policy,
            cgroup_root=self.cgroups,
            nft_run=self.fake_run,
        )

    def cli(self, *args: str, module: Path = MODULE) -> subprocess.CompletedProcess:
        return self.run_cmd(str(module), "--firewall-policy", str(self.policy), *args)

    def live_cli(self, *args: str) -> dict:
        result = self.cli("--json", "--firewall-live", "--firewall-cgroup-root", str(self.cgroups), *args)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        return json.loads(result.stdout)["firewall_live"]

    def test_matching_ignores_counters_and_nft_formatting(self) -> None:
        before = self.policy.read_bytes()
        report = self.diagnose()
        self.assertEqual((report["state"], report["status"], report["reason"]),
                         ("matching", "pass", "policy_matches"))
        self.assertEqual(report["schema"], "wcos.security_firewall_live.v1")
        self.assertEqual(report["counts"]["expected_rules"], report["counts"]["loaded_rules"])
        self.assertEqual(self.live_cli(), report)
        self.assertEqual(self.policy.read_bytes(), before)
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(calls, [["list", "table", "inet", "wcos_fw"]])

    def test_fallback_and_last_resort(self) -> None:
        self.set_live(self.generate("generate-fallback"))
        report = self.diagnose()
        self.assertEqual((report["state"], report["reason"]), ("fallback", "builtin_fallback"))
        missing = self.base / "absent.toml"
        self.assertEqual(self.diagnose(missing)["state"], "fallback")
        self.policy.write_text("not valid = [", encoding="utf-8")
        self.assertEqual(self.diagnose()["state"], "fallback")
        self.set_live(LAST_RESORT)
        report = self.diagnose()
        self.assertEqual((report["state"], report["reason"]), ("fallback", "last_resort_fallback"))

    def test_saved_policy_equal_to_fallback_matches(self) -> None:
        self.policy.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")
        self.set_live(self.generate("generate-fallback"))
        self.assertEqual(self.diagnose()["state"], "matching")

    def test_missing_table_chain_and_rules(self) -> None:
        self.set_live(stderr="Error: No such file or directory\nlist table inet wcos_fw\n", code=1)
        report = self.diagnose()
        self.assertEqual((report["state"], report["reason"]), ("missing", "table_missing"))
        self.set_live("table inet wcos_fw {\n}\n")
        self.assertEqual(self.diagnose()["state"], "missing")
        reduced = "\n".join(line for line in self.expected.splitlines() if '"in:loopback"' not in line) + "\n"
        self.set_live(reduced)
        report = self.diagnose()
        self.assertEqual((report["state"], report["reason"]), ("missing", "rules_missing"))
        self.assertEqual(report["counts"]["missing_rules"], 1)
        start = self.expected.index("\tchain output {")
        self.set_live(self.expected[:start] + "}\n")
        report = self.diagnose()
        self.assertEqual(report["state"], "missing")
        self.assertEqual(report["counts"]["missing_chains"], 1)

    def test_changed_rules_policies_and_extra_objects(self) -> None:
        variants = [
            self.expected.replace("hook input priority filter; policy drop", "hook input priority filter; policy accept"),
            self.expected.replace('counter packets 12 bytes 3456 drop comment "in:default-drop"',
                                  'counter packets 12 bytes 3456 accept comment "in:default-drop"'),
            self.expected.replace("\tchain output {", "\tchain extra {\n\t}\n\tchain output {"),
            self.expected[:-2] + "\tset private {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.44 }\n\t}\n}\n",
        ]
        lines = self.expected.splitlines()
        a = next(i for i, line in enumerate(lines) if '"in:loopback"' in line)
        b = next(i for i, line in enumerate(lines) if '"in:invalid"' in line)
        lines[a], lines[b] = lines[b], lines[a]
        variants.append("\n".join(lines) + "\n")
        for text in variants:
            with self.subTest(text=text):
                self.set_live(text)
                report = self.diagnose()
                self.assertEqual(report["state"], "changed")
                self.assertEqual(report["status"], "warn")

    def test_cgroups_follow_apply_behavior(self) -> None:
        shutil.rmtree(self.cgroups / "wcos.slice")
        expected = "\n".join(line for line in self.expected.splitlines() if "cgroupv2" not in line) + "\n"
        self.set_live(expected)
        self.assertEqual(self.diagnose()["state"], "matching")
        self.set_live(self.expected)
        self.assertEqual(self.diagnose()["state"], "changed")
        report = ssc.check_firewall_live(self.policy, cgroup_root=self.base / "no-cgroups", nft_run=self.fake_run)
        self.assertEqual((report["state"], report["reason"]), ("unknown", "expected_rules_unavailable"))

    def test_unreadable_and_unrecognized_are_unknown(self) -> None:
        self.set_live(stderr="Error: Operation not permitted (you must be root)\n", code=1)
        self.assertEqual(self.diagnose()["reason"], "permission_denied")
        self.assertEqual(self.diagnose()["state"], "unknown")
        self.set_live(stderr="unexpected failure", code=1)
        self.assertEqual(self.diagnose()["reason"], "rules_unreadable")
        for text in ("", "garbage", "table inet other {\n}\n", self.expected[:-2],
                     self.expected + "table inet other {\n}\n"):
            with self.subTest(text=text):
                self.set_live(text)
                self.assertEqual(self.diagnose()["state"], "unknown")

        def timeout(args, **kwargs):
            raise subprocess.TimeoutExpired(args, 30)

        def unavailable(args, **kwargs):
            raise FileNotFoundError("nft")

        for run in (timeout, unavailable):
            report = ssc.check_firewall_live(self.policy, cgroup_root=self.cgroups, nft_run=run)
            self.assertEqual((report["state"], report["reason"]), ("unknown", "rules_unreadable"))

    def test_invalid_policy_does_not_use_example(self) -> None:
        link = self.base / "link.toml"
        link.symlink_to(self.policy)
        for path in (link, self.base / "absent.toml", self.base):
            report = self.diagnose(path)
            self.assertEqual((report["state"], report["reason"]), ("unknown", "policy_unavailable"))
        with mock.patch.object(ssc, "_DEFAULT_GUEST_FW", str(self.base / "absent.toml")):
            report = ssc.check_firewall_live(cgroup_root=self.cgroups, nft_run=self.fake_run)
        self.assertEqual(report["state"], "unknown")

    def test_default_report_unchanged_and_does_not_run_nft(self) -> None:
        default = self.cli("--json")
        self.assertFalse(self.log.exists())
        self.assertNotIn("firewall_live", json.loads(default.stdout))
        self.set_live(stderr="Error: Operation not permitted\n", code=1)
        optional = self.cli("--json", "--firewall-live", "--firewall-cgroup-root", str(self.cgroups))
        report = json.loads(optional.stdout)
        self.assertEqual(report.pop("firewall_live")["state"], "unknown")
        self.assertEqual(report, json.loads(default.stdout))
        self.assertEqual(optional.returncode, default.returncode)
        text_default = self.cli()
        text_optional = self.cli("--firewall-live", "--firewall-cgroup-root", str(self.cgroups))
        self.assertEqual(text_optional.stdout,
                         text_default.stdout + "Loaded firewall: unknown (permission_denied)\n")
        self.set_live(self.expected)
        both = self.cli("--json", "--firewall-live", "--firewall-cgroup-root", str(self.cgroups),
                        "--hardware-diagnostics", "--hardware-root", str(self.cgroups))
        combined = json.loads(both.stdout)
        self.assertIn("hardware_diagnostics", combined)
        self.assertEqual(combined["firewall_live"]["state"], "matching")
        bad = self.cli("--firewall-cgroup-root", str(self.cgroups))
        self.assertEqual(bad.returncode, 2)

    def test_output_is_redacted_and_standalone_command_agrees(self) -> None:
        private = self.expected.replace("\tchain output {",
            '\tchain output {\n\t\tip daddr 192.0.2.44 accept comment "private-comment"')
        self.set_live(private)
        report = self.live_cli()
        self.assertEqual(report["state"], "changed")
        standalone = self.run_cmd(str(FIREWALL), "--json", "--nft", str(self.nft),
                                  "--cgroup-root", str(self.cgroups), "diagnose", str(self.policy))
        self.assertEqual(standalone.returncode, 0, standalone.stderr)
        self.assertEqual(json.loads(standalone.stdout), report)
        encoded = json.dumps(report)
        for secret in ("192.0.2.44", "private-comment", "privateapp", "127.0.0.0", str(self.base), "wcos.slice"):
            self.assertNotIn(secret, encoded)
        self.set_live(stderr="failure at 192.0.2.44 " + str(self.base), code=1)
        encoded = json.dumps(self.live_cli())
        self.assertNotIn("192.0.2.44", encoded)
        self.assertNotIn(str(self.base), encoded)

    def test_installed_layout_and_module_state_restored(self) -> None:
        installed = self.base / "installed"
        installed.mkdir()
        sources = list(MODULE.parent.glob("*.py")) + [FIREWALL, FIREWALL.parent / "fw_policy.py"]
        for source in sources:
            shutil.copy2(source, installed / source.name)
        env = self.env()
        result = subprocess.run(
            [sys.executable, "-B", str(installed / MODULE.name), "--json", "--firewall-live",
             "--firewall-policy", str(self.policy), "--firewall-cgroup-root", str(self.cgroups)],
            cwd=self.base, env=env, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertEqual(json.loads(result.stdout)["firewall_live"]["state"], "matching")
        before_path = list(sys.path)
        before_module = sys.modules.get("fw_policy")
        self.diagnose()
        self.assertEqual(sys.path, before_path)
        self.assertIs(sys.modules.get("fw_policy"), before_module)


if __name__ == "__main__":
    unittest.main()
