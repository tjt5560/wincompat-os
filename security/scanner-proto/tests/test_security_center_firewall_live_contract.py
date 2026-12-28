#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the optional loaded firewall diagnostic in Security Center."""
from __future__ import annotations

import contextlib
import copy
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


CENTER = MODULE.parent / "security_center_status.py"
center_spec = importlib.util.spec_from_file_location("security_center_firewall_live", CENTER)
assert center_spec and center_spec.loader
scs = importlib.util.module_from_spec(center_spec)
sys.modules[center_spec.name] = scs
center_spec.loader.exec_module(scs)


class SecurityCenterFirewallLiveContract(unittest.TestCase):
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

    @contextlib.contextmanager
    def healthy(self):
        with contextlib.ExitStack() as stack:
            for name, value in (
                ("summarize_protection", {"state": "ready", "degraded": False, "degraded_reason": ""}),
                ("summarize_definitions", {"status": "ok"}),
                ("summarize_quarantine", {"corrupt_count": 0}),
                ("summarize_behavioural_alerts", {"by_severity": {}}),
                ("summarize_exclusions", {"status": "ok"}),
            ):
                stack.enter_context(mock.patch.object(scs, name, return_value=value))
            yield

    def build(self, healthy=True, **kwargs):
        options = dict(now_fn=lambda: 2000, firewall_live=True,
                       firewall_policy_path=self.policy, firewall_cgroup_root=self.cgroups,
                       firewall_nft_run=self.fake_run)
        options.update(kwargs)
        if healthy:
            with self.healthy():
                return scs.build_status(**options)
        return scs.build_status(**options)

    def cli(self, *args, enabled=True, module=CENTER):
        options = ["--firewall-live", "--firewall-policy", str(self.policy),
                   "--firewall-cgroup-root", str(self.cgroups)] if enabled else []
        return self.run_cmd(str(module), *options, *args)

    def published(self, *args, module=CENTER):
        output = self.base / "status.json"
        result = self.cli("--output", str(output), *args, module=module)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        return json.loads(output.read_text(encoding="utf-8"))

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_default_does_not_collect_or_publish_firewall(self):
        with self.healthy(), mock.patch.object(scs, "summarize_firewall_live",
                                               side_effect=AssertionError("unexpected diagnostic")):
            doc = scs.build_status(now_fn=lambda: 2000)
            explicit = scs.build_status(now_fn=lambda: 2000, firewall_live=False)
        self.assertEqual(doc, explicit)
        self.assertEqual(doc["overall"], "protected")
        self.assertNotIn("firewall_live", doc)
        result = self.cli(enabled=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("firewall_live", json.loads(result.stdout))
        self.assertEqual(self.calls(), [])

    def test_matching_preserves_existing_status(self):
        with self.healthy():
            base = scs.build_status(now_fn=lambda: 2000)
        doc = self.build()
        live = doc.pop("firewall_live")
        self.assertEqual(doc, base)
        self.assertEqual(live, ssc.check_firewall_live(
            self.policy, cgroup_root=self.cgroups, nft_run=self.fake_run))
        self.assertEqual((live["state"], live["status"]), ("matching", "pass"))

    def test_published_states_and_overall_status(self):
        reduced = "\n".join(line for line in self.expected.splitlines()
                            if '"in:loopback"' not in line) + "\n"
        changed = self.expected[:-2] + (
            "\tset private {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.44 }\n\t}\n}\n")
        cases = [
            (dict(stdout=self.expected), "matching", "policy_matches", "protected"),
            (dict(stdout=self.generate("generate-fallback")), "fallback", "builtin_fallback", "attention"),
            (dict(stdout=LAST_RESORT), "fallback", "last_resort_fallback", "attention"),
            (dict(stderr="Error: No such file or directory\n", code=1), "missing", "table_missing", "degraded"),
            (dict(stdout=reduced), "missing", "rules_missing", "degraded"),
            (dict(stdout=changed), "changed", "rules_changed", "degraded"),
            (dict(stderr="Operation not permitted private-error 192.0.2.44\n", code=1),
             "unknown", "permission_denied", "degraded"),
            (dict(stderr="private-error\n", code=1), "unknown", "rules_unreadable", "degraded"),
            (dict(stdout="private-error 192.0.2.44"), "unknown", "rules_unrecognized", "degraded"),
        ]
        policy_before = self.policy.read_bytes()
        for fixture, state, reason, overall in cases:
            with self.subTest(state=state, reason=reason):
                self.set_live(**fixture)
                before = self.fixture.read_bytes()
                doc = self.build()
                self.assertEqual(doc["overall"], overall)
                self.assertEqual((doc["firewall_live"]["state"], doc["firewall_live"]["reason"]),
                                 (state, reason))
                if state == "matching":
                    self.assertEqual(doc["reasons"], [])
                else:
                    self.assertEqual(doc["reasons"], [f"firewall_live_{state}"])
                published = self.published()
                self.assertEqual(published["firewall_live"], doc["firewall_live"])
                self.assertNotEqual(published["overall"], "protected")
                encoded = json.dumps(published["firewall_live"])
                for secret in ("192.0.2.44", "private-error", "privateapp", str(self.base)):
                    self.assertNotIn(secret, encoded)
                self.assertEqual(self.fixture.read_bytes(), before)
        self.assertEqual(self.policy.read_bytes(), policy_before)
        self.assertEqual(self.calls(), [["list", "table", "inet", "wcos_fw"]] * len(cases))

    def test_unreadable_policy_cgroups_and_timeout(self):
        self.set_live(self.expected)
        missing = self.base / "absent.toml"
        doc = self.build(firewall_policy_path=missing)
        self.assertEqual(doc["firewall_live"]["reason"], "policy_unavailable")
        self.assertEqual(doc["overall"], "degraded")
        doc = self.build(firewall_cgroup_root=self.base / "absent-cgroups")
        self.assertEqual(doc["firewall_live"]["state"], "unknown")
        self.assertEqual(doc["overall"], "degraded")

        def timeout(args, **kwargs):
            raise subprocess.TimeoutExpired(args, 1)

        doc = self.build(firewall_nft_run=timeout)
        self.assertEqual(doc["firewall_live"]["state"], "unknown")
        self.assertEqual(doc["overall"], "degraded")
        self.policy.write_text("invalid = [", encoding="utf-8")
        published = self.published()
        self.assertEqual(published["firewall_live"]["state"], "unknown")
        self.assertNotIn("counts", published["firewall_live"])
        self.set_live(LAST_RESORT)
        self.assertEqual(self.published()["firewall_live"]["state"], "fallback")

    def test_invalid_diagnostic_is_unknown_and_extra_data_is_removed(self):
        good = self.build()["firewall_live"]
        dirty = copy.deepcopy(good)
        dirty["details"] = "private-error"
        dirty["counts"]["privateapp"] = 3
        self.assertEqual(scs._sanitize_firewall_live(dirty), good)
        variants = [None, [], {}, dict(good, state="private-error"),
                    dict(good, state=[]), dict(good, reason="private-error"),
                    dict(good, status="warn"), dict(good, schema="other")]
        no_counts = copy.deepcopy(good)
        del no_counts["counts"]
        variants.append(no_counts)
        for value in (-1, True, "private-error", 1):
            bad = copy.deepcopy(good)
            bad["counts"]["changed_rules"] = value
            variants.append(bad)
        for value in variants:
            with self.subTest(value=value):
                clean = scs._sanitize_firewall_live(value)
                self.assertEqual(clean["state"], "unknown")
                self.assertNotIn("counts", clean)
                with mock.patch.object(scs, "summarize_firewall_live", return_value=clean):
                    doc = self.build()
                self.assertEqual(doc["overall"], "degraded")

    def test_matching_does_not_clear_other_problems(self):
        base = scs.build_status(now_fn=lambda: 2000)
        doc = self.build(healthy=False)
        self.assertEqual(doc.pop("firewall_live")["state"], "matching")
        self.assertEqual(doc, base)
        self.assertEqual(doc["overall"], "degraded")
        self.set_live(LAST_RESORT)
        doc = self.build(healthy=False)
        self.assertEqual(doc["overall"], "degraded")
        self.assertIn("firewall_live_fallback", doc["reasons"])

    def test_output_cannot_overwrite_firewall_inputs(self):
        before = self.policy.read_bytes()
        result = self.cli("--output", str(self.policy))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.policy.read_bytes(), before)
        result = self.cli("--output", str(self.cgroups / "status.json"))
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.cgroups / "status.json").exists())
        self.assertEqual(self.calls(), [])

    def test_options_require_explicit_enablement(self):
        for flag in ("--firewall-policy", "--firewall-cgroup-root"):
            result = self.cli(flag, str(self.policy), enabled=False)
            self.assertEqual(result.returncode, 2)
        with self.assertRaises(ValueError):
            scs.build_status(firewall_policy_path=self.policy)
        self.assertEqual(self.calls(), [])

    def test_oversized_report_keeps_firewall_diagnostic(self):
        self.set_live(stderr="Error: No such file or directory\n", code=1)
        doc = self.build()
        doc["extra"] = "x" * (scs.MAX_DESKTOP_STATUS_BYTES + 1)
        result = json.loads(scs._bounded_desktop_status(doc))
        self.assertEqual(result["overall"], "degraded")
        self.assertEqual(result["firewall_live"], doc["firewall_live"])
        self.assertIn("firewall_live_missing", result["reasons"])

    def test_flat_installed_layout_and_missing_diagnostic(self):
        installed = self.base / "installed"
        installed.mkdir()
        # Copy the local Python modules needed by the flat installed layout.
        for path in MODULE.parent.glob("*.py"):
            shutil.copy2(path, installed / path.name)
        for name in ("wcos_fw.py", "fw_policy.py"):
            shutil.copy2(FIREWALL.parent / name, installed / name)
        center = installed / CENTER.name
        self.assertEqual(self.published(module=center)["firewall_live"]["state"], "matching")
        (installed / "security_system_check.py").unlink()
        doc = self.published(module=center)
        self.assertEqual(doc["firewall_live"]["state"], "unknown")
        self.assertEqual(doc["firewall_live"]["reason"], "firewall_module_unavailable")
        self.assertEqual(doc["overall"], "degraded")
        (installed / "security_system_check.py").symlink_to(MODULE)
        self.assertEqual(self.published(module=center)["firewall_live"]["state"], "unknown")
        self.assertEqual(list(installed.rglob("__pycache__")), [])


if __name__ == "__main__":
    unittest.main()
