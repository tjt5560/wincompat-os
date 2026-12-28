#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the optional separate firewall collector."""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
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


COLLECTOR = MODULE.parent / "firewall_live_collector.py"
collector_spec = importlib.util.spec_from_file_location("firewall_live_collector_test", COLLECTOR)
assert collector_spec and collector_spec.loader
fc = importlib.util.module_from_spec(collector_spec)
sys.modules[collector_spec.name] = fc
collector_spec.loader.exec_module(fc)


class FirewallLiveCollectorContract(unittest.TestCase):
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

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def prepare(self):
        self.private = self.base / "collector"
        self.private.mkdir(mode=0o700)
        self.private.chmod(0o700)
        self.result = self.private / "result.json"

    def collect(self, **kwargs):
        options = dict(policy_path=self.policy, cgroup_root=self.cgroups, nft_run=self.fake_run)
        options.update(kwargs)
        with mock.patch.object(fc, "_system_namespace", return_value=True):
            return fc.collect(self.result, **options)

    def read(self, **kwargs):
        with self.healthy(), mock.patch.object(
                scs, "summarize_firewall_live", side_effect=AssertionError("unexpected live diagnostic")):
            return scs.build_status(firewall_collected_path=self.result, **kwargs)

    def write(self, doc):
        self.result.write_text(json.dumps(doc), encoding="utf-8")
        self.result.chmod(0o600)

    def assert_unknown(self, reason):
        doc = self.read()
        self.assertEqual(doc["firewall_live"]["state"], "unknown")
        self.assertEqual(doc["firewall_live"]["status"], "unknown")
        self.assertEqual(doc["firewall_live"]["reason"], reason)
        self.assertEqual(doc["overall"], "degraded")
        self.assertNotIn("counts", doc["firewall_live"])

    def wrapper(self, *args):
        code = (
            "import importlib.util, sys\n"
            "sys.dont_write_bytecode = True\n"
            f"spec = importlib.util.spec_from_file_location('collector', {str(COLLECTOR)!r})\n"
            "m = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(m)\n"
            "m._system_namespace = lambda: True\n"
            "raise SystemExit(m.main(sys.argv[1:]))\n"
        )
        return self.run_cmd("-c", code, *args)

    def test_disabled_by_default(self):
        self.prepare()
        result = self.run_cmd(str(COLLECTOR), "--output", str(self.result))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("disabled", result.stderr)
        self.assertEqual(list(self.private.iterdir()), [])
        with self.healthy(), mock.patch.object(
                scs, "summarize_firewall_collected", side_effect=AssertionError("unexpected read")):
            doc = scs.build_status(now_fn=lambda: 2000)
        self.assertNotIn("firewall_live", doc)
        result = self.run_cmd(str(CENTER))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("firewall_live", json.loads(result.stdout))
        self.assertEqual(self.calls(), [])

    def test_cli_collects_and_security_center_reads_without_nft(self):
        self.prepare()
        cases = [
            (dict(stdout=self.expected), "matching", "protected"),
            (dict(stdout=self.generate("generate-fallback")), "fallback", "attention"),
            (dict(stderr="Error: No such file or directory\n", code=1), "missing", "degraded"),
            (dict(stdout=self.expected[:-2] + (
                "\tset private {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.44 }\n\t}\n}\n")),
             "changed", "degraded"),
            (dict(stderr="Operation not permitted private-error 192.0.2.44\n", code=1),
             "unknown", "degraded"),
        ]
        policy = self.policy.read_bytes()
        for fixture, state, overall in cases:
            with self.subTest(state=state):
                self.set_live(**fixture)
                result = self.wrapper("--enable", "--output", str(self.result),
                                      "--firewall-policy", str(self.policy),
                                      "--firewall-cgroup-root", str(self.cgroups))
                self.assertEqual(result.returncode, 3 if state == "unknown" else 0, result.stderr)
                self.assertEqual(result.stdout, "")
                saved = self.result.read_text(encoding="utf-8")
                self.assertEqual(stat.S_IMODE(self.result.stat().st_mode), 0o600)
                before = self.calls()
                output = self.base / "status.json"
                read = self.run_cmd(str(CENTER), "--firewall-collected", str(self.result),
                                    "--output", str(output))
                self.assertEqual(read.returncode, 0, read.stderr)
                published = json.loads(output.read_text(encoding="utf-8"))
                self.assertEqual(published["firewall_live"]["state"], state)
                self.assertEqual(self.read()["overall"], overall)
                self.assertEqual(self.calls(), before)
                for secret in ("192.0.2.44", "private-error", "privateapp", str(self.base)):
                    self.assertNotIn(secret, saved)
                    self.assertNotIn(secret, json.dumps(published["firewall_live"]))
                self.assertNotIn("boot_id", json.dumps(published))
        self.assertEqual(self.calls(), [["list", "table", "inet", "wcos_fw"]] * len(cases))
        self.assertEqual(self.policy.read_bytes(), policy)
        self.assertEqual(list(self.private.iterdir()), [self.result])

    def test_atomic_replacement_and_failed_write(self):
        self.prepare()
        self.collect()
        original = self.result.read_bytes()
        inode = self.result.stat().st_ino
        with open(self.result, "rb") as old:
            self.set_live(stderr="Error: No such file or directory\n", code=1)
            self.collect()
            self.assertEqual(old.read(), original)
        self.assertNotEqual(self.result.stat().st_ino, inode)
        self.assertEqual(self.read()["firewall_live"]["state"], "missing")
        self.set_live(self.expected)
        self.collect()
        with mock.patch.object(fc.os, "replace", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                self.collect()
        self.assertEqual(list(self.private.iterdir()), [])
        self.assert_unknown("collector_missing")

    def test_wrong_network_namespace_does_not_run_nft(self):
        self.prepare()
        self.collect()
        runner = mock.Mock(side_effect=AssertionError("unexpected nft"))
        with mock.patch.object(fc, "_system_namespace", return_value=False):
            report = fc.collect(self.result, policy_path=self.policy,
                                cgroup_root=self.cgroups, nft_run=runner)
        runner.assert_not_called()
        self.assertEqual(report["state"], "unknown")
        self.assert_unknown("diagnostic_unavailable")

    def test_namespace_check_compares_with_init(self):
        with mock.patch.object(fc.os, "readlink", side_effect=["net:[1]", "net:[1]"]) as read:
            self.assertTrue(fc._system_namespace())
            self.assertEqual([c.args[0] for c in read.call_args_list],
                             ["/proc/thread-self/ns/net", "/proc/1/ns/net"])
        with mock.patch.object(fc.os, "readlink", side_effect=["net:[2]", "net:[1]"]):
            self.assertFalse(fc._system_namespace())
        with mock.patch.object(fc.os, "readlink", side_effect=PermissionError):
            self.assertFalse(fc._system_namespace())

    def test_missing_and_stale_results(self):
        self.prepare()
        self.assert_unknown("collector_missing")
        self.collect()
        original = json.loads(self.result.read_text())
        for changes in (
            {"collected_at": original["collected_at"] - 301},
            {"collected_boottime": original["collected_boottime"] - 301}
            if original["collected_boottime"] >= 301 else {"collected_at": original["collected_at"] + 60},
            {"collected_at": original["collected_at"] + 60},
            {"collected_boottime": original["collected_boottime"] + 60},
            {"boot_id": "00000000-0000-0000-0000-000000000000"},
        ):
            with self.subTest(changes=changes):
                self.write(dict(original, **changes))
                self.assert_unknown("collector_stale")
        self.write(original)
        with mock.patch.object(fc, "_boottime", return_value=original["collected_boottime"] + 301):
            self.assertEqual(fc.read_collected(self.result)["reason"], "collector_stale")
        self.result.unlink()
        self.private.rmdir()
        self.assert_unknown("collector_missing")

    def test_malformed_results(self):
        self.prepare()
        self.collect()
        original = json.loads(self.result.read_text())
        variants = [
            b"", b"{", b"\xff", b"[]", b"x" * (fc.MAX_BYTES + 1),
            b'{"schema":1,"schema":2}',
        ]
        changes = [
            {"schema": "other"}, {"extra": "private-error"},
            {"collected_at": True}, {"collected_at": float("nan")},
            {"collected_at": 10 ** 400}, {"boot_id": "private-error"},
            {"firewall_live": []},
        ]
        extra = copy.deepcopy(original["firewall_live"])
        extra["details"] = "private-error"
        changes.append({"firewall_live": extra})
        bad = copy.deepcopy(original["firewall_live"])
        del bad["counts"]
        changes.append({"firewall_live": bad})
        variants.extend(json.dumps(dict(original, **c)).encode() for c in changes)
        for raw in variants:
            with self.subTest(raw=raw[:80]):
                self.result.write_bytes(raw)
                self.result.chmod(0o600)
                self.assert_unknown("collector_malformed")

    def test_untrusted_files_and_directories(self):
        self.prepare()
        self.collect()
        self.result.chmod(0o644)
        self.assert_unknown("collector_untrusted")
        self.result.chmod(0o600)
        self.private.chmod(0o755)
        self.assert_unknown("collector_untrusted")
        self.private.chmod(0o700)

        saved = self.base / "saved.json"
        self.result.rename(saved)
        self.result.symlink_to(saved)
        self.assert_unknown("collector_untrusted")
        with self.assertRaises(OSError):
            self.collect()
        self.result.unlink()
        os.link(saved, self.result)
        self.assert_unknown("collector_untrusted")
        self.result.unlink()
        os.mkfifo(self.result, 0o600)
        self.assert_unknown("collector_untrusted")
        self.result.unlink()
        saved.rename(self.result)

        alias = self.base / "alias"
        alias.symlink_to(self.private, target_is_directory=True)
        self.assertEqual(scs.summarize_firewall_collected(alias / "result.json")["reason"],
                         "collector_untrusted")
        self.base.chmod(0o777)
        try:
            self.assert_unknown("collector_untrusted")
        finally:
            self.base.chmod(0o700)
        with mock.patch.object(fc, "_trusted", return_value=False):
            self.assertEqual(fc.read_collected(self.result)["reason"], "collector_untrusted")
        self.assertEqual(self.read()["firewall_live"]["state"], "matching")
        for path in ("", "relative.json", str(self.private) + "/../collector/result.json"):
            self.assertEqual(scs.summarize_firewall_collected(path)["state"], "unknown")

    def test_root_reader_trusts_only_root(self):
        with mock.patch.object(fc.os, "geteuid", return_value=0):
            self.assertTrue(fc._trusted(0))
            self.assertFalse(fc._trusted(1000))
        with mock.patch.object(fc.os, "geteuid", return_value=1000):
            self.assertTrue(fc._trusted(0))
            self.assertTrue(fc._trusted(1000))
            self.assertFalse(fc._trusted(1001))

    def test_collector_redacts_and_does_not_overwrite_other_files(self):
        self.prepare()
        dirty = self.collect()
        dirty = copy.deepcopy(dirty)
        dirty["details"] = "private-error"
        dirty["counts"]["privateapp"] = 1
        with mock.patch.object(fc, "_diagnose", return_value=dirty):
            self.collect()
        self.assertNotIn("private", self.result.read_text())
        self.write({"schema": "other"})
        before = self.result.read_bytes()
        with self.assertRaises(fc.CollectorError):
            self.collect()
        self.assertEqual(self.result.read_bytes(), before)

    def test_input_conflicts_and_output_protection(self):
        self.prepare()
        self.collect()
        before = self.result.read_bytes()
        for extra in (("--firewall-live",), ("--firewall-policy", str(self.policy))):
            result = self.run_cmd(str(CENTER), "--firewall-collected", str(self.result), *extra)
            self.assertEqual(result.returncode, 2)
        with self.assertRaises(ValueError):
            scs.build_status(firewall_live=True, firewall_collected_path=self.result)
        for output in (self.result, self.private / "status.json"):
            result = self.run_cmd(str(CENTER), "--firewall-collected", str(self.result),
                                  "--output", str(output))
            self.assertEqual(result.returncode, 2)
        self.assertEqual(self.result.read_bytes(), before)
        self.assertFalse((self.private / "status.json").exists())

    def test_desktop_service_restrictions_remain(self):
        service = MODULE.parents[2] / "kernel" / "systemd-image" / "desktop" / "wcos-security-status.service"
        text = service.read_text(encoding="utf-8")
        self.assertIn("PrivateNetwork=yes", text.splitlines())
        self.assertIn("RestrictAddressFamilies=AF_UNIX", text.splitlines())
        self.assertNotIn("--firewall-live", text)
        self.assertNotIn("--firewall-collected", text)


if __name__ == "__main__":
    unittest.main()
