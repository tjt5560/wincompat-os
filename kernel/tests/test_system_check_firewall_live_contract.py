# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the optional loaded firewall diagnostic in System Check."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check.py"
COMPARE = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"
SECURITY = ROOT / "security/scanner-proto/security_system_check.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SC = load("firewall_live_system_check", CLI)


FIXED_DISK_WRAPPER = """
import os, runpy, sys, types
original = os.statvfs

def fixed_statvfs(path):
    st = original(path)
    fields = {name: getattr(st, name) for name in (
        "f_bsize", "f_frsize", "f_blocks", "f_bfree", "f_bavail",
        "f_files", "f_ffree", "f_favail", "f_flag", "f_namemax")}
    block = 4096
    fields.update(f_bsize=block, f_frsize=block,
                  f_blocks=128 * 1024**3 // block,
                  f_bfree=64 * 1024**3 // block,
                  f_bavail=64 * 1024**3 // block)
    return types.SimpleNamespace(**fields)

os.statvfs = fixed_statvfs
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
runpy.run_path(sys.argv[0], run_name="__main__")
"""


FIREWALL = ROOT / "security/firewall/wcos_fw.py"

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


class SystemCheckFirewallLiveContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-system-firewall-")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        for name in ("proc", "sys", "dev", "cgroups", "bin"):
            (self.root / name).mkdir()
        self.cgroups = self.root / "cgroups"
        (self.cgroups / "wcos.slice" / "app-privateapp.scope").mkdir(parents=True)
        (self.cgroups / "wcos.slice" / "wineserver.scope").mkdir()
        self.policy = self.root / "policy.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.compat = self.root / "compat.py"
        self.compat.write_text('print(\'{"status": "pass"}\')\n', encoding="utf-8")
        self.bin = self.root / "bin"
        self.fixture = self.root / "nft.json"
        self.log = self.root / "nft-calls.jsonl"
        nft = self.bin / "nft"
        nft.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"with open({str(self.log)!r}, 'a') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            f"with open({str(self.fixture)!r}) as f:\n"
            "    data = json.load(f)\n"
            "if sys.argv[1:] != ['list', 'table', 'inet', 'wcos_fw']:\n"
            "    sys.exit(99)\n"
            "if data.get('unprivileged') and os.geteuid() != 0:\n"
            "    sys.stderr.write('Error: Operation not permitted (you must be root)\\n')\n"
            "    sys.exit(1)\n"
            "sys.stdout.write(data.get('stdout', ''))\n"
            "sys.stderr.write(data.get('stderr', ''))\n"
            "sys.exit(data.get('code', 0))\n",
            encoding="utf-8",
        )
        nft.chmod(0o755)
        self.count = 0
        self.expected = self.generate("generate", str(self.policy))
        self.set_live(self.expected)

    def env(self):
        env = dict(os.environ, HOME=str(self.root), PYTHONDONTWRITEBYTECODE="1")
        for name in ("PYTHONPATH", "WCOS_DATA", "WCOS_FW_CGROUP_ROOT", "WCOS_FW_STATE"):
            env.pop(name, None)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
        return env

    def generate(self, command, *args):
        result = subprocess.run(
            [sys.executable, "-B", str(FIREWALL), command, *args],
            capture_output=True, text=True, timeout=30, env=self.env(),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return rendered(result.stdout)

    def set_live(self, stdout="", stderr="", code=0, unprivileged=False):
        self.fixture.write_text(json.dumps({
            "stdout": stdout, "stderr": stderr, "code": code,
            "unprivileged": unprivileged,
        }), encoding="utf-8")

    def options(self, policy=None):
        return (
            "--firewall-live",
            "--firewall-policy", str(self.policy if policy is None else policy),
            "--firewall-cgroup-root", str(self.cgroups),
        )

    def run_check(self, *extra, security=SECURITY, json_output=True, out=None):
        self.count += 1
        if out is None:
            out = self.root / f"out-{self.count}"
        out.mkdir(exist_ok=True)
        kwargs = {}
        if os.geteuid() == 0:
            os.chown(out, 65534, 65534)
            self.root.chmod(0o755)
            for path in self.root.rglob("*"):
                if path.is_symlink() or path == out:
                    continue
                mode = path.stat().st_mode
                if mode & 0o400:
                    path.chmod((mode & 0o777) | (0o055 if path.is_dir() else 0o044))
            self.log.touch(exist_ok=True)
            self.log.chmod(0o666)

            def drop():
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

            kwargs["preexec_fn"] = drop
        args = [
            sys.executable, "-B", "-W", "error::ResourceWarning",
            "-c", FIXED_DISK_WRAPPER, str(CLI),
            "--out-dir", str(out), "--tmp-dir", str(out),
            "--desktop-dir", str(out / "desktop"),
            "--timestamp", "20261228T120000Z",
            "--sysfs-root", str(self.root / "sys"),
            "--proc-root", str(self.root / "proc"),
            "--dev-root", str(self.root / "dev"),
            "--no-live-dmesg",
            "--compat-hook", str(self.compat),
            "--security-hook", str(security),
            *extra,
        ]
        if json_output:
            args.append("--json")
        result = subprocess.run(args, capture_output=True, text=True, timeout=60,
                                env=self.env(), **kwargs)
        return result, out / "wcos-system-check-20261228T120000Z"

    def report(self, *extra, **kwargs):
        result, bundle = self.run_check(*extra, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        if os.geteuid() != 0:
            self.assertEqual(report, json.loads((bundle / "report.json").read_text(encoding="utf-8")))
            summary = (bundle / "summary.txt").read_text(encoding="utf-8")
        else:
            summary = SC.render_summary_text(report, bundle_dir_display=report["bundle_dir"])
        return report, summary

    def live(self, policy=None, security=SECURITY):
        report, summary = self.report(*self.options(policy), security=security)
        live = report["firewall_live"]
        self.assertIn(f"Loaded firewall: {live['state']} ({live['reason']})", summary)
        return report

    def compare(self, before, after):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(before), encoding="utf-8")
        b.write_text(json.dumps(after), encoding="utf-8")
        outputs = []
        for fmt in ("json", "text"):
            result = subprocess.run(
                [sys.executable, "-B", str(COMPARE), "--before", str(a),
                 "--after", str(b), "--format", fmt],
                capture_output=True, text=True, timeout=30, env=self.env(),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs.append(json.loads(result.stdout) if fmt == "json" else result.stdout)
        return outputs

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_default_unchanged_and_enabled_report_preserves_other_checks(self):
        default, summary = self.report()
        self.assertNotIn("firewall_live", default)
        self.assertNotIn("Loaded firewall:", summary)
        self.assertEqual(self.calls(), [])

        enabled = self.live()
        self.assertEqual(
            (enabled["firewall_live"]["status"], enabled["firewall_live"]["state"]),
            ("pass", "matching"),
        )
        self.assertEqual(self.calls(), [["list", "table", "inet", "wcos_fw"]])
        remaining = copy.deepcopy(enabled)
        del remaining["firewall_live"]
        remaining["bundle_dir"] = default["bundle_dir"]
        self.assertEqual(default, remaining)

        comparison, text = self.compare(default, default)
        self.assertNotIn("firewall_live", comparison)
        self.assertNotIn("Loaded firewall:", text)
        self.assertEqual(len(self.calls()), 1)

        for extra in (
            ("--firewall-policy", str(self.policy)),
            ("--firewall-cgroup-root", str(self.cgroups)),
            ("--firewall-live", "--firewall-policy="),
            ("--firewall-live", "--firewall-cgroup-root", ""),
        ):
            with self.subTest(extra=extra):
                result, bundle = self.run_check(*extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(bundle.exists())
        self.assertEqual(len(self.calls()), 1)

    def test_unreadable_desktop_data_and_missing_inputs_are_unknown(self):
        self.set_live(self.expected, unprivileged=True)
        denied = self.live()
        self.assertEqual(denied["firewall_live"], {
            "schema": "wcos.security_firewall_live.v1",
            "status": "unknown", "state": "unknown", "reason": "permission_denied",
        })

        self.set_live(self.expected)
        self.policy.chmod(0)
        try:
            unreadable = self.live()
        finally:
            self.policy.chmod(0o644)
        self.assertEqual(unreadable["firewall_live"]["status"], "unknown")
        self.assertEqual(unreadable["firewall_live"]["reason"], "policy_unavailable")

        missing = self.live(policy=self.root / "absent.toml")
        self.assertEqual(missing["firewall_live"]["status"], "unknown")
        self.assertEqual(missing["firewall_live"]["reason"], "policy_unavailable")

        self.set_live("private unrecognized output 192.0.2.44")
        unknown = self.live()
        self.assertEqual(unknown["firewall_live"]["status"], "unknown")
        self.assertNotIn("192.0.2.44", json.dumps(unknown["firewall_live"]))

        (self.bin / "nft").unlink()
        # An empty PATH and a nonexistent fallback must not reach the host firewall.
        hook = self.root / "no-nft.py"
        hook.write_text(
            "import importlib.util, shutil, sys\n"
            "if __name__ == '__main__':\n"
            "    print('{\"status\": \"pass\"}')\n"
            "def check_firewall_live(policy_path=None, *, cgroup_root=None):\n"
            f"    spec = importlib.util.spec_from_file_location('security_fixture', {str(SECURITY)!r})\n"
            "    module = importlib.util.module_from_spec(spec)\n"
            "    sys.modules[spec.name] = module\n"
            "    spec.loader.exec_module(module)\n"
            "    def missing(args, **kwargs):\n"
            "        raise FileNotFoundError('nft')\n"
            "    return module.check_firewall_live(policy_path, cgroup_root=cgroup_root, nft_run=missing)\n",
            encoding="utf-8",
        )
        unavailable = self.live(security=hook)
        self.assertEqual(unavailable["firewall_live"]["status"], "unknown")
        self.assertEqual(unavailable["firewall_live"]["reason"], "rules_unreadable")

    def test_saved_comparisons_and_redaction(self):
        good = self.live()
        self.set_live(self.generate("generate-fallback"))
        fallback = self.live()
        self.assertEqual(fallback["firewall_live"]["state"], "fallback")

        changed_rules = self.expected.replace(
            "\tchain output {",
            '\tchain output {\n\t\tip daddr 192.0.2.44 accept comment "private-comment"',
        )
        self.set_live(changed_rules)
        changed = self.live()
        self.assertEqual(changed["firewall_live"]["state"], "changed")

        self.set_live(stderr="Error: No such file or directory\n", code=1)
        missing = self.live()
        self.assertEqual(
            (missing["firewall_live"]["status"], missing["firewall_live"]["state"]),
            ("warn", "missing"),
        )

        before_calls = self.calls()
        for a, b, expected in (
            (good, good, "unchanged"),
            (good, changed, "regressed"),
            (good, missing, "regressed"),
            (fallback, good, "improved"),
            (fallback, changed, "changed"),
        ):
            with self.subTest(expected=expected):
                comparison, text = self.compare(a, b)
                self.assertEqual(comparison["firewall_live"]["change"], expected)
                self.assertEqual(comparison["firewall_live"]["before"], a["firewall_live"])
                self.assertEqual(comparison["firewall_live"]["after"], b["firewall_live"])
                self.assertIn(f"Loaded firewall: {expected}", text)

        old = copy.deepcopy(good)
        del old["firewall_live"]
        for a, b in ((old, good), (good, old)):
            comparison, text = self.compare(a, b)
            self.assertEqual(comparison["firewall_live"]["change"], "unknown")
            self.assertIn("Loaded firewall: unknown", text)

        private = copy.deepcopy(changed)
        private["firewall_live"]["rules"] = "private-comment 192.0.2.44"
        private["firewall_live"]["counts"]["private"] = "privateapp"
        comparison, text = self.compare(good, private)
        encoded = json.dumps(comparison["firewall_live"]) + text.split("Loaded firewall:", 1)[1]
        encoded += json.dumps(changed["firewall_live"])
        for secret in ("192.0.2.44", "private-comment", "privateapp", str(self.root)):
            self.assertNotIn(secret, encoded)

        inconsistent = copy.deepcopy(missing["firewall_live"])
        inconsistent["status"] = "pass"
        bad_counts = copy.deepcopy(good["firewall_live"])
        bad_counts["counts"]["missing_rules"] = 1
        boolean_counts = copy.deepcopy(good["firewall_live"])
        boolean_counts["counts"]["loaded_rules"] = True
        for malformed in (None, [], "invalid", {}, inconsistent, bad_counts, boolean_counts,
                          {"schema": "wcos.security_firewall_live.v1", "state": []}):
            with self.subTest(malformed=malformed):
                saved = copy.deepcopy(good)
                saved["firewall_live"] = malformed
                comparison, _ = self.compare(saved, good)
                self.assertEqual(comparison["firewall_live"]["change"], "unknown")
                self.assertEqual(comparison["firewall_live"]["before_status"], "unknown")
                self.assertIn("Loaded firewall: unknown",
                              SC.render_summary_text(saved, bundle_dir_display="bundle"))
        self.assertEqual(self.calls(), before_calls)

    def test_installed_layout_and_unavailable_security_module(self):
        installed = self.root / "installed"
        installed.mkdir()
        for source in list(SECURITY.parent.glob("*.py")) + [
            FIREWALL, FIREWALL.parent / "fw_policy.py"
        ]:
            shutil.copy2(source, installed / source.name)
        security = installed / SECURITY.name
        report = self.live(security=security)
        self.assertEqual(report["firewall_live"]["state"], "matching")

        (installed / "wcos_fw.py").unlink()
        report = self.live(security=security)
        self.assertEqual(report["firewall_live"]["status"], "unknown")
        self.assertEqual(report["firewall_live"]["reason"], "firewall_module_unavailable")

        old = self.root / "old_security.py"
        old.write_text(
            'if __name__ == "__main__":\n    print(\'{"status": "pass"}\')\n',
            encoding="utf-8",
        )
        report = self.live(security=old)
        self.assertEqual(report["firewall_live"]["status"], "unknown")

        with mock.patch.object(SC.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired("diagnostic", 45)):
            result = SC._collect_firewall_live(SECURITY, self.policy, self.cgroups)
        self.assertEqual(result["status"], "unknown")

    def test_bundle_does_not_overwrite_firewall_inputs(self):
        out = self.root / "protected"
        bundle = out / "wcos-system-check-20261228T120000Z"
        bundle.mkdir(parents=True)
        policy = bundle / "report.json"
        policy.write_text(POLICY, encoding="utf-8")
        result, _ = self.run_check(*self.options(policy), out=out)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(policy.read_text(encoding="utf-8"), POLICY)

        result, target = self.run_check(
            "--firewall-live", "--firewall-policy", str(self.policy),
            "--firewall-cgroup-root", str(self.cgroups), out=self.cgroups,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(target.exists())
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
