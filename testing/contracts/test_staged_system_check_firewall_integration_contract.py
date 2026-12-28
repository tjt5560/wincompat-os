#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration contract for staged System Check and firewall helpers."""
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

RULES_YAR = """rule wcos_staged_test_marker {
    strings:
        $a = "wcos-staged-integration-marker"
    condition:
        $a
}
"""

HARDWARE_CHECK_IDS = (
    "address_space_randomization",
    "kernel_pointer_restriction",
    "ptrace_restriction",
    "kernel_lockdown",
    "cpu_vulnerabilities",
)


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


def populate_hardware_root(root: Path, *, warn: bool = False) -> None:
    files = {
        "proc/sys/kernel/randomize_va_space": "0\n" if warn else "2\n",
        "proc/sys/kernel/kptr_restrict": "0\n" if warn else "2\n",
        "proc/sys/kernel/yama/ptrace_scope": "0\n" if warn else "1\n",
        "sys/kernel/security/lockdown": (
            "[none] integrity confidentiality\n"
            if warn
            else "none [integrity] confidentiality\n"
        ),
        "sys/devices/system/cpu/vulnerabilities/meltdown": (
            "Vulnerable\n" if warn else "Not affected\n"
        ),
        "sys/devices/system/cpu/vulnerabilities/spectre_v1": (
            "Mitigation: usercopy/swapgs barriers and __user pointer sanitization\n"
        ),
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class StagedSystemCheckFirewallIntegrationContract(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-staged-sc-fw-")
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

        self.policy = self.root / "firewall.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.rules = self.root / "rules.yar"
        self.rules.write_text(RULES_YAR, encoding="utf-8")
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)
        self.state_dir.chmod(0o700)
        self.quarantine_dir = self.state_dir / "quarantine"
        self.quarantine_dir.mkdir(mode=0o700)
        self.quarantine_dir.chmod(0o700)
        self.privacy = self.root / "privacy.json"
        self.privacy.write_text(
            json.dumps({"telemetry_enabled": False}) + "\n",
            encoding="utf-8",
        )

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
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.stage_rootfs(self.stage)

    def stage_rootfs(self, target: Path) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            ["bash", str(BUILD), "--stage-system-check-only", str(target)],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def run_staged_security_check(self, extra_args: list[str]) -> tuple[int, dict]:
        cmd = [
            sys.executable,
            "-B",
            str(self.lib / "security_system_check.py"),
            "--rules",
            str(self.rules),
            "--state-dir",
            str(self.state_dir),
            "--quarantine-dir",
            str(self.quarantine_dir),
            "--firewall-policy",
            str(self.policy),
            "--privacy-config",
            str(self.privacy),
            "--json",
            *extra_args,
        ]
        res = subprocess.run(
            cmd,
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertTrue(res.stdout.strip(), res.stderr)
        return res.returncode, json.loads(res.stdout)

    def test_staged_helpers_load_without_repo_imports_and_generate_deterministic_rules(self) -> None:
        for name, mode in (
            ("wcos_fw.py", 0o755),
            ("fw_policy.py", 0o644),
            ("security_system_check.py", 0o755),
        ):
            path = self.lib / name
            self.assertTrue(path.is_file(), name)
            self.assertFalse(path.is_symlink(), name)
            self.assertEqual(path.stat().st_mode & 0o777, mode, name)

        # Verify importing the staged modules from the isolated root pulls zero files from the repo.
        import_probe = subprocess.run(
            [
                sys.executable,
                "-B",
                "-I",
                "-c",
                (
                    "import json, sys; "
                    f"sys.path.insert(0, {str(self.lib)!r}); "
                    "import fw_policy, wcos_fw, security_system_check; "
                    "loaded = {k: getattr(m, '__file__', None) "
                    "for k, m in sys.modules.items() if getattr(m, '__file__', None)}; "
                    "print(json.dumps(loaded))"
                ),
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(import_probe.returncode, 0, import_probe.stderr)
        loaded = json.loads(import_probe.stdout)
        repo_prefix = str(ROOT) + os.sep
        leaked = {
            name: path
            for name, path in loaded.items()
            if path == str(ROOT) or str(path).startswith(repo_prefix)
        }
        self.assertEqual(leaked, {}, f"staged modules imported repo files: {leaked}")
        for mod_name in ("fw_policy", "wcos_fw", "security_system_check"):
            self.assertTrue(
                str(loaded[mod_name]).startswith(str(self.lib) + os.sep),
                (mod_name, loaded[mod_name]),
            )

        val = subprocess.run(
            [sys.executable, "-B", str(self.lib / "wcos_fw.py"), "validate", str(self.policy)],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(val.returncode, 0, val.stdout + val.stderr)

        gen_cmd = [
            sys.executable,
            "-B",
            str(self.lib / "wcos_fw.py"),
            "--cgroup-root",
            str(self.cgroups),
            "generate",
            str(self.policy),
        ]
        gen1 = subprocess.run(gen_cmd, cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60)
        gen2 = subprocess.run(gen_cmd, cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(gen1.returncode, 0, gen1.stderr)
        self.assertEqual(gen2.returncode, 0, gen2.stderr)
        self.assertEqual(gen1.stdout, gen2.stdout, "wcos_fw.py generate output must be deterministic")
        self.assertIn("table inet wcos_fw", gen1.stdout)
        self.assertIn("wcos.slice/app-privateapp.scope", gen1.stdout)
        self.assertIn("wcos.slice/wineserver.scope", gen1.stdout)

        self.nft_fixture.write_text(
            json.dumps({"stdout": render_nft(gen1.stdout), "stderr": "", "code": 0}),
            encoding="utf-8",
        )
        diag = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.lib / "wcos_fw.py"),
                "--cgroup-root",
                str(self.cgroups),
                "--json",
                "diagnose",
                str(self.policy),
            ],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(diag.returncode, 0, diag.stdout + diag.stderr)
        diag_json = json.loads(diag.stdout)
        self.assertEqual(diag_json["status"], "pass")
        self.assertEqual(diag_json["state"], "matching")

    def test_staged_security_system_check_default_hardware_diagnostics_and_firewall_live(self) -> None:
        gen = subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.lib / "wcos_fw.py"),
                "--cgroup-root",
                str(self.cgroups),
                "generate",
                str(self.policy),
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

        # Default mode omits both optional sections and does not touch nft.
        rc_default, default_report = self.run_staged_security_check([])
        self.assertEqual(rc_default, 0, default_report)
        self.assertEqual(default_report["status"], "pass")
        self.assertNotIn("hardware_diagnostics", default_report)
        self.assertNotIn("firewall_live", default_report)
        self.assertFalse(self.nft_log.exists(), "default mode must not invoke nft")

        # --hardware-diagnostics on pass and warn synthetic roots.
        hw_pass = self.root / "hw-pass"
        populate_hardware_root(hw_pass, warn=False)
        rc_hw_pass, hw_pass_report = self.run_staged_security_check(
            ["--hardware-diagnostics", "--hardware-root", str(hw_pass)]
        )
        self.assertEqual(rc_hw_pass, 0, hw_pass_report)
        self.assertEqual(hw_pass_report["status"], "pass")
        hw_diag = hw_pass_report["hardware_diagnostics"]
        self.assertEqual(hw_diag["schema"], "wcos.security_hardware_diagnostics.v1")
        self.assertEqual(hw_diag["status"], "pass")
        self.assertEqual(tuple(c["id"] for c in hw_diag["checks"]), HARDWARE_CHECK_IDS)
        self.assertTrue(all(c["status"] == "pass" for c in hw_diag["checks"]))

        hw_warn = self.root / "hw-warn"
        populate_hardware_root(hw_warn, warn=True)
        rc_hw_warn, hw_warn_report = self.run_staged_security_check(
            ["--hardware-diagnostics", "--hardware-root", str(hw_warn)]
        )
        self.assertEqual(rc_hw_warn, 0, hw_warn_report)
        self.assertEqual(hw_warn_report["hardware_diagnostics"]["status"], "warn")
        self.assertFalse(self.nft_log.exists(), "--hardware-diagnostics must not invoke nft")

        # --firewall-live uses the staged wcos_fw.py + fw_policy.py and queries nft once.
        rc_live, live_report = self.run_staged_security_check(
            ["--firewall-live", "--firewall-cgroup-root", str(self.cgroups)]
        )
        self.assertEqual(rc_live, 0, live_report)
        self.assertEqual(live_report["status"], "pass")
        self.assertEqual(live_report["firewall_live"]["status"], "pass")
        self.assertEqual(live_report["firewall_live"]["state"], "matching")
        calls = [
            json.loads(line)
            for line in self.nft_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(calls, [["list", "table", "inet", "wcos_fw"]])

    def test_missing_or_symlinked_staged_firewall_helper_fails_closed(self) -> None:
        self.nft_fixture.write_text(
            json.dumps({"stdout": "", "stderr": "", "code": 0}),
            encoding="utf-8",
        )
        sentinel = self.root / "sentinel.txt"

        for helper_name in ("wcos_fw.py", "fw_policy.py"):
            for mode in ("missing", "symlink"):
                with self.subTest(helper=helper_name, mode=mode):
                    if self.nft_log.exists():
                        self.nft_log.unlink()
                    if sentinel.exists():
                        sentinel.unlink()

                    stage = self.root / f"stage-{helper_name}-{mode}"
                    stage.mkdir()
                    self.stage_rootfs(stage)
                    lib = stage / "usr/libexec/wcos"
                    target_helper = lib / helper_name
                    target_helper.unlink()

                    if mode == "symlink":
                        poison = self.root / f"poison-{helper_name}.py"
                        poison.write_text(
                            f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran')\n",
                            encoding="utf-8",
                        )
                        target_helper.symlink_to(poison)

                    res = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(lib / "security_system_check.py"),
                            "--rules",
                            str(self.rules),
                            "--state-dir",
                            str(self.state_dir),
                            "--quarantine-dir",
                            str(self.quarantine_dir),
                            "--firewall-policy",
                            str(self.policy),
                            "--privacy-config",
                            str(self.privacy),
                            "--firewall-live",
                            "--firewall-cgroup-root",
                            str(self.cgroups),
                            "--json",
                        ],
                        cwd=self.root,
                        env=self.env,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    report = json.loads(res.stdout)
                    self.assertEqual(report["status"], "pass")
                    self.assertEqual(
                        report["firewall_live"],
                        {
                            "schema": "wcos.security_firewall_live.v1",
                            "status": "unknown",
                            "state": "unknown",
                            "reason": "firewall_module_unavailable",
                        },
                    )
                    self.assertFalse(sentinel.exists(), "symlinked helper must never execute")
                    self.assertFalse(self.nft_log.exists(), "fail-closed helper must not invoke nft")

    def test_stage_system_check_only_refuses_symlinked_destinations(self) -> None:
        for name in ("wcos_fw.py", "fw_policy.py"):
            with self.subTest(name=name):
                stage = self.root / f"symlink-dest-{name}"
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


if __name__ == "__main__":
    unittest.main()
