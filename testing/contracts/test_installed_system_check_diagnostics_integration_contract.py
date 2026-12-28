# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: staged System Check as an unprivileged user with unreadable boot data."""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "kernel/systemd-image"
SLOTS = {
    "a": "4f68bce3-0000-4000-8000-0000000000a1",
    "b": "4f68bce3-0000-4000-8000-0000000000b2",
}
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

# Always run the installed command and the comparison as an unprivileged user.
UNPRIVILEGED = r"""
import os, sys
if os.geteuid() == 0:
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
if os.geteuid() == 0:
    raise SystemExit("test must run as non-root")
os.execvp(sys.argv[1], sys.argv[1:])
"""


# The installed wrapper invokes python3. Redirect only the default boot partition
# of the installed System Check, and keep disk readings stable between runs.
PYTHON_SHIM = r"""
import importlib.util, os, sys, types
from pathlib import Path

args = sys.argv[1:]
if not args or args[0] != os.environ.get("WCOS_TEST_INSTALLED_CHECK"):
    os.execv(sys.executable, [sys.executable, *args])

original_statvfs = os.statvfs
def fixed_statvfs(path):
    st = original_statvfs(path)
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

cli = args[0]
sys.path.insert(0, os.path.dirname(cli))
spec = importlib.util.spec_from_file_location("installed_system_check", cli)
sc = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = sc
spec.loader.exec_module(sc)
original = sc._load_python_module

def redirected(path, name):
    module = original(path, name)
    if Path(path).name == "wcos_hw_report.py":
        collect = module.collect_hw_report
        def collect_fixture(**kwargs):
            kwargs["esp_dir"] = Path(os.environ["WCOS_TEST_ESP"])
            return collect(**kwargs)
        module.collect_hw_report = collect_fixture
    return module

sc._load_python_module = redirected
raise SystemExit(sc.main(args[1:]))
"""


def rendered(script):
    lines = [line for line in script.splitlines()
             if not line.startswith("#") and line not in
             ("add table inet wcos_fw", "delete table inet wcos_fw")]
    text = "\n".join(lines) + "\n"
    text = text.replace("priority 0;", "priority filter;")
    text = re.sub(r"\bcounter\b", "counter packets 12 bytes 3456", text)
    text = text.replace("reject with icmpx type admin-prohibited",
                        "reject with icmpx admin-prohibited")
    text = text.replace("meta nfproto ipv6 icmpv6", "icmpv6")
    text = text.replace("meta nfproto ipv6 ip6 daddr", "ip6 daddr")
    return text


class InstalledSystemCheckDiagnosticsIntegration(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-installed-check-")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.root.chmod(0o755)
        self.esp = self.root / "efi"
        self.addCleanup(self.restore_esp)
        self.stage = self.root / "rootfs"
        self.stage.mkdir()
        self.fixture = self.root / "fixture"
        self.bin = self.root / "bin"
        self.cgroups = self.root / "cgroups"
        for path in (self.bin, self.cgroups / "wcos.slice" / "app-privateapp.scope"):
            path.mkdir(parents=True)
        (self.cgroups / "wcos.slice" / "wineserver.scope").mkdir()
        for name in ("proc", "sys", "dev", "firmware"):
            (self.fixture / name).mkdir(parents=True)

        self.nft_data = self.root / "nft.json"
        self.nft_log = self.root / "nft-calls.jsonl"
        self.nft_log.write_text("", encoding="utf-8")
        self.nft_log.chmod(0o666)
        nft = self.bin / "nft"
        nft.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            f"with open({str(self.nft_log)!r}, 'a') as f:\n"
            "    f.write(json.dumps({'args': sys.argv[1:], 'uid': os.geteuid()}) + '\\n')\n"
            f"with open({str(self.nft_data)!r}) as f:\n"
            "    data = json.load(f)\n"
            "if sys.argv[1:] != ['list', 'table', 'inet', 'wcos_fw']:\n"
            "    sys.exit(99)\n"
            "if data.get('denied'):\n"
            "    sys.stderr.write('Error: Operation not permitted (you must be root)\\n')\n"
            "    sys.exit(1)\n"
            "sys.stdout.write(data.get('stdout', ''))\n"
            "sys.stderr.write(data.get('stderr', ''))\n"
            "sys.exit(data.get('code', 0))\n",
            encoding="utf-8",
        )
        nft.chmod(0o755)
        python = self.bin / "python3"
        python.write_text(f"#!{sys.executable}\n" + PYTHON_SHIM, encoding="utf-8")
        python.chmod(0o755)
        self.env = dict(os.environ, HOME=str(self.root), PYTHONDONTWRITEBYTECODE="1")
        for name in ("PYTHONPATH", "WCOS_DATA", "WCOS_FW_CGROUP_ROOT", "WCOS_FW_STATE"):
            self.env.pop(name, None)
        self.env["WCOS_TEST_INSTALLED_CHECK"] = str(self.stage / "usr/bin/wcos_system_check.py")
        self.env["WCOS_TEST_ESP"] = str(self.esp)
        self.env["PATH"] = os.pathsep.join(
            [str(self.bin), str(Path(sys.executable).parent), self.env.get("PATH", "/usr/bin:/bin")]
        )

        staged = subprocess.run(
            ["bash", str(BASE / "build-image.sh"), "--stage-system-check-only", str(self.stage)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
        self.assertIn("STAGE-SYSTEM-CHECK:", staged.stdout)
        self.cli = self.stage / "usr/bin/wcos-system-check"
        self.libexec = self.stage / "usr/libexec/wcos"
        for source, target in (
            (BASE / "wcos-system-check", self.cli),
            (BASE / "wcos_system_check.py", self.stage / "usr/bin/wcos_system_check.py"),
            (ROOT / "security/scanner-proto/security_system_check.py",
             self.libexec / "security_system_check.py"),
            (ROOT / "compat/apps/compat_system_check.py",
             self.libexec / "compat_system_check.py"),
        ):
            self.assertEqual(source.read_bytes(), target.read_bytes(), str(target))

        # --stage-system-check-only installs the firewall helpers directly.
        for name, mode in (("wcos_fw.py", 0o755), ("fw_policy.py", 0o644)):
            target = self.libexec / name
            self.assertEqual((ROOT / "security/firewall" / name).read_bytes(),
                             target.read_bytes(), str(target))
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), mode, str(target))
        # The comparison tool is host-only; run it beside the installed System Check.
        self.compare_cli = self.stage / "usr/bin/wcos_system_check_compare.py"
        shutil.copyfile(BASE / "wcos_system_check_compare.py", self.compare_cli)

        self.policy = self.root / "policy.toml"
        self.policy.write_text(POLICY, encoding="utf-8")
        self.policy.chmod(0o644)
        generated = subprocess.run(
            [sys.executable, "-B", str(self.libexec / "wcos_fw.py"),
             "generate", str(self.policy)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(generated.returncode, 0, generated.stdout + generated.stderr)
        self.expected_rules = rendered(generated.stdout)
        self.set_live(stdout=self.expected_rules)

        (self.esp / "loader/entries").mkdir(parents=True)
        (self.esp / "loader/loader.conf").write_text("default wcos-a.conf\n", encoding="utf-8")
        for slot, version in (("a", 2), ("b", 1)):
            (self.esp / f"bzImage-{slot}").write_bytes(b"synthetic kernel")
            (self.esp / f"loader/entries/wcos-{slot}.conf").write_text(
                f"title WCOS Slot {slot.upper()}\nversion {version}\n"
                f"linux /bzImage-{slot}\n"
                f"options root=PARTUUID={SLOTS[slot]} ro quiet\n",
                encoding="utf-8",
            )
        self.put("proc/cmdline", f"root=PARTUUID={SLOTS['a']} ro quiet")
        self.put("proc/meminfo", "MemTotal:       8388608 kB")
        self.put("proc/modules", "")
        self.put("proc/sys/kernel/randomize_va_space", "2")
        self.put("proc/sys/kernel/kptr_restrict", "2")
        self.put("proc/sys/kernel/yama/ptrace_scope", "1")
        self.put("sys/kernel/security/lockdown", "none [integrity] confidentiality")
        self.put("sys/devices/system/cpu/vulnerabilities/meltdown", "Mitigation: PrivateCpuDetail")

        if os.geteuid() == 0:
            for directory, dirs, files in os.walk(self.root):
                Path(directory).chmod(0o755)
                for name in files:
                    path = Path(directory) / name
                    mode = stat.S_IMODE(path.stat().st_mode)
                    path.chmod(mode | 0o044)
        self.count = 0
        self.hardware = ("--hardware-diagnostics", "--hardware-root", str(self.fixture))
        self.firewall = (
            "--firewall-live", "--firewall-policy", str(self.policy),
            "--firewall-cgroup-root", str(self.cgroups),
        )

    def restore_esp(self):
        if self.esp.exists():
            self.esp.chmod(0o755)

    def put(self, relative, value):
        path = self.fixture / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="utf-8")

    def set_live(self, **data):
        self.nft_data.write_text(json.dumps(data), encoding="utf-8")
        self.nft_data.chmod(0o644)

    def calls(self):
        return [json.loads(line) for line in self.nft_log.read_text(encoding="utf-8").splitlines()]

    def restrict_esp(self):
        self.esp.chmod(0)

    def assert_esp_unchanged(self):
        self.assertEqual(stat.S_IMODE(self.esp.stat().st_mode), 0)

    def run_unprivileged(self, args):
        return subprocess.run(
            [sys.executable, "-B", "-c", UNPRIVILEGED, *map(str, args)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60,
        )

    def check(self, *extra):
        self.count += 1
        out = self.root / f"out-{self.count}"
        out.mkdir()
        if os.geteuid() == 0:
            os.chown(out, 65534, 65534)
        # The relocated staging directory is not /usr/libexec/wcos, so point the
        # installed command at the hooks staged beside it.
        result = self.run_unprivileged([
            self.cli,
            "--out-dir", out, "--tmp-dir", out, "--desktop-dir", out / "desktop",
            "--timestamp", "20261228T120000Z",
            "--sysfs-root", self.fixture / "sys",
            "--proc-root", self.fixture / "proc",
            "--dev-root", self.fixture / "dev",
            "--firmware-root", self.fixture / "firmware",
            "--no-live-dmesg", "--esp-dir", self.esp,
            "--compat-hook", self.libexec / "compat_system_check.py",
            "--security-hook", self.libexec / "security_system_check.py",
            "--json", *extra,
        ])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        bundle = out / "wcos-system-check-20261228T120000Z"
        saved = bundle / "report.json"
        report = json.loads(result.stdout)
        self.assertEqual(report, json.loads(saved.read_text(encoding="utf-8")))
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        if os.geteuid() == 0:
            self.assertEqual(saved.stat().st_uid, 65534)
        return {
            "report": report,
            "path": saved,
            "summary": (bundle / "summary.txt").read_text(encoding="utf-8"),
        }

    def compare(self, before, after):
        outputs = []
        for fmt in ("json", "text"):
            result = self.run_unprivileged([
                sys.executable, "-B", self.compare_cli,
                "--before", before["path"], "--after", after["path"], "--format", fmt,
            ])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            outputs.append(json.loads(result.stdout) if fmt == "json" else result.stdout)
        return outputs

    @staticmethod
    def common(saved):
        report = copy.deepcopy(saved["report"])
        for key in ("bundle_dir", "hardware_diagnostics", "firewall_live"):
            report.pop(key, None)
        # Free disk space on the host can change between runs.
        report["details"]["hw_report"]["sections"]["hwcheck"].pop("disk", None)
        return report

    def assert_unknown_boot(self, saved):
        report = saved["report"]
        boot = report["details"]["hw_report"]["sections"]["ab_rollback"]
        self.assertEqual(boot["status"], "unknown")
        self.assertEqual(boot["reason"], "permission_denied")
        self.assertEqual(boot["slots"], {})
        self.assertIsNone(boot["rollback_available"])
        self.assertEqual(boot["active_slot"], "a")
        self.assertEqual(report["details"]["ab_driver_readiness"]["readiness"], "unknown")
        self.assertIn("unknown", report["checks"]["boot_information"]["summary"])
        self.assertIn("boot_information", saved["summary"])

    def assert_optional(self, saved, hardware, firewall):
        report, summary = saved["report"], saved["summary"]
        self.assertEqual("hardware_diagnostics" in report, hardware)
        self.assertEqual("firewall_live" in report, firewall)
        self.assertEqual("Hardware Security Diagnostics" in summary, hardware)
        self.assertEqual("Loaded firewall:" in summary, firewall)

    def test_installed_default_and_optional_diagnostics(self):
        readable = self.check()
        boot = readable["report"]["details"]["hw_report"]["sections"]["ab_rollback"]
        self.assertEqual(set(boot["slots"]), {"a", "b"})
        self.assertNotIn("boot_information", readable["report"]["checks"])

        self.restrict_esp()
        default = self.check()
        self.assert_unknown_boot(default)
        self.assert_optional(default, False, False)
        self.assertEqual(self.calls(), [])
        for name, check in readable["report"]["checks"].items():
            self.assertEqual(default["report"]["checks"][name], check, name)
        for name in ("compat", "security"):
            self.assertIn(name, default["report"]["details"])
            self.assertEqual(default["report"]["details"][name], readable["report"]["details"][name])

        hardware = self.check(*self.hardware)
        self.assert_unknown_boot(hardware)
        self.assert_optional(hardware, True, False)
        self.assertEqual(hardware["report"]["hardware_diagnostics"]["status"], "pass")
        self.assertEqual(len(hardware["report"]["hardware_diagnostics"]["checks"]), 5)
        self.assertEqual(self.calls(), [])

        firewall = self.check(*self.firewall)
        self.assert_unknown_boot(firewall)
        self.assert_optional(firewall, False, True)
        self.assertEqual(
            (firewall["report"]["firewall_live"]["status"], firewall["report"]["firewall_live"]["state"]),
            ("pass", "matching"),
        )

        both = self.check(*self.hardware, *self.firewall)
        self.assert_unknown_boot(both)
        self.assert_optional(both, True, True)
        self.assertEqual(both["report"]["hardware_diagnostics"], hardware["report"]["hardware_diagnostics"])
        self.assertEqual(both["report"]["firewall_live"], firewall["report"]["firewall_live"])
        self.assertEqual(len(self.calls()), 2)

        self.put("proc/sys/kernel/randomize_va_space", "0")
        self.set_live(denied=True)
        denied = self.check(*self.hardware, *self.firewall)
        self.assert_unknown_boot(denied)
        self.assertEqual(denied["report"]["hardware_diagnostics"]["status"], "warn")
        self.assertEqual(denied["report"]["firewall_live"], {
            "schema": "wcos.security_firewall_live.v1",
            "status": "unknown", "state": "unknown", "reason": "permission_denied",
        })

        self.set_live(stderr="Error: No such file or directory\n", code=1)
        missing = self.check(*self.firewall)
        self.assert_unknown_boot(missing)
        self.assertEqual(
            (missing["report"]["firewall_live"]["status"], missing["report"]["firewall_live"]["state"]),
            ("warn", "missing"),
        )

        calls = self.calls()
        self.assertEqual(len(calls), 4)
        for call in calls:
            self.assertEqual(call["args"], ["list", "table", "inet", "wcos_fw"])
            self.assertNotEqual(call["uid"], 0)

        saved_bytes = {item["path"]: item["path"].read_bytes()
                       for item in (readable, default, hardware, firewall, both, denied, missing)}
        comparison, text = self.compare(default, default)
        self.assertNotIn("hardware_diagnostics", comparison)
        self.assertNotIn("firewall_live", comparison)
        self.assertNotIn("Hardware security diagnostics", text)
        self.assertNotIn("Loaded firewall:", text)

        for before, after in ((default, both), (both, default)):
            comparison, _ = self.compare(before, after)
            for key in ("hardware_diagnostics", "firewall_live"):
                self.assertEqual(comparison[key]["change"], "unknown")

        comparison, _ = self.compare(both, both)
        for key in ("hardware_diagnostics", "firewall_live"):
            self.assertEqual(comparison[key]["change"], "unchanged")

        comparison, _ = self.compare(both, denied)
        self.assertEqual(comparison["hardware_diagnostics"]["change"], "regressed")
        self.assertEqual(comparison["firewall_live"]["change"], "unknown")
        self.assertEqual(comparison["firewall_live"]["after_status"], "unknown")

        comparison, _ = self.compare(both, missing)
        self.assertEqual(comparison["firewall_live"]["change"], "regressed")

        comparison, _ = self.compare(denied, both)
        self.assertEqual(comparison["hardware_diagnostics"]["change"], "improved")

        for item in (hardware, firewall, both, denied, missing):
            self.assertEqual(self.common(default), self.common(item))

        final_default = self.check()
        self.assert_unknown_boot(final_default)
        self.assert_optional(final_default, False, False)
        self.assertEqual(self.common(default), self.common(final_default))
        comparison, _ = self.compare(default, final_default)
        self.assertNotIn("hardware_diagnostics", comparison)
        self.assertNotIn("firewall_live", comparison)

        self.assertEqual(self.calls(), calls)
        for path, content in saved_bytes.items():
            self.assertEqual(path.read_bytes(), content)
        self.assert_esp_unchanged()
        for item in (hardware, firewall, both, denied, missing):
            optional = json.dumps({
                key: item["report"][key]
                for key in ("hardware_diagnostics", "firewall_live") if key in item["report"]
            })
            for private in ("PrivateCpuDetail", "privateapp", str(self.root)):
                self.assertNotIn(private, optional)

    def test_installed_copy_reports_missing_firewall_modules_as_unknown(self):
        self.restrict_esp()
        (self.libexec / "wcos_fw.py").unlink()
        saved = self.check(*self.hardware, *self.firewall)
        self.assert_unknown_boot(saved)
        self.assertEqual(saved["report"]["hardware_diagnostics"]["status"], "pass")
        self.assertEqual(saved["report"]["firewall_live"]["status"], "unknown")
        self.assertEqual(saved["report"]["firewall_live"]["reason"], "firewall_module_unavailable")
        self.assertEqual(self.calls(), [])
        self.assert_esp_unchanged()


if __name__ == "__main__":
    unittest.main()
