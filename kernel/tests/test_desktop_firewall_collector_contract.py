# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the optional desktop firewall collector."""

from __future__ import annotations

import configparser
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
STAGER = DESKTOP / "stage_security_status.py"
SOURCE = ROOT / "security/scanner-proto"


def unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="utf-8"))
    return parser


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class DesktopFirewallCollectorContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-desktop-status-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        self.gid = os.getgid()
        app_gid = self.gid + 1
        self.group = self.root / "etc/group"
        self.group.write_text(
            f"wcos-users:x:{self.gid}:wcos-user\nwcos-app:x:{app_gid}:\n", encoding="utf-8"
        )
        self.passwd = self.root / "etc/passwd"
        self.passwd.write_text(
            f"wcos-user:x:1002:{self.gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{app_gid}::/:/bin/false\n",
            encoding="utf-8",
        )
        shutil.copyfile(
            SOURCE / "dbus/broker.guest.json", self.root / "etc/wcos/security/broker.json"
        )
        self.launcher = self.root / "usr/libexec/wcos/wcos_scan.py"
        self.launcher.parent.mkdir(parents=True)
        self.launcher.write_bytes(b"separate launcher client\n")
        self.output = self.root / "run/wcos/security-status/status.json"
        self.publisher = self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"}

    def run_cmd(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", *args], cwd=self.tmp, env=self.env,
            capture_output=True, text=True, timeout=60,
        )

    def stage(self) -> subprocess.CompletedProcess:
        return self.run_cmd(str(STAGER), str(self.root))

    def stage_ok(self) -> None:
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def publish(self, action: str = "run", *extra: str) -> subprocess.CompletedProcess:
        return self.run_cmd(str(self.publisher), action, "--test-root", str(self.root), *extra)

    def set_collected(self, **changes):
        directory = self.root / "run/wcos-firewall-collector"
        directory.mkdir(mode=0o700, exist_ok=True)
        directory.chmod(0o700)
        path = directory / "result.json"
        doc = {
            "schema": "wcos.security_firewall_collected.v1",
            "collected_at": time.time(),
            "collected_boottime": time.clock_gettime(time.CLOCK_BOOTTIME),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "firewall_live": {
                "schema": "wcos.security_firewall_live.v1",
                "status": "warn",
                "state": "missing",
                "reason": "table_missing",
            },
        }
        doc.update(changes)
        path.write_text(json.dumps(doc), encoding="utf-8")
        path.chmod(0o600)
        return path

    def published(self, *extra):
        result = self.publish("run", "--once", *extra)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(self.output.read_text(encoding="utf-8"))

    def test_default_disabled_and_opt_in_publishes_collected_result(self):
        self.stage_ok()
        self.stage_ok()
        path = self.set_collected()
        before = path.read_bytes()
        default = self.published()
        self.assertNotIn("firewall_live", default)

        publisher = load("desktop_firewall_publisher", self.publisher)
        instance = publisher.Publisher(self.root, True)
        original = instance.command()
        self.assertFalse(any("firewall" in arg for arg in original))
        instance.firewall_collected = True
        enabled = instance.command()
        self.assertEqual(
            [arg for arg in enabled if arg not in original],
            ["--firewall-collected=" + str(path)],
        )
        self.assertFalse(any(arg.startswith("--firewall-live") for arg in enabled))

        # The installed desktop layout reads the collector from /usr/libexec/wcos.
        # Put a copy beside Security Center only for this temporary root.
        shutil.copyfile(
            self.root / "usr/libexec/wcos/firewall_live_collector.py",
            self.root / "usr/lib/wcos/security/firewall_live_collector.py",
        )
        report = self.published("--firewall-collected")
        self.assertEqual(report["firewall_live"]["state"], "missing")
        self.assertEqual(report["firewall_live"]["reason"], "table_missing")
        encoded = json.dumps(report)
        for private in ("collected_boottime", "boot_id", str(path), "/run/wcos-firewall-collector"):
            self.assertNotIn(private, encoded)
        self.assertEqual(path.read_bytes(), before)

        again = self.published()
        self.assertNotIn("firewall_live", again)

    def test_unavailable_collected_results_are_unknown(self):
        self.stage_ok()
        shutil.copyfile(
            self.root / "usr/libexec/wcos/firewall_live_collector.py",
            self.root / "usr/lib/wcos/security/firewall_live_collector.py",
        )

        def check(reason):
            report = self.published("--firewall-collected")
            self.assertEqual(report["firewall_live"]["status"], "unknown")
            self.assertEqual(report["firewall_live"]["state"], "unknown")
            self.assertEqual(report["firewall_live"]["reason"], reason)
            self.assertEqual(report["overall"], "degraded")

        check("collector_missing")
        self.set_collected(collected_at=time.time() - 600)
        check("collector_stale")
        self.set_collected(boot_id="00000000-0000-4000-8000-000000000000")
        check("collector_stale")
        path = self.set_collected()
        path.write_text("{invalid", encoding="utf-8")
        check("collector_malformed")
        path = self.set_collected()
        path.chmod(0o644)
        check("collector_untrusted")
        path.unlink()
        target = self.tmp / "outside.json"
        target.write_text("{}", encoding="utf-8")
        path.symlink_to(target)
        check("collector_untrusted")

    def test_installed_security_center_uses_separate_collector_location(self):
        self.stage_ok()
        path = self.set_collected()
        center = self.root / "usr/lib/wcos/security/security_center_status.py"
        collector = self.root / "usr/libexec/wcos/firewall_live_collector.py"
        self.assertFalse((center.parent / "firewall_live_collector.py").exists())
        original = self.tmp / "security_center_original.py"
        original.write_bytes(center.read_bytes())
        # Redirect only the two absolute installed paths used by the fallback.
        center.write_text(
            "from pathlib import Path as _Path\n"
            f"_source = _Path({str(original)!r}).read_text(encoding='utf-8')\n"
            "_start = _source.index('def summarize_firewall_collected(')\n"
            "_end = _source.index('\\ndef ', _start + 1)\n"
            "_part = _source[_start:_end]\n"
            f"_part = _part.replace('Path(\"/usr/lib/wcos/security\")', {('Path(' + repr(str(center.parent)) + ')')!r})\n"
            f"_part = _part.replace('Path(\"/usr/libexec/wcos/firewall_live_collector.py\")', {('Path(' + repr(str(collector)) + ')')!r})\n"
            "_source = _source[:_start] + _part + _source[_end:]\n"
            "exec(compile(_source, __file__, 'exec'), globals())\n",
            encoding="utf-8",
        )
        report = self.published("--firewall-collected")
        self.assertEqual(report["firewall_live"]["reason"], "table_missing")
        collector.unlink()
        report = self.published("--firewall-collected")
        self.assertEqual(report["firewall_live"]["status"], "unknown")
        self.assertEqual(report["firewall_live"]["reason"], "firewall_module_unavailable")
        self.assertTrue(path.exists())

    def test_staged_units_are_disabled_and_desktop_remains_isolated(self):
        self.stage_ok()
        expected = {
            "usr/libexec/wcos/firewall_live_collector.py": SOURCE / "firewall_live_collector.py",
            "etc/systemd/system/wcos-firewall-collector.service": DESKTOP / "wcos-firewall-collector.service",
            "etc/systemd/system/wcos-firewall-collector.timer": DESKTOP / "wcos-firewall-collector.timer",
            "usr/lib/wcos/optional/wcos-security-status-firewall.conf": DESKTOP / "wcos-security-status-firewall.conf",
        }
        for guest, source in expected.items():
            path = self.root / guest
            self.assertEqual(path.read_bytes(), source.read_bytes())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

        systemd = self.root / "etc/systemd/system"
        links = [p for p in systemd.rglob("*") if p.is_symlink()]
        self.assertEqual(
            [str(p.relative_to(systemd)) for p in links],
            ["multi-user.target.wants/wcos-security-status.service"],
        )
        self.assertFalse((systemd / "wcos-security-status.service.d").exists())
        self.assertFalse((self.root / "run/wcos-firewall-collector").exists())

        desktop_path = systemd / "wcos-security-status.service"
        self.assertEqual(desktop_path.read_bytes(), (DESKTOP / "wcos-security-status.service").read_bytes())
        desktop = unit(desktop_path)["Service"]
        self.assertEqual(desktop["PrivateNetwork"], "yes")
        self.assertEqual(desktop["RestrictAddressFamilies"], "AF_UNIX")
        self.assertEqual(desktop["ReadWritePaths"], "/run/wcos")
        self.assertTrue(desktop["ExecStart"].endswith("wcos_security_status_publisher.py run"))

        dropin = (self.root / "usr/lib/wcos/optional/wcos-security-status-firewall.conf").read_text()
        directives = [line for line in dropin.splitlines() if line and not line.startswith("#")]
        self.assertEqual(directives, [
            "[Service]",
            "ExecStart=",
            "ExecStart=" + desktop["ExecStart"] + " --firewall-collected",
        ])

        collector = unit(systemd / "wcos-firewall-collector.service")
        self.assertNotIn("Install", collector)
        service = collector["Service"]
        self.assertEqual(service["Type"], "oneshot")
        self.assertEqual(
            service["ExecStart"],
            "/usr/bin/python3 -B -E /usr/libexec/wcos/firewall_live_collector.py --enable",
        )
        self.assertEqual(service["CapabilityBoundingSet"], "CAP_NET_ADMIN CAP_SYS_PTRACE")
        self.assertEqual(service["RestrictAddressFamilies"], "AF_UNIX AF_NETLINK")
        self.assertEqual(service["RuntimeDirectoryMode"], "0700")
        self.assertEqual(service["PrivateTmp"], "disconnected")
        timer = unit(systemd / "wcos-firewall-collector.timer")["Timer"]
        self.assertEqual(timer["Unit"], "wcos-firewall-collector.service")
        self.assertEqual(timer["OnUnitActiveSec"], "120s")

        result = self.run_cmd(str(self.root / "usr/libexec/wcos/firewall_live_collector.py"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "run/wcos-firewall-collector").exists())

    def test_manifest_records_collector_and_accepts_earlier_images(self):
        archive = load("desktop_firewall_archive", DESKTOP / "stage_archive_hook.py")
        archive.stage(self.root)
        self.stage_ok()
        manifest = load("desktop_firewall_manifest", ROOT / "kernel/systemd-image/build_manifest.py")
        for _, guest, required in manifest.COMPONENT_SPECS:
            if required:
                path = self.root / guest.lstrip("/")
                if not path.exists():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'{"enabled": false}' if guest.endswith(".json") else guest.encode())

        output = self.tmp / "manifest.json"
        data = manifest.build_manifest(self.root)
        output.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(manifest.verify_manifest(output, self.root), [])
        for name, guest, _ in manifest.FIREWALL_COLLECTOR_SPECS:
            self.assertEqual(data["components"][name]["guest_path"], guest)

        changed = json.loads(json.dumps(data))
        del changed["components"]["firewall-collector"]
        output.write_text(json.dumps(changed), encoding="utf-8")
        self.assertTrue(manifest.verify_manifest(output, self.root))

        collector = self.root / "usr/libexec/wcos/firewall_live_collector.py"
        original = collector.read_bytes()
        collector.write_bytes(original + b"\n# changed\n")
        output.write_text(json.dumps(data), encoding="utf-8")
        self.assertTrue(manifest.verify_manifest(output, self.root))
        collector.write_bytes(original)

        for name, guest, _ in manifest.FIREWALL_COLLECTOR_SPECS:
            (self.root / guest.lstrip("/")).unlink()
            del data["components"][name]
        output.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(manifest.verify_manifest(output, self.root), [])


if __name__ == "__main__":
    unittest.main()
