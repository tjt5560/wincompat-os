# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for Security Center status in the desktop image."""

from __future__ import annotations

import configparser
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


class DesktopSecurityStatusStaging(unittest.TestCase):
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

    def test_stages_documented_files_and_preserves_accounts(self) -> None:
        before = (self.group.read_bytes(), self.passwd.read_bytes())
        self.stage_ok()
        self.stage_ok()
        doc = (ROOT / "docs/security/SECURITY_CENTER_STATUS_FILE.md").read_text(encoding="utf-8")
        block = doc.split("Install these 15 files", 1)[1].split("```text", 1)[1].split("```", 1)[0]
        names = block.split()
        self.assertEqual(len(names), 15)
        expected_names = sorted([*names, "precompiled_rules.py", "wcos_defs.py"])
        installed = self.root / "usr/lib/wcos/security"
        self.assertEqual(sorted(p.name for p in installed.iterdir()), expected_names)
        for name in expected_names:
            self.assertEqual((installed / name).read_bytes(), (SOURCE / name).read_bytes())
            self.assertEqual(stat.S_IMODE((installed / name).stat().st_mode), 0o644)
        self.assertEqual(self.launcher.read_bytes(), b"separate launcher client\n")
        self.assertEqual((self.group.read_bytes(), self.passwd.read_bytes()), before)
        link = self.root / "etc/systemd/system/multi-user.target.wants/wcos-security-status.service"
        self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-security-status.service")
        installer = (DESKTOP / "install-desktop.sh").read_text(encoding="utf-8")
        self.assertIn(
            'sudo python3 -B "$HERE/stage_security_status.py" --root-owner "$DIR"', installer
        )

    def test_service_orders_first_report_before_desktop(self) -> None:
        self.stage_ok()
        service_path = self.root / "etc/systemd/system/wcos-security-status.service"
        desktop_path = self.root / "etc/systemd/system/wcos-desktop.service"
        service = unit(service_path)
        desktop = unit(desktop_path)
        self.assertEqual(service["Service"]["Type"], "notify")
        self.assertEqual(service["Service"]["User"], "root")
        self.assertEqual(service["Service"]["PrivateTmp"], "disconnected")
        self.assertIn("wcos_security_status_publisher.py run", service["Service"]["ExecStart"])
        self.assertNotIn("--pack-status", service["Service"]["ExecStart"])
        self.assertEqual(service["Service"]["PrivateNetwork"], "yes")
        self.assertEqual(service["Service"]["RestrictAddressFamilies"], "AF_UNIX")
        self.assertIn("wcos_security_status_publisher.py cleanup", service["Service"]["ExecStopPost"])
        desktop_text = desktop_path.read_text(encoding="utf-8").splitlines()
        self.assertIn("After=wcos-security-status.service", desktop_text)
        self.assertIn("Wants=wcos-security-status.service", desktop_text)
        self.assertEqual(service["Unit"]["Before"], "wcos-desktop.service")
        self.assertEqual(desktop["Service"]["User"], "wcos-user")
        self.assertIn(
            "Environment=WCOS_SECURITY_STATUS_FILE=/run/wcos/security-status/status.json",
            desktop_text,
        )
        tmpfiles = (self.root / "usr/lib/tmpfiles.d/wcos-security-status.conf").read_text()
        self.assertIn("d /run/wcos/security-status 2750 root wcos-users -", tmpfiles.splitlines())

    def test_publishes_degraded_report_and_cleans_up(self) -> None:
        self.stage_ok()
        result = self.publish("run", "--once")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        directory = self.output.parent
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o2750)
        self.assertEqual(directory.stat().st_gid, self.gid)
        st = self.output.stat()
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
        self.assertEqual(st.st_gid, self.gid)
        self.assertLessEqual(st.st_size, 65536)
        report = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "wcos.security_center.status.v1")
        self.assertEqual(report["overall"], "degraded")
        self.assertNotIn("pack_status", report)
        result = self.publish("cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.output.exists())

    def test_refreshes_until_stopped_and_removes_report(self) -> None:
        self.stage_ok()
        address = str(self.tmp / "notify.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.bind(address)
            sock.settimeout(30)
            env = dict(self.env, NOTIFY_SOCKET=address)
            proc = subprocess.Popen(
                [sys.executable, "-B", str(self.publisher), "run",
                 "--test-root", str(self.root), "--interval", "0.2"],
                cwd=self.tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(sock.recv(128), b"READY=1")
                self.assertTrue(self.output.is_file())
                first = self.output.stat().st_ino
                deadline = time.monotonic() + 30
                refreshed = False
                while time.monotonic() < deadline:
                    try:
                        if self.output.stat().st_ino != first:
                            refreshed = True
                            break
                    except FileNotFoundError:
                        pass
                    time.sleep(0.05)
                self.assertTrue(refreshed, "status report was not refreshed")
                proc.terminate()
                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, stdout + stderr)
                self.assertFalse(self.output.exists())
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate()

    def test_failed_publication_removes_old_report(self) -> None:
        self.stage_ok()
        self.assertEqual(self.publish("run", "--once").returncode, 0)
        (self.root / "usr/lib/wcos/security/security_center_status.py").unlink()
        result = self.publish("run", "--once")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_refuses_application_account_in_status_group(self) -> None:
        original = self.group.read_text()
        self.group.write_text(original.replace(":wcos-user\n", ":wcos-user,wcos-app\n"))
        result = self.stage()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("wcos-app must not be in wcos-users", result.stderr)
        self.assertFalse(self.publisher.exists())

        self.group.write_text(original)
        original_passwd = self.passwd.read_text()
        self.passwd.write_text(
            original_passwd.replace(f"wcos-app:x:1001:{self.gid + 1}:", f"wcos-app:x:1001:{self.gid}:")
        )
        result = self.stage()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.passwd.write_text(original_passwd)

        self.stage_ok()
        self.assertEqual(self.publish("run", "--once").returncode, 0)
        self.group.write_text(original.replace(":wcos-user\n", ":wcos-user,wcos-app\n"))
        result = self.publish("run", "--once")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wcos-app must not be in wcos-users", result.stderr)
        self.assertFalse(self.output.exists())

    def test_refuses_symlinks(self) -> None:
        outside = self.tmp / "outside"
        outside.mkdir()
        (self.root / "usr/lib").symlink_to(outside, target_is_directory=True)
        result = self.stage()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(list(outside.iterdir()), [])
        (self.root / "usr/lib").unlink()

        self.stage_ok()
        (self.root / "run/wcos").mkdir(mode=0o755)
        os.chmod(self.root / "run/wcos", 0o755)
        (self.root / "run/wcos/security-status").symlink_to(outside, target_is_directory=True)
        sentinel = outside / "status.json"
        sentinel.write_text("unchanged")
        result = self.publish("run", "--once")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sentinel.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
