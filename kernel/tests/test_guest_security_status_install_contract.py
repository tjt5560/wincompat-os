# SPDX-License-Identifier: MPL-2.0
"""Host-only contract: the guest security installer includes Security Center status files."""

from __future__ import annotations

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

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "kernel/boot/install-security.sh"
SOURCE = ROOT / "security/scanner-proto"
ADDED = ("security_center_status.py", "app_permissions.py", "app_receipts.py")


class GuestSecurityStatusInstall(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-guest-security-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.dest = self.tmp / "rootfs"
        self.dest.mkdir()
        bindir = self.tmp / "bin"
        bindir.mkdir()
        sudo = bindir / "sudo"
        sudo.write_text(
            "#!" + sys.executable + "\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "if not args or args[0] not in ('install', 'rm'):\n"
            "    sys.exit('unexpected command in test sudo')\n"
            "if args[0] == 'install':\n"
            "    cleaned = [args[0]]\n"
            "    i = 1\n"
            "    while i < len(args):\n"
            "        if args[i] in ('-o', '-g'):\n"
            "            if args[i + 1] != 'root':\n"
            "                sys.exit('unexpected owner')\n"
            "            i += 2\n"
            "        else:\n"
            "            cleaned.append(args[i]); i += 1\n"
            "    args = cleaned\n"
            "os.execvp(args[0], args)\n",
            encoding="utf-8",
        )
        sudo.chmod(0o755)
        self.env = {
            "PATH": str(bindir) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.tmp / "home"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def install(self, installer: Path = INSTALLER) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(installer), str(self.dest)], cwd=self.tmp, env=self.env,
            capture_output=True, text=True, timeout=60,
        )

    def test_installs_status_files_and_passes_security_check(self) -> None:
        launcher = self.dest / "usr/libexec/wcos/wcos_scan.py"
        launcher.parent.mkdir(parents=True)
        launcher.write_bytes(b"separate launcher client\n")
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lib = self.dest / "usr/lib/wcos/security"
        for name in ADDED:
            with self.subTest(name=name):
                self.assertEqual((lib / name).read_bytes(), (SOURCE / name).read_bytes())
                self.assertEqual(stat.S_IMODE((lib / name).stat().st_mode), 0o644)
        self.assertEqual(launcher.read_bytes(), b"separate launcher client\n")

        check = subprocess.run(
            [sys.executable, "-B", str(SOURCE / "security_center_install_check.py"),
             "--installed-root", str(self.dest)],
            cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        doc = json.loads(check.stdout)
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["missing_dependencies"], [])
        self.assertEqual(doc["guest_installer"], {"checked": True, "missing": []})
        self.assertIn(
            '"$HERE/install-security.sh" "$D"',
            (ROOT / "kernel/boot/install-guest.sh").read_text(encoding="utf-8"),
        )

    def test_missing_status_file_stops_before_installing(self) -> None:
        repo = self.tmp / "repo"
        installer = repo / "kernel/boot/install-security.sh"
        installer.parent.mkdir(parents=True)
        shutil.copyfile(INSTALLER, installer)
        source = repo / "security/scanner-proto"
        source.mkdir(parents=True)
        modules = re.search(r'^MODS="([^"]+)"', INSTALLER.read_text(encoding="utf-8"), re.M)[1].split()
        for name in modules:
            shutil.copyfile(SOURCE / f"{name}.py", source / f"{name}.py")
        shutil.copytree(SOURCE / "rules", source / "rules")
        for rel in (
            "dbus/broker.guest.json",
            "systemd/wcos-security-broker.service",
            "dbus/org.wcos.Security1.service",
            "dbus/org.wcos.Security1.conf",
        ):
            (source / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / rel, source / rel)
        for name in ADDED:
            with self.subTest(name=name):
                (source / name).unlink()
                try:
                    result = self.install(installer)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"missing security/scanner-proto/{name}", result.stderr)
                    self.assertEqual(list(self.dest.iterdir()), [])
                finally:
                    shutil.copyfile(SOURCE / name, source / name)


if __name__ == "__main__":
    unittest.main()
