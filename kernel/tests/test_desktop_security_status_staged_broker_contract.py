# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for the staged desktop publisher and its broker dependencies."""

from __future__ import annotations

import ast
import configparser
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "kernel/systemd-image"
DESKTOP = IMAGE / "desktop"
SOURCE = ROOT / "security/scanner-proto"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load("wcos_staged_broker_fixture", ROOT / "kernel/tests/test_desktop_security_status_broker_contract.py")


def sandbox_available() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        result = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-net", sys.executable, "-B", "-c", "pass"],
            capture_output=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


class DesktopImageDependencyPlan(unittest.TestCase):
    def test_image_plan_supplies_python_dbus_and_broker_before_desktop(self) -> None:
        build = (IMAGE / "build-image.sh").read_text(encoding="utf-8")
        match = re.search(r'^PKGS="([^"]+)"', build, re.MULTILINE)
        self.assertIsNotNone(match)
        packages = set(match.group(1).split(","))
        self.assertTrue({"python3", "python3-dbus-next", "dbus", "dbus-daemon"} <= packages)
        self.assertIn('--include="$PKGS"', build)
        security = '"$ROOT/kernel/boot/install-security.sh" "$DIR"'
        desktop = '"$HERE/desktop/install-desktop.sh" "$DIR"'
        self.assertIn(security, build)
        self.assertIn(desktop, build)
        self.assertLess(build.index(security), build.index(desktop))
        installer = (DESKTOP / "install-desktop.sh").read_text(encoding="utf-8")
        self.assertIn('sudo python3 -B "$HERE/stage_security_status.py" --root-owner "$DIR"', installer)

        security_installer = (ROOT / "kernel/boot/install-security.sh").read_text(encoding="utf-8")
        modules = re.search(r'^MODS="([^"]+)"', security_installer, re.MULTILINE)
        self.assertIsNotNone(modules)
        available = set(modules.group(1).split())
        stager = load("wcos_staged_broker_plan", DESKTOP / "stage_security_status.py")
        available.update(stager.MODULES)
        self.assertIn("engine_worker", available)
        for name in sorted(available):
            tree = ast.parse((SOURCE / f"{name}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                imported = []
                if isinstance(node, ast.Import):
                    imported = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                    imported = [node.module.split(".")[0]]
                for dependency in imported:
                    if (SOURCE / f"{dependency}.py").is_file():
                        self.assertIn(dependency, available, f"{name}.py imports {dependency}.py")
        for source, destination in (
            ("dbus/broker.guest.json", "/etc/wcos/security/broker.json"),
            ("systemd/wcos-security-broker.service", "/usr/lib/systemd/system/"),
            ("dbus/org.wcos.Security1.service", "/usr/share/dbus-1/system-services/"),
            ("dbus/org.wcos.Security1.conf", "/usr/share/dbus-1/system.d/"),
        ):
            self.assertTrue((SOURCE / source).is_file(), source)
            self.assertTrue(
                any(f'"$SP/{source}"' in line and f'"$D{destination}"' in line
                    for line in security_installer.splitlines()),
                f"{source} is not installed at {destination}",
            )


@unittest.skipUnless(base.HAVE_DBUS, "dbus-daemon and python3-dbus-next are required")
class StagedBrokerPublisher(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = base.BrokerStatusPublisher("test_real_broker_on_private_bus")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.tmp = self.fixture.tmp
        self.publisher = self.fixture.publisher_path

        # Reproduce the image build order: base broker installation, then desktop staging.
        guest = load("wcos_staged_guest_installer_fixture",
                     ROOT / "kernel/tests/test_guest_security_status_install_contract.py")
        installer = guest.GuestSecurityStatusInstall("test_installs_status_files_and_passes_security_check")
        self.addCleanup(installer.doCleanups)
        installer.setUp()
        installer.dest = self.root
        result = installer.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = subprocess.run(
            [sys.executable, "-B", str(DESKTOP / "stage_security_status.py"), str(self.root)],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative in (
            "etc/wcos/security/broker.json",
            "usr/lib/wcos/security/engine_worker.py",
            "usr/lib/systemd/system/wcos-security-broker.service",
            "usr/share/dbus-1/system-services/org.wcos.Security1.service",
            "usr/share/dbus-1/system.d/org.wcos.Security1.conf",
        ):
            self.assertTrue((self.root / relative).is_file(), relative)

    def report(self) -> dict:
        return self.fixture.report()

    def start_staged_broker(self) -> subprocess.Popen:
        state = self.tmp / "staged-broker-state"
        state.mkdir(mode=0o700)
        config = self.tmp / "staged-broker.json"
        config.write_text(json.dumps({
            "status_gids": [os.getgid()],
            "status_dir": str(state),
            "gate_socket": "",
        }), encoding="utf-8")
        self.log_path = self.tmp / "staged-broker.log"
        log = self.log_path.open("wb")
        self.addCleanup(log.close)
        proc = subprocess.Popen(
            [sys.executable, "-B", str(self.root / "usr/lib/wcos/security/wcos_dbus.py"), "serve",
             "--address", self.fixture.address, "--config", str(config), "--allow-unsandboxed"],
            cwd=self.tmp, env=dict(self.fixture.env, HOME=str(self.tmp)),
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
        self.addCleanup(base.stop_process, proc)
        return proc

    def wait_ready(self, broker: subprocess.Popen, prefix: list[str] | None = None) -> dict:
        deadline = time.monotonic() + 20
        last = ""
        while time.monotonic() < deadline:
            if broker.poll() is not None:
                self.fail("staged broker exited: " + self.log_path.read_text(errors="replace"))
            command = [
                sys.executable, "-B", str(self.publisher), "run", "--test-root", str(self.root),
                "--once", "--test-bus-address", self.fixture.address,
            ]
            result = subprocess.run(
                (prefix or []) + command, cwd=self.tmp, env=self.fixture.env,
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = self.report()
            last = json.dumps(report["protection"])
            if report["protection"]["state"] == "ready":
                return report
            time.sleep(0.2)
        self.fail("staged publisher did not report ready: " + last + "\n"
                  + self.log_path.read_text(errors="replace"))

    def test_staged_publisher_queries_staged_broker(self) -> None:
        self.assertEqual(
            self.publisher.read_bytes(),
            (DESKTOP / "wcos_security_status_publisher.py").read_bytes(),
        )
        service = configparser.ConfigParser(interpolation=None, strict=False)
        service.optionxform = str
        service.read_string(
            (self.root / "etc/systemd/system/wcos-security-status.service").read_text(encoding="utf-8")
        )
        self.assertEqual(
            service["Service"]["ExecStart"],
            "/usr/bin/python3 -B /usr/libexec/wcos/wcos_security_status_publisher.py run",
        )
        self.assertIn("dbus.service", service["Unit"]["After"].split())
        self.assertIn("dbus.service", service["Unit"]["Wants"].split())

        broker = self.start_staged_broker()
        self.wait_ready(broker)
        code = (
            "import asyncio, importlib.util, json, sys\n"
            "import dbus_next\n"
            "from dbus_next.aio import MessageBus\n"
            "spec = importlib.util.spec_from_file_location('staged_publisher', sys.argv[1])\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "sys.modules[spec.name] = module\n"
            "spec.loader.exec_module(module)\n"
            "print(json.dumps({'publisher': module.__file__, 'dbus_next': dbus_next.__file__,\n"
            " 'status': asyncio.run(module.fetch_broker_status(sys.argv[2], False))}))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-W", "error::ResourceWarning", "-c", code,
             str(self.publisher), self.fixture.address],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(Path(data["publisher"]), self.publisher)
        self.assertEqual(data["status"], {"state": "ready"})

        broker.terminate()
        broker.wait(timeout=10)
        result = self.fixture.cli("--test-bus-address", self.fixture.address)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.report()["protection"]["state"], "unavailable")

    def test_publisher_uses_only_library_supplied_to_staged_root(self) -> None:
        if not sandbox_available():
            self.skipTest("bubblewrap is required to hide the host library and source tree")
        import dbus_next

        host_library = Path(dbus_next.__file__).resolve().parent
        library = self.root / host_library.relative_to("/")
        library.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(host_library, library, ignore=shutil.ignore_patterns("__pycache__"))
        prefix = [
            "bwrap", "--die-with-parent", "--unshare-net",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--bind", str(self.tmp), str(self.tmp),
            "--ro-bind", str(library), str(host_library),
            "--tmpfs", str(ROOT),
        ]
        probe = (
            "import json, os, sys, dbus_next\n"
            "print(json.dumps({'library': dbus_next.__file__,\n"
            " 'source_visible': os.path.exists(sys.argv[1])}))\n"
        )
        marker = library / "staged_library_marker.py"
        marker.write_text("# SPDX-License-Identifier: MPL-2.0\n", encoding="utf-8")
        result = subprocess.run(
            prefix + [sys.executable, "-I", "-B", "-c", probe,
                      str(DESKTOP / "wcos_security_status_publisher.py")],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(json.loads(result.stdout)["source_visible"])
        result = subprocess.run(
            prefix + [sys.executable, "-I", "-B", "-c",
                      "from dbus_next import staged_library_marker; print(staged_library_marker.__file__)"],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        broker = self.start_staged_broker()
        self.wait_ready(broker, prefix)

        empty = self.tmp / "missing-library"
        empty.mkdir()
        missing = list(prefix)
        index = missing.index(str(library))
        missing[index] = str(empty)
        result = subprocess.run(
            missing + [sys.executable, "-B", str(self.publisher), "run", "--test-root", str(self.root),
                       "--once", "--test-bus-address", self.fixture.address],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        protection = self.report()["protection"]
        self.assertEqual(protection["state"], "unavailable")
        self.assertEqual(protection["degraded_reason"], "broker_status_unavailable")


if __name__ == "__main__":
    unittest.main()
