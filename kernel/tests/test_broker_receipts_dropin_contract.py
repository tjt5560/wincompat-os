# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional broker receipts and the staged desktop publisher."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OPTIONAL = ROOT / "kernel/systemd-image/optional/broker-receipts"
DROPIN = OPTIONAL / "wcos-security-broker.service.d/10-receipts.conf"
TMPFILES = OPTIONAL / "wcos-broker-receipts.tmpfiles.conf"
RECEIPTS_DIR = "/var/lib/wcos-security/receipts"
RECEIPTS_FILE = RECEIPTS_DIR + "/receipts.jsonl"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


staged = load("wcos_receipts_staged_fixture",
              ROOT / "kernel/tests/test_desktop_security_status_staged_broker_contract.py")


def directives(path: Path) -> list[tuple[str, str, str]]:
    section = ""
    result = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, value = line.split("=", 1)
        result.append((section, key.strip(), value.strip()))
    return result


def entries() -> list[list[str]]:
    return [
        line.split()
        for line in TMPFILES.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


class OptionalReceiptsConfiguration(unittest.TestCase):
    def test_dropin_adds_only_private_receipts_directory(self) -> None:
        self.assertEqual(directives(DROPIN), [
            ("Unit", "Wants", "systemd-tmpfiles-setup.service"),
            ("Unit", "After", "systemd-tmpfiles-setup.service"),
            ("Service", "ReadWritePaths", RECEIPTS_DIR),
        ])
        self.assertEqual(entries(), [["d", RECEIPTS_DIR, "0700", "root", "root", "-"]])
        unit = directives(ROOT / "security/scanner-proto/systemd/wcos-security-broker.service")
        self.assertIn(("Service", "ProtectSystem", "strict"), unit)
        writable = [
            path.lstrip("-")
            for section, key, value in unit
            if section == "Service" and key == "ReadWritePaths"
            for path in value.split()
        ]
        self.assertEqual(writable, ["/var/lib/wcos-sec", "/var/lib/wcos/security"])
        self.assertNotIn(RECEIPTS_DIR, writable)
        publisher = (ROOT / "kernel/systemd-image/desktop/wcos_security_status_publisher.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(f'("--receipts-store", "{RECEIPTS_FILE}")', publisher)

    def test_optional_files_are_not_referenced_by_default_image_builds(self) -> None:
        for relative in (
            "kernel/systemd-image/build-image.sh",
            "kernel/systemd-image/desktop/install-desktop.sh",
            "kernel/systemd-image/desktop/stage_security_status.py",
            "kernel/boot/install-security.sh",
            "kernel/boot/install-guest.sh",
            "kernel/boot/build-rootfs.sh",
        ):
            text = (ROOT / relative).read_text(encoding="utf-8")
            for name in ("optional/broker-receipts", "10-receipts.conf", TMPFILES.name, RECEIPTS_DIR):
                self.assertNotIn(name, text, relative)


@unittest.skipUnless(staged.base.HAVE_DBUS, "dbus-daemon and python3-dbus-next are required")
class StagedBrokerReceipts(unittest.TestCase):
    def setUp(self) -> None:
        self.staged = staged.StagedBrokerPublisher("test_staged_publisher_queries_staged_broker")
        self.addCleanup(self.staged.doCleanups)
        self.staged.setUp()
        self.fixture = self.staged.fixture
        self.root = self.staged.root
        self.tmp = self.staged.tmp
        self.store = self.root / RECEIPTS_FILE.lstrip("/")
        self.clean = self.tmp / "private-clean-receipt-sample.txt"
        self.clean.write_bytes(b"harmless synthetic content\n")
        self.bad = self.tmp / "private-detected-receipt-sample.com"
        self.bad.write_bytes(b"".join((
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*",
        )))
        self.state = self.tmp / "receipt-broker-state"
        self.state.mkdir(mode=0o700)
        self.config = self.tmp / "receipt-broker.json"
        self.log = self.tmp / "receipt-broker.log"
        self.broker = None

    def start_broker(self, enabled: bool, prefix: list[str] | None = None) -> None:
        config = {
            "status_gids": [os.getgid()],
            "status_dir": str(self.state),
            "gate_socket": "",
        }
        if enabled:
            config["receipts_store"] = str(self.store)
        self.config.write_text(json.dumps(config), encoding="utf-8")
        log = self.log.open("ab")
        self.addCleanup(log.close)
        self.broker = subprocess.Popen(
            (prefix or []) + [
                sys.executable, "-B", str(self.root / "usr/lib/wcos/security/wcos_dbus.py"),
                "serve", "--address", self.fixture.address, "--config", str(self.config),
                "--allow-unsandboxed",
            ],
            cwd=self.tmp, env=dict(self.fixture.env, HOME=str(self.tmp)),
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
        self.addCleanup(staged.base.stop_process, self.broker)
        self.staged.wait_ready(self.broker)

    def stop_broker(self) -> None:
        if self.broker is not None:
            staged.base.stop_process(self.broker)
            self.broker = None

    def scan(self, path: Path) -> str:
        from dbus_next import Message, MessageType
        from dbus_next.aio import MessageBus

        async def request():
            bus = await MessageBus(bus_address=self.fixture.address).connect()
            try:
                reply = await asyncio.wait_for(bus.call(Message(
                    destination="org.wcos.Security1",
                    path="/org/wcos/Security1",
                    interface="org.wcos.Security1",
                    member="ScanPath",
                    signature="sa{sv}",
                    body=[str(path), {}],
                )), 20)
                self.assertEqual(reply.message_type, MessageType.METHOD_RETURN,
                                 (reply.error_name, reply.body))
                return reply.body[0]["verdict"].value
            finally:
                bus.disconnect()
                await asyncio.wait_for(bus.wait_for_disconnect(), 5)
                bus._stream.close()
                bus._sock.close()

        return asyncio.run(request())

    def publish(self) -> dict:
        result = self.fixture.cli("--test-bus-address", self.fixture.address)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = self.fixture.report()
        self.assertEqual(report["protection"]["state"], "ready", report)
        return report

    def create_directory(self) -> None:
        (self.root / "var/lib").mkdir(parents=True, exist_ok=True)
        tool = shutil.which("systemd-tmpfiles")
        if tool:
            # The host test is unprivileged; verify root ownership separately in the source file.
            mapped = self.tmp / "tmpfiles.conf"
            lines = []
            for kind, path, mode, user, group, age in entries():
                self.assertEqual((user, group), ("root", "root"))
                lines.append(f"{kind} {path} {mode} - - {age}\n")
            mapped.write_text("".join(lines), encoding="utf-8")
            result = subprocess.run(
                [tool, f"--root={self.root}", "--create", str(mapped)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            for kind, path, mode, user, group, age in entries():
                directory = self.root / path.lstrip("/")
                directory.mkdir(parents=True, exist_ok=True)
                directory.chmod(int(mode, 8))
        directory = self.root / RECEIPTS_DIR.lstrip("/")
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_default_image_leaves_receipts_disabled_and_uninstalled(self) -> None:
        guest = json.loads((self.root / "etc/wcos/security/broker.json").read_text(encoding="utf-8"))
        self.assertFalse(guest.get("receipts_store"))
        for path in self.root.rglob("*"):
            self.assertNotIn(path.name, (DROPIN.name, TMPFILES.name, "wcos-security-broker.service.d"))
        self.assertFalse((self.root / RECEIPTS_DIR.lstrip("/")).exists())
        self.start_broker(enabled=False)
        self.assertEqual(self.scan(self.clean), "clean")
        self.assertFalse(self.store.exists())
        report = self.publish()
        self.assertNotIn("app_receipts", report)

    def test_staged_broker_receipts_reach_staged_publisher(self) -> None:
        self.create_directory()
        self.start_broker(enabled=True)
        self.assertEqual(self.scan(self.clean), "clean")
        self.assertEqual(self.scan(self.bad), "malicious")
        rows = [json.loads(line) for line in self.store.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(
            [(row["event_type"], row["resource"], row["outcome"]) for row in rows],
            [("scan_verdict", "ScanPath", "clean"), ("scan_verdict", "ScanPath", "denied")],
        )
        report = self.publish()
        receipts = report["app_receipts"]
        self.assertEqual(receipts["status"], "ok", receipts)
        self.assertEqual(receipts["total_count"], 2)
        self.assertEqual(receipts["by_outcome"], {"clean": 1, "denied": 1})
        published = json.dumps(report)
        raw = self.store.read_text(encoding="utf-8")
        for secret in (self.clean.name, self.bad.name):
            self.assertNotIn(secret, raw)
            self.assertNotIn(secret, published)

        self.store.write_text("not valid json\n", encoding="utf-8")
        result = self.fixture.cli("--test-bus-address", self.fixture.address)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        corrupt = self.fixture.report()
        self.assertNotEqual(corrupt["app_receipts"]["status"], "ok")
        self.assertEqual(corrupt["overall"], "degraded")

    def test_restricted_broker_writes_receipts_only_with_dropin(self) -> None:
        if not staged.sandbox_available():
            self.skipTest("bubblewrap is required to emulate restricted service writes")
        self.create_directory()
        base = [
            "bwrap", "--die-with-parent", "--unshare-net",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--ro-bind", str(self.tmp), str(self.tmp),
            "--bind", str(self.state), str(self.state),
            "--tmpfs", str(ROOT),
        ]
        self.start_broker(enabled=True, prefix=base)
        self.assertEqual(self.scan(self.clean), "clean")
        self.assertFalse(self.store.exists())
        self.stop_broker()

        enabled = list(base)
        for section, key, value in directives(DROPIN):
            if section == "Service" and key == "ReadWritePaths":
                directory = str(self.root / value.lstrip("/"))
                enabled += ["--bind", directory, directory]
        self.start_broker(enabled=True, prefix=enabled)
        self.assertEqual(self.scan(self.clean), "clean")
        self.assertEqual(self.scan(self.bad), "malicious")
        self.assertTrue(self.store.is_file(), self.log.read_text(errors="replace"))
        report = self.publish()
        self.assertEqual(report["app_receipts"]["status"], "ok")
        self.assertEqual(report["app_receipts"]["total_count"], 2)

        parent = self.root / "var/lib/wcos-security"
        probe = subprocess.run(
            enabled + [sys.executable, "-B", "-c",
                       "import sys\nfrom pathlib import Path\n"
                       "try:\n Path(sys.argv[1]).write_text('x')\n"
                       "except OSError:\n sys.exit(0)\n"
                       "sys.exit(1)\n", str(parent / "outside-receipts")],
            cwd=self.tmp, env=self.fixture.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(probe.returncode, 0, probe.stdout + probe.stderr)
        self.assertFalse((parent / "outside-receipts").exists())


if __name__ == "__main__":
    unittest.main()
