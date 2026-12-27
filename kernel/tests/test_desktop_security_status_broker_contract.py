# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for publishing broker status from a private D-Bus."""

from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
import os
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
SOURCE = ROOT / "security/scanner-proto"

try:
    from dbus_next import Message, MessageType, Variant
    from dbus_next.aio import MessageBus
    HAVE_DBUS = shutil.which("dbus-daemon") is not None
except ImportError:
    HAVE_DBUS = False


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def status(engine: str = "ready") -> dict:
    return {
        "engine": ("s", engine),
        "defs_version": ("s", "1"),
        "defs_source": ("s", "builtin"),
        "detection_record": ("s", "ok"),
        "detections": ("aa{sv}", []),
        "detections_total": ("t", 0),
        "detections_dropped": ("b", False),
        "not_inspected": ("aa{sv}", []),
        "not_inspected_dropped": ("b", False),
    }


def stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()


@unittest.skipUnless(HAVE_DBUS, "dbus-daemon and python3-dbus-next are required")
class BrokerStatusPublisher(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-broker-status-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        gid = os.getgid()
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{gid + 1}:\n", encoding="utf-8"
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{gid + 1}::/:/bin/false\n",
            encoding="utf-8",
        )
        shutil.copyfile(SOURCE / "dbus/broker.guest.json", self.root / "etc/wcos/security/broker.json")
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run(
            [sys.executable, "-B", str(DESKTOP / "stage_security_status.py"), str(self.root)],
            env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.output = self.root / "run/wcos/security-status/status.json"
        self.publisher_path = self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"
        self.module = load("wcos_broker_status_test_publisher", self.publisher_path)
        self.start_bus()
        self.reply = status()
        self.mode = "normal"
        self.calls: list[dict] = []
        self.bus = None
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_loop)

    def start_bus(self) -> None:
        config = self.tmp / "bus.conf"
        config.write_text(
            '<busconfig><type>session</type>'
            f'<listen>unix:path={self.tmp / "bus"}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow send_destination="*" eavesdrop="true"/>'
            '<allow eavesdrop="true"/><allow own="*"/></policy></busconfig>',
            encoding="utf-8",
        )
        self.daemon = subprocess.Popen(
            ["dbus-daemon", f"--config-file={config}", "--nofork", "--nopidfile", "--print-address=1"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env,
        )
        self.addCleanup(stop_process, self.daemon)
        ready, _, _ = select.select([self.daemon.stdout], [], [], 10)
        self.assertTrue(ready, "private bus did not start")
        self.address = self.daemon.stdout.readline().decode().strip()
        self.assertTrue(self.address.startswith("unix:"))

    def call(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=15)

    async def close_bus(self) -> None:
        bus, self.bus = self.bus, None
        if bus is not None:
            bus.disconnect()
            try:
                await asyncio.wait_for(asyncio.shield(bus.wait_for_disconnect()), 5)
            except asyncio.TimeoutError:
                pass
            bus._stream.close()
            bus._sock.close()

    def stop_loop(self) -> None:
        try:
            self.call(self.close_bus())
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=10)
            self.loop.close()

    def start_broker(self) -> None:
        async def start():
            self.bus = await MessageBus(bus_address=self.address).connect()
            self.bus.add_message_handler(self.on_message)
            await self.bus.request_name("org.wcos.Security1")
        self.call(start())

    def on_message(self, msg):
        if msg.message_type != MessageType.METHOD_CALL:
            return False
        self.calls.append({
            "path": msg.path, "interface": msg.interface, "member": msg.member,
            "signature": msg.signature, "flags": int(msg.flags),
        })
        if self.mode == "hang":
            return True
        if self.mode == "error":
            return Message.new_error(msg, "org.freedesktop.DBus.Error.AccessDenied", "denied")
        if self.mode == "wrong-signature":
            return Message.new_method_return(msg, "s", ["ready"])
        return Message.new_method_return(
            msg, "a{sv}", [{key: Variant(sig, value) for key, (sig, value) in self.reply.items()}]
        )

    def publisher(self, address: str | None = None):
        pub = self.module.Publisher(self.root, test=True)
        pub.test_bus_address = self.address if address is None else address
        return pub

    def report(self) -> dict:
        self.assertEqual(sorted(p.name for p in self.output.parent.iterdir()), ["status.json"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o640)
        return json.loads(self.output.read_text(encoding="utf-8"))

    def publish(self, pub) -> dict:
        self.assertTrue(pub.publish())
        return self.report()

    def cli(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(self.publisher_path), "run", "--test-root", str(self.root),
             "--once", *extra],
            env=self.env, capture_output=True, text=True, timeout=60,
        )

    def test_maps_each_engine_state_on_refresh(self) -> None:
        self.start_broker()
        pub = self.publisher()
        for engine, expected in (
            ("ready", "ready"), ("starting", "degraded"), ("blocked", "unavailable"),
            ("ready", "ready"),
        ):
            with self.subTest(engine=engine):
                self.reply = status(engine)
                report = self.publish(pub)
                self.assertEqual(report["protection"]["state"], expected)
                if expected != "ready":
                    self.assertEqual(report["overall"], "degraded")
        self.assertEqual(len(self.calls), 4)
        for call in self.calls:
            self.assertEqual(
                (call["path"], call["interface"], call["member"], call["signature"]),
                ("/org/wcos/Security1", "org.wcos.Security1", "GetStatus", ""),
            )
        self.assertEqual(self.calls[0]["flags"] & 2, 0)
        self.assertTrue(all(call["flags"] & 2 for call in self.calls[1:]))

        self.reply = status()
        self.reply["defs_source"] = ("s", "signed")
        self.reply["defs_created"] = ("t", 100)
        self.reply["defs_expires"] = ("t", 200)
        self.reply["detections"] = ("aa{sv}", [{
            "time": Variant("t", 150),
            "names": Variant("as", ["engine:Example"]),
            "app_id": Variant("s", "org.example.app"),
        }])
        self.reply["detections_total"] = ("t", 1)
        self.assertEqual(self.publish(pub)["protection"]["state"], "ready")

    def test_uses_private_temporary_file_and_removes_it(self) -> None:
        self.start_broker()
        target = self.root / "usr/lib/wcos/security/security_center_status.py"
        original = target.with_name("security_center_status_original.py")
        target.rename(original)
        record = self.tmp / "observed.json"
        target.write_text(
            "import json, os, runpy, stat, sys\n"
            "from pathlib import Path\n"
            "args = [a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('--broker-status=')]\n"
            "p = Path(args[0])\n"
            f"Path({str(record)!r}).write_text(json.dumps({{'path': str(p), "
            "'mode': stat.S_IMODE(p.stat().st_mode), 'uid': p.stat().st_uid, "
            "'data': json.loads(p.read_text())}))\n"
            f"runpy.run_path({str(original)!r}, run_name='__main__')\n",
            encoding="utf-8",
        )
        result = self.cli("--test-bus-address", self.address)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        observed = json.loads(record.read_text())
        self.assertEqual(observed["mode"], 0o600)
        self.assertEqual(observed["uid"], os.geteuid())
        self.assertEqual(observed["data"], {"state": "ready"})
        self.assertFalse(Path(observed["path"]).exists())
        self.assertEqual(self.report()["protection"]["state"], "ready")

        target.write_text("raise SystemExit(3)\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.publisher().publish()
        self.assertEqual(list(self.output.parent.iterdir()), [])

    def test_malformed_replies_replace_previous_ready_report(self) -> None:
        self.start_broker()
        pub = self.publisher()
        cases = []
        unknown = status("unknown")
        cases.append(unknown)
        wrong = status()
        wrong["engine"] = ("t", 1)
        cases.append(wrong)
        missing = status()
        del missing["engine"]
        cases.append(missing)
        cases.append({})
        bad_defs = status()
        bad_defs["defs_source"] = ("s", "signed")
        cases.append(bad_defs)
        bad_detection = status()
        bad_detection["detections"] = ("aa{sv}", [{"time": Variant("s", "yesterday")}])
        cases.append(bad_detection)
        bad_bool = status()
        bad_bool["detections_dropped"] = ("s", "false")
        cases.append(bad_bool)
        for index, case in enumerate(cases):
            with self.subTest(index=index):
                self.reply = status()
                self.assertEqual(self.publish(pub)["protection"]["state"], "ready")
                self.reply = copy.deepcopy(case)
                report = self.publish(pub)
                self.assertEqual(report["protection"]["state"], "unavailable")
                self.assertEqual(report["protection"]["degraded_reason"], "broker_status_invalid")
                self.assertEqual(report["overall"], "degraded")
        self.reply = status()
        self.mode = "wrong-signature"
        self.assertEqual(self.publish(pub)["protection"]["state"], "unavailable")

    def test_missing_broker_errors_and_timeouts_are_unavailable(self) -> None:
        pub = self.publisher()
        self.assertEqual(self.publish(pub)["protection"]["state"], "unavailable")
        self.start_broker()
        pub.broker_timeout = 3.0
        for mode in ("error", "hang"):
            with self.subTest(mode=mode):
                self.mode = "normal"
                pub.broker_timeout = 5.0
                self.assertEqual(self.publish(pub)["protection"]["state"], "ready")
                self.mode = mode
                pub.broker_timeout = 1.5
                start = time.monotonic()
                report = self.publish(pub)
                self.assertEqual(report["protection"]["state"], "unavailable")
                self.assertEqual(report["overall"], "degraded")
                self.assertLess(time.monotonic() - start, 15)
                if mode == "hang":
                    self.assertEqual(report["protection"]["degraded_reason"], "broker_status_timeout")

        pub.broker_timeout = 5.0
        self.mode = "normal"
        self.assertEqual(self.publish(pub)["protection"]["state"], "ready")
        self.call(self.close_bus())
        self.assertEqual(self.publish(pub)["protection"]["state"], "unavailable")

        missing = self.publisher(f"unix:path={self.tmp / 'absent'}")
        self.assertEqual(self.publish(missing)["protection"]["state"], "unavailable")

    def test_unresponsive_bus_connection_times_out(self) -> None:
        address = self.tmp / "silent"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(address))
            listener.listen(1)
            pub = self.publisher(f"unix:path={address}")
            pub.broker_timeout = 0.5
            start = time.monotonic()
            report = self.publish(pub)
            self.assertLess(time.monotonic() - start, 15)
            self.assertEqual(report["protection"]["state"], "unavailable")
            self.assertEqual(report["protection"]["degraded_reason"], "broker_status_timeout")

    def test_production_query_requires_root_and_uses_system_bus(self) -> None:
        pub = self.module.Publisher(self.root, test=False)
        with mock.patch.object(self.module.os, "geteuid", return_value=1000):
            with self.assertRaises(ValueError):
                pub.query_broker()
        self.assertEqual(self.module.SYSTEM_BUS, "unix:path=/run/dbus/system_bus_socket")
        with mock.patch.object(self.module.os, "geteuid", return_value=0), \
                mock.patch.object(self.module.subprocess, "Popen", side_effect=OSError("test")) as popen:
            self.assertEqual(pub.query_broker()["state"], "unavailable")
            command = popen.call_args.args[0]
            self.assertEqual(command[-4:], ["_query-broker", "system", self.module.SYSTEM_BUS, "1"])
        result = subprocess.run(
            [sys.executable, "-B", str(self.publisher_path), "run",
             "--test-bus-address", self.address],
            env=self.env, capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.report()["protection"]["state"], "unavailable")

    def test_real_broker_on_private_bus(self) -> None:
        state = self.tmp / "broker-state"
        state.mkdir(mode=0o700)
        config = self.tmp / "real-broker.json"
        config.write_text(json.dumps({
            "status_gids": [os.getgid()],
            "status_dir": str(state),
            "gate_socket": "",
        }), encoding="utf-8")
        log_path = self.tmp / "broker.log"
        with log_path.open("wb") as log:
            proc = subprocess.Popen(
                [sys.executable, "-B", str(SOURCE / "wcos_dbus.py"), "serve",
                 "--address", self.address, "--config", str(config), "--allow-unsandboxed"],
                cwd=self.tmp, env=dict(self.env, HOME=str(self.tmp)),
                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
            try:
                pub = self.publisher()
                deadline = time.monotonic() + 20
                report = None
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        self.fail("broker exited: " + log_path.read_text(errors="replace"))
                    report = self.publish(pub)
                    if report["protection"]["state"] == "ready":
                        break
                    time.sleep(0.2)
                self.assertIsNotNone(report)
                self.assertEqual(
                    report["protection"]["state"], "ready",
                    log_path.read_text(errors="replace") + json.dumps(report["protection"]),
                )
                proc.terminate()
                proc.wait(timeout=10)
                self.assertEqual(self.publish(pub)["protection"]["state"], "unavailable")
            finally:
                stop_process(proc)


if __name__ == "__main__":
    unittest.main()
