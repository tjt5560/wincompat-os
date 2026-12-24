#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Areas 2 & 6 contract test: D-Bus IPC versioning & caller boundaries (ADR-0006 #2).

Verifies:
1. Documented D-Bus security IPC interface version (org.wcos.Security1, Version=1),
   exact methods/signatures, read-only properties, signals, and system-bus policy XML
   (default deny, root owns, wcos-app limited to Scan + Properties Get/GetAll,
   wcos-users limited to GetStatus, zero admin/mutation methods).
2. Unprivileged or sandboxed callers cannot mutate scanner exclusions, weaken
   fail-closed defaults, silence firewall alerts, or bypass per-method caller
   authorization (Properties.Set -> PropertyReadOnly, ScanPath/GetStatus/unknown
   mutation methods -> AccessDenied/UnknownMethod, missing credentials -> AccessDenied).
3. Malformed and oversized D-Bus payloads fail closed (InvalidArgs / BadFd / TooLarge)
   without crashing the broker, leaving GetStatus healthy afterwards.
4. Broker <-> engine IPC framing (ipc.encode) and verdict validation
   (wcos_broker.validate_result) plus exclusion/config parsing fail closed on
   malformed, duplicate-key, non-finite, or oversized inputs.
5. Static AST zero-network imports on this test (and zero remote HTTP/TLS/network
   imports on wcos_dbus.py, wcos_broker.py, and ipc.py).
"""

from __future__ import annotations

import ast
import asyncio
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
SECURITY_DIR = SCANNER_DIR.parent
REPO_ROOT = SECURITY_DIR.parent
CONTRACT_DOC = REPO_ROOT / "docs" / "contracts" / "security-broker.md"
POLICY_XML = SCANNER_DIR / "dbus" / "org.wcos.Security1.conf"

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from dbus_next import Message, MessageType, Variant  # noqa: E402
import ipc  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_dbus  # noqa: E402

EXPECTED_METHOD_SIGS = {
    "Scan": (["h", "a{sv}"], ["a{sv}"]),
    "ScanPath": (["s", "a{sv}"], ["a{sv}"]),
    "ScanMemfd": (["h", "a{sv}"], ["a{sv}"]),
    "ScanBuffer": (["ay", "a{sv}"], ["a{sv}"]),
    "ReportEvent": (["s"], ["s"]),
    "GetStatus": ([], ["a{sv}"]),
}

EXPECTED_PROPERTIES = {
    "Version": ("u", "read"),
    "Capabilities": ("as", "read"),
    "State": ("s", "read"),
}

EXPECTED_SIGNALS = {
    "Degraded": ["s"],
    "DefinitionsChanged": ["s"],
    "BehaviouralAlert": ["s"],
    "StatusChanged": [],
}

FORBIDDEN_MUTATION_KEYWORDS = (
    "exclusion",
    "silence",
    "disable",
    "firewall",
    "setconfig",
    "reload",
    "bypass",
    "whitelist",
    "allowlist",
)

FORBIDDEN_REMOTE_NET_MODULES = frozenset({
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})

FORBIDDEN_TEST_NET_MODULES = FORBIDDEN_REMOTE_NET_MODULES | {"socket"}


class _StubEngine:
    """Minimal in-memory engine stub; never spawns a worker subprocess."""

    def __init__(self) -> None:
        self.status = {"engines": ["hash"]}
        self.rules = ()
        self.timeout = 5

    def start(self) -> None:
        return None


class _FakeBus:
    """In-memory D-Bus connection stub returning controlled SO_PEERCRED replies."""

    def __init__(self, creds_by_sender: dict[str, dict[str, Variant] | None]) -> None:
        self._creds = creds_by_sender
        self.sent: list[Message] = []

    async def call(self, msg: Message) -> Message:
        if not msg.serial:
            msg.serial = 1
        if msg.member == "GetConnectionCredentials":
            sender = msg.body[0] if msg.body else ""
            creds = self._creds.get(sender)
            if creds is None:
                return Message.new_error(
                    msg,
                    "org.freedesktop.DBus.Error.NameHasNoOwner",
                    "unknown sender",
                )
            return Message.new_method_return(msg, "a{sv}", [creds])
        return Message.new_error(msg, "org.freedesktop.DBus.Error.UnknownMethod", "unsupported")

    def send(self, msg: Message) -> None:
        self.sent.append(msg)


def _make_call(
    member: str,
    *,
    sender: str,
    interface: str = wcos_dbus.IFACE,
    signature: str = "",
    body: list | None = None,
    unix_fds: list[int] | None = None,
) -> Message:
    return Message(
        message_type=MessageType.METHOD_CALL,
        destination=wcos_dbus.NAME,
        path=wcos_dbus.PATH,
        interface=interface,
        member=member,
        signature=signature,
        body=body or [],
        sender=sender,
        serial=1,
        unix_fds=unix_fds or [],
    )


class DbusIpcVersioningAndCallerBoundaryTests(unittest.TestCase):
    def _make_service(self, status_dir: str, creds_by_sender: dict) -> tuple[wcos_dbus.SecurityService, _FakeBus]:
        cfg = wcos_dbus.Config(
            broker_uid=0,
            allow_uids=[0, 1001],
            allow_gids=[],
            status_gids=[2000],
            status_dir=status_dir,
            max_file_size=64 * 1024,
        )
        svc = wcos_dbus.SecurityService(cfg, engine=_StubEngine())
        bus = _FakeBus(creds_by_sender)
        svc.bus = bus
        return svc, bus

    def _dispatch_call(self, svc: wcos_dbus.SecurityService, bus: _FakeBus, msg: Message) -> Message:
        async def _run() -> Message:
            svc.loop = asyncio.get_running_loop()
            before = len(bus.sent)
            res = svc._on_message(msg)
            if isinstance(res, Message):
                return res
            self.assertTrue(res, f"_on_message rejected {msg.interface}.{msg.member}")
            pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            if pending:
                await asyncio.gather(*pending)
            self.assertGreater(len(bus.sent), before, f"no reply sent for {msg.interface}.{msg.member}")
            return bus.sent[-1]

        return asyncio.run(_run())

    def test_dbus_interface_version_methods_and_policy_xml_match_contract(self) -> None:
        doc = CONTRACT_DOC.read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", doc)
        self.assertIn("/org/wcos/Security1", doc)
        self.assertEqual(wcos_dbus.NAME, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.IFACE, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.PATH, "/org/wcos/Security1")
        self.assertEqual(wcos_dbus.VERSION, 1)

        root = ET.fromstring(wcos_dbus.INTROSPECTION)
        ifaces = {el.attrib["name"]: el for el in root.findall("interface")}
        self.assertIn("org.wcos.Security1", ifaces)
        sec_iface = ifaces["org.wcos.Security1"]

        actual_methods: dict[str, tuple[list[str], list[str]]] = {}
        for m in sec_iface.findall("method"):
            name = m.attrib["name"]
            in_sigs = [a.attrib["type"] for a in m.findall("arg") if a.attrib.get("direction", "in") == "in"]
            out_sigs = [a.attrib["type"] for a in m.findall("arg") if a.attrib.get("direction") == "out"]
            actual_methods[name] = (in_sigs, out_sigs)
            name_l = name.lower()
            for kw in FORBIDDEN_MUTATION_KEYWORDS:
                self.assertNotIn(kw, name_l, f"unexpected mutation method {name!r} on org.wcos.Security1")
        self.assertEqual(actual_methods, EXPECTED_METHOD_SIGS)

        actual_props = {
            p.attrib["name"]: (p.attrib["type"], p.attrib["access"])
            for p in sec_iface.findall("property")
        }
        self.assertEqual(actual_props, EXPECTED_PROPERTIES)

        actual_signals = {
            s.attrib["name"]: [a.attrib["type"] for a in s.findall("arg")]
            for s in sec_iface.findall("signal")
        }
        self.assertEqual(actual_signals, EXPECTED_SIGNALS)

        # Verify system-bus policy XML enforces default deny and least privilege
        pol_root = ET.fromstring(POLICY_XML.read_text(encoding="utf-8"))
        policies = pol_root.findall("policy")
        default_pols = [p for p in policies if p.attrib.get("context") == "default"]
        self.assertEqual(len(default_pols), 1)
        default_denies = default_pols[0].findall("deny")
        self.assertTrue(any(d.attrib.get("own") == "org.wcos.Security1" for d in default_denies))
        self.assertTrue(any(d.attrib.get("send_destination") == "org.wcos.Security1" for d in default_denies))
        self.assertEqual(default_pols[0].findall("allow"), [])

        # Only root may own org.wcos.Security1
        owners = [
            p.attrib
            for p in policies
            for a in p.findall("allow")
            if a.attrib.get("own") == "org.wcos.Security1"
        ]
        self.assertEqual(owners, [{"user": "root"}])

        # wcos-app (user & group) may only call Scan + Properties.Get/GetAll
        allowed_app_rules = {
            ("org.wcos.Security1", "Scan"),
            ("org.freedesktop.DBus.Properties", "Get"),
            ("org.freedesktop.DBus.Properties", "GetAll"),
        }
        for attr_key in ("user", "group"):
            app_pols = [p for p in policies if p.attrib.get(attr_key) == "wcos-app"]
            self.assertEqual(len(app_pols), 1)
            rules = {
                (a.attrib.get("send_interface"), a.attrib.get("send_member"))
                for a in app_pols[0].findall("allow")
            }
            self.assertEqual(rules, allowed_app_rules)

        # wcos-users group may only call GetStatus
        users_pols = [p for p in policies if p.attrib.get("group") == "wcos-users"]
        self.assertEqual(len(users_pols), 1)
        user_rules = {
            (a.attrib.get("send_interface"), a.attrib.get("send_member"))
            for a in users_pols[0].findall("allow")
        }
        self.assertEqual(user_rules, {("org.wcos.Security1", "GetStatus")})

    def test_unprivileged_and_sandboxed_callers_cannot_mutate_or_bypass_dbus_boundaries(self) -> None:
        creds = {
            ":1.root": {"UnixUserID": Variant("u", 0), "UnixGroupIDs": Variant("au", [0])},
            ":1.sandbox": {"UnixUserID": Variant("u", 1001), "UnixGroupIDs": Variant("au", [1001])},
            ":1.desktop": {"UnixUserID": Variant("u", 1000), "UnixGroupIDs": Variant("au", [2000])},
            ":1.stranger": {"UnixUserID": Variant("u", 9999), "UnixGroupIDs": Variant("au", [9999])},
            ":1.missing": None,
        }
        with tempfile.TemporaryDirectory() as tmp:
            svc, bus = self._make_service(tmp, creds)
            try:
                # 1. Unprivileged stranger denied on every method including GetStatus and Properties.Set
                for member, iface, sig, body in (
                    ("GetStatus", wcos_dbus.IFACE, "", []),
                    ("ScanPath", wcos_dbus.IFACE, "sa{sv}", ["/etc/hosts", {}]),
                    ("ScanBuffer", wcos_dbus.IFACE, "aya{sv}", [b"hi", {}]),
                    ("ReportEvent", wcos_dbus.IFACE, "s", ["{}"]),
                    ("Get", wcos_dbus.PROPS_IFACE, "ss", [wcos_dbus.IFACE, "State"]),
                    ("Set", wcos_dbus.PROPS_IFACE, "ssv", [wcos_dbus.IFACE, "State", Variant("s", "ok")]),
                ):
                    rep = self._dispatch_call(
                        svc, bus, _make_call(member, sender=":1.stranger", interface=iface, signature=sig, body=body),
                    )
                    self.assertEqual(rep.message_type, MessageType.ERROR)
                    self.assertEqual(rep.error_name, wcos_dbus.ERR + "AccessDenied")

                # 2. Sandboxed app (uid=1001 in allow_uids): cannot Set properties, call ScanPath, call GetStatus,
                #    or invoke any nonexistent exclusion/firewall mutation method.
                rep_set = self._dispatch_call(
                    svc,
                    bus,
                    _make_call(
                        "Set",
                        sender=":1.sandbox",
                        interface=wcos_dbus.PROPS_IFACE,
                        signature="ssv",
                        body=[wcos_dbus.IFACE, "State", Variant("s", "disabled")],
                    ),
                )
                self.assertEqual(rep_set.message_type, MessageType.ERROR)
                self.assertEqual(rep_set.error_name, wcos_dbus.DBUS_ERR + "PropertyReadOnly")
                self.assertEqual(svc.state, "ok")

                rep_sp = self._dispatch_call(
                    svc,
                    bus,
                    _make_call("ScanPath", sender=":1.sandbox", signature="sa{sv}", body=["/etc/passwd", {}]),
                )
                self.assertEqual(rep_sp.message_type, MessageType.ERROR)
                self.assertEqual(rep_sp.error_name, wcos_dbus.ERR + "AccessDenied")

                rep_gs = self._dispatch_call(
                    svc,
                    bus,
                    _make_call("GetStatus", sender=":1.sandbox"),
                )
                self.assertEqual(rep_gs.message_type, MessageType.ERROR)
                self.assertEqual(rep_gs.error_name, wcos_dbus.ERR + "AccessDenied")

                for fake_admin in ("AddExclusion", "SetExclusions", "SilenceFirewallAlerts", "DisableFailClosed"):
                    rep_unk = self._dispatch_call(svc, bus, _make_call(fake_admin, sender=":1.sandbox"))
                    self.assertEqual(rep_unk.message_type, MessageType.ERROR)
                    self.assertEqual(rep_unk.error_name, wcos_dbus.DBUS_ERR + "UnknownMethod")

                # 3. Desktop user (in status_gids only): GetStatus succeeds read-only; Scan/Set denied.
                rep_ok = self._dispatch_call(svc, bus, _make_call("GetStatus", sender=":1.desktop"))
                self.assertEqual(rep_ok.message_type, MessageType.METHOD_RETURN)
                self.assertEqual(rep_ok.signature, "a{sv}")
                status_map = rep_ok.body[0]
                self.assertEqual(status_map["engine"].value, "ready")

                rep_desk_scan = self._dispatch_call(
                    svc,
                    bus,
                    _make_call("ScanBuffer", sender=":1.desktop", signature="aya{sv}", body=[b"abc", {}]),
                )
                self.assertEqual(rep_desk_scan.message_type, MessageType.ERROR)
                self.assertEqual(rep_desk_scan.error_name, wcos_dbus.ERR + "AccessDenied")

                # 4. Unavailable peer credentials fail closed with AccessDenied.
                rep_missing = self._dispatch_call(svc, bus, _make_call("GetStatus", sender=":1.missing"))
                self.assertEqual(rep_missing.message_type, MessageType.ERROR)
                self.assertEqual(rep_missing.error_name, wcos_dbus.ERR + "AccessDenied")
                self.assertGreaterEqual(svc.stats["denied"], 9)
            finally:
                svc.pool.shutdown(wait=True)

    def test_malformed_and_oversized_dbus_payloads_fail_closed_without_crashing_broker(self) -> None:
        creds = {":1.root": {"UnixUserID": Variant("u", 0), "UnixGroupIDs": Variant("au", [0])}}
        with tempfile.TemporaryDirectory() as tmp:
            svc, bus = self._make_service(tmp, creds)
            try:
                # Wrong args to GetStatus
                rep = self._dispatch_call(
                    svc, bus, _make_call("GetStatus", sender=":1.root", signature="s", body=["extra"]),
                )
                self.assertEqual(rep.message_type, MessageType.ERROR)
                self.assertEqual(rep.error_name, wcos_dbus.DBUS_ERR + "InvalidArgs")

                # Unknown property to Properties.Get
                rep = self._dispatch_call(
                    svc,
                    bus,
                    _make_call(
                        "Get",
                        sender=":1.root",
                        interface=wcos_dbus.PROPS_IFACE,
                        signature="ss",
                        body=[wcos_dbus.IFACE, "Exclusions"],
                    ),
                )
                self.assertEqual(rep.message_type, MessageType.ERROR)
                self.assertEqual(rep.error_name, wcos_dbus.DBUS_ERR + "InvalidArgs")

                # Malformed Scan signature and missing fd index
                rep = self._dispatch_call(
                    svc, bus, _make_call("Scan", sender=":1.root", signature="s", body=["not-an-fd"]),
                )
                self.assertEqual(rep.message_type, MessageType.ERROR)
                self.assertEqual(rep.error_name, wcos_dbus.DBUS_ERR + "InvalidArgs")

                rep = self._dispatch_call(
                    svc, bus, _make_call("Scan", sender=":1.root", signature="ha{sv}", body=[0, {}], unix_fds=[]),
                )
                self.assertEqual(rep.message_type, MessageType.ERROR)
                self.assertEqual(rep.error_name, wcos_dbus.ERR + "BadFd")

                # Oversized ScanBuffer (> cfg.max_file_size = 64 KiB) fails closed with TooLarge
                rep = self._dispatch_call(
                    svc,
                    bus,
                    _make_call("ScanBuffer", sender=":1.root", signature="aya{sv}", body=[b"A" * (64 * 1024 + 1), {}]),
                )
                self.assertEqual(rep.message_type, MessageType.ERROR)
                self.assertEqual(rep.error_name, wcos_dbus.ERR + "TooLarge")

                # Malformed and oversized ReportEvent payloads fail closed with InvalidArgs
                for bad_event in ("not-json{", "[]", '{"pid": "bad"}', '{"a":"' + ("x" * 70000) + '"}'):
                    rep = self._dispatch_call(
                        svc, bus, _make_call("ReportEvent", sender=":1.root", signature="s", body=[bad_event]),
                    )
                    self.assertEqual(rep.message_type, MessageType.ERROR)
                    self.assertEqual(rep.error_name, wcos_dbus.DBUS_ERR + "InvalidArgs")

                # Broker stays alive and answers GetStatus cleanly after all bad payloads
                rep_after = self._dispatch_call(svc, bus, _make_call("GetStatus", sender=":1.root"))
                self.assertEqual(rep_after.message_type, MessageType.METHOD_RETURN)
                self.assertEqual(rep_after.body[0]["engine"].value, "ready")
            finally:
                svc.pool.shutdown(wait=True)

    def test_broker_engine_ipc_protocol_and_validation_fail_closed(self) -> None:
        self.assertEqual(ipc.PROTO, 1)
        self.assertEqual(ipc.MAX_MSG, 1 << 20)
        self.assertEqual(ipc.MAX_FDS, 1)

        # Oversized and non-finite IPC frames rejected before sending
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"blob": "x" * (ipc.MAX_MSG + 16)})
        with self.assertRaises(ipc.IpcError):
            ipc.encode({"score": float("nan")})

        # Broker verdict validation rejects malformed or unknown verdicts fail-closed
        good_sha = "0" * 64
        for bad_res in (
            "not-a-dict",
            {},
            {"verdict": "maybe", "sha256": good_sha, "detections": []},
            {"verdict": "clean", "sha256": "not-hex", "detections": []},
            {"verdict": "clean", "sha256": good_sha, "detections": [], "not_inspected": ["bogus_fmt"]},
        ):
            with self.assertRaises(ipc.IpcError):
                wb.validate_result(bad_res, "test.bin")

        # Duplicate keys, NaN, unknown keys, and oversized exclusion lists fail closed
        with self.assertRaises(ValueError):
            json.loads('{"a": 1, "a": 2}', object_pairs_hook=wcos_dbus._no_dup_keys)
        with self.assertRaises(ValueError):
            json.loads('{"x": NaN}', parse_constant=wcos_dbus._reject_constant)
        with self.assertRaises(ValueError):
            wcos_dbus.normalize_exclusions({"paths": [f"/opt/p{i}" for i in range(wcos_dbus.MAX_EXCLUSION_PATHS + 1)]})

    def test_zero_network_imports_ast(self) -> None:
        # Test file itself has zero network imports (including socket)
        self._assert_no_forbidden_imports(Path(__file__), FORBIDDEN_TEST_NET_MODULES)
        # Runtime IPC modules use AF_UNIX sockets locally but never import remote HTTP/TLS/network libs
        for mod_name in ("wcos_dbus.py", "wcos_broker.py", "ipc.py"):
            self._assert_no_forbidden_imports(SCANNER_DIR / mod_name, FORBIDDEN_REMOTE_NET_MODULES)

    def _assert_no_forbidden_imports(self, mod_path: Path, forbidden: frozenset[str]) -> None:
        tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, forbidden, f"{mod_path}: forbidden import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, forbidden, f"{mod_path}: forbidden from-import {node.module}")


if __name__ == "__main__":
    unittest.main()
