#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract test for docs/contracts/security-broker.md (org.wcos.Security1, version 1.2).

Checks that the contract, the broker source, the bus policy, the image's install list and the launcher's client
agree. It reads files and imports the broker module; it starts no bus, engine or image. Behaviour (fail closed on
crash, hang, bad replies, denied callers) is tested in security/scanner-proto/tests/.

Run: python3 -m unittest discover -s testing/contracts -p 'test_*.py'
"""
from __future__ import annotations

import ast
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SP = ROOT / "security" / "scanner-proto"
CONTRACT = ROOT / "docs" / "contracts" / "security-broker.md"
sys.dont_write_bytecode = True
sys.path.insert(0, str(SP))
import wcos_dbus as wd  # noqa: E402

DOC = CONTRACT.read_text(encoding="utf-8")
SRC = (SP / "wcos_dbus.py").read_text(encoding="utf-8")


def section(title: str) -> str:
    return re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", DOC, re.M | re.S)[1]


def rows(title: str) -> list[list[str]]:
    """Table rows of a section, without the header and separator rows."""
    out = [[c.strip() for c in line.strip("|").split("|")] for line in section(title).splitlines() if line.startswith("|")]
    return out[2:]


def interface() -> ET.Element:
    xml = wd.INTROSPECTION[wd.INTROSPECTION.index("<node>"):]
    return next(i for i in ET.fromstring(xml) if i.get("name") == wd.IFACE)


def local_imports(module: str) -> set[str]:
    """Modules from the broker folder that this one imports, at any depth in the file."""
    names = set()
    for node in ast.walk(ast.parse((SP / f"{module}.py").read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.add(node.module.split(".")[0])
    return {n for n in names if (SP / f"{n}.py").is_file()}


class Header(unittest.TestCase):
    def test_fields_and_index(self):
        for field in ("version", "owner", "consumers", "status", "test"):
            self.assertRegex(DOC, rf"\|\s*{field}\s*\|")
        version = re.search(r"\|\s*version\s*\|\s*(\d+)\.(\d+)\s*\|", DOC)
        self.assertEqual(int(version[1]), wd.VERSION, "MAJOR must match the Version property")
        index = (CONTRACT.parent / "README.md").read_text(encoding="utf-8")
        self.assertRegex(index, rf"\(security-broker\.md\) \| {version[1]}\.{version[2]} \|")


class Interface(unittest.TestCase):
    def test_names(self):
        self.assertEqual((wd.NAME, wd.IFACE, wd.PATH), ("org.wcos.Security1", "org.wcos.Security1", "/org/wcos/Security1"))
        for s in (wd.NAME, wd.PATH):
            self.assertIn(f"`{s}`", section("Address"))

    def test_methods_and_signatures(self):
        doc = {r[0].strip("`"): (r[1].strip("`"), r[2].strip("`")) for r in rows("Methods")}
        code = {m.get("name"): tuple("".join(a.get("type") for a in m if a.get("direction") == d) for d in ("in", "out"))
                for m in interface() if m.tag == "method"}
        self.assertEqual(doc, code)

    def test_every_method_is_dispatched_and_nothing_else_is(self):
        self.assertEqual(set(re.findall(r'\(IFACE, "(\w+)"\):', SRC)), {r[0].strip("`") for r in rows("Methods")})

    def test_properties_and_signals(self):
        text = section("Methods")
        props = text[text.index("Properties, all read-only"):text.index("Signals:")]
        signals = text[text.index("Signals:"):]
        for tag, part in (("property", props), ("signal", signals)):
            code = {(e.get("name"), e.get("type") or "".join(a.get("type") for a in e)) for e in interface() if e.tag == tag}
            # a signal with no arguments is written `Name` (no arguments)
            doc = set(re.findall(r"`([A-Z]\w+)` \(`(\w+)`", part)) \
                | {(n, "") for n in re.findall(r"`([A-Z]\w+)` \(no arguments\)", part)}
            self.assertEqual(doc, code)

    def test_callers_match_the_bus_policy(self):
        policy = ET.parse(SP / "dbus" / "org.wcos.Security1.conf").getroot()
        for who in ("user", "group"):
            allowed = {a.get("send_member") for p in policy.findall("policy") if p.get(who) == "wcos-app"
                       for a in p.findall("allow") if a.get("send_interface") == wd.IFACE}
            self.assertEqual(allowed, {r[0].strip("`") for r in rows("Methods") if "wcos-app" in r[3]}, who)
        users = [p for p in policy.findall("policy") if p.get("group") == "wcos-users"]
        self.assertEqual(len(users), 1)
        self.assertEqual([tuple(sorted(e.attrib.items())) for e in users[0]],
                         [(("send_destination", "org.wcos.Security1"), ("send_interface", "org.wcos.Security1"),
                           ("send_member", "GetStatus"), ("send_type", "method_call"))])
        self.assertIn("wcos-users", {r[0].strip(chr(96)): r[3] for r in rows("Methods")}["GetStatus"])
        default = next(p for p in policy.findall("policy") if p.get("context") == "default")
        self.assertIn(wd.NAME, [d.get("send_destination") for d in default.findall("deny")])


class Errors(unittest.TestCase):
    def test_error_names(self):
        self.assertEqual({r[0].strip("`") for r in rows("Errors")}, set(wd.ERRORS))

    def test_every_error_the_source_raises_is_listed(self):
        listed = set(re.findall(r"`(\w+)`", section("Errors")))
        own = set(re.findall(r'ScanError\("(\w+)"', SRC))
        standard = set(re.findall(r'DBUS_ERR \+ "(\w+)"', SRC))
        self.assertTrue(own and standard)
        self.assertEqual(own - set(wd.ERRORS), set())
        self.assertEqual(standard - listed, set())


class Verdicts(unittest.TestCase):
    def test_keys_and_types(self):
        text = section("Verdict")
        keys = dict(re.findall(r"`(\w+)`\s\(`(\w+)`", text[:text.index("| `verdict` |")]))
        sig = re.search(r"sig = \{\*\*REQUIRED_KEYS, (.*?)\}", SRC, re.S)[1]
        self.assertEqual(keys, {**wd.REQUIRED_KEYS, **dict(re.findall(r'"(\w+)": "(\w+)"', sig))})

    def test_not_inspected_values(self):
        import archive_scan
        import wcos_broker
        text = section("Verdict")
        part = text[text.index("Each value appears once:"):text.index("The file may start.")]
        self.assertEqual(tuple(re.findall(r"`(\w+)`", part)), archive_scan.NOT_INSPECTED)
        self.assertEqual(wcos_broker.NOT_INSPECTED, archive_scan.NOT_INSPECTED)

    def test_only_clean_allows(self):
        callers = {r[0].strip("`"): r[2] for r in rows("Verdict")}
        self.assertEqual(set(callers), {"clean", "malicious", "unscannable", "skipped", "error"})
        self.assertEqual([v for v, c in callers.items() if c == "allow"], ["clean"])
        self.assertEqual({v for v in [*callers, "surprise"]
                          if wd.amsi_enrich_verdict({"verdict": v}, "unknown")["allowed"]}, {"clean"})

    def test_reason_codes(self):
        code = set(re.findall(r'reason_code="(\w+)"', SRC))
        broker = (SP / "wcos_broker.py").read_text(encoding="utf-8")
        code |= set(re.findall(r'failed\(label, "(\w+)"', broker + SRC))
        text = section("Verdict")
        listed = set(re.findall(r"`(\w+)`", text[text.index("`reason_code` values"):text.index("Archive codes")]))
        self.assertEqual(listed - {"reason_code", "unscannable", "clean"}, code)

    def test_documented_waits_are_the_defaults(self):
        cfg, text = wd.Config(), section("Failure behaviour")
        for key in ("ready_wait", "engine_timeout"):
            self.assertIn(f"`{key}` ({getattr(cfg, key):g} s)", text)


class Status(unittest.TestCase):
    def test_status_keys_and_types(self):
        B = chr(96)
        doc = {r[0].strip(B): r[1].strip(B) for r in rows("Status (" + B + "GetStatus" + B + ", since 1.1)")}
        self.assertEqual(doc, {"engine": "s", "defs_version": "s", "defs_source": "s",
                               "defs_created" + B + ", " + B + "defs_expires": "t", "detection_record": "s",
                               "detections": "aa{sv}", "detections_total": "t", "detections_dropped": "b",
                               "not_inspected": "aa{sv}", "not_inspected_dropped": "b"})
        cfg = wd.Config()
        self.assertEqual((cfg.status_gids, cfg.status_dir), (set(), "/var/lib/wcos-sec"))
        unit = (SP / "systemd" / "wcos-security-broker.service").read_text(encoding="utf-8")
        self.assertRegex(unit, r"(?m)^StateDirectory=wcos-sec$")
        self.assertRegex(unit, r"(?m)^StateDirectoryMode=0700$")

    def test_status_reply_shape(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            svc = wd.SecurityService(wd.Config(status_dir=d))
            rep = svc.status_variants(svc.status_dict())
        self.assertEqual({k: v.signature for k, v in rep.items()},
                         {"engine": "s", "defs_version": "s", "defs_source": "s", "detection_record": "s",
                          "detections": "aa{sv}", "detections_total": "t", "detections_dropped": "b",
                          "not_inspected": "aa{sv}", "not_inspected_dropped": "b"})
        self.assertEqual(rep["engine"].value, "ready")


class Runtime(unittest.TestCase):
    def test_modules_match_the_imports_and_the_install_list(self):
        text = section("Runtime files")
        para = next(p for p in text.split("\n\n") if p.startswith("`wcos_dbus`,"))
        doc = re.findall(r"`(\w+)`", para)
        need, todo = set(), ["wcos_dbus", "engine_worker"]       # the worker is a separate program
        while todo:
            m = todo.pop()
            if m not in need:
                need.add(m)
                todo += local_imports(m)
        self.assertEqual(set(doc), need)
        installer = (ROOT / "kernel" / "boot" / "install-security.sh").read_text(encoding="utf-8")
        mods = re.search(r'^MODS="([^"]+)"', installer, re.M)[1].split()
        separate = re.findall(r"`(\w+)`", next(p for p in text.split("\n\n") if p.startswith("The same folder may")))
        self.assertEqual(sorted(set(mods) - set(separate)), sorted(doc))
        self.assertEqual(len(mods), len(set(mods)))

    def test_separate_programs_exist_and_match_packaging_manifest(self):
        import json
        text = section("Runtime files")
        separate = set(re.findall(r"`(\w+)`", next(p for p in text.split("\n\n") if p.startswith("The same folder may"))))
        for name in separate:
            self.assertTrue((SP / f"{name}.py").is_file(), name)
        manifest = json.loads((SP / "packaging.json").read_text(encoding="utf-8"))
        for comp in manifest["components"].values():
            for mod in comp["modules"]:
                self.assertIn(mod, separate)


class Launcher(unittest.TestCase):
    """The launcher's client, read as source so that nothing of Compat's runs here."""

    def setUp(self):
        tree = ast.parse((ROOT / "compat" / "launcher" / "wcos_scan.py").read_text(encoding="utf-8"))
        self.const = {}
        for n in tree.body:
            if isinstance(n, ast.Assign):
                try:
                    value = ast.literal_eval(n.value)
                except ValueError:
                    continue
                self.const.update({t.id: value for t in n.targets if isinstance(t, ast.Name)})

    def test_client_agrees_with_the_contract(self):
        c = self.const
        self.assertEqual((c["NAME"], c["OBJ_PATH"]), (wd.NAME, wd.PATH))
        self.assertEqual(c["REQUIRED"], wd.REQUIRED_KEYS)
        self.assertEqual(set(c["VERDICTS"]), {r[0].strip("`") for r in rows("Verdict")})
        self.assertLessEqual(set(c["CONTEXT_KEYS"]), set(wd.CONTEXT_LIMITS))
        text = section("Failure behaviour")
        self.assertIn(f"gives up after {c['SCAN_TIMEOUT']:g} s on each D-Bus call", text)
        self.assertIn(f"for up to {c['NOTREADY_BUDGET']:g} s", text)


if __name__ == "__main__":
    unittest.main()
