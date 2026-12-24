#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for security/firewall/guest/ and security/scanner-proto/dbus/.

Validates:
  1. D-Bus XML policy (org.wcos.Security1.conf) and service activation unit
     (org.wcos.Security1.service): valid XML/INI, bus-name parity, strict
     default-deny, least-privilege wcos-app/wcos-users rules.
  2. D-Bus JSON configs (broker.example.json, broker.guest.json, open-gate.json):
     valid JSON, fail-closed defaults (empty example allowlists, open-gate
     disabled by default, matching gate_socket path).
  3. security/firewall/guest/ scripts (boot.sh, build.sh, common.sh, gen.sh,
     init, parse-result.sh, preflight.sh, README.md): shell syntax, SPDX,
     EXPECTED_PASSED parity, policy inventory, exit codes 3/77.
  4. parse-result.sh fail-closed verdict checks on synthetic logs and fwprobe.c
     subcommand/hygiene checks.
  5. Zero-network invariants across all covered files and AST check on this test.
"""

from __future__ import annotations

import ast
import configparser
import json
import re
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

DBUS_DIR = PROTO_DIR / "dbus"
FW_GUEST_DIR = REPO_ROOT / "security" / "firewall" / "guest"

BUS_NAME = "org.wcos.Security1"
DBUS_DTD_URI = "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd"

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
}


class FirewallGuestAndDbusConfigContractTests(unittest.TestCase):
    def test_dbus_xml_policy_and_service_parity(self) -> None:
        conf_path = DBUS_DIR / "org.wcos.Security1.conf"
        svc_path = DBUS_DIR / "org.wcos.Security1.service"
        self.assertTrue(conf_path.is_file())
        self.assertTrue(svc_path.is_file())

        raw_xml = conf_path.read_text(encoding="utf-8")
        self.assertIn(DBUS_DTD_URI, raw_xml)
        stripped_xml = re.sub(r"<!DOCTYPE[^>]+>", "", raw_xml, count=1)
        root = ET.fromstring(stripped_xml)
        self.assertEqual(root.tag, "busconfig")

        policies = root.findall("policy")
        self.assertGreaterEqual(len(policies), 5)

        default_pols = [p for p in policies if p.attrib.get("context") == "default"]
        self.assertEqual(len(default_pols), 1)
        denies = default_pols[0].findall("deny")
        self.assertTrue(any(d.attrib.get("own") == BUS_NAME for d in denies))
        self.assertTrue(any(d.attrib.get("send_destination") == BUS_NAME for d in denies))
        self.assertEqual(default_pols[0].findall("allow"), [])

        root_pols = [p for p in policies if p.attrib.get("user") == "root"]
        self.assertEqual(len(root_pols), 1)
        self.assertTrue(
            any(a.attrib.get("own") == BUS_NAME for a in root_pols[0].findall("allow"))
        )

        expected_app_members = {
            (BUS_NAME, "Scan"),
            ("org.freedesktop.DBus.Properties", "Get"),
            ("org.freedesktop.DBus.Properties", "GetAll"),
        }
        for attr in ("user", "group"):
            app_pols = [p for p in policies if p.attrib.get(attr) == "wcos-app"]
            self.assertEqual(len(app_pols), 1, f"missing wcos-app {attr} policy")
            allows = app_pols[0].findall("allow")
            self.assertFalse(any("own" in a.attrib for a in allows))
            got = {
                (a.attrib.get("send_interface"), a.attrib.get("send_member"))
                for a in allows
            }
            self.assertEqual(got, expected_app_members)
            for a in allows:
                self.assertEqual(a.attrib.get("send_destination"), BUS_NAME)
                self.assertEqual(a.attrib.get("send_type"), "method_call")

        users_pols = [p for p in policies if p.attrib.get("group") == "wcos-users"]
        self.assertEqual(len(users_pols), 1)
        u_allows = users_pols[0].findall("allow")
        self.assertEqual(len(u_allows), 1)
        self.assertEqual(u_allows[0].attrib.get("send_destination"), BUS_NAME)
        self.assertEqual(u_allows[0].attrib.get("send_interface"), BUS_NAME)
        self.assertEqual(u_allows[0].attrib.get("send_member"), "GetStatus")
        self.assertEqual(u_allows[0].attrib.get("send_type"), "method_call")

        svc_raw = svc_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", svc_raw[:120])
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str  # type: ignore[assignment]
        cp.read_string(svc_raw)
        self.assertIn("D-BUS Service", cp)
        sec = cp["D-BUS Service"]
        self.assertEqual(sec["Name"], BUS_NAME)
        self.assertEqual(sec["Exec"], "/bin/false")
        self.assertEqual(sec["User"], "root")
        self.assertEqual(sec["SystemdService"], "wcos-security-broker.service")
        self.assertTrue((PROTO_DIR / "systemd" / sec["SystemdService"]).is_file())

    def test_dbus_json_configs_schema_and_fail_closed_defaults(self) -> None:
        example = json.loads((DBUS_DIR / "broker.example.json").read_text(encoding="utf-8"))
        guest = json.loads((DBUS_DIR / "broker.guest.json").read_text(encoding="utf-8"))
        gate = json.loads((DBUS_DIR / "open-gate.json").read_text(encoding="utf-8"))

        # broker.example.json: fail-closed empty allowlists
        self.assertEqual(example["allow_uids"], [])
        self.assertEqual(example["allow_gids"], [])
        self.assertEqual(example["max_file_size"], 268435456)
        self.assertEqual(example["max_pending"], 8)
        self.assertGreater(example["queue_timeout"], 0)
        self.assertGreater(example["ready_wait"], 0)
        self.assertGreater(example["engine_timeout"], 0)
        self.assertGreater(example["cache_entries"], 0)

        # broker.guest.json: non-root wcos-app gid only, absolute paths
        self.assertEqual(guest["allow_uids"], [])
        self.assertEqual(guest["allow_gids"], [1001])
        self.assertNotIn(0, guest["allow_gids"])
        self.assertEqual(guest["max_file_size"], example["max_file_size"])
        self.assertEqual(guest["max_pending"], example["max_pending"])
        for k in ("defs_store_dir", "defs_keys_dir", "gate_socket"):
            self.assertTrue(guest[k].startswith("/"), f"{k} must be absolute")

        # open-gate.json: DN-0005 fail-closed disabled by default + socket parity
        self.assertIs(gate["enabled"], False)
        self.assertEqual(gate["broker_socket"], guest["gate_socket"])
        self.assertEqual(gate["slice_name"], "wcos.slice")
        self.assertIn("/var/wcos-data", gate["mark_paths"])
        self.assertEqual(gate["system_root"], "/")
        self.assertTrue(gate["pending_file"].startswith("/run/wcos-sec/"))
        self.assertGreater(gate["deadline_s"], 0)
        self.assertGreater(gate["cache_entries"], 0)
        self.assertGreater(gate["max_bg_scans"], 0)

    def test_firewall_guest_shell_scripts_syntax_spdx_and_contracts(self) -> None:
        bash_scripts = (
            "boot.sh",
            "build.sh",
            "common.sh",
            "gen.sh",
            "parse-result.sh",
            "preflight.sh",
        )
        for name in bash_scripts:
            p = FW_GUEST_DIR / name
            self.assertTrue(p.is_file(), f"missing {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], name)
            res = subprocess.run(
                ["bash", "-n", str(p)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, f"bash -n {name}: {res.stderr}")

        init_path = FW_GUEST_DIR / "init"
        self.assertTrue(init_path.is_file())
        sh_res = subprocess.run(
            ["sh", "-n", str(init_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(sh_res.returncode, 0, f"sh -n init: {sh_res.stderr}")
        init_txt = init_path.read_text(encoding="utf-8")
        self.assertIn("FWCHECK-DONE", init_txt)
        self.assertIn("FWCHECK summary:", init_txt)

        common_txt = (FW_GUEST_DIR / "common.sh").read_text(encoding="utf-8")
        m = re.search(r"^EXPECTED_PASSED=(\d+)$", common_txt, re.MULTILINE)
        self.assertIsNotNone(m)
        expected_passed = int(m.group(1))
        self.assertEqual(expected_passed, 53)

        readme_txt = (FW_GUEST_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"FWCHECK summary: {expected_passed} passed, 0 failed", readme_txt)

        preflight_txt = (FW_GUEST_DIR / "preflight.sh").read_text(encoding="utf-8")
        self.assertIn("exit 3", preflight_txt)
        self.assertIn("exit 77", preflight_txt)

        boot_txt = (FW_GUEST_DIR / "boot.sh").read_text(encoding="utf-8")
        self.assertIn("-nographic -no-reboot", boot_txt)
        self.assertIn("hostfwd=udp:127.0.0.1:47123-:6000", boot_txt)

        gen_txt = (FW_GUEST_DIR / "gen.sh").read_text(encoding="utf-8")
        for pol in ("allow", "deny", "denyunset", "bad", "wsallow", "wstest"):
            self.assertIn(pol, gen_txt)
            self.assertTrue(
                (FW_GUEST_DIR / "policies" / f"{pol}.toml").is_file(),
                f"missing policies/{pol}.toml",
            )
        self.assertIn("generate-fallback", gen_txt)

    def test_firewall_guest_parse_result_and_fwprobe_contract(self) -> None:
        parser = FW_GUEST_DIR / "parse-result.sh"
        with tempfile.TemporaryDirectory(prefix="wcos-fw-parse-") as td:
            tdir = Path(td)

            ok_log = tdir / "ok.log"
            ok_log.write_text(
                "FWCHECK start\n"
                "FWCHECK summary: 53 passed, 0 failed, 0 skipped\n"
                "FWCHECK-DONE\n",
                encoding="utf-8",
            )
            r_ok = subprocess.run(
                ["bash", str(parser), str(ok_log)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("RESULT: PASS", r_ok.stdout)

            fail_log = tdir / "fail.log"
            fail_log.write_text(
                "FWCHECK summary: 52 passed, 1 failed, 0 skipped\n"
                "FWCHECK-DONE\n",
                encoding="utf-8",
            )
            r_fail = subprocess.run(
                ["bash", str(parser), str(fail_log)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(r_fail.returncode, 1)
            self.assertIn("RESULT: FAIL", r_fail.stdout)

            trunc_log = tdir / "trunc.log"
            trunc_log.write_text(
                "FWCHECK summary: 53 passed, 0 failed, 0 skipped\n",
                encoding="utf-8",
            )
            r_trunc = subprocess.run(
                ["bash", str(parser), str(trunc_log)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(r_trunc.returncode, 1)
            self.assertIn("FWCHECK-DONE missing", r_trunc.stdout)

            r_missing = subprocess.run(
                ["bash", str(parser), str(tdir / "missing.log")],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(r_missing.returncode, 1)

        fwprobe_c = FW_GUEST_DIR / "fwprobe.c"
        self.assertTrue(fwprobe_c.is_file())
        c_src = fwprobe_c.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", c_src[:120])
        self.assertEqual(c_src.count("{"), c_src.count("}"))
        self.assertEqual(c_src.count("("), c_src.count(")"))
        for cmd in ("udpsend", "udprecv", "tcpconnect"):
            self.assertIn(cmd, c_src)
        for banned in ("system(", "popen(", "getaddrinfo", "gethostbyname", "http://", "https://"):
            self.assertNotIn(banned, c_src)

    def test_zero_network_invariants_and_ast(self) -> None:
        files_to_scan = [
            DBUS_DIR / "org.wcos.Security1.conf",
            DBUS_DIR / "org.wcos.Security1.service",
            DBUS_DIR / "broker.example.json",
            DBUS_DIR / "broker.guest.json",
            DBUS_DIR / "open-gate.json",
            FW_GUEST_DIR / "boot.sh",
            FW_GUEST_DIR / "build.sh",
            FW_GUEST_DIR / "common.sh",
            FW_GUEST_DIR / "fwprobe.c",
            FW_GUEST_DIR / "gen.sh",
            FW_GUEST_DIR / "init",
            FW_GUEST_DIR / "parse-result.sh",
            FW_GUEST_DIR / "preflight.sh",
            FW_GUEST_DIR / "README.md",
        ]
        net_tool_rx = re.compile(r"\b(?:curl|wget|apt-get|pip3?|git\s+clone|ssh|scp)\b")
        for p in files_to_scan:
            txt = p.read_text(encoding="utf-8")
            cleaned = txt.replace(DBUS_DTD_URI, "")
            self.assertNotIn("http://", cleaned, str(p))
            self.assertNotIn("https://", cleaned, str(p))
            self.assertIsNone(net_tool_rx.search(cleaned), f"network tool reference in {p}")

        self_path = Path(__file__).resolve()
        self_src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_src[:120])
        tree = ast.parse(self_src, filename=str(self_path))
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                    found.append(node.module)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
