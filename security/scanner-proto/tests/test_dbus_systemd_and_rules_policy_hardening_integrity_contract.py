#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract audit for security/scanner-proto/{dbus,systemd,rules}/.

Verifies:
  1. org.wcos.Security1.conf least-privilege D-Bus policy, bus activation
     service, broker JSON defaults, and DN-0005 open-gate disabled-by-default.
  2. systemd unit hardening across wcos-*.service, *.path, *.timer,
     *.sysusers.conf, and *.tmpfiles.conf (including AF_UNIX-only isolation on
     non-downloader units and unprivileged execution on wcos-update-check).
  3. YARA and SHA-256 rule integrity under rules/ (offline compilation with
     includes=False, no self-matching, no raw EICAR committed, runtime match
     parity for synthesized EICAR and harmless marker).
  4. 100% MPL-2.0 SPDX coverage across all comment-capable files, zero
     hardcoded telemetry/network endpoints (outside the standard XML DTD URI),
     zero personal/host paths, and json.rs byte parity.

Self-contained, zero PYTHONPATH, zero network, zero QEMU.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import re
import shlex
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
DBUS_DIR = PROTO_DIR / "dbus"
SYSTEMD_DIR = PROTO_DIR / "systemd"
RULES_DIR = PROTO_DIR / "rules"

ALLOWED_DTD_URI = "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>]+", re.IGNORECASE)
TELEMETRY_WORDS_RE = re.compile(
    r"\b(?:telemetry|analytics|sentry|posthog|mixpanel|amplitude|datadog|segment\.io)\b",
    re.IGNORECASE,
)
PERSONAL_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/root(?:/|\b)|[A-Za-z]:\\+Users\\+)",
    re.IGNORECASE,
)


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string(path.read_text(encoding="utf-8"))
    return cp


def _runtime_eicar_bytes() -> bytes:
    """Assemble the standard harmless EICAR test string at runtime."""
    parts = (
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    )
    return "".join(parts).encode("ascii")


def _runtime_synthetic_marker_bytes() -> bytes:
    """Assemble the harmless WCOS synthetic marker at runtime."""
    parts = ("WCOS-", "SYNTHETIC-", "MALWARE-", "MARKER-", "TEST")
    return "".join(parts).encode("ascii")


class DbusSystemdAndRulesPolicyHardeningIntegrityContractTests(unittest.TestCase):
    def test_dbus_policy_least_privilege_and_config_defaults(self) -> None:
        conf_path = DBUS_DIR / "org.wcos.Security1.conf"
        self.assertTrue(conf_path.is_file(), f"missing {conf_path}")
        root = ET.parse(conf_path).getroot()
        self.assertEqual(root.tag, "busconfig")

        policies: dict[tuple[str, str], list[ET.Element]] = {}
        for pol in root.findall("policy"):
            if "context" in pol.attrib:
                key = ("context", pol.attrib["context"])
            elif "user" in pol.attrib:
                key = ("user", pol.attrib["user"])
            elif "group" in pol.attrib:
                key = ("group", pol.attrib["group"])
            else:
                self.fail(f"unexpected <policy> attributes: {pol.attrib}")
            policies[key] = list(pol)

        # Default policy: strict deny, zero allows.
        default_rules = policies.get(("context", "default"))
        self.assertIsNotNone(default_rules, "missing context=default policy")
        assert default_rules is not None
        self.assertTrue(all(el.tag == "deny" for el in default_rules))
        denied = {(el.attrib.get("own"), el.attrib.get("send_destination")) for el in default_rules}
        self.assertIn(("org.wcos.Security1", None), denied)
        self.assertIn((None, "org.wcos.Security1"), denied)

        # Root owns the bus name and may call the broker.
        root_rules = policies.get(("user", "root"))
        self.assertIsNotNone(root_rules, "missing user=root policy")
        assert root_rules is not None
        self.assertTrue(any(el.tag == "allow" and el.attrib.get("own") == "org.wcos.Security1" for el in root_rules))

        # wcos-app user and group: Scan + Properties.{Get,GetAll} only, method_call only.
        expected_app_allows = {
            ("org.wcos.Security1", "org.wcos.Security1", "Scan", "method_call"),
            ("org.wcos.Security1", "org.freedesktop.DBus.Properties", "Get", "method_call"),
            ("org.wcos.Security1", "org.freedesktop.DBus.Properties", "GetAll", "method_call"),
        }
        for key in (("group", "wcos-app"), ("user", "wcos-app")):
            rules = policies.get(key)
            self.assertIsNotNone(rules, f"missing policy {key}")
            assert rules is not None
            self.assertTrue(all(el.tag == "allow" and "own" not in el.attrib for el in rules))
            got = {
                (
                    el.attrib.get("send_destination"),
                    el.attrib.get("send_interface"),
                    el.attrib.get("send_member"),
                    el.attrib.get("send_type"),
                )
                for el in rules
            }
            self.assertEqual(got, expected_app_allows, f"unexpected allows for {key}: {got}")

        # wcos-users group: GetStatus only, method_call only.
        users_rules = policies.get(("group", "wcos-users"))
        self.assertIsNotNone(users_rules, "missing group=wcos-users policy")
        assert users_rules is not None
        got_users = {
            (
                el.attrib.get("send_destination"),
                el.attrib.get("send_interface"),
                el.attrib.get("send_member"),
                el.attrib.get("send_type"),
            )
            for el in users_rules
        }
        self.assertEqual(
            got_users,
            {("org.wcos.Security1", "org.wcos.Security1", "GetStatus", "method_call")},
        )

        # Bus activation service file
        svc_cp = _parse_unit(DBUS_DIR / "org.wcos.Security1.service")
        self.assertEqual(svc_cp.get("D-BUS Service", "Name"), "org.wcos.Security1")
        self.assertEqual(svc_cp.get("D-BUS Service", "Exec"), "/bin/false")
        self.assertEqual(svc_cp.get("D-BUS Service", "User"), "root")
        self.assertEqual(svc_cp.get("D-BUS Service", "SystemdService"), "wcos-security-broker.service")

        # Broker configs: bounded limits, never allow uid 0 in allow_uids
        for fname in ("broker.example.json", "broker.guest.json"):
            cfg = json.loads((DBUS_DIR / fname).read_text(encoding="utf-8"))
            self.assertIsInstance(cfg["allow_uids"], list)
            self.assertNotIn(0, cfg["allow_uids"], f"uid 0 must not be in allow_uids ({fname})")
            self.assertGreater(cfg["max_file_size"], 0)
            self.assertLessEqual(cfg["max_file_size"], 256 * 1024 * 1024)
            self.assertGreater(cfg["max_pending"], 0)
            self.assertGreater(cfg["queue_timeout"], 0)
            self.assertGreater(cfg["engine_timeout"], 0)
            self.assertGreater(cfg["cache_entries"], 0)

        guest_cfg = json.loads((DBUS_DIR / "broker.guest.json").read_text(encoding="utf-8"))
        self.assertEqual(guest_cfg.get("gate_socket"), "/run/wcos-sec/gate.sock")

        # DN-0005 open-gate.json: disabled by default, bounded settings
        gate_cfg = json.loads((DBUS_DIR / "open-gate.json").read_text(encoding="utf-8"))
        self.assertIs(gate_cfg.get("enabled"), False, "DN-0005 open-gate must default to enabled=false")
        self.assertEqual(gate_cfg.get("broker_socket"), "/run/wcos-sec/gate.sock")
        self.assertEqual(gate_cfg.get("slice_name"), "wcos.slice")
        self.assertGreater(gate_cfg.get("deadline_s", 0), 0)
        self.assertGreater(gate_cfg.get("cache_entries", 0), 0)
        self.assertGreater(gate_cfg.get("max_bg_scans", 0), 0)

    def test_systemd_unit_hardening_and_cross_unit_parity(self) -> None:
        service_units = {
            "wcos-security-broker.service": _parse_unit(SYSTEMD_DIR / "wcos-security-broker.service"),
            "wcos-open-gate.service": _parse_unit(SYSTEMD_DIR / "wcos-open-gate.service"),
            "wcos-update-check.service": _parse_unit(SYSTEMD_DIR / "wcos-update-check.service"),
            "wcos-update-install.service": _parse_unit(SYSTEMD_DIR / "wcos-update-install.service"),
        }

        for name, cp in service_units.items():
            self.assertEqual(cp.get("Service", "Slice"), "system.slice", name)
            self.assertEqual(cp.get("Service", "NoNewPrivileges"), "yes", name)
            self.assertEqual(cp.get("Service", "ProtectSystem"), "strict", name)
            self.assertIn(cp.get("Service", "ProtectHome"), ("yes", "read-only"), name)
            self.assertEqual(cp.get("Service", "PrivateTmp"), "disconnected", name)
            self.assertEqual(cp.get("Service", "LockPersonality"), "yes", name)
            self.assertEqual(cp.get("Service", "RestrictRealtime"), "yes", name)
            self.assertEqual(cp.get("Service", "SystemCallArchitectures"), "native", name)
            self.assertEqual(cp.get("Service", "MemoryDenyWriteExecute"), "yes", name)
            af = cp.get("Service", "RestrictAddressFamilies")
            if name == "wcos-update-check.service":
                self.assertEqual(cp.get("Service", "User"), "wcos-update")
                self.assertEqual(cp.get("Service", "CapabilityBoundingSet"), "")
                self.assertEqual(cp.get("Service", "PrivateDevices"), "yes")
                self.assertEqual(cp.get("Service", "RestrictNamespaces"), "yes")
                self.assertEqual(cp.get("Service", "StateDirectoryMode"), "0750")
                self.assertIn(" -I -B ", cp.get("Service", "ExecStart"))
                self.assertIn("AF_INET", af)
            else:
                self.assertEqual(af, "AF_UNIX", f"{name} must be AF_UNIX-only, got {af!r}")

        # Kernel/cgroup/clock/hostname/SUID hardening on broker, update-check, update-install
        for name in (
            "wcos-security-broker.service",
            "wcos-update-check.service",
            "wcos-update-install.service",
        ):
            cp = service_units[name]
            for opt in (
                "ProtectKernelTunables",
                "ProtectKernelModules",
                "ProtectKernelLogs",
                "ProtectControlGroups",
                "ProtectClock",
                "ProtectHostname",
                "RestrictSUIDSGID",
            ):
                self.assertEqual(cp.get("Service", opt), "yes", f"{name}: {opt}")

        # Broker-specific fail-closed supervision and modes
        broker = service_units["wcos-security-broker.service"]
        self.assertEqual(broker.get("Service", "Type"), "dbus")
        self.assertEqual(broker.get("Service", "BusName"), "org.wcos.Security1")
        self.assertEqual(broker.get("Service", "Restart"), "on-failure")
        self.assertEqual(broker.get("Unit", "StartLimitBurst"), "5")
        self.assertEqual(broker.get("Service", "UMask"), "0077")
        self.assertEqual(broker.get("Service", "StateDirectoryMode"), "0700")
        self.assertEqual(broker.get("Service", "RuntimeDirectoryMode"), "0700")
        self.assertIn(" -B ", broker.get("Service", "ExecStart"))
        self.assertEqual(broker.get("Install", "Alias"), "dbus-org.wcos.Security1.service")

        # Open-gate capability ceiling
        gate = service_units["wcos-open-gate.service"]
        self.assertEqual(
            set(gate.get("Service", "CapabilityBoundingSet").split()),
            {"CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH"},
        )
        self.assertEqual(gate.get("Service", "AmbientCapabilities"), "")
        self.assertEqual(gate.get("Service", "PrivateDevices"), "yes")
        self.assertEqual(gate.get("Service", "RuntimeDirectoryMode"), "0700")

        # Update-install runs isolated python3 -I -B with no network
        inst = service_units["wcos-update-install.service"]
        self.assertEqual(inst.get("Service", "StateDirectoryMode"), "0750")
        self.assertIn(" -I -B ", inst.get("Service", "ExecStart"))

        # .path units, .timer unit, sysusers, tmpfiles
        chk_path = _parse_unit(SYSTEMD_DIR / "wcos-update-check.path")
        self.assertEqual(chk_path.get("Path", "PathExists"), "/var/lib/wcos-update-setting/requested")
        self.assertEqual(chk_path.get("Install", "WantedBy"), "paths.target")

        inst_path = _parse_unit(SYSTEMD_DIR / "wcos-update-install.path")
        self.assertEqual(inst_path.get("Path", "PathExists"), "/var/lib/wcos-update-check/ready")
        self.assertEqual(inst_path.get("Install", "WantedBy"), "paths.target")

        timer = _parse_unit(SYSTEMD_DIR / "wcos-update-check.timer")
        self.assertTrue(timer.get("Timer", "RandomizedDelaySec"))
        self.assertEqual(timer.get("Install", "WantedBy"), "timers.target")

        sysusers_lines = [
            ln.strip()
            for ln in (SYSTEMD_DIR / "wcos-update-check.sysusers.conf").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(sysusers_lines), 1)
        toks = shlex.split(sysusers_lines[0])
        self.assertEqual(toks[:3], ["u", "wcos-update", "-"])

        tmpfiles_lines = [
            ln.strip()
            for ln in (SYSTEMD_DIR / "wcos-update-check.tmpfiles.conf").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(tmpfiles_lines), 4)
        for ln in tmpfiles_lines:
            parts = ln.split()
            self.assertEqual(parts[0], "d", f"unexpected tmpfiles type in {ln!r}")
            mode_int = int(parts[2], 8)
            self.assertEqual(mode_int & 0o002, 0, f"world-writable mode in tmpfiles: {ln!r}")

    def test_rules_integrity_yara_compilation_and_offline_matching(self) -> None:
        hashes_path = RULES_DIR / "hashes.json"
        yar_path = RULES_DIR / "wcos-test.yar"
        self.assertTrue(hashes_path.is_file())
        self.assertTrue(yar_path.is_file())

        eicar_bytes = _runtime_eicar_bytes()
        eicar_sha256 = hashlib.sha256(eicar_bytes).hexdigest()
        marker_bytes = _runtime_synthetic_marker_bytes()

        # hashes.json schema & integrity
        hashes_raw = hashes_path.read_text(encoding="utf-8")
        self.assertNotIn(eicar_bytes.decode("ascii"), hashes_raw)
        hashes_obj = json.loads(hashes_raw)
        self.assertEqual(hashes_obj.get("format"), "wcos-hash-list-v1")
        sha_map = hashes_obj.get("sha256")
        self.assertIsInstance(sha_map, dict)
        self.assertGreater(len(sha_map), 0)
        for digest, label in sha_map.items():
            self.assertRegex(digest, SHA256_HEX_RE, f"invalid sha256 key: {digest!r}")
            self.assertIsInstance(label, str)
            self.assertTrue(label.strip())
        self.assertIn(eicar_sha256, sha_map)

        # wcos-test.yar content hygiene: no raw EICAR, no raw marker, no include directives
        yar_raw = yar_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", yar_raw)
        self.assertNotIn(eicar_bytes.decode("ascii"), yar_raw)
        self.assertNotIn(marker_bytes[:-4].decode("ascii"), yar_raw)
        self.assertNotRegex(yar_raw, re.compile(r"^\s*include\s+", re.MULTILINE))

        # Offline YARA compile (includes=False) and matching checks
        import yara  # type: ignore[import-not-found]

        compiled = yara.compile(filepath=str(yar_path), includes=False)
        self.assertEqual(compiled.match(data=yar_raw.encode("utf-8")), [], "wcos-test.yar must not match itself")
        self.assertEqual(compiled.match(data=b"ordinary benign payload\n"), [])

        eicar_matches = {m.rule for m in compiled.match(data=eicar_bytes)}
        self.assertIn("WCOS_EICAR_Test_File", eicar_matches)

        marker_matches = {m.rule for m in compiled.match(data=marker_bytes)}
        self.assertIn("WCOS_Synthetic_Test_Marker", marker_matches)

    def test_spdx_zero_telemetry_endpoints_and_privacy_parity(self) -> None:
        all_files = sorted(
            p
            for d in (DBUS_DIR, SYSTEMD_DIR, RULES_DIR)
            for p in d.iterdir()
            if p.is_file()
        )
        self.assertEqual(len(all_files), 16, f"unexpected file count: {[p.name for p in all_files]}")

        for path in all_files:
            text = path.read_text(encoding="utf-8")
            # Every comment-capable (non-JSON) file must carry MPL-2.0 SPDX.
            if path.suffix != ".json":
                self.assertIn(
                    "SPDX-License-Identifier: MPL-2.0",
                    text[:512],
                    f"missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
                )

            # No network/telemetry URLs except the standard freedesktop D-Bus DTD URI.
            urls = [u for u in URL_RE.findall(text) if u != ALLOWED_DTD_URI]
            self.assertEqual(urls, [], f"unexpected URL(s) in {path.relative_to(REPO_ROOT)}: {urls}")
            self.assertIsNone(
                TELEMETRY_WORDS_RE.search(text),
                f"unexpected telemetry/analytics reference in {path.relative_to(REPO_ROOT)}",
            )
            self.assertIsNone(
                PERSONAL_PATH_RE.search(text),
                f"unexpected personal/host path in {path.relative_to(REPO_ROOT)}",
            )

        # Confirm json.rs byte parity remains untouched.
        sec_json_rs = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        shell_json_rs = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        self.assertEqual(sec_json_rs.read_bytes(), shell_json_rs.read_bytes())


if __name__ == "__main__":
    unittest.main()
