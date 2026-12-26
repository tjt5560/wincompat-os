#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: security/scanner-proto/{dbus/,rules/,systemd/} offline SPDX,
JSON/XML/YARA/systemd unit structure, least-privilege sandboxing, DN-0005
defaults, and zero host-path/PII hygiene.
"""

from __future__ import annotations

import configparser
import json
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SP_ROOT = REPO_ROOT / "security/scanner-proto"

COMMENT_CAPABLE_FILES = (
    "security/scanner-proto/dbus/org.wcos.Security1.conf",
    "security/scanner-proto/dbus/org.wcos.Security1.service",
    "security/scanner-proto/rules/wcos-test.yar",
    "security/scanner-proto/systemd/wcos-open-gate.service",
    "security/scanner-proto/systemd/wcos-security-broker.service",
    "security/scanner-proto/systemd/wcos-update-check.path",
    "security/scanner-proto/systemd/wcos-update-check.service",
    "security/scanner-proto/systemd/wcos-update-check.sysusers.conf",
    "security/scanner-proto/systemd/wcos-update-check.timer",
    "security/scanner-proto/systemd/wcos-update-check.tmpfiles.conf",
    "security/scanner-proto/systemd/wcos-update-install.path",
    "security/scanner-proto/systemd/wcos-update-install.service",
)
JSON_FILES = (
    "security/scanner-proto/dbus/broker.example.json",
    "security/scanner-proto/dbus/broker.guest.json",
    "security/scanner-proto/dbus/open-gate.json",
    "security/scanner-proto/rules/hashes.json",
)
SERVICE_UNITS = (
    "wcos-open-gate.service",
    "wcos-security-broker.service",
    "wcos-update-check.service",
    "wcos-update-install.service",
)


def _strict_json_load(path: Path) -> dict:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {path.name}")
            out[k] = v
        return out

    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_dups)
    assert isinstance(data, dict)
    return data


class TestDbusRulesAndSystemdUnitsSpdxSchemaAndSandboxContract(unittest.TestCase):
    def test_all_comment_capable_files_carry_mpl2_spdx_and_zero_host_paths(self) -> None:
        tracked = subprocess.check_output(
            [
                "git",
                "-C",
                str(REPO_ROOT),
                "ls-files",
                "security/scanner-proto/dbus/",
                "security/scanner-proto/rules/",
                "security/scanner-proto/systemd/",
            ],
            text=True,
        ).splitlines()
        self.assertEqual(len(tracked), 16)
        host_token = "/home/" + "box"
        for rel in tracked:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(host_token, text, f"host path leaked in {rel}")
        for rel in COMMENT_CAPABLE_FILES:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                text[:512],
                f"missing MPL-2.0 SPDX header in {rel}",
            )

    def test_dbus_json_xml_and_rules_schema_and_dn0005_defaults(self) -> None:
        for rel in JSON_FILES:
            _strict_json_load(REPO_ROOT / rel)

        open_gate = _strict_json_load(SP_ROOT / "dbus/open-gate.json")
        self.assertIs(open_gate.get("enabled"), False, "DN-0005: open-gate must default to enabled=false")

        conf_xml = ET.fromstring((SP_ROOT / "dbus/org.wcos.Security1.conf").read_text(encoding="utf-8"))
        self.assertEqual(conf_xml.tag, "busconfig")
        conf_text = (SP_ROOT / "dbus/org.wcos.Security1.conf").read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", conf_text)
        self.assertIn("<deny", conf_text)

        svc_text = (SP_ROOT / "dbus/org.wcos.Security1.service").read_text(encoding="utf-8")
        self.assertIn("Name=org.wcos.Security1", svc_text)
        self.assertIn("SystemdService=wcos-security-broker.service", svc_text)

        hashes_data = _strict_json_load(SP_ROOT / "rules/hashes.json")
        sha_map = hashes_data.get("sha256", {})
        self.assertIsInstance(sha_map, dict)
        self.assertGreaterEqual(len(sha_map), 1)
        for digest in sha_map:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

        yar_text = (SP_ROOT / "rules/wcos-test.yar").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"^\s*include\b", yar_text, re.M), "YARA rules must not use include")
        eicar_head = "X5O!P%@AP[4\\PZX54"
        self.assertNotIn(eicar_head, yar_text)
        try:
            import yara  # type: ignore[import-not-found]
        except ImportError:
            pass
        else:
            yara.compile(source=yar_text, includes=False)

    def test_systemd_units_structure_least_privilege_and_json_rs_parity(self) -> None:
        sd_dir = SP_ROOT / "systemd"
        for unit in sorted(sd_dir.iterdir()):
            if unit.suffix in (".service", ".path", ".timer"):
                cp = configparser.ConfigParser(interpolation=None, strict=False)
                cp.read(unit, encoding="utf-8")
                self.assertIn("Unit", cp.sections(), f"missing [Unit] in {unit.name}")
            else:
                lines = [
                    ln.strip()
                    for ln in unit.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                ]
                self.assertGreaterEqual(len(lines), 1, f"empty systemd config {unit.name}")

        for name in SERVICE_UNITS:
            text = (sd_dir / name).read_text(encoding="utf-8")
            self.assertIn("NoNewPrivileges=yes", text, f"missing NoNewPrivileges=yes in {name}")
            self.assertIn("ProtectSystem=strict", text, f"missing ProtectSystem=strict in {name}")
            self.assertIn("PrivateTmp=disconnected", text, f"missing PrivateTmp=disconnected in {name}")
            self.assertRegex(text, r"^ProtectHome=(?:yes|read-only)$" if False else r"(?m)^ProtectHome=(?:yes|read-only)$")
            if name != "wcos-update-check.service":
                self.assertIn("RestrictAddressFamilies=AF_UNIX", text, f"{name} must stay AF_UNIX-only")

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
