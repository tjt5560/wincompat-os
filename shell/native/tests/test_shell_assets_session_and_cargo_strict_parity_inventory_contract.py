#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity inventory guard for tracked Shell desktop, session,
CSS, and Cargo build assets:
- shell/session/applications/*.desktop (including org.wcos.SystemCheck.desktop)
- shell/session/labwc/*.xml (rc.xml, menu.xml)
- shell/mockup/shell.css
- shell/native/Cargo.toml and shell/native/.cargo/config.toml

Verifies valid .desktop/XML/CSS/TOML syntax, MPL-2.0 SPDX headers, offline
vendored Cargo config integrity, System Check launch metadata, and zero
forbidden network URLs or broken Exec/Icon paths. Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import configparser
import os
import re
import subprocess
import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

FORBIDDEN_URL_RE = re.compile(r"https?://", re.IGNORECASE)
FORBIDDEN_EXEC_META_RE = re.compile(r"[;&|`]|\$\(")
FORBIDDEN_SH_NET_RE = re.compile(r"\b(curl|wget|nc|ncat|socat)\b")
FORBIDDEN_PY_NET = {"socket", "urllib", "http", "ftplib", "smtplib", "requests"}


def _git_ls_files(*patterns: str) -> list[Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", *patterns],
        text=True,
    )
    return sorted({REPO / p for p in out.splitlines() if p})


class ShellAssetsSessionAndCargoStrictParityInventoryTests(unittest.TestCase):
    def test_all_tracked_shell_desktop_entries_are_valid_offline_and_system_check_complete(self) -> None:
        desktop_files = _git_ls_files("shell/*.desktop", "shell/**/*.desktop")
        self.assertGreaterEqual(len(desktop_files), 3, "expected >= 3 tracked shell .desktop files")
        by_name: dict[str, configparser.SectionProxy] = {}
        for path in desktop_files:
            rel = path.relative_to(REPO).as_posix()
            raw = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", raw[:200], f"{rel} missing MPL-2.0 SPDX")
            self.assertIsNone(FORBIDDEN_URL_RE.search(raw), f"forbidden URL in {rel}")

            cp = configparser.ConfigParser(interpolation=None, strict=True)
            cp.optionxform = str  # preserve case of Desktop Entry keys
            cp.read_string(raw, source=rel)
            self.assertIn("Desktop Entry", cp, f"{rel} missing [Desktop Entry]")
            entry = cp["Desktop Entry"]
            self.assertEqual(entry.get("Type"), "Application", f"{rel} Type must be Application")
            self.assertTrue(entry.get("Name", "").strip(), f"{rel} missing Name")

            exec_val = entry.get("Exec", "").strip()
            self.assertTrue(exec_val, f"{rel} missing Exec")
            self.assertNotIn("..", exec_val, f"{rel} Exec must not contain '..'")
            self.assertIsNone(FORBIDDEN_EXEC_META_RE.search(exec_val), f"{rel} Exec has shell metacharacters")
            self.assertIsNone(FORBIDDEN_SH_NET_RE.search(exec_val), f"{rel} Exec has network tool")

            icon_val = entry.get("Icon", "").strip()
            self.assertTrue(icon_val, f"{rel} missing Icon")
            self.assertNotIn("..", icon_val, f"{rel} Icon must not contain '..'")
            self.assertFalse(icon_val.startswith("/"), f"{rel} Icon should use theme icon name, not host path")
            by_name[path.name] = entry

        self.assertIn("org.wcos.SystemCheck.desktop", by_name)
        sc = by_name["org.wcos.SystemCheck.desktop"]
        self.assertEqual(sc.get("Name"), "WCOS System Check")
        self.assertEqual(sc.get("Exec"), "/usr/libexec/wcos/wcos-shell --show-system-check")
        self.assertEqual(sc.get("Terminal"), "false")
        self.assertEqual(sc.get("StartupWMClass"), "org.wcos.SystemCheck")
        self.assertEqual(sc.get("X-WCOS-Live-Desktop"), "true")
        self.assertTrue(
            (REPO / "kernel" / "systemd-image" / "wcos-system-check").is_file(),
            "backing launcher kernel/systemd-image/wcos-system-check must exist",
        )

    def test_labwc_xml_configs_parse_cleanly_with_spdx_and_zero_network_urls(self) -> None:
        xml_files = [
            p for p in _git_ls_files("shell/session/labwc/*.xml")
            if "/vendor/" not in p.as_posix()
        ]
        names = {p.name for p in xml_files}
        self.assertIn("rc.xml", names)
        self.assertIn("menu.xml", names)
        for path in xml_files:
            rel = path.relative_to(REPO).as_posix()
            raw = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", raw[:300], f"{rel} missing MPL-2.0 SPDX")
            self.assertIsNone(FORBIDDEN_URL_RE.search(raw), f"forbidden URL in {rel}")
            root = ET.fromstring(raw)
            for elem in root.iter():
                tag = elem.tag.split("}")[-1].lower()
                if tag in ("command", "execute") and elem.text:
                    self.assertIsNone(
                        FORBIDDEN_SH_NET_RE.search(elem.text),
                        f"forbidden network command in {rel}: {elem.text!r}",
                    )

    def test_shell_mockup_css_has_spdx_balanced_braces_and_zero_network_urls(self) -> None:
        css_files = [
            p for p in _git_ls_files("shell/*.css", "shell/**/*.css")
            if "/vendor/" not in p.as_posix()
        ]
        self.assertTrue(any(p.name == "shell.css" for p in css_files))
        for path in css_files:
            rel = path.relative_to(REPO).as_posix()
            raw = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", raw[:300], f"{rel} missing MPL-2.0 SPDX")
            self.assertIsNone(FORBIDDEN_URL_RE.search(raw), f"forbidden URL in {rel}")
            stripped = re.sub(r"/\*.*?\*/", "", raw, flags=re.S)
            self.assertNotIn("@import", stripped, f"forbidden @import in {rel}")
            depth = 0
            for ch in stripped:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    self.assertGreaterEqual(depth, 0, f"unmatched '}}' in {rel}")
            self.assertEqual(depth, 0, f"unclosed '{{' in {rel}")

    def test_shell_native_cargo_toml_and_offline_vendor_config_integrity(self) -> None:
        native = REPO / "shell" / "native"
        cargo_toml_path = native / "Cargo.toml"
        cargo_cfg_path = native / ".cargo" / "config.toml"

        cargo_raw = cargo_toml_path.read_text(encoding="utf-8")
        cfg_raw = cargo_cfg_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", cargo_raw[:200])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", cfg_raw[:200])
        self.assertIsNone(FORBIDDEN_URL_RE.search(cargo_raw))
        self.assertIsNone(FORBIDDEN_URL_RE.search(cfg_raw))

        cargo = tomllib.loads(cargo_raw)
        cfg = tomllib.loads(cfg_raw)

        pkg = cargo.get("package", {})
        self.assertEqual(pkg.get("name"), "wcos-shell")
        self.assertIs(pkg.get("publish"), False)
        self.assertEqual(pkg.get("license"), "MPL-2.0")

        lib_path = cargo.get("lib", {}).get("path")
        self.assertTrue(lib_path and (native / lib_path).is_file(), f"missing lib path {lib_path!r}")
        for bin_entry in cargo.get("bin", []):
            bpath = bin_entry.get("path")
            self.assertTrue(bpath and (native / bpath).is_file(), f"missing bin path {bpath!r}")
        self.assertTrue((native / "src" / "bin" / "wcos-explorer.rs").is_file())

        deps = cargo.get("dependencies", {})
        self.assertTrue(deps, "expected pinned dependencies in Cargo.toml")
        for dep_name, spec in deps.items():
            if isinstance(spec, str):
                self.assertTrue(spec.startswith("="), f"dependency {dep_name} must be exact-pinned: {spec!r}")
            elif isinstance(spec, dict):
                self.assertNotIn("git", spec, f"dependency {dep_name} must not use git")
                ver = spec.get("version", "")
                self.assertTrue(ver.startswith("="), f"dependency {dep_name} must be exact-pinned: {ver!r}")

        src_cfg = cfg.get("source", {})
        self.assertEqual(src_cfg.get("crates-io", {}).get("replace-with"), "vendored-sources")
        vendor_dir = src_cfg.get("vendored-sources", {}).get("directory")
        self.assertEqual(vendor_dir, "vendor")
        self.assertTrue((native / vendor_dir).is_dir(), "vendored-sources directory must exist")
        self.assertEqual(
            cfg.get("build", {}).get("rustflags"),
            ["-l", "dylib=gtk4-layer-shell"],
        )

    def test_inventory_guard_itself_is_executable_and_offline(self) -> None:
        me = Path(__file__)
        self.assertTrue(os.access(me, os.X_OK), "inventory guard must be executable")
        tree = ast.parse(me.read_text(encoding="utf-8"), filename=str(me))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_NET)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_NET)


if __name__ == "__main__":
    unittest.main()
