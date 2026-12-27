#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/native manifests/notices and shell/session.

Locks:
1. shell/native/Cargo.toml, Cargo.lock, build.rs, and .cargo/config.toml
   offline vendored-build reproducibility and exact dependency pinning.
2. shell/native/THIRD_PARTY_NOTICES.md and shell/native/README.md SPDX,
   link integrity, privacy hygiene, and 100% vendored-crate notice &
   docs/LICENSE_ALLOWLIST.md coverage.
3. shell/session/applications/*.desktop, labwc/{rc,menu}.xml, and
   wcos-desktop-session fail-closed offline invariants, CLI flag parity
   with shell/native/src/main.rs, and case-insensitive PII path scrubbing.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tomllib
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_NATIVE = REPO_ROOT / "shell" / "native"
SHELL_SESSION = REPO_ROOT / "shell" / "session"

HOST_PII_RE = re.compile(
    r"(/workspace/|/home/box\b)",
    re.IGNORECASE,
)


class ShellNativeManifestNoticesAndSessionParityContractTest(unittest.TestCase):
    def test_cargo_manifest_lock_vendor_and_build_rs_offline_parity(self) -> None:
        cargo_toml = SHELL_NATIVE / "Cargo.toml"
        cargo_lock = SHELL_NATIVE / "Cargo.lock"
        build_rs = SHELL_NATIVE / "build.rs"
        vendor_dir = SHELL_NATIVE / "vendor"

        toml_txt = cargo_toml.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", toml_txt[:200])
        manifest = tomllib.loads(toml_txt)
        pkg = manifest["package"]
        self.assertFalse(pkg.get("publish", True))
        self.assertEqual(pkg.get("license"), "MPL-2.0")
        self.assertTrue(pkg.get("rust-version"))

        lock = tomllib.loads(cargo_lock.read_text(encoding="utf-8"))
        local_pkgs = [p for p in lock["package"] if "source" not in p]
        ext_pkgs = [p for p in lock["package"] if "source" in p]
        self.assertEqual([p["name"] for p in local_pkgs], ["wcos-shell"])
        self.assertGreaterEqual(len(ext_pkgs), 90)

        lock_versions: dict[str, list[str]] = {}
        for p in ext_pkgs:
            lock_versions.setdefault(p["name"], []).append(p["version"])

        deps = manifest["dependencies"]
        self.assertTrue(deps)
        for name, spec in deps.items():
            ver = spec if isinstance(spec, str) else spec["version"]
            if isinstance(spec, dict):
                self.assertNotIn("git", spec)
                self.assertNotIn("path", spec)
            self.assertTrue(
                ver.startswith("="),
                f"Direct dependency {name} must use exact '=' pin, got {ver!r}",
            )
            self.assertIn(ver[1:], lock_versions.get(name, []))

        for p in ext_pkgs:
            name, ver = p["name"], p["version"]
            crate_dir = vendor_dir / f"{name}-{ver}"
            if not crate_dir.is_dir():
                crate_dir = vendor_dir / name
            self.assertTrue(crate_dir.is_dir(), f"Missing vendored crate {name}-{ver}")
            self.assertTrue((crate_dir / "Cargo.toml").is_file(), f"Missing Cargo.toml in {crate_dir}")
            self.assertTrue(
                (crate_dir / ".cargo-checksum.json").is_file(),
                f"Missing .cargo-checksum.json in {crate_dir}",
            )

        build_txt = build_rs.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", build_txt[:200])
        self.assertIn('println!("cargo:rerun-if-changed=build.rs");', build_txt)
        self.assertIn('println!("cargo:rustc-link-lib=dylib=gtk4-layer-shell");', build_txt)
        for forbidden in ("std::env", "std::fs", "std::process", "std::net", "unsafe"):
            self.assertNotIn(forbidden, build_txt)

        # Keep shared json.rs byte-identical.
        self.assertEqual(
            (SHELL_NATIVE / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_third_party_notices_readme_and_license_allowlist_parity(self) -> None:
        notices_path = SHELL_NATIVE / "THIRD_PARTY_NOTICES.md"
        readme_path = SHELL_NATIVE / "README.md"
        allowlist_path = REPO_ROOT / "docs" / "LICENSE_ALLOWLIST.md"

        notices_txt = notices_path.read_text(encoding="utf-8")
        readme_txt = readme_path.read_text(encoding="utf-8")
        allowlist_txt = allowlist_path.read_text(encoding="utf-8")

        for path, txt in ((notices_path, notices_txt), (readme_path, readme_txt)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"Missing SPDX in {path}")
            self.assertIsNone(HOST_PII_RE.search(txt), f"Unexpected host/PII token in {path}")
            for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if lnk.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                target = (path.parent / lnk.split("#")[0]).resolve()
                self.assertTrue(target.exists(), f"Broken relative link {lnk!r} in {path}")

        lock = tomllib.loads((SHELL_NATIVE / "Cargo.lock").read_text(encoding="utf-8"))
        ext_pkgs = [p for p in lock["package"] if "source" in p]
        vendor_dir = SHELL_NATIVE / "vendor"

        for p in ext_pkgs:
            name, ver = p["name"], p["version"]
            self.assertRegex(
                allowlist_txt,
                rf"\b{re.escape(name)}\b",
                f"Vendored crate {name} {ver} missing from docs/LICENSE_ALLOWLIST.md",
            )
            crate_dir = vendor_dir / f"{name}-{ver}"
            if not crate_dir.is_dir():
                crate_dir = vendor_dir / name
            has_lic = any(
                f.is_file() and re.match(r"^(LICENSE|LICENCE|COPYING|NOTICE)", f.name, re.I)
                for f in crate_dir.iterdir()
            )
            if not has_lic:
                self.assertRegex(
                    notices_txt,
                    rf"\b{re.escape(name)}\s+{re.escape(ver)}\b",
                    f"Vendored crate {name} {ver} lacks license file and is missing from THIRD_PARTY_NOTICES.md",
                )

    def test_session_desktop_entries_and_labwc_fail_closed_parity(self) -> None:
        desktop_files = sorted((SHELL_SESSION / "applications").glob("*.desktop"))
        self.assertEqual(
            [p.name for p in desktop_files],
            [
                "org.wcos.Explorer.desktop",
                "org.wcos.SystemCheck.desktop",
                "wcos-explorer.desktop",
            ],
        )

        for df in desktop_files:
            txt = df.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200])
            self.assertIsNone(HOST_PII_RE.search(txt))
            self.assertNotIn("http://", txt)
            self.assertNotIn("https://", txt)
            self.assertIn("[Desktop Entry]", txt)
            kv = {}
            main_entry = txt.split("[Desktop Action ", 1)[0]
            for ln in main_entry.splitlines():
                if "=" in ln and not ln.lstrip().startswith("#"):
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()
            self.assertEqual(kv.get("Type"), "Application")
            self.assertEqual(kv.get("Terminal"), "false")
            self.assertTrue(kv.get("Name"))
            self.assertTrue(kv.get("Exec"))
            self.assertTrue(kv.get("Icon"))
            self.assertTrue(kv.get("Categories"))
            if df.name == "org.wcos.SystemCheck.desktop":
                self.assertEqual(kv.get("Exec"), "/usr/libexec/wcos/wcos-shell --show-system-check")
                self.assertEqual(kv.get("X-WCOS-Live-Desktop"), "true")

        menu_xml = SHELL_SESSION / "labwc" / "menu.xml"
        rc_xml = SHELL_SESSION / "labwc" / "rc.xml"
        for xf in (menu_xml, rc_xml):
            txt = xf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200])
            self.assertIsNone(HOST_PII_RE.search(txt))
            self.assertNotIn("http://", txt)
            self.assertNotIn("https://", txt)

        menu_root = ET.fromstring(menu_xml.read_text(encoding="utf-8"))
        root_menu = menu_root.find("./menu[@id='root-menu']")
        self.assertIsNotNone(root_menu)
        self.assertEqual(len(list(root_menu)), 0)

        rc_root = ET.fromstring(rc_xml.read_text(encoding="utf-8"))
        kb = rc_root.find("./keyboard")
        self.assertIsNotNone(kb)
        self.assertIsNone(kb.find("./default"))

        main_rs = (SHELL_NATIVE / "src" / "main.rs").read_text(encoding="utf-8")
        exec_actions = kb.findall(".//action[@name='Execute']")
        self.assertGreaterEqual(len(exec_actions), 10)
        for act in exec_actions:
            cmd = act.attrib.get("command", "")
            self.assertTrue(
                cmd.startswith("env -u DISPLAY /usr/"),
                f"labwc Execute command must drop DISPLAY and use absolute /usr/ path: {cmd!r}",
            )
            for flag in re.findall(r"wcos-shell\s+(--[a-z0-9-]+)", cmd):
                self.assertIn(flag, main_rs, f"labwc flag {flag} not handled in shell/native/src/main.rs")

    def test_wcos_desktop_session_runtime_fail_closed_and_pii_scrub(self) -> None:
        session = SHELL_SESSION / "wcos-desktop-session"
        mode = session.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "wcos-desktop-session must be executable")
        txt = session.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200])
        self.assertIn("set -eu", txt)
        self.assertIn("set -o pipefail", txt)
        self.assertIn("umask 077", txt)
        self.assertIn("unset DISPLAY XAUTHORITY", txt)
        self.assertIsNone(HOST_PII_RE.search(txt))
        for net_tok in ("curl ", "wget ", "http://", "https://"):
            self.assertNotIn(net_tok, txt)

        res = subprocess.run(["sh", "-n", str(session)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Must fail closed without WAYLAND_DISPLAY under HOME=/nonexistent.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
        fail = subprocess.run([str(session)], env=env, capture_output=True, text=True)
        self.assertNotEqual(fail.returncode, 0)
        self.assertIn("WAYLAND_DISPLAY", fail.stderr + fail.stdout)

        # Verify case-insensitive scrub_user_path() preserves /rootfs-wine.
        probe = (
            f"source <(sed -n '/^scrub_user_path()/,/^}}/p' {str(session)!r}); "
            "scrub_user_path 'HOME=/HOME/Alice WIN=c:\\users\\Bob ROOT=/ROOT/secret KEEP=/rootfs-wine/drive_c'"
        )
        scrub = subprocess.run(
            ["bash", "-c", probe],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        out = scrub.stdout
        self.assertNotIn("Alice", out)
        self.assertNotIn("Bob", out)
        self.assertNotIn("/ROOT/secret", out)
        self.assertIn("/rootfs-wine/drive_c", out)


if __name__ == "__main__":
    unittest.main()
