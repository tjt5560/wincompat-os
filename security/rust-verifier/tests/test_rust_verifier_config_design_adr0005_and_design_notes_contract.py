#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test locking offline vendoring, SPDX, link, and privacy invariants for:
- security/rust-verifier/{Cargo.toml,Cargo.lock,DESIGN.md,.cargo/config.toml}
- docs/adr/0005-privacy-defaults.md
- docs/design-notes/{README.md,TEMPLATE.md,DN-0001..DN-0006*.md}
"""

from __future__ import annotations

import re
import stat
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RUST_VERIFIER_DIR = REPO_ROOT / "security" / "rust-verifier"
ADR_0005 = REPO_ROOT / "docs" / "adr" / "0005-privacy-defaults.md"
DESIGN_NOTES_DIR = REPO_ROOT / "docs" / "design-notes"

EXPECTED_DESIGN_NOTES = (
    "DN-0001-desktop-security-status.md",
    "DN-0002-desktop-image.md",
    "DN-0003-app-isolation.md",
    "DN-0004-contents-not-inspected.md",
    "DN-0005-scan-on-open.md",
    "DN-0006-app-data-partition.md",
    "README.md",
    "TEMPLATE.md",
)

FORBIDDEN_TOKENS = (
    "/home/" + "box",
    "/Users" + "/",
    "C:\\" + "Users\\",
    "Security" + "Bot",
    "Kernel" + "Bot",
    "Compat" + "Bot",
    "Shell" + "Bot",
    "Test" + "Bot",
)

URL_RE = re.compile(r"https?://[^\s\)\]>\"']+")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _assert_no_forbidden_tokens(tc: unittest.TestCase, path: Path, text: str) -> None:
    rel = path.relative_to(REPO_ROOT)
    for tok in FORBIDDEN_TOKENS:
        tc.assertNotIn(tok, text, f"{rel} contains forbidden host-path or PII token")


class RustVerifierConfigDesignAdr0005AndDesignNotesContractTest(unittest.TestCase):
    def test_rust_verifier_manifest_config_and_lockfile_offline_vendoring_invariants(self) -> None:
        cargo_toml = RUST_VERIFIER_DIR / "Cargo.toml"
        cargo_cfg = RUST_VERIFIER_DIR / ".cargo" / "config.toml"
        cargo_lock = RUST_VERIFIER_DIR / "Cargo.lock"
        vendor_dir = RUST_VERIFIER_DIR / "vendor"

        for p in (cargo_toml, cargo_cfg, cargo_lock):
            self.assertTrue(p.is_file() and not p.is_symlink(), f"missing regular file: {p}")
            mode = stat.S_IMODE(p.stat().st_mode)
            self.assertEqual(mode, 0o644, f"{p.relative_to(REPO_ROOT)} expected mode 0644, got {oct(mode)}")

        toml_text = cargo_toml.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", toml_text.splitlines()[:3])
        self.assertEqual(URL_RE.findall(toml_text), [], "Cargo.toml must not embed external URLs")
        _assert_no_forbidden_tokens(self, cargo_toml, toml_text)
        manifest = tomllib.loads(toml_text)
        pkg = manifest.get("package", {})
        self.assertEqual(pkg.get("name"), "wcos-verify")
        self.assertEqual(pkg.get("license"), "MPL-2.0")
        self.assertIs(pkg.get("publish"), False)

        cfg_text = cargo_cfg.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", cfg_text.splitlines()[:3])
        self.assertEqual(URL_RE.findall(cfg_text), [], ".cargo/config.toml must not embed external URLs")
        _assert_no_forbidden_tokens(self, cargo_cfg, cfg_text)
        cfg = tomllib.loads(cfg_text)
        self.assertEqual(cfg.get("source", {}).get("crates-io", {}).get("replace-with"), "vendored-sources")
        self.assertEqual(cfg.get("source", {}).get("vendored-sources", {}).get("directory"), "vendor")
        self.assertIs(cfg.get("net", {}).get("offline"), True)

        lock_text = cargo_lock.read_text(encoding="utf-8")
        _assert_no_forbidden_tokens(self, cargo_lock, lock_text)
        lock = tomllib.loads(lock_text)
        self.assertGreaterEqual(lock.get("version", 0), 3)
        packages = lock.get("package", [])
        self.assertGreater(len(packages), 0)

        root_pkgs = [p for p in packages if not p.get("source")]
        self.assertEqual([(p.get("name"), p.get("version")) for p in root_pkgs], [("wcos-verify", pkg.get("version"))])

        self.assertTrue(vendor_dir.is_dir(), "security/rust-verifier/vendor/ must exist for offline builds")
        vendored_names = {d.name for d in vendor_dir.iterdir() if d.is_dir()}
        for p in packages:
            src = p.get("source")
            if not src:
                continue
            self.assertEqual(
                src,
                "registry+https://github.com/rust-lang/crates.io-index",
                f"unexpected Cargo.lock source for {p.get('name')}: {src}",
            )
            self.assertTrue(p.get("checksum"), f"missing checksum for {p.get('name')}-{p.get('version')}")
            nv = f"{p['name']}-{p['version']}"
            self.assertTrue(
                nv in vendored_names or p["name"] in vendored_names,
                f"Cargo.lock crate {nv} missing from security/rust-verifier/vendor/",
            )

        # Shared cross-team guardrails
        sec_json = RUST_VERIFIER_DIR / "src" / "json.rs"
        shell_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        self.assertEqual(
            sec_json.read_bytes(),
            shell_json.read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        suite_toml = (REPO_ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml, "testing/smoke/suite.toml must keep zero PYTHONPATH= workarounds")

    def test_design_md_adr0005_and_design_notes_spdx_links_and_privacy_invariants(self) -> None:
        actual_dn_files = tuple(sorted(p.name for p in DESIGN_NOTES_DIR.iterdir() if p.is_file()))
        for name in EXPECTED_DESIGN_NOTES:
            self.assertIn(name, actual_dn_files, f"missing expected design note file: {name}")

        md_targets = [
            RUST_VERIFIER_DIR / "DESIGN.md",
            ADR_0005,
        ] + [DESIGN_NOTES_DIR / name for name in actual_dn_files if name.endswith(".md")]

        for md_path in md_targets:
            self.assertTrue(md_path.is_file() and not md_path.is_symlink(), f"missing regular file: {md_path}")
            rel = md_path.relative_to(REPO_ROOT)
            mode = stat.S_IMODE(md_path.stat().st_mode)
            self.assertEqual(mode, 0o644, f"{rel} expected mode 0644, got {oct(mode)}")

            text = md_path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertGreaterEqual(len(lines), 2, f"{rel} unexpectedly short")
            self.assertTrue(
                any("<!-- SPDX-License-Identifier: MPL-2.0 -->" in ln for ln in lines[:3]),
                f"{rel} missing MPL-2.0 SPDX header in lines 1..3",
            )
            self.assertTrue(
                any(ln.startswith("# ") for ln in lines[:3]),
                f"{rel} missing top-level '# ' heading in lines 1..3",
            )
            self.assertEqual(URL_RE.findall(text), [], f"{rel} must not contain external HTTP(S) URLs")
            _assert_no_forbidden_tokens(self, md_path, text)

            for link in MD_LINK_RE.findall(text):
                if link.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_part = link.split("#", 1)[0]
                if not target_part:
                    continue
                resolved = (md_path.parent / target_part).resolve()
                self.assertTrue(resolved.exists(), f"{rel} has broken relative link: {link}")

        dn_readme = (DESIGN_NOTES_DIR / "README.md").read_text(encoding="utf-8")
        for dn_id in ("DN-0001", "DN-0002", "DN-0003", "DN-0004", "DN-0005", "DN-0006"):
            self.assertIn(dn_id, dn_readme, f"docs/design-notes/README.md missing index entry for {dn_id}")

        adr5_text = ADR_0005.read_text(encoding="utf-8")
        self.assertIn("Telemetry is off by default", adr5_text)
        self.assertIn("The security suite does not phone home", adr5_text)
        self.assertIn("Local account by default", adr5_text)

        dn5_text = (DESIGN_NOTES_DIR / "DN-0005-scan-on-open.md").read_text(encoding="utf-8")
        self.assertIn("FAN_OPEN_PERM", dn5_text)
        self.assertIn("off by default", dn5_text.lower())


if __name__ == "__main__":
    unittest.main()
