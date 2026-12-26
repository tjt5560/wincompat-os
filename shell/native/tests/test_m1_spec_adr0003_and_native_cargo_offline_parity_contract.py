#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/M1_SPEC, ADR-0003, and shell/native manifests/docs."""

from __future__ import annotations

import re
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

ALL_TARGETS = (
    "shell/M1_SPEC.md",
    "docs/adr/0003-shell-on-wayland.md",
    "shell/native/Cargo.toml",
    "shell/native/Cargo.lock",
    "shell/native/README.md",
    "shell/native/THIRD_PARTY_NOTICES.md",
    "shell/native/build.rs",
    "shell/native/.cargo/config.toml",
)
SPDX_REQUIRED = (
    "shell/M1_SPEC.md",
    "docs/adr/0003-shell-on-wayland.md",
    "shell/native/Cargo.toml",
    "shell/native/README.md",
    "shell/native/THIRD_PARTY_NOTICES.md",
    "shell/native/build.rs",
    "shell/native/.cargo/config.toml",
)
MARKDOWN_DOCS = (
    "shell/M1_SPEC.md",
    "docs/adr/0003-shell-on-wayland.md",
    "shell/native/README.md",
    "shell/native/THIRD_PARTY_NOTICES.md",
)
ZERO_URL_FILES = (
    "shell/M1_SPEC.md",
    "docs/adr/0003-shell-on-wayland.md",
    "shell/native/Cargo.toml",
    "shell/native/README.md",
    "shell/native/build.rs",
    "shell/native/.cargo/config.toml",
)

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
URL_RE = re.compile(r"https?://", re.IGNORECASE)
TELEMETRY_CDN_RE = re.compile(
    r"https?://[^\s)]*(analytics|telemetry|doubleclick|googletagmanager|fonts\.googleapis|cdn\.jsdelivr|unpkg\.com)",
    re.IGNORECASE,
)


class ShellM1SpecAdr0003AndNativeCargoOfflineParityTest(unittest.TestCase):
    """Lock SPDX, offline vendoring, links, and zero-PII invariants for shell/native + ADR-0003."""

    def test_tracked_modes_spdx_links_urls_and_zero_host_paths(self) -> None:
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *ALL_TARGETS],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(ALL_TARGETS))
        for rel in ALL_TARGETS:
            self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file() and not p.is_symlink(), f"{rel} must be regular file")

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_ws = re.compile(r"/" + r"workspace/[A-Za-z0-9._-]+")

        for rel in SPDX_REQUIRED:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(text.splitlines()[:5]),
                f"{rel} missing MPL-2.0 SPDX header",
            )

        for rel in ALL_TARGETS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(TELEMETRY_CDN_RE.search(text), f"{rel} has telemetry/CDN URL")
            for pat in (forbidden_home, forbidden_users, forbidden_ws):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

        for rel in ZERO_URL_FILES:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(URL_RE.search(text), f"{rel} must contain zero external URLs")

        for rel in MARKDOWN_DOCS:
            p = REPO_ROOT / rel
            text = p.read_text(encoding="utf-8")
            for m in LINK_RE.finditer(text):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (p.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"{rel} has broken relative link: {target}")

    def test_offline_cargo_vendoring_build_rs_and_lockfile_parity(self) -> None:
        cargo_toml = tomllib.loads((REPO_ROOT / "shell/native/Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo_toml["package"]["name"], "wcos-shell")
        self.assertEqual(cargo_toml["package"]["license"], "MPL-2.0")

        cfg = tomllib.loads((REPO_ROOT / "shell/native/.cargo/config.toml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["source"]["crates-io"]["replace-with"], "vendored-sources")
        self.assertEqual(cfg["source"]["vendored-sources"]["directory"], "vendor")
        self.assertIn("dylib=gtk4-layer-shell", cfg["build"]["rustflags"])

        lock = tomllib.loads((REPO_ROOT / "shell/native/Cargo.lock").read_text(encoding="utf-8"))
        external_pkgs = [p for p in lock.get("package", []) if "source" in p]
        self.assertGreater(len(external_pkgs), 0)
        vendor_dir = REPO_ROOT / "shell/native/vendor"
        self.assertTrue(vendor_dir.is_dir(), "shell/native/vendor directory missing")
        for pkg in external_pkgs:
            self.assertEqual(pkg["source"], "registry+https://github.com/rust-lang/crates.io-index")
            name, ver = pkg["name"], pkg["version"]
            self.assertTrue(
                (vendor_dir / name).is_dir() or (vendor_dir / f"{name}-{ver}").is_dir(),
                f"vendored crate missing for {name} {ver}",
            )

        build_rs = (REPO_ROOT / "shell/native/build.rs").read_text(encoding="utf-8")
        self.assertIn("cargo:rustc-link-lib=dylib=gtk4-layer-shell", build_rs)
        for forbidden in ("std::env", "std::fs", "std::process", "unsafe"):
            self.assertNotIn(forbidden, build_rs)

    def test_json_rs_byte_identical_and_suite_zero_pythonpath(self) -> None:
        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
