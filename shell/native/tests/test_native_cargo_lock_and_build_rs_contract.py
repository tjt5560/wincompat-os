#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/native Cargo.toml, Cargo.lock, build.rs, and .cargo/config.toml.

Complements ``test_shell_readmes_notices_and_spike_parity.py``,
``test_shell_tooling_and_native_modules_contract.py``, and
``test_shell_docs_perf_budget_and_theme_authoring_contract.py`` by verifying:
  - ``Cargo.toml`` package metadata, ``[lib]``/``[[bin]]``/``src/bin/wcos-explorer.rs``
    targets, exact ``=`` version pins on all direct dependencies, and ``Cargo.lock`` pin parity
  - ``Cargo.lock`` lockfile integrity: crates.io-only external sources (zero git/path/unpinned),
    64-hex SHA-256 checksums matching every ``vendor/<crate>/.cargo-checksum.json`` ``package``
    hash, unique ``(name, version)`` entries, and closed internal dependency graph
  - ``build.rs`` offline/deterministic/pure-stdlib invariants (no ``std::net``/``std::fs``/
    ``std::env``/``std::process``, no ``unsafe``, no host-user paths, no ``rustc-link-search``)
  - ``.cargo/`` directory hygiene (only ``config.toml``, relative vendor path, zero credentials
    or absolute host paths)
  - ``MPL-2.0`` SPDX headers across manifest/entrypoints and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "shell" / "native"

CARGO_TOML = NATIVE_DIR / "Cargo.toml"
CARGO_LOCK = NATIVE_DIR / "Cargo.lock"
BUILD_RS = NATIVE_DIR / "build.rs"
CARGO_DIR = NATIVE_DIR / ".cargo"
CARGO_CONFIG = CARGO_DIR / "config.toml"
VENDOR_DIR = NATIVE_DIR / "vendor"

CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestNativeCargoLockAndBuildRsContract(unittest.TestCase):
    def test_cargo_toml_targets_and_exact_dependency_pins(self) -> None:
        """Cargo.toml pins metadata, lib/bin targets (wcos-shell + wcos-explorer), and exact '=' dep versions."""
        manifest = tomllib.loads(CARGO_TOML.read_text(encoding="utf-8"))
        pkg = manifest["package"]
        self.assertEqual(pkg["name"], "wcos-shell")
        self.assertEqual(pkg["edition"], "2021")
        self.assertEqual(pkg["rust-version"], "1.85")
        self.assertIs(pkg["publish"], False)
        self.assertEqual(pkg["license"], "MPL-2.0")

        lib = manifest["lib"]
        self.assertEqual(lib["name"], "wcos_shell")
        self.assertEqual(lib["path"], "src/lib.rs")
        self.assertTrue((NATIVE_DIR / lib["path"]).is_file())

        bins = manifest["bin"]
        self.assertEqual([(b["name"], b["path"]) for b in bins], [("wcos-shell", "src/main.rs")])
        self.assertTrue((NATIVE_DIR / "src/main.rs").is_file())

        # Auto-discovered Cargo binary target for Files (wcos-explorer)
        auto_bins = sorted(p.name for p in (NATIVE_DIR / "src" / "bin").glob("*.rs"))
        self.assertEqual(auto_bins, ["wcos-explorer.rs"])

        self.assertIs(manifest["profile"]["release"]["lto"], False)

        # Every direct dependency must be exact '=' pinned, with zero git/path overrides, and match Cargo.lock
        lock = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        lock_versions: dict[str, set[str]] = {}
        for entry in lock["package"]:
            lock_versions.setdefault(entry["name"], set()).add(entry["version"])

        deps = manifest["dependencies"]
        self.assertGreaterEqual(len(deps), 5)
        for dep_name, spec in deps.items():
            if isinstance(spec, str):
                ver = spec
            else:
                for forbidden_key in ("git", "path", "branch", "rev", "tag", "registry"):
                    self.assertNotIn(forbidden_key, spec, f"{dep_name} must not use {forbidden_key!r}")
                ver = spec["version"]
            self.assertTrue(ver.startswith("="), f"{dep_name} version {ver!r} must be exact '=' pinned")
            pinned = ver[1:]
            self.assertIn(pinned, lock_versions.get(dep_name, set()), f"{dep_name} {pinned} missing from Cargo.lock")

    def test_cargo_lock_checksums_sources_and_vendor_hash_parity(self) -> None:
        """Every external Cargo.lock entry uses crates.io, valid SHA-256 matching vendor/.cargo-checksum.json, and closed deps."""
        lock = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertIn(lock.get("version"), (3, 4))

        packages = lock["package"]
        seen_pairs: set[tuple[str, str]] = set()
        by_name: dict[str, set[str]] = {}
        ext_count = 0

        for entry in packages:
            name, version = entry["name"], entry["version"]
            pair = (name, version)
            self.assertNotIn(pair, seen_pairs, f"Duplicate Cargo.lock entry {pair}")
            seen_pairs.add(pair)
            by_name.setdefault(name, set()).add(version)

            if "source" not in entry:
                self.assertEqual(name, "wcos-shell")
                continue

            ext_count += 1
            self.assertEqual(
                entry["source"],
                CRATES_IO_SOURCE,
                f"Unpinned/non-crates.io source for {name} {version}: {entry['source']!r}",
            )
            checksum = entry.get("checksum", "")
            self.assertRegex(checksum, SHA256_RE, f"Invalid Cargo.lock checksum for {name} {version}")

            csum_path = VENDOR_DIR / f"{name}-{version}" / ".cargo-checksum.json"
            self.assertTrue(csum_path.is_file(), f"Missing {csum_path}")
            csum_data = json.loads(csum_path.read_text(encoding="utf-8"))
            self.assertEqual(
                csum_data.get("package"),
                checksum,
                f"Checksum mismatch between Cargo.lock and vendor/{name}-{version}/.cargo-checksum.json",
            )

        self.assertGreaterEqual(ext_count, 90)

        # Closed dependency graph: every listed dependency resolves inside Cargo.lock
        for entry in packages:
            for dep in entry.get("dependencies", []):
                parts = dep.split()
                dep_name = parts[0]
                self.assertIn(dep_name, by_name, f"Dangling dependency {dep!r} in {entry['name']}")
                if len(parts) >= 2:
                    self.assertIn(parts[1], by_name[dep_name], f"Dangling dep version {dep!r} in {entry['name']}")

    def test_build_rs_offline_deterministic_and_zero_host_paths(self) -> None:
        """build.rs is deterministic, offline, stdlib-only, free of unsafe/process/fs/env/net/host paths."""
        raw = BUILD_RS.read_text(encoding="utf-8")
        self.assertEqual(raw.splitlines()[0], "// SPDX-License-Identifier: MPL-2.0")

        for forbidden in (
            "unsafe {",
            "unsafe fn",
            "std::net",
            "std::fs",
            "std::env",
            "std::process",
            "Command::new",
            "rustc-link-search",
            "rustc-env=",
            "http://",
            "https://",
            "ws://",
            "wss://",
            "/home/",
            "/Users/",
            "/root/",
            "/workspace/",
            "C:\\",
        ):
            self.assertNotIn(forbidden, raw, f"build.rs must not contain {forbidden!r}")

        # Verify every cargo: directive in build.rs is strictly rerun-if-changed or rustc-link-lib
        directives = re.findall(r'cargo:([a-z0-9-]+)=', raw)
        self.assertEqual(directives, ["rerun-if-changed", "rustc-link-lib"])
        self.assertTrue((NATIVE_DIR / "tests" / "live_shell_test.py").is_file())

    def test_dot_cargo_directory_and_config_hygiene(self) -> None:
        """shell/native/.cargo/ contains only config.toml with relative paths and zero credentials/net sections."""
        entries = sorted(p.name for p in CARGO_DIR.iterdir())
        self.assertEqual(entries, ["config.toml"])

        raw = CARGO_CONFIG.read_text(encoding="utf-8")
        cfg = tomllib.loads(raw)
        for forbidden_section in ("net", "http", "registries", "registry", "credential-alias"):
            self.assertNotIn(forbidden_section, cfg, f".cargo/config.toml must not define [{forbidden_section}]")

        vdir = cfg["source"]["vendored-sources"]["directory"]
        self.assertFalse(Path(vdir).is_absolute(), f"vendor directory must be relative, got {vdir!r}")
        self.assertTrue((NATIVE_DIR / vdir).is_dir())

        rflags = cfg["build"]["rustflags"]
        self.assertIsInstance(rflags, list)
        for flag in rflags:
            self.assertIsInstance(flag, str)
            self.assertFalse(flag.startswith("/"), f"Absolute path in rustflags: {flag!r}")

        for forbidden in ("http://", "https://", "/home/", "/Users/", "/root/", "/workspace/"):
            self.assertNotIn(forbidden, raw, f".cargo/config.toml must not contain {forbidden!r}")

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """Manifest, build script, entrypoints, and this test carry MPL-2.0 SPDX and zero network imports."""
        for path in (
            CARGO_TOML,
            BUILD_RS,
            NATIVE_DIR / "src" / "lib.rs",
            NATIVE_DIR / "src" / "main.rs",
            NATIVE_DIR / "src" / "bin" / "wcos-explorer.rs",
            Path(__file__),
        ):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
