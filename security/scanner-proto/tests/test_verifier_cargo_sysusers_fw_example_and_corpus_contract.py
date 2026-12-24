#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit and contract tests for:
  - security/rust-verifier/.cargo/config.toml (offline vendored-sources only)
  - security/scanner-proto/systemd/wcos-update-check.sysusers.conf (least-privilege system user)
  - security/firewall/examples/default-deny.toml (validated & compiled via wcos_fw.py)
  - security/rust-verifier/fuzz/corpus/fuzz_manifest/ (seed corpus sanity, <= 1 MiB)

Host-only, zero network, no QEMU.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CARGO_CONFIG = REPO / "security/rust-verifier/.cargo/config.toml"
VENDOR_DIR = REPO / "security/rust-verifier/vendor"
SYSUSERS_CONF = REPO / "security/scanner-proto/systemd/wcos-update-check.sysusers.conf"
UPDATE_SERVICE = REPO / "security/scanner-proto/systemd/wcos-update-check.service"
FW_DIR = REPO / "security/firewall"
FW_POLICY_PY = FW_DIR / "fw_policy.py"
WCOS_FW_PY = FW_DIR / "wcos_fw.py"
DEFAULT_DENY_TOML = FW_DIR / "examples/default-deny.toml"
FUZZ_CORPUS_DIR = REPO / "security/rust-verifier/fuzz/corpus/fuzz_manifest"

MAX_CORPUS_FILE_BYTES = 1 << 20  # 1 MiB (D-0031 / MAX_MANIFEST)

FORBIDDEN_NET_MODULES = frozenset({
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "urllib",
    "urllib3",
})


class VerifierCargoSysusersFwExampleAndCorpusContractTests(unittest.TestCase):
    def test_rust_verifier_cargo_config_offline_vendored(self) -> None:
        raw = CARGO_CONFIG.read_text(encoding="utf-8")
        self.assertNotIn("http://", raw)
        self.assertNotIn("https://", raw)

        cfg = tomllib.loads(raw)
        sources = cfg.get("source", {})
        self.assertEqual(sources.get("crates-io", {}).get("replace-with"), "vendored-sources")
        self.assertEqual(sources.get("vendored-sources", {}).get("directory"), "vendor")
        self.assertIs(cfg.get("net", {}).get("offline"), True)

        self.assertTrue(VENDOR_DIR.is_dir(), f"missing {VENDOR_DIR}")
        vendored_entries = list(VENDOR_DIR.iterdir())
        self.assertGreater(len(vendored_entries), 0, "vendor directory must not be empty")

    def test_wcos_update_check_sysusers_least_privilege(self) -> None:
        raw = SYSUSERS_CONF.read_text(encoding="utf-8")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(len(lines), 1, f"expected single sysusers entry, got {lines!r}")

        tokens = shlex.split(lines[0])
        # Format: u <name> <id> "<gecos>" [home] [shell]
        self.assertGreaterEqual(len(tokens), 4)
        self.assertEqual(tokens[0], "u")
        self.assertEqual(tokens[1], "wcos-update")
        self.assertEqual(tokens[2], "-")
        self.assertNotIn("root", tokens[1])
        # Omitting shell lets systemd-sysusers default to /usr/sbin/nologin; if given, must be nologin/false.
        if len(tokens) >= 6:
            self.assertIn(tokens[5], ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "-"))
        self.assertNotIn("/bin/sh", raw)
        self.assertNotIn("/bin/bash", raw)

        if UPDATE_SERVICE.is_file():
            svc = UPDATE_SERVICE.read_text(encoding="utf-8")
            self.assertIn("User=wcos-update", svc)

    def test_firewall_default_deny_example_compiles_fail_closed(self) -> None:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

        cp_val = subprocess.run(
            [sys.executable, "-B", str(WCOS_FW_PY), "validate", str(DEFAULT_DENY_TOML)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(cp_val.returncode, 0, f"validate failed: {cp_val.stderr}")

        cp_gen = subprocess.run(
            [sys.executable, "-B", str(WCOS_FW_PY), "generate", str(DEFAULT_DENY_TOML)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(cp_gen.returncode, 0, f"generate failed: {cp_gen.stderr}")
        nft_out = cp_gen.stdout
        self.assertIn("table inet wcos_fw", nft_out)
        self.assertIn("policy drop", nft_out)
        self.assertIn("WCOS-FW-OUT-DEFAULT-DENY", nft_out)
        self.assertIn("app-browser.scope", nft_out)
        self.assertIn("systemd-resolved.service", nft_out)
        self.assertIn("wineserver", nft_out)

        # Direct fw_policy parse assertions
        raw_toml = tomllib.loads(DEFAULT_DENY_TOML.read_text(encoding="utf-8"))
        self.assertEqual(raw_toml["version"], 1)
        self.assertEqual(raw_toml["outbound"]["default"], "deny")
        self.assertNotIn("unlisted_apps", raw_toml)
        self.assertEqual(raw_toml["wineserver"]["network"], "deny")
        self.assertIs(raw_toml["inbound"]["allow_dhcp_client"], True)

        # Fail-closed check: unknown key or invalid outbound default must exit 2
        with tempfile.TemporaryDirectory(prefix="wcos-fw-ex-test-") as td:
            bad_path = pathlib.Path(td) / "bad.toml"
            bad_path.write_text(
                DEFAULT_DENY_TOML.read_text(encoding="utf-8") + '\nunknown_extra_key = "nope"\n',
                encoding="utf-8",
            )
            cp_bad = subprocess.run(
                [sys.executable, "-B", str(WCOS_FW_PY), "validate", str(bad_path)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(cp_bad.returncode, 2, f"unknown key must fail closed with rc=2, got {cp_bad.returncode}")

    def test_fuzz_manifest_seed_corpus_sanity(self) -> None:
        self.assertTrue(FUZZ_CORPUS_DIR.is_dir(), f"missing {FUZZ_CORPUS_DIR}")
        entries = sorted(FUZZ_CORPUS_DIR.iterdir())
        self.assertGreaterEqual(len(entries), 10, "fuzz_manifest seed corpus must be non-empty")

        names = {p.name for p in entries}
        for expected_seed in (
            "manifest_compact",
            "manifest_indent",
            "bom",
            "deep",
            "dup_key",
            "empty",
            "float",
            "nan",
            "lone_surrogate",
            "traversal",
            "sig_noncanonical",
            "keyfile_zero",
        ):
            self.assertIn(expected_seed, names, f"missing expected seed {expected_seed}")

        non_empty_count = 0
        for seed in entries:
            self.assertFalse(seed.is_symlink(), f"corpus seed must not be a symlink: {seed}")
            self.assertTrue(seed.is_file(), f"corpus seed must be a regular file: {seed}")
            size = seed.stat().st_size
            self.assertLessEqual(size, MAX_CORPUS_FILE_BYTES, f"seed {seed.name} exceeds 1 MiB ({size} B)")
            if size > 0:
                non_empty_count += 1
        self.assertGreater(non_empty_count, 0, "corpus must contain non-empty seed files")

        for valid_seed in ("manifest_compact", "manifest_indent"):
            doc = json.loads((FUZZ_CORPUS_DIR / valid_seed).read_text(encoding="utf-8"))
            self.assertIsInstance(doc, dict)
            self.assertEqual(doc.get("format"), 1)
            self.assertEqual(doc.get("type"), "wcos-definitions")

    def test_zero_network_ast_and_spdx(self) -> None:
        for py_file in (pathlib.Path(__file__).resolve(), FW_POLICY_PY, WCOS_FW_PY):
            src = py_file.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {py_file}")
            tree = ast.parse(src, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_file} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_file} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
