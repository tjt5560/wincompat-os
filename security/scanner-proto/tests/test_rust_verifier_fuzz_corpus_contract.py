#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for 9 rust-verifier fuzz_manifest seed fixtures.

Covers: empty_arr, empty_obj, fullwidth_sequence, fullwidth_year, rule_100,
rule_101, sig_zero, surrogate_pair, and version_newline under
security/rust-verifier/fuzz/corpus/fuzz_manifest/.

Verifies fixture integrity, zero secrets/URLs, and fail-closed rejection
without panic across definitions.py (and prebuilt wcos-verify when present).
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import definitions as defs  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

CORPUS_DIR = (
    REPO_ROOT / "security" / "rust-verifier" / "fuzz" / "corpus" / "fuzz_manifest"
)

TARGET_SEEDS = (
    "empty_arr",
    "empty_obj",
    "fullwidth_sequence",
    "fullwidth_year",
    "rule_100",
    "rule_101",
    "sig_zero",
    "surrogate_pair",
    "version_newline",
)

REJECTED_MANIFEST_SEEDS = (
    "empty_arr",
    "empty_obj",
    "fullwidth_sequence",
    "fullwidth_year",
    "rule_101",
    "sig_zero",
    "surrogate_pair",
    "version_newline",
)

MAX_SEED_BYTES = 1024 * 1024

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


class RustVerifierFuzzCorpusContractTests(unittest.TestCase):
    def test_nine_seed_fixtures_integrity_and_bounds(self) -> None:
        self.assertTrue(CORPUS_DIR.is_dir(), f"missing {CORPUS_DIR}")
        for name in TARGET_SEEDS:
            p = CORPUS_DIR / name
            self.assertTrue(p.is_file(), f"missing seed {p}")
            self.assertFalse(p.is_symlink(), f"symlink seed forbidden: {p}")
            raw = p.read_bytes()
            self.assertGreater(len(raw), 0, f"empty seed: {name}")
            self.assertLessEqual(len(raw), MAX_SEED_BYTES, f"oversized seed: {name}")
            self.assertLessEqual(len(raw), defs.MAX_MANIFEST, f"exceeds MAX_MANIFEST: {name}")
            raw.decode("utf-8")

        self.assertEqual((CORPUS_DIR / "empty_arr").read_bytes(), b"[]")
        self.assertEqual((CORPUS_DIR / "empty_obj").read_bytes(), b"{}")
        self.assertIn("\uff17", (CORPUS_DIR / "fullwidth_sequence").read_text(encoding="utf-8"))
        self.assertIn(
            "\uff12\uff10\uff12\uff16",
            (CORPUS_DIR / "fullwidth_year").read_text(encoding="utf-8"),
        )
        r100 = json.loads((CORPUS_DIR / "rule_100").read_text(encoding="utf-8"))
        r101 = json.loads((CORPUS_DIR / "rule_101").read_text(encoding="utf-8"))
        self.assertEqual(len(Path(r100["files"][0]["path"]).stem), 100)
        self.assertEqual(len(Path(r101["files"][0]["path"]).stem), 101)
        self.assertTrue(
            (CORPUS_DIR / "sig_zero").read_text(encoding="utf-8").startswith("wcos-sig-v1 ")
        )
        self.assertIn(r"\u", (CORPUS_DIR / "surrogate_pair").read_text(encoding="utf-8").lower())
        self.assertIn(r"\n", (CORPUS_DIR / "version_newline").read_text(encoding="utf-8"))

    def test_fail_closed_manifest_rejection_and_boundary_parity(self) -> None:
        for name in REJECTED_MANIFEST_SEEDS:
            raw = (CORPUS_DIR / name).read_bytes()
            with self.assertRaises(defs.DefinitionsError, msg=f"{name} should be rejected"):
                defs.parse_manifest(raw)

        # rule_100 is the exact 100-char allowed boundary; rule_101 (101 chars) is rejected above
        parsed_100 = defs.parse_manifest((CORPUS_DIR / "rule_100").read_bytes())
        self.assertIsInstance(parsed_100, dict)
        self.assertEqual(parsed_100["format"], 1)
        self.assertEqual(parsed_100["type"], "wcos-definitions")

        # sig_zero parses structurally as an all-zero 64-byte sig; JSON seeds fail parse_sig_file
        key_id, sig_bytes = defs.parse_sig_file((CORPUS_DIR / "sig_zero").read_bytes())
        self.assertEqual(key_id, "deadbeefdeadbeef")
        self.assertEqual(len(sig_bytes), 64)
        self.assertEqual(sig_bytes, b"\x00" * 64)

        for name in TARGET_SEEDS:
            if name == "sig_zero":
                continue
            with self.assertRaises(defs.DefinitionsError, msg=f"{name} must not parse as sig"):
                defs.parse_sig_file((CORPUS_DIR / name).read_bytes())

    def test_fail_closed_bundle_verification_without_panic(self) -> None:
        sig_zero_bytes = (CORPUS_DIR / "sig_zero").read_bytes()
        with tempfile.TemporaryDirectory(prefix="wcos-fuzz-corpus-") as td:
            tdir = Path(td)
            keys_dir = tdir / "keys"
            keys_dir.mkdir()
            pub_id = defs.key_id_of(b"\x00" * 32)
            (keys_dir / f"{pub_id}.pub").write_text(
                "ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
                encoding="utf-8",
            )
            with self.assertRaises(defs.DefinitionsError):
                defs.load_keys(keys_dir)  # The loader accepts string paths only.
            keys = defs.load_keys(str(keys_dir))
            self.assertEqual(set(keys), {pub_id})

            for name in TARGET_SEEDS:
                bdir = tdir / f"bundle_{name}"
                bdir.mkdir()
                (bdir / "manifest.json").write_bytes((CORPUS_DIR / name).read_bytes())
                (bdir / "manifest.sig").write_bytes(sig_zero_bytes)
                with self.assertRaises(defs.DefinitionsError, msg=f"bundle {name} must fail"):
                    defs.verify_set(bdir, keys=keys)

            # Opportunistically verify prebuilt Rust wcos-verify binary exits fail-closed (no panic)
            rust_bin = None
            for cand in (
                REPO_ROOT / "security" / "rust-verifier" / "target" / "release" / "wcos-verify",
                REPO_ROOT / "security" / "rust-verifier" / "target" / "debug" / "wcos-verify",
            ):
                if cand.is_file() and os.access(cand, os.X_OK):
                    rust_bin = cand
                    break

            if rust_bin is not None:
                for name in TARGET_SEEDS:
                    bdir = tdir / f"bundle_{name}"
                    res = subprocess.run(
                        [str(rust_bin), "defs", "--source", str(bdir), "--keys", str(keys_dir)],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    self.assertGreater(
                        res.returncode,
                        0,
                        f"wcos-verify must fail closed without signal on {name}: rc={res.returncode}",
                    )
                    self.assertNotIn("panicked at", res.stderr)

    def test_zero_secrets_and_zero_urls_in_fixtures(self) -> None:
        for name in TARGET_SEEDS:
            txt = (CORPUS_DIR / name).read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(name, txt), [], f"secret hit in {name}")
            for scheme in ("http://", "https://", "ftp://", "file://"):
                self.assertNotIn(scheme, txt.lower(), f"URL scheme {scheme} in {name}")

    def test_spdx_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:120])
        tree = ast.parse(src, filename=str(self_path))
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
