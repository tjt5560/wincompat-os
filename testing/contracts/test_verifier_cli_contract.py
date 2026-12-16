#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract test for docs/contracts/verifier-cli.md (wcos-verify command line, version 1.0).

Checks that the contract document, the CLI source and the running binary agree on:
  - exit 0: verified, stdout "wcos-verify: ok sequence=<n> version=<v> key_id=<id> files=<n>"
  - exit 1: rejected, stderr "wcos-verify: <code>: <message>"
  - exit 2: usage or operational error, stderr "wcos-verify: usage: ..." or "wcos-verify: io: ..."
  - "--version" prints "wcos-verify <version>" and exits 0
  - the stable error codes listed in the contract are the ones in src/error.rs, and only "io" is
    operational (exit 2).

The binary is built offline and locked into a temporary target directory, never into the tree.
Skips (unless WCOS_CONTRACT_REQUIRE_CARGO=1) when cargo is not installed. Full verdict coverage
against signed bundles stays in security/rust-verifier/tests/cli.rs and tests/parity.py.

Run: python3 -m unittest discover -s testing/contracts -p 'test_*.py'
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "security" / "rust-verifier"
CONTRACT = ROOT / "docs" / "contracts" / "verifier-cli.md"

OK_LINE = "wcos-verify: ok sequence=<n> version=<v> key_id=<id> files=<n>"


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


class ContractDocTests(unittest.TestCase):
    def test_contract_records_version_owner_consumers_and_test(self):
        doc = read(CONTRACT)
        for field in ("version", "owner", "consumers", "status", "test"):
            self.assertRegex(doc, rf"\|\s*{field}\s*\|", field)
        self.assertRegex(doc, r"\|\s*version\s*\|\s*\d+\.\d+\s*\|")

    def test_contract_states_exit_codes_and_lines(self):
        doc = read(CONTRACT)
        self.assertIn(OK_LINE, doc)
        for row in (r"\|\s*0\s*\|\s*verified", r"\|\s*1\s*\|\s*rejected",
                    r"\|\s*2\s*\|\s*usage or operational error"):
            self.assertRegex(doc, row)
        self.assertIn("wcos-verify: usage:", doc)
        self.assertIn("wcos-verify: io:", doc)


class SourceTests(unittest.TestCase):
    def test_main_documents_the_contract_lines(self):
        main = read(CRATE / "src" / "main.rs")
        head = main.split("#![", 1)[0]
        self.assertIn(OK_LINE, head)
        self.assertIn("Exit 0", head)
        self.assertIn("Exit 1", head)
        self.assertIn("Exit 2", head)
        self.assertIn("wcos-verify: usage:", head)
        self.assertIn("wcos-verify: io:", head)

    def test_error_codes_match_contract(self):
        err = read(CRATE / "src" / "error.rs")
        codes = dict(re.findall(r'Code::(\w+)\s*=>\s*"([a-z_]+)"', err))
        self.assertTrue(codes, "no code strings found in error.rs")
        doc = read(CONTRACT)
        listed = set(re.findall(r"`([a-z_]+)`", doc))
        for code in codes.values():
            self.assertIn(code, listed, f"error code {code} is not listed in the contract")
        op = re.search(r"fn is_operational.*?matches!\(self,\s*(.*?)\)", err, re.S)
        self.assertIsNotNone(op)
        self.assertEqual(re.findall(r"Code::(\w+)", op.group(1)), ["Io"])
        self.assertIn("io", codes.values())


@unittest.skipUnless(shutil.which("cargo") or os.environ.get("WCOS_CONTRACT_REQUIRE_CARGO") == "1",
                     "cargo not installed")
class BinaryTests(unittest.TestCase):
    tmp: tempfile.TemporaryDirectory
    binary: Path

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-contract-")
        env = dict(os.environ, CARGO_TARGET_DIR=cls.tmp.name)
        r = subprocess.run(["cargo", "build", "--offline", "--locked", "--quiet", "--bin", "wcos-verify"],
                           cwd=CRATE, env=env, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise AssertionError(f"cargo build failed:\n{r.stderr[-2000:]}")
        cls.binary = Path(cls.tmp.name) / "debug" / "wcos-verify"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.binary), *args], capture_output=True, text=True, timeout=60)

    def test_version_exits_0(self):
        o = self.run_cli("--version")
        self.assertEqual(o.returncode, 0, o.stderr)
        self.assertRegex(o.stdout, r"^wcos-verify \d+\.\d+\.\d+\n$")
        self.assertEqual(o.stderr, "")

    def test_usage_errors_exit_2(self):
        for args in ((), ("verify",), ("defs",), ("defs", "--source"), ("--version", "x")):
            with self.subTest(args=args):
                o = self.run_cli(*args)
                self.assertEqual(o.returncode, 2)
                self.assertEqual(o.stdout, "")
                self.assertTrue(o.stderr.startswith("wcos-verify: usage: "), o.stderr)

    def test_missing_key_dir_is_io_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            o = self.run_cli("defs", "--source", d, "--keys", os.path.join(d, "no-keys"))
        self.assertEqual(o.returncode, 2)
        self.assertEqual(o.stdout, "")
        self.assertTrue(o.stderr.startswith("wcos-verify: io: "), o.stderr)


DOMAIN = b"WCOS-DEFS-MANIFEST-v1\0"
SIG_MAGIC = "wcos-sig-v1"


def snapshot(root: Path) -> list[tuple[str, bytes | None]]:
    """Every path under root with its content, to prove the verifier wrote nothing."""
    return sorted((str(p.relative_to(root)), p.read_bytes() if p.is_file() else None)
                  for p in root.rglob("*"))


class TestKey:
    """Throwaway Ed25519 key made at test time with openssl; never committed."""

    def __init__(self, d: Path, name: str):
        pem = d / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", str(pem), "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        self.pem = pem
        self.public = der[-32:]
        self.key_id = hashlib.sha256(self.public).hexdigest()[:16]

    def sign(self, msg: bytes) -> bytes:
        with tempfile.NamedTemporaryFile() as f:
            f.write(msg)
            f.flush()
            return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.pem),
                                   "-rawin", "-in", f.name], check=True, capture_output=True).stdout

    def sig_file(self, manifest: bytes) -> bytes:
        sig = base64.b64encode(self.sign(DOMAIN + manifest)).decode()
        return f"{SIG_MAGIC} {self.key_id} {sig}\n".encode()

    def write_pub(self, keys_dir: Path) -> None:
        keys_dir.mkdir(parents=True, exist_ok=True)
        (keys_dir / f"{self.key_id}.pub").write_text(
            "ed25519 " + base64.b64encode(self.public).decode() + "\n")


class BundleFixture:
    """A definition-set directory signed with the trusted test key, plus an empty store dir.

    The CLI takes no store argument (D-0032: the verifier only returns verdicts, the broker keeps
    the A/B store), so the store dir stands in for the broker's store and must stay empty."""

    def __init__(self, signer_is_trusted: bool = True):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-contract-bundle-")
        self.root = Path(self.tmp.name)
        self.key = TestKey(self.root, "trusted")
        self.other = TestKey(self.root, "untrusted")
        self.keys = self.root / "keys"
        self.key.write_pub(self.keys)
        self.store = self.root / "store"
        self.store.mkdir()
        self.src = self.root / "src"
        (self.src / "rules").mkdir(parents=True)
        files = [("rules/wcos-test.yar", b"rule wcos_test { condition: false }\n"),
                 ("hashes.json", b'{"sha256": []}\n')]
        entries = []
        for rel, data in files:
            (self.src / rel).write_bytes(data)
            entries.append({"path": rel, "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(), "license": "CC0-1.0",
                            "source": "WCOS project, original test rules"})
        signer = self.key if signer_is_trusted else self.other
        manifest = {"format": 1, "type": "wcos-definitions", "sequence": 1,
                    "version": "2026.12.1", "created": "2026-12-13T12:00:00Z",
                    "expires": "2027-01-13T12:00:00Z", "key_id": signer.key_id,
                    "min_engine": 1, "files": entries}
        self.manifest = json.dumps(manifest, indent=1).encode()
        (self.src / "manifest.json").write_bytes(self.manifest)
        (self.src / "manifest.sig").write_bytes(signer.sig_file(self.manifest))

    def cleanup(self):
        self.tmp.cleanup()


@unittest.skipUnless(shutil.which("cargo") or os.environ.get("WCOS_CONTRACT_REQUIRE_CARGO") == "1",
                     "cargo not installed")
class BundleVerdictTests(BinaryTests):
    """Rejected bundles (exit 1) and a truncated bundle, generated at test time."""

    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl not installed (needed to sign test bundles)")
        super().setUpClass()

    def defs(self, fx: BundleFixture) -> subprocess.CompletedProcess:
        return self.run_cli("defs", "--source", str(fx.src), "--keys", str(fx.keys))

    def assert_rejected(self, fx: BundleFixture, code: str) -> None:
        before = snapshot(fx.root)
        o = self.defs(fx)
        self.assertEqual(o.returncode, 1, o.stderr)
        self.assertEqual(o.stdout, "")
        self.assertNotIn("ok", o.stdout)
        self.assertTrue(o.stderr.startswith(f"wcos-verify: {code}: "), o.stderr)
        self.assertEqual(list(fx.store.iterdir()), [], "store directory is not empty")
        self.assertEqual(snapshot(fx.root), before, "the verifier changed files on disk")

    def test_good_bundle_is_accepted(self):
        fx = BundleFixture()
        try:
            o = self.defs(fx)
            self.assertEqual(o.returncode, 0, o.stderr)
            self.assertEqual(o.stdout, f"wcos-verify: ok sequence=1 version=2026.12.1 "
                                      f"key_id={fx.key.key_id} files=2\n")
            self.assertEqual(list(fx.store.iterdir()), [])
        finally:
            fx.cleanup()

    def test_flipped_signature_byte_is_exit_1(self):
        fx = BundleFixture()
        try:
            p = fx.src / "manifest.sig"
            b = bytearray(p.read_bytes())
            i = b.index(b" ", b.index(b" ") + 1) + 5  # inside the base64 signature
            b[i] = ord("A") if b[i] != ord("A") else ord("B")
            p.write_bytes(bytes(b))
            self.assert_rejected(fx, "bad_signature")
        finally:
            fx.cleanup()

    def test_manifest_changed_after_signing_is_exit_1(self):
        fx = BundleFixture()
        try:
            p = fx.src / "manifest.json"
            changed = fx.manifest.replace(b'"sequence": 1', b'"sequence": 2')
            self.assertNotEqual(changed, fx.manifest)
            p.write_bytes(changed)
            self.assert_rejected(fx, "bad_signature")
        finally:
            fx.cleanup()

    def test_key_not_in_trusted_keyring_is_exit_1(self):
        fx = BundleFixture(signer_is_trusted=False)
        try:
            self.assert_rejected(fx, "unknown_key")
        finally:
            fx.cleanup()

    def test_truncated_signature_file(self):
        # Contract v1.0: a malformed signature file is the rejection code bad_signature_file,
        # which is exit 1 (only "io" and usage errors are exit 2).
        fx = BundleFixture()
        try:
            p = fx.src / "manifest.sig"
            b = p.read_bytes()
            p.write_bytes(b[: len(b) // 2])
            self.assert_rejected(fx, "bad_signature_file")
        finally:
            fx.cleanup()

    def test_truncated_manifest(self):
        fx = BundleFixture()
        try:
            p = fx.src / "manifest.json"
            p.write_bytes(fx.manifest[: len(fx.manifest) // 2])
            self.assert_rejected(fx, "bad_signature")
        finally:
            fx.cleanup()

    def test_truncated_listed_file(self):
        fx = BundleFixture()
        try:
            (fx.src / "hashes.json").write_bytes(b"{")
            self.assert_rejected(fx, "file_mismatch")
        finally:
            fx.cleanup()


if __name__ == "__main__":
    unittest.main()
