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


if __name__ == "__main__":
    unittest.main()
