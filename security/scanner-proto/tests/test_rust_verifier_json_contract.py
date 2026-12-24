#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit and contract tests for security/rust-verifier/src/json.rs:
  - Strict JSON parsing/escaping/surrogate/integer/duplicate-key/depth contract
  - Parity with Python reference parser in security/scanner-proto/definitions.py
  - Zero unsafe, zero panics in production code, zero network

Host-only, zero network, no QEMU.
"""
from __future__ import annotations

import ast
import json
import pathlib
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SCANNER_PROTO = REPO / "security/scanner-proto"
JSON_RS = REPO / "security/rust-verifier/src/json.rs"
LIB_RS = REPO / "security/rust-verifier/src/lib.rs"
MANIFEST_RS = REPO / "security/rust-verifier/src/manifest.rs"
FUZZ_MANIFEST_RS = REPO / "security/rust-verifier/fuzz/fuzz_targets/fuzz_manifest.rs"
DEFINITIONS_PY = SCANNER_PROTO / "definitions.py"

if str(SCANNER_PROTO) not in sys.path:
    sys.path.insert(0, str(SCANNER_PROTO))

prev_dont_write = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    import definitions  # type: ignore[import-not-found]
finally:
    sys.dont_write_bytecode = prev_dont_write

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


def _python_strict_parse(text: str):
    """Run the exact Python reference JSON check documented at the top of json.rs."""
    if text.startswith("\ufeff"):
        raise ValueError("unexpected UTF-8 BOM")
    doc = json.loads(
        text,
        object_pairs_hook=definitions._no_dups,
        parse_float=definitions._reject,
        parse_constant=definitions._reject,
    )
    if definitions._has_lone_surrogate(doc):
        raise ValueError("lone surrogate in a string")
    return doc


def _valid_manifest_obj() -> dict:
    z = "0" * 64
    return {
        "format": 1,
        "type": "wcos-definitions",
        "sequence": 7,
        "version": "2026.12.7",
        "created": "2026-12-13T12:00:00Z",
        "expires": "2027-01-13T12:00:00Z",
        "key_id": "0123456789abcdef",
        "min_engine": 1,
        "files": [
            {
                "path": "rules/wcos-test.yar",
                "size": 10,
                "sha256": z,
                "license": "CC0-1.0",
                "source": "WCOS project",
            },
            {
                "path": "hashes.json",
                "size": 2,
                "sha256": z,
                "license": "CC0-1.0",
                "source": "WCOS project",
            },
        ],
    }


class RustVerifierJsonContractTests(unittest.TestCase):
    def test_json_rs_safety_limits_and_public_api(self) -> None:
        lib_src = LIB_RS.read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", lib_src)
        for lint in (
            "clippy::unwrap_used",
            "clippy::expect_used",
            "clippy::panic",
            "clippy::indexing_slicing",
        ):
            self.assertIn(lint, lib_src)
        self.assertIn("pub mod json;", lib_src)

        src = JSON_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertNotIn("unsafe", src)
        for forbidden in ("std::net", "std::fs", "std::process", "serde_json"):
            self.assertNotIn(forbidden, src)

        prod, _, test_mod = src.partition("#[cfg(test)]")
        self.assertTrue(test_mod, "json.rs must include #[cfg(test)] unit tests")
        for panic_call in (".unwrap()", ".expect(", "panic!(", "unreachable!("):
            self.assertNotIn(panic_call, prod, f"production json.rs must not contain {panic_call}")

        for api_token in (
            "pub const MAX_DEPTH: usize = 32;",
            "pub enum Value",
            "Null,",
            "Bool(bool),",
            "Int(Option<i64>),",
            "Str(String),",
            "Arr(Vec<Value>),",
            "Obj(Vec<(String, Value)>),",
            "pub fn parse(text: &str) -> Result<Value, &'static str>",
        ):
            self.assertIn(api_token, prod)

    def test_json_rs_strict_rules_and_error_reasons(self) -> None:
        prod = JSON_RS.read_text(encoding="utf-8").partition("#[cfg(test)]")[0]
        for rule_token in (
            "text.starts_with('\\u{feff}')",
            'Err("unexpected UTF-8 BOM")',
            'Err("extra data after the JSON value")',
            "Some(b' ' | b'\\t' | b'\\n' | b'\\r')",
            "Some(b'.' | b'e' | b'E')",
            'Err("non-integer number")',
            "checked_mul(10)",
            "checked_add(",
            "i64::checked_neg",
            "c < 0x20",
            'Err("invalid control character in a string")',
            'Err("invalid escape")',
            'Err("invalid \\\\uXXXX escape")',
            "0xD800..0xDC00",
            "0xDC00..0xE000",
            'Err("lone surrogate in a string")',
            "0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00)",
            "if depth > MAX_DEPTH",
            'Err("nesting too deep")',
            "HashSet<String>",
            'Err("duplicate key")',
        ):
            self.assertIn(rule_token, prod, f"missing strict JSON rule token: {rule_token}")

    def test_python_reference_parity_with_json_rs_vectors(self) -> None:
        # Exact accept vectors from json.rs::tests::accepts_what_python_accepts
        accept_vectors = [
            (" \t\r\n{} \n", {}),
            ("-0", 0),
            ("[1,-2, 3 ]", [1, -2, 3]),
            ('"\\u00e9\\ud83d\\ude00\\/"', "\u00e9\U0001F600/"),
            ('"\u007f\u00e9"', "\u007f\u00e9"),
            ("99999999999999999999999", 99999999999999999999999),
            ('{"a":{"b":[]}}', {"a": {"b": []}}),
        ]
        for raw, expected in accept_vectors:
            self.assertEqual(_python_strict_parse(raw), expected, f"Python should accept {raw!r}")

        # Exact reject vectors from json.rs::tests::rejects_what_python_rejects
        reject_vectors = [
            "",
            " ",
            "\ufeff{}",
            '{"a":1,"a":2}',
            '{"a":1,"\\u0061":2}',
            "1.0",
            "1e5",
            "1E5",
            "1.",
            "NaN",
            "Infinity",
            "-Infinity",
            "01",
            "-",
            "+1",
            "[1,]",
            '{"a":1,}',
            "{a:1}",
            "'x'",
            '"\\x"',
            '"a\nb"',
            '"\\ud800"',
            '"\\udc00"',
            '"\\ud83dx"',
            '"\\ud83d\\u0041"',
            '"\\u12"',
            '"\\u12G4"',
            "[1] x",
            "\u00a01",
            "tru",
            "nul",
            '"abc',
            '{"a" 1}',
            "[1 2]",
            "\u000b1",
        ]
        for bad in reject_vectors:
            with self.assertRaises(ValueError, msg=f"Python reference must reject {bad!r}"):
                _python_strict_parse(bad)

        # Verify definitions.parse_manifest fails closed with bad_manifest on JSON edge cases
        good_bytes = json.dumps(_valid_manifest_obj()).encode("utf-8")
        parsed = definitions.parse_manifest(good_bytes)
        self.assertEqual(parsed["sequence"], 7)

        edge_manifest_payloads = [
            b"\xef\xbb\xbf" + good_bytes,  # UTF-8 BOM
            good_bytes.replace(b'"sequence": 7', b'"sequence": 7.0'),  # float
            good_bytes.replace(b'"sequence": 7', b'"sequence": NaN'),  # constant
            good_bytes.replace(b'"sequence": 7', b'"sequence": 7, "sequence": 7'),  # duplicate key
            good_bytes.replace(b'"sequence": 7', b'"sequence": 7, "\\u0073equence": 7'),  # escaped duplicate
            good_bytes.replace(b'"WCOS project"', b'"WCOS \\ud800 project"'),  # lone surrogate
            good_bytes.replace(b'"WCOS project"', b'"WCOS\nproject"'),  # raw control char
            good_bytes.replace(b'"sequence": 7', b'"sequence": 99999999999999999999999'),  # > i64/MAX_SEQUENCE
            good_bytes + b" trailing",  # trailing garbage
        ]
        for bad_payload in edge_manifest_payloads:
            with self.assertRaises(definitions.DefinitionsError) as ctx:
                definitions.parse_manifest(bad_payload)
            self.assertEqual(ctx.exception.code, "bad_manifest")

    def test_json_rs_manifest_and_fuzz_wiring(self) -> None:
        manifest_src = MANIFEST_RS.read_text(encoding="utf-8")
        self.assertIn("use crate::json::{self, Value};", manifest_src)
        self.assertIn("json::parse(", manifest_src)
        self.assertNotIn("serde_json", manifest_src)

        fuzz_src = FUZZ_MANIFEST_RS.read_text(encoding="utf-8")
        self.assertIn("json::parse(text)", fuzz_src)

    def test_zero_network_ast_and_spdx(self) -> None:
        for path in (JSON_RS, LIB_RS, MANIFEST_RS, DEFINITIONS_PY, pathlib.Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {path}")

        for py_file in (pathlib.Path(__file__).resolve(), DEFINITIONS_PY):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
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
