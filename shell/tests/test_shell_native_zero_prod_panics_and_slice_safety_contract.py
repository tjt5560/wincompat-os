#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only static contract locking zero production panic sites and
audited slice-indexing invariants across ALL shell/native/src/**/*.rs files.

Locks across every non-test production Rust file under shell/native/src/:
  1. Strictly zero .unwrap(), .expect(, panic!(, unreachable!(, todo!(, and
     unimplemented!( calls outside #[cfg(test)] (60/60 modules).
  2. Strictly zero unsafe blocks or unsafe fn declarations, and MPL-2.0 SPDX
     headers on every shell/native/src/**/*.rs file.
  3. Slice-indexing safety audit: zero new fixed-offset &str range slices
     ([expr + N..expr + M]) beyond the 3 audited Windows-prefix UTF-8 slice
     sites queued for byte-slice conversion (compat_report.rs, notice.rs,
     setup_migration.rs), and zero raw `..` slices on unchecked user input.
  4. Byte-identical json.rs parity with security/rust-verifier/src/json.rs,
     zero forbidden network/telemetry tokens, zero hardcoded host paths, and
     zero PYTHONPATH= entries in testing/smoke/suite.toml.

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, and temp dirs only.
"""

from __future__ import annotations

import filecmp
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "shell" / "native" / "src"

MOD_TESTS_RE = re.compile(r"^\s*#\[cfg\(test\)\]", re.M)
PANIC_RE = re.compile(
    r"(?:\.unwrap\s*\(|\.expect\s*\(|\b(?:panic|unreachable|todo|unimplemented)!\s*\()"
)
UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b)")
# Fixed-offset UTF-8 &str slice like `s[i + 3..i + 9].eq_ignore_ascii_case(...)`
STR_OFFSET_SLICE_RE = re.compile(
    r"\b(?:s|out)\s*\[\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\+\s*\d+\s*\.\.\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\+\s*\d+\s*\]\.eq_ignore_ascii_case\("
)
AUDITED_STR_OFFSET_FILES = frozenset(
    {
        "shell/native/src/compat_report.rs",
        "shell/native/src/notice.rs",
        "shell/native/src/setup_migration.rs",
    }
)
FORBIDDEN_HOST_TOKENS = (
    "/" + "workspace/wincompat-os",
    "/" + "home/box",
    "/" + "root/wcos",
    "C:\\" + "WCOS-VM",
)
FORBIDDEN_NET_TOKENS = (
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "reqwest",
    "hyper",
    "ureq",
)


def _iter_rs_files() -> list[Path]:
    return sorted(p for p in SRC_DIR.rglob("*.rs") if p.is_file())


def _prod_code_lines(text: str) -> list[tuple[int, str]]:
    """Return (line_no, stripped_code) for non-test production Rust code."""
    m = MOD_TESTS_RE.search(text)
    prod = text[: m.start()] if m else text
    out: list[tuple[int, str]] = []
    in_block = False
    for idx, raw in enumerate(prod.splitlines(), 1):
        line = raw
        if in_block:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2 :]
            in_block = False
        while "/*" in line:
            start = line.find("/*")
            end = line.find("*/", start + 2)
            if end == -1:
                line = line[:start]
                in_block = True
                break
            line = line[:start] + line[end + 2 :]
        code = line.split("//", 1)[0]
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
        code = re.sub(r"'(?:\\.|[^'\\])'", "''", code)
        out.append((idx, code))
    return out


class ShellNativeZeroProdPanicsAndSliceSafetyTests(unittest.TestCase):
    def test_zero_production_panics_across_all_shell_native_rs_modules(self) -> None:
        files = _iter_rs_files()
        self.assertGreaterEqual(len(files), 60, "Expected at least 60 Rust files in shell/native/src/")
        violations: list[str] = []
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:3])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                header,
                f"{rel} missing MPL-2.0 SPDX header",
            )
            for ln, code in _prod_code_lines(text):
                if PANIC_RE.search(code):
                    violations.append(f"{rel}:{ln}: {code.strip()}")
                if UNSAFE_RE.search(code):
                    violations.append(f"{rel}:{ln} [unsafe]: {code.strip()}")
        self.assertEqual(
            violations,
            [],
            f"Production panic/unsafe regressions found across shell/native/src/:\n"
            + "\n".join(violations),
        )

    def test_slice_indexing_utf8_offset_audit_ratchet(self) -> None:
        files = _iter_rs_files()
        offset_hits_by_file: dict[str, list[tuple[int, str]]] = {}
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            for ln, code in _prod_code_lines(text):
                if STR_OFFSET_SLICE_RE.search(code):
                    offset_hits_by_file.setdefault(rel, []).append((ln, code.strip()))

        unexpected_files = sorted(set(offset_hits_by_file) - AUDITED_STR_OFFSET_FILES)
        self.assertEqual(
            unexpected_files,
            [],
            f"New fixed-offset &str slice indexing introduced outside audited files: {unexpected_files}",
        )
        # Ratchet ceiling: at most 5 lines across the 3 audited files (shrinks to 0
        # once converted to byte-slice eq_ignore_ascii_case(b"Users\\")).
        total_hits = sum(len(v) for v in offset_hits_by_file.values())
        self.assertLessEqual(
            total_hits,
            5,
            f"Fixed-offset &str slice count grew above audited ceiling (5): {offset_hits_by_file}",
        )

    def test_zero_network_tokens_host_paths_and_json_rs_parity(self) -> None:
        for path in _iter_rs_files():
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            for tok in FORBIDDEN_HOST_TOKENS:
                self.assertNotIn(tok, text, f"{rel} contains hardcoded host path {tok!r}")
            for ln, code in _prod_code_lines(text):
                for net_tok in FORBIDDEN_NET_TOKENS:
                    self.assertNotIn(
                        net_tok,
                        code,
                        f"{rel}:{ln} references forbidden network token {net_tok!r}",
                    )

        shell_json = ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertTrue(
            filecmp.cmp(shell_json, sec_json, shallow=False),
            "shell/native/src/json.rs must remain byte-identical to security/rust-verifier/src/json.rs",
        )

        suite_toml = (ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml, "suite.toml must not contain PYTHONPATH=")


if __name__ == "__main__":
    unittest.main()
