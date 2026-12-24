#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit/contract tests for compat/apps/manifests/*.files.sha256.

Verifies:
  - Strict lowercase 64-hex SHA-256 + two-space + relative path line format.
  - No duplicate, absolute, backslash, Windows-drive, or traversal paths.
  - Exact 1:1 parity with compat/apps/corpus.toml [[bundle]] entries
    (files_manifest, files count, exe, and exe_sha256).
  - Fail-closed rejection of malformed/unsafe manifest lines.
  - Zero-network invariants.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MANIFESTS_DIR = REPO / "compat" / "apps" / "manifests"
CORPUS_TOML = REPO / "compat" / "apps" / "corpus.toml"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\x00-\x1f\x7f]+)$")
DRIVE_RE = re.compile(r"^[A-Za-z]:")

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")


def parse_and_validate_manifest(text: str, name: str = "<manifest>") -> dict[str, str]:
    """Parse a sha256sum-style bundle file manifest, failing closed on any defect."""
    if not text:
        raise ValueError(f"{name}: empty manifest")
    if "\r" in text:
        raise ValueError(f"{name}: CRLF line endings not allowed")
    if not text.endswith("\n"):
        raise ValueError(f"{name}: missing trailing newline")

    entries: dict[str, str] = {}
    seen_lower: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = LINE_RE.match(line)
        if not m:
            raise ValueError(f"{name}:{lineno}: malformed sha256 line: {line!r}")
        digest, relpath = m.group(1), m.group(2)

        if relpath != relpath.strip():
            raise ValueError(f"{name}:{lineno}: leading/trailing whitespace in path: {relpath!r}")
        if relpath.startswith("/") or relpath.startswith("\\") or DRIVE_RE.match(relpath):
            raise ValueError(f"{name}:{lineno}: absolute or drive path forbidden: {relpath!r}")
        if "\\" in relpath:
            raise ValueError(f"{name}:{lineno}: backslash forbidden in manifest path: {relpath!r}")
        if "//" in relpath:
            raise ValueError(f"{name}:{lineno}: empty path segment (//) forbidden: {relpath!r}")

        parts = relpath.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"{name}:{lineno}: unsafe path component in {relpath!r}")

        if relpath in entries:
            raise ValueError(f"{name}:{lineno}: duplicate path: {relpath!r}")
        low = relpath.lower()
        if low in seen_lower:
            raise ValueError(f"{name}:{lineno}: case-insensitive duplicate path: {relpath!r}")
        seen_lower.add(low)
        entries[relpath] = digest

    if not entries:
        raise ValueError(f"{name}: no entries parsed")
    return entries


class TestBundleFileManifestsContract(unittest.TestCase):
    def test_manifest_line_format_and_strict_sha256(self) -> None:
        self.assertTrue(MANIFESTS_DIR.is_dir(), f"missing {MANIFESTS_DIR}")
        all_files = sorted(p for p in MANIFESTS_DIR.iterdir() if p.is_file())
        manifests = sorted(MANIFESTS_DIR.glob("*.files.sha256"))
        self.assertEqual(
            all_files,
            manifests,
            "compat/apps/manifests/ must contain only *.files.sha256 files",
        )
        self.assertGreaterEqual(len(manifests), 9)

        total_entries = 0
        for mf in manifests:
            entries = parse_and_validate_manifest(mf.read_text(encoding="utf-8"), mf.name)
            self.assertGreater(len(entries), 0, mf.name)
            total_entries += len(entries)
        self.assertGreater(total_entries, 1000)

    def test_manifest_paths_safe_unique_and_non_empty(self) -> None:
        for mf in sorted(MANIFESTS_DIR.glob("*.files.sha256")):
            entries = parse_and_validate_manifest(mf.read_text(encoding="utf-8"), mf.name)
            for relpath, digest in entries.items():
                self.assertRegex(digest, HEX64_RE, f"{mf.name}: {relpath}")
                self.assertFalse(Path(relpath).is_absolute(), f"{mf.name}: {relpath}")
                self.assertNotIn("..", relpath.split("/"), f"{mf.name}: {relpath}")

    def test_manifest_parity_with_corpus_toml(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        bundles = corpus.get("bundle", [])
        self.assertEqual(len(bundles), 9)

        disk_manifests = {
            p.relative_to(REPO).as_posix()
            for p in MANIFESTS_DIR.glob("*.files.sha256")
        }
        corpus_manifests: set[str] = set()

        for b in bundles:
            bid = b["id"]
            self.assertRegex(b["sha256"], HEX64_RE, f"{bid}: bundle sha256")
            self.assertRegex(b["exe_sha256"], HEX64_RE, f"{bid}: exe_sha256")
            rel_mf = b["files_manifest"]
            self.assertNotIn(rel_mf, corpus_manifests, f"duplicate files_manifest {rel_mf}")
            corpus_manifests.add(rel_mf)

            mf_path = REPO / rel_mf
            self.assertTrue(mf_path.is_file(), f"{bid}: missing {rel_mf}")
            entries = parse_and_validate_manifest(mf_path.read_text(encoding="utf-8"), mf_path.name)

            self.assertEqual(
                len(entries),
                b["files"],
                f"{bid}: corpus files={b['files']} != manifest count {len(entries)}",
            )
            exe = b["exe"]
            self.assertIn(exe, entries, f"{bid}: exe {exe!r} missing from {rel_mf}")
            self.assertEqual(
                entries[exe],
                b["exe_sha256"],
                f"{bid}: exe_sha256 mismatch for {exe!r}",
            )

        self.assertEqual(
            disk_manifests,
            corpus_manifests,
            "1:1 bijection required between compat/apps/manifests/*.files.sha256 and corpus.toml bundles",
        )

        # Standalone [[app]] entries must not carry a dangling files_manifest.
        for app in corpus.get("app", []):
            if "files_manifest" in app:
                self.assertTrue((REPO / app["files_manifest"]).is_file(), app["id"])

    def test_manifest_parser_rejects_malformed_and_unsafe_lines(self) -> None:
        good_hash = "a" * 64
        bad_cases = [
            "",
            f"{'A' * 64}  upper.exe\n",
            f"{'a' * 63}  short.exe\n",
            f"{good_hash} single_space.exe\n",
            f"{good_hash}  /etc/passwd\n",
            f"{good_hash}  C:/Windows/cmd.exe\n",
            f"{good_hash}  ../escape.exe\n",
            f"{good_hash}  dir/../escape.exe\n",
            f"{good_hash}  dir/./dot.exe\n",
            f"{good_hash}  dir\\\\win.exe\n",
            f"{good_hash}  dir//empty.exe\n",
            f"{good_hash}  no_newline.exe",
            f"{good_hash}  crlf.exe\r\n",
            f"{good_hash}  dup.exe\n{good_hash}  dup.exe\n",
            f"{good_hash}  Case.exe\n{good_hash}  case.exe\n",
        ]
        for sample in bad_cases:
            with self.assertRaises(ValueError, msg=f"should reject {sample!r}"):
                parse_and_validate_manifest(sample, "<synthetic>")

    def test_zero_network_invariants(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)

        for mf in sorted(MANIFESTS_DIR.glob("*.files.sha256")):
            lower = mf.read_text(encoding="utf-8").lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertNotIn(scheme, lower, f"unexpected URL scheme {scheme!r} in {mf.name}")


if __name__ == "__main__":
    unittest.main()
