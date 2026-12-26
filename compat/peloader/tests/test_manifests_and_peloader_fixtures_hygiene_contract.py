#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/apps/manifests/ & compat/peloader/fixtures/ hygiene.

Verifies across all 19 tracked files in scope (9 *.files.sha256 manifests + 10 peloader fixtures):
1. All 9 compat/apps/manifests/*.files.sha256 manifests match compat/apps/corpus.toml [[bundle]]
   entries 1:1, carry strict lowercase 64-hex SHA-256 lines with unique, deterministically sorted,
   safe relative paths (no leading / or .. traversal), and zero host-path or PII leaks.
2. compat/peloader/fixtures/Makefile and src/{hello_crt,hello_min,msgbox,unimpl}.c carry MPL-2.0
   SPDX headers, offline reproducibility guards (.DELETE_ON_ERROR, bash -euo pipefail, atomic .tmp
   moves, verify-bins, zero curl/wget/URL fetches), zero network headers, and zero host/PII leaks.
3. All 5 compat/peloader/fixtures/bin/*.exe binaries are regular non-symlink files with valid DOS
   MZ headers, valid e_lfanew -> PE\x00\x00 signatures, and exact expected machine/PE32/PE32+ magic.
"""

from __future__ import annotations

import re
import stat
import struct
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
MPL_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*MPL-2\.0\b")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
FORBIDDEN_NET_INCLUDE_RE = re.compile(
    r'#\s*include\s*[<"](?:winsock\d*\.h|ws2tcpip\.h|wininet\.h|winhttp\.h|sys/socket\.h|netdb\.h|arpa/inet\.h)[>"]',
    re.I,
)
FORBIDDEN_MAKEFILE_NET_RE = re.compile(r"\b(?:curl|wget)\b|https?://", re.I)
PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/[A-Za-z0-9._-]+", re.I),
    re.compile(re.escape(WIN_USERS_PATH) + r"[A-Za-z0-9._-]+", re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)

EXPECTED_FIXTURE_SOURCES = (
    "compat/peloader/fixtures/Makefile",
    "compat/peloader/fixtures/src/hello_crt.c",
    "compat/peloader/fixtures/src/hello_min.c",
    "compat/peloader/fixtures/src/msgbox.c",
    "compat/peloader/fixtures/src/unimpl.c",
)

EXPECTED_PE_BINS = {
    "compat/peloader/fixtures/bin/hello_crt.exe": (0x8664, 0x020B),
    "compat/peloader/fixtures/bin/hello_crt32.exe": (0x014C, 0x010B),
    "compat/peloader/fixtures/bin/hello_min.exe": (0x8664, 0x020B),
    "compat/peloader/fixtures/bin/msgbox.exe": (0x8664, 0x020B),
    "compat/peloader/fixtures/bin/unimpl.exe": (0x8664, 0x020B),
}


class TestManifestsAndPeloaderFixturesHygieneContract(unittest.TestCase):
    def test_manifests_sha256_uniqueness_sorting_corpus_parity_and_zero_pii(self) -> None:
        manifest_dir = REPO_ROOT / "compat/apps/manifests"
        on_disk = sorted(
            str(p.relative_to(REPO_ROOT))
            for p in manifest_dir.glob("*.files.sha256")
            if p.is_file()
        )
        self.assertEqual(len(on_disk), 9, f"Expected 9 manifests, got {len(on_disk)}")

        corpus = tomllib.loads((REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))
        bundle_manifests = sorted(
            b["files_manifest"] for b in corpus.get("bundle", [])
        )
        self.assertEqual(on_disk, bundle_manifests)

        if (REPO_ROOT / ".git").exists():
            tracked = sorted(
                subprocess.check_output(
                    ["git", "ls-files", "compat/apps/manifests"],
                    cwd=REPO_ROOT,
                    text=True,
                ).splitlines()
            )
            self.assertEqual(tracked, on_disk)

        total_lines = 0
        for rel in on_disk:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden pattern {pat.pattern}")

            lines = txt.splitlines()
            self.assertGreater(len(lines), 0, f"{rel} is empty")
            paths_in_file: list[str] = []
            seen: set[str] = set()
            for idx, line in enumerate(lines, 1):
                m = SHA256_LINE_RE.match(line)
                self.assertIsNotNone(m, f"{rel}:{idx} malformed sha256 line")
                assert m is not None
                entry_path = m.group(2)
                self.assertFalse(entry_path.startswith("/"), f"{rel}:{idx} absolute path {entry_path!r}")
                self.assertNotIn("..", entry_path.split("/"), f"{rel}:{idx} parent traversal {entry_path!r}")
                self.assertNotIn(entry_path, seen, f"{rel}:{idx} duplicate path {entry_path!r}")
                seen.add(entry_path)
                paths_in_file.append(entry_path)
            self.assertEqual(paths_in_file, sorted(paths_in_file), f"{rel} not deterministically sorted")
            total_lines += len(lines)

        self.assertEqual(total_lines, 1447)

    def test_fixture_sources_and_makefile_spdx_offline_reproducibility_and_zero_pii(self) -> None:
        for rel in EXPECTED_FIXTURE_SOURCES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            mode = stat.S_IMODE(p.lstat().st_mode)
            self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable ({oct(mode)})")
            txt = p.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:5])
            self.assertRegex(head, MPL_SPDX_RE, f"{rel} missing MPL-2.0 SPDX header")
            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden pattern {pat.pattern}")

            if rel.endswith(".c"):
                self.assertIsNone(FORBIDDEN_NET_INCLUDE_RE.search(txt), f"{rel} includes network header")
            else:
                self.assertIn(".DELETE_ON_ERROR:", txt)
                self.assertIn("SHELL := /usr/bin/env bash", txt)
                self.assertIn(".SHELLFLAGS := -euo pipefail -c", txt)
                self.assertIn("verify-bins:", txt)
                self.assertIn('mv -f "$@.tmp" "$@"', txt)
                self.assertIsNone(FORBIDDEN_MAKEFILE_NET_RE.search(txt), f"{rel} contains network fetch")

    def test_fixture_pe_binaries_presence_and_headers(self) -> None:
        if (REPO_ROOT / ".git").exists():
            tracked_bins = sorted(
                subprocess.check_output(
                    ["git", "ls-files", "compat/peloader/fixtures/bin"],
                    cwd=REPO_ROOT,
                    text=True,
                ).splitlines()
            )
            self.assertEqual(tracked_bins, sorted(EXPECTED_PE_BINS))

        for rel, (exp_machine, exp_opt_magic) in EXPECTED_PE_BINS.items():
            p = REPO_ROOT / rel
            st = p.lstat()
            self.assertFalse(stat.S_ISLNK(st.st_mode), f"{rel} must not be a symlink")
            self.assertTrue(stat.S_ISREG(st.st_mode), f"{rel} must be a regular file")
            self.assertTrue(64 <= st.st_size <= 16 * 1024 * 1024, f"{rel} unexpected size {st.st_size}")
            data = p.read_bytes()
            self.assertEqual(data[:2], b"MZ", f"{rel} missing MZ DOS magic")
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            self.assertLessEqual(pe_off + 26, len(data), f"{rel} truncated PE header")
            self.assertEqual(data[pe_off : pe_off + 4], b"PE\x00\x00", f"{rel} missing PE signature")
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
            self.assertEqual(machine, exp_machine, f"{rel} machine mismatch")
            self.assertEqual(opt_magic, exp_opt_magic, f"{rel} optional header magic mismatch")


if __name__ == "__main__":
    unittest.main()
