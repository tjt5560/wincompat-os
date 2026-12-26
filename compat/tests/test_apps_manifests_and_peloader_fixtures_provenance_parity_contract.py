#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/apps/manifests/ and compat/peloader/fixtures/ parity & provenance.

Verifies:
1. All 9 compat/apps/manifests/*.files.sha256 files match corpus.toml [[bundle]]
   entries (files_manifest, files count, exe path, exe_sha256) and compat_center.json,
   with strict 64-hex SHA-256 format, no duplicate/unsafe paths, and zero host-path/PII leaks.
2. compat/peloader/fixtures/ Makefile and all 4 src/*.c files carry MPL-2.0 SPDX,
   zero network headers, zero host-path leaks, and explicit build rules for all 5
   committed bin/*.exe targets.
3. All 5 bin/*.exe binaries are valid PE32/PE32+ images (4 x64, 1 x86), small clean-room
   fixtures with zero host-path or third-party Microsoft Corporation strings, and
   cross-referenced in compat/peloader/README.md and compat/M1_SPEC.md.
"""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\n]+)$")
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
MS_CORP_BYTES = b"Microsoft " + b"Corporation"

EXPECTED_FIXTURE_BINS = {
    "hello_crt.exe": 0x8664,
    "hello_crt32.exe": 0x014C,
    "hello_min.exe": 0x8664,
    "msgbox.exe": 0x8664,
    "unimpl.exe": 0x8664,
}


def _list_dir_files(rel_dir: str) -> list[str]:
    if (REPO_ROOT / ".git").exists():
        return sorted(
            subprocess.check_output(
                ["git", "ls-files", rel_dir],
                cwd=REPO_ROOT,
                text=True,
            ).splitlines()
        )
    base = REPO_ROOT / rel_dir
    return sorted(
        p.relative_to(REPO_ROOT).as_posix()
        for p in base.rglob("*")
        if p.is_file()
    )


class TestAppsManifestsAndPeloaderFixturesProvenanceContract(unittest.TestCase):
    def test_manifests_match_corpus_and_compat_center_with_zero_pii(self) -> None:
        manifests = _list_dir_files("compat/apps/manifests")
        self.assertEqual(len(manifests), 9)

        with (REPO_ROOT / "compat/apps/corpus.toml").open("rb") as fh:
            corpus = tomllib.load(fh)
        center = json.loads((REPO_ROOT / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        center_by_id = {e["id"]: e for e in center["apps"]}

        bundles = corpus.get("bundle", [])
        self.assertEqual(len(bundles), 9)
        by_manifest = {b["files_manifest"]: b for b in bundles}
        self.assertEqual(set(manifests), set(by_manifest.keys()))

        total_lines = 0
        for rel in manifests:
            bundle = by_manifest[rel]
            lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), bundle["files"], f"{rel} line count mismatch")
            total_lines += len(lines)

            seen_paths: set[str] = set()
            exe_digest = None
            for lineno, line in enumerate(lines, 1):
                m = SHA_LINE_RE.match(line)
                self.assertIsNotNone(m, f"{rel}:{lineno} invalid sha256 line")
                digest, fpath = m.groups()
                self.assertFalse(fpath.startswith("/"), f"{rel}:{lineno} absolute path")
                self.assertNotIn("..", Path(fpath).parts, f"{rel}:{lineno} parent traversal")
                self.assertNotIn(HOST_BOX_PATH, fpath, f"{rel}:{lineno} box host path")
                self.assertNotIn("/Users/", fpath, f"{rel}:{lineno} macOS user path")
                self.assertNotIn(WIN_USERS_PATH, fpath, f"{rel}:{lineno} Windows user path")
                self.assertNotIn(fpath, seen_paths, f"{rel}:{lineno} duplicate path {fpath}")
                seen_paths.add(fpath)
                if fpath == bundle["exe"]:
                    exe_digest = digest

            self.assertEqual(exe_digest, bundle["exe_sha256"], f"{rel} exe_sha256 mismatch")
            c_entry = center_by_id[bundle["id"]]
            self.assertEqual(
                c_entry.get("sha256", c_entry.get("exe_sha256")),
                bundle["exe_sha256"],
                f"{bundle['id']} compat_center.json sha256 mismatch",
            )

        self.assertEqual(total_lines, 1447)

    def test_peloader_fixtures_makefile_and_sources_clean_room_hygiene(self) -> None:
        files = _list_dir_files("compat/peloader/fixtures")
        makefile_rel = "compat/peloader/fixtures/Makefile"
        self.assertIn(makefile_rel, files)

        mk_txt = (REPO_ROOT / makefile_rel).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(mk_txt.splitlines()[:5]))
        self.assertNotIn(HOST_BOX_PATH, mk_txt)
        for token in (".DELETE_ON_ERROR:", "CHECK_OUT_DIR", "CHECK_CC", "verify-bins"):
            self.assertIn(token, mk_txt)
        for bin_name in EXPECTED_FIXTURE_BINS:
            self.assertIn(f"bin/{bin_name}:", mk_txt, f"Makefile missing rule for bin/{bin_name}")

        src_files = [f for f in files if f.startswith("compat/peloader/fixtures/src/") and f.endswith(".c")]
        self.assertEqual(
            sorted(Path(f).name for f in src_files),
            ["hello_crt.c", "hello_min.c", "msgbox.c", "unimpl.c"],
        )
        for rel in src_files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]), f"{rel} missing MPL-2.0")
            self.assertNotIn(HOST_BOX_PATH, txt, f"{rel} leaks box host path")
            net_inc = re.findall(
                r'#include\s*[<"]([^>"]*(?:winsock|winhttp|wininet|socket|netdb|curl)[^>"]*)[>"]',
                txt,
                re.I,
            )
            self.assertEqual(net_inc, [], f"{rel} includes network header: {net_inc}")

    def test_peloader_fixture_binaries_valid_pe_clean_room_and_doc_referenced(self) -> None:
        bin_files = [
            f for f in _list_dir_files("compat/peloader/fixtures")
            if f.startswith("compat/peloader/fixtures/bin/")
        ]
        self.assertEqual(
            {Path(f).name for f in bin_files},
            set(EXPECTED_FIXTURE_BINS.keys()),
        )

        host_box_bytes = HOST_BOX_PATH.encode("ascii")
        win_users_bytes = WIN_USERS_PATH.encode("ascii")

        for rel in bin_files:
            p = REPO_ROOT / rel
            data = p.read_bytes()
            self.assertGreaterEqual(len(data), 1024)
            self.assertLessEqual(len(data), 65536)
            self.assertEqual(data[:2], b"MZ", f"{rel} missing MZ header")
            pe_off = int.from_bytes(data[0x3C:0x40], "little")
            self.assertEqual(data[pe_off:pe_off + 4], b"PE\x00\x00", f"{rel} missing PE signature")
            machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little")
            self.assertEqual(
                machine,
                EXPECTED_FIXTURE_BINS[p.name],
                f"{rel} unexpected PE machine {hex(machine)}",
            )
            self.assertNotIn(host_box_bytes, data, f"{rel} contains box host path")
            self.assertNotIn(b"/Users/", data, f"{rel} contains /Users/ path")
            self.assertNotIn(win_users_bytes, data, f"{rel} contains Windows Users path")
            self.assertNotIn(MS_CORP_BYTES, data, f"{rel} contains third-party copyright string")

        readme = (REPO_ROOT / "compat/peloader/README.md").read_text(encoding="utf-8")
        m1 = (REPO_ROOT / "compat/M1_SPEC.md").read_text(encoding="utf-8")
        for doc_name in ("hello_min.exe", "hello_crt.exe"):
            self.assertIn(doc_name, readme)
            self.assertIn(doc_name, m1)
        self.assertIn("msgbox.exe", m1)
        self.assertIn("compat/peloader/fixtures", m1)


if __name__ == "__main__":
    unittest.main()
