#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Repo-wide host-only strict v2 bare-metal parity closure contract across ALL
tracked non-test scripts and C sources in kernel/ (excluding kernel/preview/work/).
"""
from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


def _tracked_kernel_sources() -> list[Path]:
    out = subprocess.check_output(
        ["git", "ls-files", "kernel/"], cwd=REPO, text=True, env=_clean_env()
    )
    res: list[Path] = []
    for rel in out.splitlines():
        if rel.startswith("kernel/preview/work/"):
            continue
        p = Path(rel)
        if "tests" in p.parts or p.name.startswith("test_") or p.name.startswith("test-"):
            continue
        if p.suffix in (".py", ".sh", ".ps1", ".c"):
            res.append(REPO / rel)
    return sorted(res)


class TestKernelRepoWideStrictV2Closure(unittest.TestCase):
    def test_all_non_test_kernel_sources_satisfy_strict_v2_invariants(self) -> None:
        sources = _tracked_kernel_sources()
        self.assertGreaterEqual(len(sources), 55, "expected full kernel/ source inventory")

        for p in sources:
            rel = str(p.relative_to(REPO))
            txt = p.read_text(encoding="utf-8")
            ext = p.suffix

            # 1. Strict SPDX compliance on every tracked source file
            self.assertIn("SPDX-License-Identifier:", txt[:400], f"{rel}: missing SPDX header")

            if ext == ".sh":
                # 2. Valid bash syntax under HOME=/nonexistent
                r = subprocess.run(
                    ["bash", "-n", str(p)],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r.returncode, 0, f"{rel}: bash -n failed: {r.stderr}")

                # 3. No case-sensitive sed PII path rules (must carry #gI)
                bad_sed = re.findall(r"s#[^'\n]*(?:Users|home|root)[^'\n]*#g'", txt)
                self.assertEqual(bad_sed, [], f"{rel}: case-sensitive sed PII rule: {bad_sed}")

            elif ext == ".py":
                # 4. Every chmod/fchmod writer tolerates FAT32/exFAT errno.ENOSYS
                if "os.chmod(" in txt or "os.fchmod(" in txt:
                    self.assertIn("ENOSYS", txt, f"{rel}: chmod/fchmod missing errno.ENOSYS")

                # 5. Every PII regex is case-insensitive (re.IGNORECASE or (?i))
                if "_PII" in txt or "USER_PATH" in txt:
                    self.assertTrue(
                        ("IGNORECASE" in txt or "(?i)" in txt),
                        f"{rel}: PII regex missing case-insensitive flag",
                    )

                # 6. Every ST_RDONLY check guards f_flag with isinstance(..., int)
                if "ST_RDONLY" in txt:
                    self.assertIn("isinstance(", txt, f"{rel}: ST_RDONLY missing isinstance(..., int)")

            elif ext == ".ps1":
                # 7. Every PowerShell script enables Set-StrictMode -Version Latest
                self.assertIn(
                    "Set-StrictMode -Version Latest",
                    txt,
                    f"{rel}: missing Set-StrictMode -Version Latest",
                )


if __name__ == "__main__":
    unittest.main()
