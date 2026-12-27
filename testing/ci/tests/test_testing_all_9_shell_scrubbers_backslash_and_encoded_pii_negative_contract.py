#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
r"""Host-only negative contract: all 9 Testing shell scrubbers redact backslash & percent-encoded PII.

Exercises `_scrub_pii` from all 9 Testing `.sh` scripts under `sh` (for `pending.sh`) and `bash`
across literal backslash user/root paths (`/home\alice/x`, `/home\alice\Documents\notes.txt`,
`\home\alice\x`, `/Users\alice\x`, `\Users\alice\x`, `/root\secret.txt`, `\root\secret.txt`,
`file:///root\secret.txt`) and percent-encoded separator/path forms (`/home%5calice/x`,
`/home%2falice/x`, `%5Chome%5Calice%5Cx`, `/home%255calice/x`, `/home%25252falice/x`,
`/Users%5calice\x`, `/root%5csecret.txt`, `/root%2fsecret.txt`, `/root%255csecret.txt`,
`file:///%5Croot%5Csecret.txt`, `file:///%252572oot/secret.txt`), asserting neither `alice` nor
`secret.txt` remains, while preserving `/rootfs`, `/rootfs/etc/os-release`, `/root-cert.pem`,
`/rootfs\etc`, `\rootfs\etc`, `/rootfs%5cetc`, `/%5Crootfs`, and non-PII percent tokens unchanged.
"""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]

TESTING_SHELL_SCRIPTS: tuple[tuple[str, str], ...] = (
    ("testing/smoke/desktop_reference.sh", "bash"),
    ("testing/smoke/phase1/pending.sh", "sh"),
    ("testing/ci_local.sh", "bash"),
    ("testing/ci/ci_local.sh", "bash"),
    ("testing/ci/tsan.sh", "bash"),
    ("testing/ci/fuzz.sh", "bash"),
    ("testing/ci/fuzz_tools.sh", "bash"),
    ("testing/ci/python_fuzz.sh", "bash"),
    ("testing/ci/container/run-job.sh", "bash"),
)


def _extract_scrub_pii(rel_path: str) -> str:
    text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    m = re.search(r"_scrub_pii\(\)\s*\{.*?\n\}", text, re.S)
    if not m:
        raise AssertionError(f"_scrub_pii not found in {rel_path}")
    return m.group(0)


class TestAll9TestingShellScrubbersBackslashAndEncodedPii(unittest.TestCase):
    def test_all_9_shell_scrubbers_redact_backslash_and_encoded_pii(self) -> None:
        self.assertEqual(len(TESTING_SHELL_SCRIPTS), 9)
        redact_cases: tuple[tuple[str, tuple[str, ...]], ...] = (
            (r"/home/alice/x", ("alice",)),
            (r"/home\alice/x", ("alice",)),
            (r"/home\alice\Documents\notes.txt", ("alice",)),
            (r"\home\alice\x", ("alice",)),
            (r"/Users\alice\x", ("alice",)),
            (r"\Users\alice\x", ("alice",)),
            (r"/home%5calice/x", ("alice",)),
            (r"/home%5Calice/x", ("alice",)),
            (r"%5Chome%5Calice%5Cx", ("alice",)),
            (r"/home%2falice/x", ("alice",)),
            (r"/home%255calice/x", ("alice",)),
            (r"/home%25252falice/x", ("alice",)),
            (r"/Users%5calice\x", ("alice",)),
            (r"/root/secret.txt", ("root", "secret.txt")),
            (r"/root\secret.txt", ("root", "secret.txt")),
            (r"\root\secret.txt", ("root", "secret.txt")),
            (r"file:///root\secret.txt", ("root", "secret.txt")),
            (r"file:///\root\secret.txt", ("root", "secret.txt")),
            (r"file://localhost/root\secret.txt", ("root", "secret.txt")),
            (r"/root%5csecret.txt", ("root", "secret.txt")),
            (r"/root%2fsecret.txt", ("root", "secret.txt")),
            (r"/root%255csecret.txt", ("root", "secret.txt")),
            (r"/root%252fsecret.txt", ("root", "secret.txt")),
            (r"file:///%5Croot%5Csecret.txt", ("root", "secret.txt")),
            (r"file:///%252572oot/secret.txt", ("root", "secret.txt")),
            (r"C:%5CUsers%5Calice%5Cx", ("alice",)),
        )
        preserve_cases: tuple[str, ...] = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "/root-cert.pem",
            r"/rootfs\etc",
            r"\rootfs\etc",
            r"\root-cert.pem",
            "/rootfs%5cetc",
            "/%5Crootfs",
            "file:///%252572ootfs/etc/os-release",
            "100%25 ok",
            "100%2525 ok",
            "100%252525 ok",
        )
        all_inputs = [raw for raw, _ in redact_cases] + list(preserve_cases)
        # Run one shell process per script for speed and determinism.
        driver = '\nfor arg in "$@"; do printf \'%s\\0\' "$(_scrub_pii "$arg")"; done\n'
        for rel_path, interp in TESTING_SHELL_SCRIPTS:
            fn_src = _extract_scrub_pii(rel_path)
            cmd = [interp, "-eu", "-c", fn_src + driver, "_"] + all_inputs
            res = subprocess.run(cmd, capture_output=True, check=False, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
            self.assertEqual(
                res.returncode,
                0,
                f"{rel_path} ({interp}) failed rc={res.returncode}: {res.stderr.decode('utf-8', 'replace')}",
            )
            outputs = res.stdout.decode("utf-8").split("\0")[:-1]
            self.assertEqual(len(outputs), len(all_inputs), f"{rel_path}: output count mismatch")
            idx = 0
            for raw, forbidden in redact_cases:
                out = outputs[idx]
                idx += 1
                with self.subTest(script=rel_path, raw=raw):
                    self.assertIn("/<user-dir>", out, f"{rel_path}: {raw!r} -> {out!r}")
                    for tok in forbidden:
                        self.assertNotIn(tok, out, f"{rel_path}: {raw!r} -> {out!r} leaked {tok!r}")
            for raw in preserve_cases:
                out = outputs[idx]
                idx += 1
                with self.subTest(script=rel_path, preserve=raw):
                    self.assertEqual(out, raw, f"{rel_path}: altered {raw!r} -> {out!r}")


if __name__ == "__main__":
    unittest.main()
