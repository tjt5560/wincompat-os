#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
r"""Host-only negative contract: all 45 Testing scrubbers (36 Python + 9 .sh) redact %uXXXX & HTML-entity path separators.

Verifies that every Testing Python scrubber (36 modules) and every Testing `.sh` scrubber (9 scripts)
redacts `%u005c`, `%u002f`, `&#92;`, `&bsol;`, `&#47;`, `&#x5c;`, `&#x2f;`, and `&sol;` when used as
path separators in `/home`, `/Users`, and `/root` paths (including trailing filenames like `secret.txt`),
failing if `alice` or `secret.txt` remains, while preserving `/rootfs`, `/rootfs/etc/os-release`,
`/root-cert.pem`, `/rootfs\etc`, `/rootfs%u005cetc`, `/rootfs&#92;etc`, `/rootfs&bsol;etc`,
`/%u005crootfs`, `/&#92;rootfs`, `/&bsol;rootfs`, `100%25 ok`, and `a &amp; b` byte-for-byte unchanged.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]

TESTING_PYTHON_SCRUBBERS: tuple[tuple[str, str], ...] = (
    ("testing/appdb/gen_list.py", "_scrub_pii"),
    ("testing/ci/check_change_ships_test.py", "_scrub_pii"),
    ("testing/ci/hypothesis_check.py", "_scrub_pii"),
    ("testing/ci/pc_queue.py", "_scrub_pii"),
    ("testing/ci/rust_check.py", "_scrub_pii"),
    ("testing/ci/test_suite_lint.py", "_scrub_pii"),
    ("testing/docs/check_docs_consistency.py", "_scrub_pii"),
    ("testing/hooks/commit_guard.py", "_scrub_pii"),
    ("testing/phase5/check_phase5_exits.py", "_scrub_pii"),
    ("testing/phase6/check_phase6_exits.py", "_scrub_pii"),
    ("testing/phase7/check_phase7_exits.py", "_scrub_pii"),
    ("testing/phase7/generate_phase7_signoff.py", "_scrub_user_path"),
    ("testing/preview/check_image_contents.py", "_scrub_pii"),
    ("testing/privacy/privacy_lint.py", "_scrub_pii"),
    ("testing/smoke/corpus/guest_corpus.py", "_scrub_pii"),
    ("testing/smoke/corpus_signoff.py", "_scrub_pii"),
    ("testing/smoke/data_partition_guest.py", "_scrub_pii"),
    ("testing/smoke/data_partition_layout.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_data_partition.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_desktop.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_shell_live.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_window.py", "_scrub_pii"),
    ("testing/smoke/desktop_screenshot.py", "_scrub_pii"),
    ("testing/smoke/desktop_window.py", "_scrub_pii"),
    ("testing/smoke/explorer_desktop.py", "_scrub_pii"),
    ("testing/smoke/network/guest_network.py", "_scrub_pii"),
    ("testing/smoke/network_quiet.py", "_scrub_pii"),
    ("testing/smoke/phase3_signoff_check.py", "_scrub_pii"),
    ("testing/smoke/phase4_signoff_check.py", "_scrub_pii"),
    ("testing/smoke/shell_live.py", "_scrub_pii"),
    ("testing/smoke/shell_quiet.py", "_scrub_pii"),
    ("testing/smoke/shell_scroll.py", "_scrub_pii"),
    ("testing/smoke/shell_session.py", "_scrub_pii"),
    ("testing/smoke/shell_themes.py", "_scrub_pii"),
    ("testing/smoke/smoke.py", "_scrub_pii"),
    ("testing/smoke/trend_report.py", "_scrub_pii"),
)

TESTING_SHELL_SCRUBBERS: tuple[tuple[str, str], ...] = (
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

REDACT_CASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("/home%u005calice/x", ("alice",)),
    ("/home%U005Calice/x", ("alice",)),
    ("/home%u002falice/x", ("alice",)),
    ("/home%u002Falice/x", ("alice",)),
    ("/home&#92;alice/x", ("alice",)),
    ("/home&#47;alice/x", ("alice",)),
    ("/home&#x5c;alice/x", ("alice",)),
    ("/home&#x2f;alice/x", ("alice",)),
    ("/home&bsol;alice/x", ("alice",)),
    ("/home&sol;alice/x", ("alice",)),
    ("%u005chome%u005calice%u005cx", ("alice",)),
    ("&#92;home&#92;alice&#92;x", ("alice",)),
    ("&bsol;home&bsol;alice&bsol;x", ("alice",)),
    ("/Users%u005calice/x", ("alice",)),
    ("/Users&#92;alice/x", ("alice",)),
    ("/Users&bsol;alice/x", ("alice",)),
    ("/root%u005csecret.txt", ("root", "secret.txt")),
    ("/root%u002fsecret.txt", ("root", "secret.txt")),
    ("/root&#92;secret.txt", ("root", "secret.txt")),
    ("/root&#47;secret.txt", ("root", "secret.txt")),
    ("/root&#x5c;secret.txt", ("root", "secret.txt")),
    ("/root&#x2f;secret.txt", ("root", "secret.txt")),
    ("/root&bsol;secret.txt", ("root", "secret.txt")),
    ("/root&sol;secret.txt", ("root", "secret.txt")),
    ("file:///root%u005csecret.txt", ("root", "secret.txt")),
    ("file:///root&#92;secret.txt", ("root", "secret.txt")),
    ("file:///root&bsol;secret.txt", ("root", "secret.txt")),
)

PRESERVE_CASES: tuple[str, ...] = (
    "/rootfs",
    "/rootfs/etc/os-release",
    "/root-cert.pem",
    r"/rootfs\etc",
    "/rootfs%u005cetc",
    "/rootfs&#92;etc",
    "/rootfs&bsol;etc",
    "/%u005crootfs",
    "/&#92;rootfs",
    "/&bsol;rootfs",
    "100%25 ok",
    "a &amp; b",
)


def _load_module(rel_path: str):
    abs_path = REPO_ROOT / rel_path
    mod_name = "wcos_u_ent_pii_" + rel_path.replace("/", "_").replace(".", "_")
    added_dirs: list[str] = []
    for d in (str(abs_path.parent), str(REPO_ROOT / "testing" / "smoke")):
        if d not in sys.path:
            sys.path.insert(0, d)
            added_dirs.append(d)
    try:
        spec = importlib.util.spec_from_file_location(mod_name, abs_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {rel_path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        for d in added_dirs:
            if d in sys.path:
                sys.path.remove(d)


def _extract_scrub_pii(rel_path: str) -> str:
    text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    m = re.search(r"_scrub_pii\(\)\s*\{.*?\n\}", text, re.S)
    if not m:
        raise AssertionError(f"_scrub_pii not found in {rel_path}")
    return m.group(0)


class TestAll45TestingScrubbersUnicodeAndHtmlEntitySeparators(unittest.TestCase):
    def test_all_36_testing_python_scrubbers(self) -> None:
        self.assertEqual(len(TESTING_PYTHON_SCRUBBERS), 36)
        for rel_path, fn_name in TESTING_PYTHON_SCRUBBERS:
            mod = _load_module(rel_path)
            fn = getattr(mod, fn_name)
            for raw, forbidden in REDACT_CASES:
                with self.subTest(module=rel_path, raw=raw):
                    out = fn(raw)
                    self.assertIn("/<user-dir>", out, f"{rel_path}: {raw!r} -> {out!r}")
                    for tok in forbidden:
                        self.assertNotIn(tok, out, f"{rel_path}: {raw!r} -> {out!r} leaked {tok!r}")
            for raw in PRESERVE_CASES:
                with self.subTest(module=rel_path, preserve=raw):
                    self.assertEqual(fn(raw), raw, f"{rel_path}: altered {raw!r}")

    def test_all_9_testing_shell_scrubbers(self) -> None:
        self.assertEqual(len(TESTING_SHELL_SCRUBBERS), 9)
        all_inputs = [raw for raw, _ in REDACT_CASES] + list(PRESERVE_CASES)
        driver = '\nfor arg in "$@"; do printf \'%s\\0\' "$(_scrub_pii "$arg")"; done\n'
        for rel_path, interp in TESTING_SHELL_SCRUBBERS:
            fn_src = _extract_scrub_pii(rel_path)
            cmd = [interp, "-eu", "-c", fn_src + driver, "_"] + all_inputs
            res = subprocess.run(
                cmd,
                capture_output=True,
                check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
            )
            self.assertEqual(
                res.returncode,
                0,
                f"{rel_path} ({interp}) failed rc={res.returncode}: {res.stderr.decode('utf-8', 'replace')}",
            )
            outputs = res.stdout.decode("utf-8").split("\0")[:-1]
            self.assertEqual(len(outputs), len(all_inputs))
            idx = 0
            for raw, forbidden in REDACT_CASES:
                out = outputs[idx]
                idx += 1
                with self.subTest(script=rel_path, raw=raw):
                    self.assertIn("/<user-dir>", out, f"{rel_path}: {raw!r} -> {out!r}")
                    for tok in forbidden:
                        self.assertNotIn(tok, out, f"{rel_path}: {raw!r} -> {out!r} leaked {tok!r}")
            for raw in PRESERVE_CASES:
                out = outputs[idx]
                idx += 1
                with self.subTest(script=rel_path, preserve=raw):
                    self.assertEqual(out, raw, f"{rel_path}: altered {raw!r} -> {out!r}")


if __name__ == "__main__":
    unittest.main()
