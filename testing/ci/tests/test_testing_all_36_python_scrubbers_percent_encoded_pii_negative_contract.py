#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only negative contract: all 36 Testing Python scrubbers redact percent-encoded PII paths.

Verifies that every Testing Python scrubber redacts percent-encoded separators and characters
(such as /home%2Falice/x, /home%2falice/x, %2Fhome%2Falice/x, and file:///%72oot/secret.txt)
while keeping /rootfs, /root-cert.pem, their percent-encoded forms, and non-PII percent-encoded
strings unchanged.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]

TESTING_SCRUBBER_MODULES: tuple[tuple[str, str], ...] = (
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


def _load_module(rel_path: str):
    abs_path = REPO_ROOT / rel_path
    mod_name = "wcos_pct_pii_" + rel_path.replace("/", "_").replace(".", "_")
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


class TestAll36TestingPythonScrubbersPercentEncodedPii(unittest.TestCase):
    def test_all_36_modules_redact_percent_encoded_paths_and_preserve_controls(self) -> None:
        self.assertEqual(len(TESTING_SCRUBBER_MODULES), 36)
        redact_cases = (
            ("/home%2Falice/x", "alice"),
            ("/home%2falice/x", "alice"),
            ("%2Fhome%2Falice/x", "alice"),
            ("%2fhome%2falice%2fx", "alice"),
            ("file:///%72oot/secret.txt", "secret.txt"),
            ("file://localhost/%72oot/secret.txt", "secret.txt"),
            ("file://localhost%2Froot%2Fsecret.txt", "secret.txt"),
            ("%2Froot%2Fsecret.txt", "secret.txt"),
            ("%2fROOT%2fsecret.txt", "secret.txt"),
            ("file:///%68ome/alice/x", "alice"),
            ("C:%5CUsers%5Calice%5Cx", "alice"),
            ("C:%2FUsers%2Falice%2Fx", "alice"),
            ("/root%21", "/root"),
            ("/root%3F", "/root"),
        )
        preserve_cases = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "/root-cert.pem",
            "%2Frootfs",
            "%2Frootfs/etc/os-release",
            "file:///%72ootfs/etc/os-release",
            "%2Froot-cert.pem",
            "file:///%72oot-cert.pem",
            "/root%66s/etc/os-release",
            "/root%2Dcert.pem",
            "hello%20world",
        )
        for rel_path, fn_name in TESTING_SCRUBBER_MODULES:
            mod = _load_module(rel_path)
            fn = getattr(mod, fn_name)
            for raw, forbidden in redact_cases:
                with self.subTest(module=rel_path, raw=raw):
                    out = fn(raw)
                    self.assertIn("/<user-dir>", out, f"{rel_path}: {raw!r} -> {out!r}")
                    self.assertNotIn(forbidden, out, f"{rel_path}: {raw!r} -> {out!r}")
            for raw in preserve_cases:
                with self.subTest(module=rel_path, preserve=raw):
                    self.assertEqual(fn(raw), raw, f"{rel_path}: altered {raw!r}")


if __name__ == "__main__":
    unittest.main()
