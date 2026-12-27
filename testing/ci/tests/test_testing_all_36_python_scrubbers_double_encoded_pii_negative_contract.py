#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only negative contract: all 36 Testing Python scrubbers redact double-encoded PII paths.

Verifies that every Testing Python scrubber redacts double-encoded path separators and URI
characters (such as /home%252Falice/x, /home%252falice/x, %252Fhome%252Falice/x, and
file:///%2572oot/secret.txt) while keeping /rootfs, /root-cert.pem, their single- and
double-encoded forms (%252Frootfs/etc/os-release, file:///%2572ootfs/etc/os-release,
%252Froot-cert.pem), and non-PII percent-encoded strings (100%25 ok, 100%2525 ok) unchanged.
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
    mod_name = "wcos_dbl_pct_pii_" + rel_path.replace("/", "_").replace(".", "_")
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


class TestAll36TestingPythonScrubbersDoubleEncodedPii(unittest.TestCase):
    def test_all_36_modules_redact_double_encoded_paths_and_preserve_controls(self) -> None:
        self.assertEqual(len(TESTING_SCRUBBER_MODULES), 36)
        redact_cases = (
            ("/home%252Falice/x", "alice"),
            ("/home%252falice/x", "alice"),
            ("%252Fhome%252Falice/x", "alice"),
            ("%252fhome%252falice%252fx", "alice"),
            ("file:///%2572oot/secret.txt", "secret.txt"),
            ("file://localhost/%2572oot/secret.txt", "secret.txt"),
            ("file://localhost%252Froot%252Fsecret.txt", "secret.txt"),
            ("%252Froot%252Fsecret.txt", "secret.txt"),
            ("%252fROOT%252fsecret.txt", "secret.txt"),
            ("file:///%2568ome/alice/x", "alice"),
            ("C:%255CUsers%255Calice%255Cx", "alice"),
            ("C:%252FUsers%252Falice%252Fx", "alice"),
            ("/root%2521", "/root"),
            ("/root%253F", "/root"),
        )
        preserve_cases = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "/root-cert.pem",
            "%2Frootfs/etc/os-release",
            "file:///%72ootfs/etc/os-release",
            "%2Froot-cert.pem",
            "%252Frootfs",
            "%252Frootfs/etc/os-release",
            "file:///%2572ootfs/etc/os-release",
            "file://localhost/%2572ootfs/etc/os-release",
            "%252Froot-cert.pem",
            "file:///%2572oot-cert.pem",
            "file://localhost/%2572oot-cert.pem",
            "/root%2566s/etc/os-release",
            "/root%252Dcert.pem",
            "100%25 ok",
            "100%2525 ok",
        )
        mixed_line = "err %252Frootfs/etc/os-release /home%252Falice/x 100%2525 ok"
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
            with self.subTest(module=rel_path, mixed=mixed_line):
                out = fn(mixed_line)
                self.assertIn("/<user-dir>", out)
                self.assertNotIn("alice", out)
                self.assertIn("%252Frootfs/etc/os-release", out)
                self.assertIn("100%2525 ok", out)


if __name__ == "__main__":
    unittest.main()
