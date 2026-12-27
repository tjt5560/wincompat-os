#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
r"""Host-only negative contract: all 36 Testing Python scrubbers redact literal backslash user-path PII.

Verifies that every Testing Python scrubber fully redacts literal-backslash user and root paths
(/home\alice/x, /home\alice\Documents\notes.txt, \home\alice\x, /Users\alice\x, \Users\alice\x,
/root\secret.txt, \root\secret.txt, file:///root\secret.txt, file:///\root\secret.txt,
file://localhost/root\secret.txt, file://localhost\root\secret.txt) with no trailing filename
(such as secret.txt on /root\secret.txt) left behind, while preserving /rootfs, /rootfs/etc/os-release,
/root-cert.pem, /rootfs\etc, \rootfs\etc, and \root-cert.pem byte-for-byte unchanged.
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
    mod_name = "wcos_lit_bs_pii_" + rel_path.replace("/", "_").replace(".", "_")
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


class TestAll36TestingPythonScrubbersLiteralBackslashPii(unittest.TestCase):
    def test_all_36_modules_redact_literal_backslash_paths_completely(self) -> None:
        self.assertEqual(len(TESTING_SCRUBBER_MODULES), 36)
        redact_cases: tuple[tuple[str, tuple[str, ...]], ...] = (
            (r"/home\alice/x", ("alice",)),
            (r"/home\alice\Documents\notes.txt", ("alice",)),
            (r"\home\alice\x", ("alice",)),
            (r"/Users\alice\x", ("alice",)),
            (r"\Users\alice\x", ("alice",)),
            (r"/root\secret.txt", ("root", "secret.txt")),
            (r"\root\secret.txt", ("root", "secret.txt")),
            (r"file:///root\secret.txt", ("root", "secret.txt")),
            (r"file:///\root\secret.txt", ("root", "secret.txt")),
            (r"file://localhost/root\secret.txt", ("root", "secret.txt")),
            (r"file://localhost\root\secret.txt", ("root", "secret.txt")),
        )
        preserve_cases = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "/root-cert.pem",
            r"/rootfs\etc",
            r"\rootfs\etc",
            r"\root-cert.pem",
        )
        mixed_line = (
            r"err /rootfs /root-cert.pem /rootfs\etc "
            r"/home\alice\Documents\notes.txt /root\secret.txt file:///root\secret.txt"
        )
        for rel_path, fn_name in TESTING_SCRUBBER_MODULES:
            mod = _load_module(rel_path)
            fn = getattr(mod, fn_name)
            for raw, forbidden_tokens in redact_cases:
                with self.subTest(module=rel_path, raw=raw):
                    out = fn(raw)
                    self.assertIn("/<user-dir>", out, f"{rel_path}: {raw!r} -> {out!r}")
                    for tok in forbidden_tokens:
                        self.assertNotIn(tok, out, f"{rel_path}: {raw!r} -> {out!r} leaked {tok!r}")
            for raw in preserve_cases:
                with self.subTest(module=rel_path, preserve=raw):
                    self.assertEqual(fn(raw), raw, f"{rel_path}: altered {raw!r}")
            with self.subTest(module=rel_path, mixed=mixed_line):
                out = fn(mixed_line)
                self.assertIn("/<user-dir>", out)
                for tok in ("alice", "secret.txt"):
                    self.assertNotIn(tok, out, f"{rel_path}: mixed leaked {tok!r}: {out!r}")
                self.assertIn("/rootfs ", out)
                self.assertIn("/root-cert.pem", out)
                self.assertIn(r"/rootfs\etc", out)


if __name__ == "__main__":
    unittest.main()
