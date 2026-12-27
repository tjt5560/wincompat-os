#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: test_suite_lint._scrub_pii bare /root + /root! /root? PII scrubbing across Testing scrubbers."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

SUITE_LINT = "testing/ci/test_suite_lint.py"
OTHER_TESTING_PY = (
    ("testing/appdb/gen_list.py", "_scrub_pii"),
    ("testing/ci/check_change_ships_test.py", "_scrub_pii"),
    ("testing/ci/hypothesis_check.py", "_scrub_pii"),
    ("testing/ci/pc_queue.py", "_scrub_pii"),
    ("testing/ci/rust_check.py", "_scrub_pii"),
    ("testing/docs/check_docs_consistency.py", "_scrub_pii"),
    ("testing/hooks/commit_guard.py", "_scrub_pii"),
    ("testing/phase5/check_phase5_exits.py", "_scrub_pii"),
    ("testing/phase6/check_phase6_exits.py", "_scrub_pii"),
    ("testing/phase7/check_phase7_exits.py", "_scrub_pii"),
    ("testing/phase7/generate_phase7_signoff.py", "_scrub_user_path"),
    ("testing/preview/check_image_contents.py", "_scrub_pii"),
    ("testing/privacy/privacy_lint.py", "_scrub_pii"),
    ("testing/smoke/smoke.py", "_scrub_pii"),
    ("testing/smoke/trend_report.py", "_scrub_pii"),
    ("testing/smoke/desktop_screenshot.py", "_scrub_pii"),
)


def _load_module(name: str, rel: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class SuiteLintAndTestingRootBangQuestionPiiContractTest(unittest.TestCase):
    def test_01_test_suite_lint_scrubs_all_root_forms_and_preserves_rootfs(self) -> None:
        mod = _load_module("_wcos_suite_lint_pii", SUITE_LINT)
        scrub = mod._scrub_pii
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/ROOT", ("/ROOT", "/root")),
            ("/root ", ("/root",)),
            ("/root.", ("/root",)),
            ("/root!", ("/root",)),
            ("/root?", ("/root",)),
            ("/ROOT!", ("/ROOT", "/root")),
            ("/ROOT?", ("/ROOT", "/root")),
            ("(/root)", ("/root",)),
            ("/root]", ("/root",)),
            ("/root/secret.txt", ("/root", "secret.txt")),
            ("/ROOT/secret.txt", ("/ROOT", "secret.txt")),
            ("/home/alice/work", ("/home/alice", "alice")),
            ("/Users/alice/work", ("/Users/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        for sample, forbidden in cases:
            out = scrub(sample)
            self.assertIn("<user-dir>", out, (sample, out))
            for tok in forbidden:
                self.assertNotIn(tok, out, (sample, out))
        for safe in ("/rootfs", "/rootfs/etc/os-release", "mount /rootfs ok", "/root-cert.pem"):
            self.assertEqual(scrub(safe), safe, safe)

    def test_02_other_testing_scrubbers_handle_bang_and_question_while_preserving_rootfs(self) -> None:
        for idx, (rel, fn_name) in enumerate(OTHER_TESTING_PY):
            with self.subTest(module=rel):
                mod = _load_module(f"_wcos_test_bq_{idx}", rel)
                scrub = getattr(mod, fn_name)
                for sample in ("/root!", "/root?", "/ROOT!", "/ROOT?", "see /root! and /root?"):
                    out = scrub(sample)
                    self.assertNotIn("/root", out, (rel, sample, out))
                    self.assertNotIn("/ROOT", out, (rel, sample, out))
                    self.assertIn("<user-", out, (rel, sample, out))
                for safe in ("/rootfs", "/rootfs/etc/os-release", "/root-cert.pem"):
                    self.assertEqual(scrub(safe), safe, (rel, safe))


if __name__ == "__main__":
    unittest.main()
