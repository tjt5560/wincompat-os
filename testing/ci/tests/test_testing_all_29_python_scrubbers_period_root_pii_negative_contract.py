#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: period- and punctuation-terminated bare /root PII scrubbing across all 29 Testing Python modules."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

TARGETS = (
    ("testing/ci/check_change_ships_test.py", "_scrub_pii"),
    ("testing/ci/hypothesis_check.py", "_scrub_pii"),
    ("testing/ci/pc_queue.py", "_scrub_pii"),
    ("testing/ci/rust_check.py", "_scrub_pii"),
    ("testing/docs/check_docs_consistency.py", "_scrub_pii"),
    ("testing/phase5/check_phase5_exits.py", "_scrub_pii"),
    ("testing/phase6/check_phase6_exits.py", "_scrub_pii"),
    ("testing/phase7/check_phase7_exits.py", "_scrub_pii"),
    ("testing/phase7/generate_phase7_signoff.py", "_scrub_user_path"),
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
)


def _load_module(idx: int, rel: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(f"_wcos_period_root_{idx}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class TestingAll29PythonScrubbersPeriodRootPiiNegativeContractTest(unittest.TestCase):
    def test_01_all_29_modules_scrub_period_and_punct_root_while_preserving_rootfs(self) -> None:
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root.", ("/root",)),
            ("/ROOT.", ("/ROOT", "/root")),
            ("failed at /root.", ("/root",)),
            ("(/root)", ("/root",)),
            ("/root]", ("/root",)),
            ("/root,", ("/root",)),
            ("/root;", ("/root",)),
            ("/root ", ("/root",)),
            ("/ROOT/secret/file", ("/ROOT", "secret")),
            ("/home/alice/work", ("/home/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        preserved = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "mount /rootfs ok",
            "/root-cert.pem",
        )
        for idx, (rel, fn_name) in enumerate(TARGETS):
            with self.subTest(module=rel):
                mod = _load_module(idx, rel)
                scrub = getattr(mod, fn_name)
                for sample, forbidden in cases:
                    out = scrub(sample)
                    self.assertIn("<user-", out, (rel, sample, out))
                    for tok in forbidden:
                        self.assertNotIn(tok, out, (rel, sample, out))
                for safe in preserved:
                    self.assertEqual(scrub(safe), safe, (rel, safe))


if __name__ == "__main__":
    unittest.main()
