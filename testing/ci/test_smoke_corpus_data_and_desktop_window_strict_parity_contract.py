#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/smoke/corpus/guest_corpus.py
- testing/smoke/corpus_signoff.py
- testing/smoke/data_partition_guest.py
- testing/smoke/data_partition_layout.py
- testing/smoke/desktop_window.py
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGETS = [
    REPO_ROOT / "testing" / "smoke" / "corpus" / "guest_corpus.py",
    REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py",
    REPO_ROOT / "testing" / "smoke" / "data_partition_guest.py",
    REPO_ROOT / "testing" / "smoke" / "data_partition_layout.py",
    REPO_ROOT / "testing" / "smoke" / "desktop_window.py",
]


class SmokeCorpusDataDesktopWindowStrictParityTest(unittest.TestCase):
    def test_all_five_modules_declare_strict_guards(self) -> None:
        for p in TARGETS:
            src = p.read_text(encoding="utf-8")
            for tok in ("os.umask(0o077)", ".strip()", "S_ISFIFO", "os.lstat"):
                self.assertIn(tok, src, f"{p}: missing {tok}")

    def test_cli_entrypoints_refuse_unsafe_paths_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            fifo = td_p / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            reg = td_p / "not_a_dir"
            reg.write_text("x", encoding="utf-8")
            non_dir_child = reg / "child"
            sym = td_p / "bad.link"
            sym.symlink_to(reg)

            # guest_corpus.py refuses any unexpected CLI arg with exit 2
            r_gc = subprocess.run(
                [sys.executable, str(TARGETS[0]), "--unexpected"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(r_gc.returncode, 2)

            cases = [
                (TARGETS[1], lambda bad: ["--verdict-only", bad]),
                (TARGETS[2], lambda bad: ["--verdict-only", bad]),
                (TARGETS[3], lambda bad: ["--image", bad]),
                (TARGETS[4], lambda bad: ["--verdict-only", bad]),
            ]
            for script, mk_args in cases:
                for bad in ("", "   ", "/tmp/a\x07b", "/tmp/../etc/passwd", "/proc/self", str(fifo), str(sym), str(non_dir_child)):
                    res = subprocess.run(
                        [sys.executable, str(script), *mk_args(bad)],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"{script.name} {bad!r}: rc={res.returncode} stderr={res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
