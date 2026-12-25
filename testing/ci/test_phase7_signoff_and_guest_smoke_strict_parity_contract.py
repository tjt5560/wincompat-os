#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/phase7/generate_phase7_signoff.py
- testing/smoke/corpus/guest_corpus.py
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_desktop.py
- testing/smoke/desktop/guest_window.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GEN_SIGNOFF = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"
GUEST_CORPUS = REPO_ROOT / "testing" / "smoke" / "corpus" / "guest_corpus.py"
GUEST_DATA = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_data_partition.py"
GUEST_DESKTOP = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_desktop.py"
GUEST_WINDOW = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_window.py"


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_evidence() -> dict:
    return {
        "schema": "wcos-phase7-exit-evidence-v1",
        "generated_at_utc": "2026-12-25T05:00:00Z",
        "git_commit": "abcdef0",
        "plan": "docs/roadmap/PHASE7_PLAN.md",
        "dry_run": False,
        "strict_spdx": True,
        "passed": True,
        "passed_count": 5,
        "total_count": 5,
        "exits": [
            {"number": i, "id": f"exit_{i}", "passed": True, "detail": f"ok {i}"}
            for i in range(1, 6)
        ],
    }


class GeneratePhase7SignoffStrictParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_gen_phase7_signoff_strict", GEN_SIGNOFF)

    def test_rejects_control_chars_virtual_fs_and_fifo_targets(self) -> None:
        src = GEN_SIGNOFF.read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", src)
        self.assertIn("_has_control_chars", src)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "out.fifo"
            os.mkfifo(fifo, 0o600)
            for bad in ("", "\x00", str(base / "bad\n.json"), str(base / "bad\x7f.json"), "/proc/self/cmdline", str(fifo)):
                with self.assertRaises(ValueError):
                    self.mod._reject_symlink(bad, "test")
            with self.assertRaises(ValueError):
                self.mod.write_signoff_file(fifo, "hello")

    def test_cli_fails_closed_exit_2_on_empty_or_control_char_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            ev = base / "ev.json"
            ev.write_text(json.dumps(_sample_evidence()), encoding="utf-8")
            for argv in (
                ["--evidence", "", "--out", str(base / "out.md")],
                ["--evidence", str(ev), "--out", ""],
                ["--evidence", str(base / "bad\n.json"), "--out", str(base / "out.md")],
                ["--evidence", str(ev), "--out", str(base / "bad\x7f.md")],
                ["--evidence", "/proc/self/cmdline", "--out", str(base / "out.md")],
            ):
                r = subprocess.run(
                    [sys.executable, str(GEN_SIGNOFF), *argv],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"argv={argv} rc={r.returncode} stderr={r.stderr}")

    def test_rejects_duplicate_json_keys_and_non_finite_constants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            dup = base / "dup.json"
            dup.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "schema": "x"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                self.mod.load_evidence(dup)
            nan_p = base / "nan.json"
            nan_p.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "passed_count": NaN}', encoding="utf-8")
            with self.assertRaises(ValueError):
                self.mod.load_evidence(nan_p)


class GuestSmokeStrictParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = _load_mod("wcos_guest_corpus_strict", GUEST_CORPUS)
        cls.data = _load_mod("wcos_guest_data_strict", GUEST_DATA)
        cls.desktop = _load_mod("wcos_guest_desktop_strict", GUEST_DESKTOP)
        cls.window = _load_mod("wcos_guest_window_strict", GUEST_WINDOW)

    def test_normalized_virtual_fs_and_symlinked_ancestor_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            real_dir = base / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = base / "link"
            link_dir.symlink_to(real_dir)
            through_link = link_dir / "file.txt"
            fifo = base / "pipe.fifo"
            os.mkfifo(fifo, 0o600)

            for mod, fn_name in (
                (self.corpus, "_assert_safe_path"),
                (self.data, "_assert_safe_path"),
                (self.desktop, "_assert_safe_path"),
                (self.window, "_assert_safe_npp_path"),
            ):
                fn = getattr(mod, fn_name)
                for bad in ("", "bad\npath", "bad\x7fpath", "/./proc/self/cmdline", str(through_link), str(fifo)):
                    with self.assertRaises(ValueError, msg=f"{mod.__name__}.{fn_name}({bad!r})"):
                        fn(bad)

    def test_guest_corpus_disk_uses_bounded_noctty_open_and_cli_exit_2(self) -> None:
        src = GUEST_CORPUS.read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", src)
        with tempfile.TemporaryDirectory() as td:
            sb = pathlib.Path(td)
            (sb / "vda").mkdir()
            (sb / "vda" / "serial").write_text("wcoscorpus\n", encoding="utf-8")
            self.assertEqual(self.corpus.disk("wcoscorpus", sys_block=str(sb)), "/dev/vda")
        r = subprocess.run(
            [sys.executable, str(GUEST_CORPUS), "--unexpected"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)

    def test_guest_data_partition_read_mountinfo_and_o_noctty(self) -> None:
        src = GUEST_DATA.read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count("O_NOCTTY"), 6)
        with self.assertRaises(ValueError):
            self.data._read_mountinfo("")
        with self.assertRaises(ValueError):
            self.data._read_mountinfo("/proc/self/mountinfo\n")
        with tempfile.TemporaryDirectory() as td:
            mi = pathlib.Path(td) / "mountinfo"
            mi.write_text("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8")
            self.assertIn("ext4", self.data._read_mountinfo(str(mi)))

    def test_guest_desktop_atomic_write_refuses_fifo_and_uses_o_noctty(self) -> None:
        src = GUEST_DESKTOP.read_text(encoding="utf-8")
        self.assertIn("_read_proc_bytes", src)
        self.assertGreaterEqual(src.count("O_NOCTTY"), 6)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fifo = base / "out.fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                self.desktop._atomic_write_text(fifo, "hello")
            out = base / "ok.txt"
            self.desktop._atomic_write_text(out, "ok\n")
            self.assertEqual(out.read_text(encoding="utf-8"), "ok\n")

    def test_guest_window_loads_npp_from_verified_fd_without_toctou(self) -> None:
        src = GUEST_WINDOW.read_text(encoding="utf-8")
        self.assertIn("_read_safe_npp_source", src)
        self.assertIn("O_NOCTTY", src)
        with tempfile.TemporaryDirectory() as td:
            helper = pathlib.Path(td) / "fake_npp.py"
            helper.write_text("VALUE = 42\n", encoding="utf-8")
            mod = self.window.load_npp(str(helper))
            self.assertEqual(mod.VALUE, 42)
            sym = pathlib.Path(td) / "sym_npp.py"
            sym.symlink_to(helper)
            with self.assertRaises(ValueError):
                self.window.load_npp(str(sym))
        r = subprocess.run(
            [sys.executable, str(GUEST_WINDOW), "--unexpected"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
