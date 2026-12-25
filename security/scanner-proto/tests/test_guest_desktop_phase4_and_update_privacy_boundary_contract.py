# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for guest_desktop_status, guest_phase4_exits,
guest_phase4_exit3, and guest_update_privacy."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
GDS_PATH = PROTO / "guest_desktop_status" / "guest_desktop_status.py"
P4_PATH = PROTO / "guest_phase4_exits" / "guest_phase4_exits.py"
P4E3_PATH = PROTO / "guest_phase4_exits" / "guest_phase4_exit3.py"
GUP_PATH = PROTO / "guest_update_check" / "guest_update_privacy.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestGuestDesktopStatusBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("guest_desktop_status_mod", GDS_PATH)

    def test_stat_checks_reject_unsafe_paths(self) -> None:
        for bad in ("/dev/null", "/proc/self", "/sys/kernel", "/tmp/../etc/passwd", "/tmp/a\x00b"):
            ok1, _ = self.mod.check_state_dir_stat(pathlib.Path(bad))
            ok2, _ = self.mod.check_record_file_stat(pathlib.Path(bad))
            self.assertFalse(ok1, f"expected state_dir reject for {bad!r}")
            self.assertFalse(ok2, f"expected record_file reject for {bad!r}")

    def test_stat_checks_reject_symlinked_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real = pathlib.Path(tmp) / "real"
            real.mkdir()
            link = pathlib.Path(tmp) / "link"
            os.symlink(real, link)
            ok, msg = self.mod.check_record_file_stat(link / "detections.json")
            self.assertFalse(ok)
            self.assertIn("symlink", msg.lower())

    def test_unwrap_variant_depth_and_l7_bool_rejection(self) -> None:
        nested: object = "leaf"
        for _ in range(70):
            nested = [nested]
        with self.assertRaises(ValueError):
            self.mod.unwrap_variant(nested)
        ok, _ = self.mod.evaluate_l7_status(
            {"detection_record": "ok", "detections_total": True, "detections_dropped": False, "detections": []},
            expected_total=1,
        )
        self.assertFalse(ok)

    def test_loads_strict_rejects_dup_and_non_finite(self) -> None:
        with self.assertRaises(ValueError):
            self.mod._loads_strict('{"a": 1, "a": 2}')
        for tok in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                self.mod._loads_strict(f'{{"x": {tok}}}')


class TestGuestPhase4ExitsBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("guest_phase4_exits_mod", P4_PATH)

    def test_parse_proc_status_rejects_oversized_and_malformed_ids(self) -> None:
        oversized = "Uid:\t1000\n" + ("A" * (self.mod.MAX_PROC_STATUS_BYTES + 16))
        res = self.mod.parse_proc_status(oversized)
        self.assertFalse(res["ok"])
        bad_uid = "Uid:\tnotanint 1000\nGid:\t1000 1000\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n"
        res2 = self.mod.parse_proc_status(bad_uid)
        self.assertFalse(res2["ok"])

    def test_check_bad_rules_rejects_unsafe_security_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real = pathlib.Path(tmp) / "real"
            real.mkdir()
            link = pathlib.Path(tmp) / "link"
            os.symlink(real, link)
            for bad in (pathlib.Path("/dev/null"), pathlib.Path("/tmp/../etc"), link / "sub"):
                with self.assertRaises(ValueError):
                    self.mod.check_bad_rules_fail_closed(bad)


class TestGuestPhase4Exit3Boundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("guest_phase4_exit3_mod", P4E3_PATH)

    def test_load_fixtures_rejects_traversal_system_symlink_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real = pathlib.Path(tmp) / "f.py"
            real.write_text("# empty\n", encoding="utf-8")
            link = pathlib.Path(tmp) / "link.py"
            os.symlink(real, link)
            fifo = pathlib.Path(tmp) / "f.fifo"
            os.mkfifo(fifo)
            for bad in (pathlib.Path("/dev/null"), pathlib.Path("/tmp/../etc/passwd"), link, fifo):
                with self.assertRaises(ValueError):
                    self.mod.load_archive_fixtures(bad)

    def test_collect_shipped_files_rejects_unsafe_roots_and_bool_limits(self) -> None:
        for bad_root in ("/dev", "/proc/self", "/tmp/../etc", "a\x00b"):
            with self.assertRaises(ValueError):
                self.mod.collect_shipped_files((bad_root,))
        with self.assertRaises(ValueError):
            self.mod.collect_shipped_files(("/tmp",), max_files=True)
        with self.assertRaises(ValueError):
            self.mod.collect_shipped_files(("/tmp",), max_bytes=0)

    def test_cli_returns_exit_2_on_unsafe_fixtures(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(P4E3_PATH), "--fixtures", "/dev/null"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 2)


class TestGuestUpdatePrivacyBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load("guest_update_privacy_mod", GUP_PATH)

    def test_load_staged_fixtures_rejects_unsafe_dir_symlink_and_fifo(self) -> None:
        for bad in (pathlib.Path("/dev/null"), pathlib.Path("/tmp/../etc"), pathlib.Path("/proc/self")):
            with self.assertRaises(ValueError):
                self.mod.load_staged_fixtures(bad)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "fx"
            (root / "keys").mkdir(parents=True)
            (root / "files").mkdir(parents=True)
            (root / "cert.pem").write_text("x", encoding="utf-8")
            (root / "cert.key").write_text("x", encoding="utf-8")
            target = pathlib.Path(tmp) / "outside.txt"
            target.write_text("hi", encoding="utf-8")
            os.symlink(target, root / "files" / "evil.json")
            with self.assertRaises(ValueError):
                self.mod.load_staged_fixtures(root)
            (root / "files" / "evil.json").unlink()
            os.mkfifo(root / "files" / "pipe.bin")
            with self.assertRaises(ValueError):
                self.mod._read_regular_bytes(root / "files" / "pipe.bin", "pipe")

    def test_loads_strict_and_cli_exit_2_on_unsafe_args(self) -> None:
        with self.assertRaises(ValueError):
            self.mod._loads_strict('{"k": 1, "k": 2}')
        with self.assertRaises(ValueError):
            self.mod._loads_strict('{"k": NaN}')
        for argv in (["--prog", "/dev/null"], ["--fixtures", "/tmp/../etc"]):
            cp = subprocess.run(
                [sys.executable, str(GUP_PATH), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 2, f"expected rc=2 for {argv}, got {cp.returncode}")


if __name__ == "__main__":
    unittest.main()
