#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/smoke/data_partition_layout.py
- testing/smoke/data_partition_guest.py
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_desktop.py

Verifies fail-closed path/arg/env/JSON validation, symlink/special-file/
non-directory ancestor/traversal guards, and case-insensitive PII scrubbing
(including /root and Windows user paths) with HOME=/nonexistent, zero
PYTHONPATH, temp dirs only, and zero QEMU.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
LAYOUT_PY = REPO / "testing/smoke/data_partition_layout.py"
GUEST_PY = REPO / "testing/smoke/data_partition_guest.py"
GUEST_DATA_PY = REPO / "testing/smoke/desktop/guest_data_partition.py"
GUEST_DESKTOP_PY = REPO / "testing/smoke/desktop/guest_desktop.py"


def _load(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _base_env(**extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.update(extra)
    return env


def _win_user_path(name: str, drive: str = "c") -> str:
    bs = chr(92)
    return f"{drive}:{bs}users{bs}{name}{bs}secret"


class DataPartitionAndGuestDesktopFailClosedNegativeContractTest(unittest.TestCase):
    def test_01_data_partition_layout_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(LAYOUT_PY, "_test_dlayout_neg")
        for sample in (
            "/root/secret/disk.img",
            "/ROOT/secret/disk.img",
            "/Home/alice/disk.img",
            "d:/users/alice/disk.img",
            _win_user_path("alice"),
        ):
            out = mod._scrub_pii(f"bad {sample}")
            self.assertNotIn("alice", out.lower(), (sample, out))
            self.assertNotIn("/root/", out.lower(), (sample, out))
            self.assertIn("/<user-dir>", out, (sample, out))

        with tempfile.TemporaryDirectory(prefix="wcos-dlayout-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym.img"
            sym.symlink_to(reg)
            fifo = root / "fifo.img"
            os.mkfifo(fifo)

            # Directory, symlink, FIFO, non-dir ancestor, traversal, VFS -> exit 2
            for bad in (
                str(sub),
                str(sym),
                str(fifo),
                str(reg / "nested.img"),
                "foo/../bar.img",
                "/proc/self/cmdline",
                "   ",
            ):
                r = subprocess.run(
                    [sys.executable, str(LAYOUT_PY), "--image", bad],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad, r.stdout, r.stderr))

            # Bad --min-free-mib and --data-uuid -> exit 2
            for extra in (
                ["--min-free-mib", "nan", "--image", str(reg)],
                ["--min-free-mib", "-1", "--image", str(reg)],
                ["--data-uuid", "not-a-uuid", "--image", str(reg)],
            ):
                r = subprocess.run(
                    [sys.executable, str(LAYOUT_PY), *extra],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (extra, r.stderr))

            # Missing image path containing user dir must be scrubbed in output
            r = subprocess.run(
                [sys.executable, str(LAYOUT_PY), "--image", "/home/alice/nonexistent-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("alice", r.stdout + r.stderr, (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_02_data_partition_guest_fail_closed_stage_verdict_and_json(self) -> None:
        mod = _load(GUEST_PY, "_test_dguest_neg")
        with tempfile.TemporaryDirectory(prefix="wcos-dguest-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(root)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            unreadable_dir = root / "no_read"
            unreadable_dir.mkdir(mode=0o700)
            os.chmod(unreadable_dir, 0o000)
            try:
                # Direct stage_guest_unit rejects symlink and non-dir ancestor
                for bad_stage in (sym, reg / "nested"):
                    with self.assertRaises(ValueError):
                        mod.stage_guest_unit(bad_stage, "mounts")

                # CLI --stage-only rejects read-only, regular file, non-dir ancestor, unknown case
                for args in (
                    ["--stage-only", str(ro_dir / "sub")],
                    ["--stage-only", str(reg)],
                    ["--stage-only", str(reg / "sub")],
                    ["--stage-only", str(root / "ok"), "--case", "nonexistent-case"],
                    ["--timeout", "0", "--list"],
                ):
                    r = subprocess.run(
                        [sys.executable, str(GUEST_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stderr))

                # CLI --verdict-only rejects regular file, missing dir, unreadable 0000 dir
                for vtarget in (str(reg), str(root / "missing"), str(unreadable_dir)):
                    r = subprocess.run(
                        [sys.executable, str(GUEST_PY), "--verdict-only", vtarget],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (vtarget, r.stderr))

                # Malformed / duplicate-key / non-dict / NaN facts.json -> exit 2
                for idx, payload in enumerate((
                    "{not valid json",
                    '{"a": 1, "a": 2}',
                    '["not", "a", "dict"]',
                    '{"x": NaN}',
                )):
                    vdir = root / f"v_{idx}"
                    vdir.mkdir()
                    (vdir / "facts.json").write_text(payload, encoding="utf-8")
                    r = subprocess.run(
                        [sys.executable, str(GUEST_PY), "--verdict-only", str(vdir)],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (payload, r.stderr))
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(unreadable_dir, 0o700)

    def test_03_guest_data_partition_fail_closed_paths_and_cli_pii_scrub(self) -> None:
        mod = _load(GUEST_DATA_PY, "_test_gdp_neg")
        with tempfile.TemporaryDirectory(prefix="wcos-gdp-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym = root / "sym_target"
            sym.symlink_to(reg)
            fifo = root / "fifo_target"
            os.mkfifo(fifo)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                for bad in (
                    "",
                    "   ",
                    "a/../b",
                    f"a{chr(92)}..{chr(92)}b",
                    "/dev/null",
                    "///proc/self/status",
                    str(sym),
                    str(fifo),
                    str(reg / "nested"),
                ):
                    with self.assertRaises(ValueError, msg=bad):
                        mod._assert_safe_path(bad, "test-path")

                with self.assertRaises(ValueError):
                    mod._assert_writable_dir(reg, "test-dir")
                with self.assertRaises(PermissionError):
                    mod._assert_writable_dir(ro_dir / "nested", "test-dir")
            finally:
                os.chmod(ro_dir, 0o755)

            # CLI unknown subcommand scrubs mixed-case user paths
            for sample in ("/Home/alice/x", "/ROOT/secret", _win_user_path("alice")):
                r = subprocess.run(
                    [sys.executable, str(GUEST_DATA_PY), sample],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (sample, r.stderr))
                self.assertNotIn("alice", r.stderr.lower(), (sample, r.stderr))
                self.assertNotIn("/root/", r.stderr.lower(), (sample, r.stderr))
                self.assertIn("/<user-dir>", r.stderr, (sample, r.stderr))

    def test_04_guest_desktop_fail_closed_paths_tty_and_cli(self) -> None:
        mod = _load(GUEST_DESKTOP_PY, "_test_gdesk_neg")
        with tempfile.TemporaryDirectory(prefix="wcos-gdesk-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym = root / "sym_target"
            sym.symlink_to(reg)
            fifo = root / "fifo_target"
            os.mkfifo(fifo)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                for bad in (
                    "",
                    "   ",
                    "a/../b",
                    f"a{chr(92)}..{chr(92)}b",
                    "/dev/null",
                    "///sys/kernel",
                    str(sym),
                    str(fifo),
                    str(reg / "nested"),
                ):
                    with self.assertRaises(ValueError, msg=bad):
                        mod._assert_safe_path(bad, "test-path")

                # allow_tty refuses non-tty paths
                with self.assertRaises(ValueError):
                    mod._assert_safe_path("/tmp/not-a-tty", "tty", allow_tty=True)
                with self.assertRaises(ValueError):
                    mod._assert_safe_path("/dev/tty/../null", "tty", allow_tty=True)

                with self.assertRaises(ValueError):
                    mod._assert_writable_dir(reg, "test-dir")
                with self.assertRaises(PermissionError):
                    mod._assert_writable_dir(ro_dir / "nested", "test-dir")
            finally:
                os.chmod(ro_dir, 0o755)

            # CLI refuses unexpected args with exit 2 and no traceback
            r = subprocess.run(
                [sys.executable, str(GUEST_DESKTOP_PY), "--unexpected-arg"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
