#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for the final 5 compat Python scripts:
- compat/apps/desktop/guest_npp.py
- compat/apps/desktop/npp_desktop_test.py
- compat/apps/gate_installer/guest_installer_gate.py
- compat/apps/gate_installer/installer_gate_test.py
- compat/launcher/guest/child-start/watch_opens.py

Runs under HOME=/nonexistent with zero PYTHONPATH, zero QEMU, and zero network access.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_NPP_PY = REPO_ROOT / "compat" / "apps" / "desktop" / "guest_npp.py"
NPP_DESKTOP_TEST_PY = REPO_ROOT / "compat" / "apps" / "desktop" / "npp_desktop_test.py"
GUEST_INST_GATE_PY = REPO_ROOT / "compat" / "apps" / "gate_installer" / "guest_installer_gate.py"
INST_GATE_TEST_PY = REPO_ROOT / "compat" / "apps" / "gate_installer" / "installer_gate_test.py"
WATCH_OPENS_PY = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "watch_opens.py"

FORBIDDEN_REMOTE_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
        "paramiko",
    }
)


def _offline_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["LC_ALL"] = "C.UTF-8"
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".", 1)[0])
    return found


class TestGuestDesktopInstallerGateAndWatchOpensFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_remote_network_imports(self) -> None:
        for script in (GUEST_NPP_PY, NPP_DESKTOP_TEST_PY, GUEST_INST_GATE_PY, INST_GATE_TEST_PY, WATCH_OPENS_PY):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:300], f"missing SPDX header in {script.name}")
            imports = _top_level_imports(script)
            self.assertEqual(sorted(imports & FORBIDDEN_REMOTE_NET_MODULES), [], f"remote net imports in {script.name}")
            if script is not GUEST_NPP_PY:
                self.assertNotIn("socket", imports, f"unexpected socket import in {script.name}")
            else:
                self.assertNotIn("create_connection", text)
                self.assertNotIn("getaddrinfo", text)

    def test_02_guest_npp_and_npp_desktop_test_negative_edge_cases(self) -> None:
        gn = _load_module(GUEST_NPP_PY, "wcos_test_guest_npp")
        nd = _load_module(NPP_DESKTOP_TEST_PY, "wcos_test_npp_desktop_test")

        # Strict JSON hooks in guest_npp reject duplicate keys and NaN/Infinity.
        for bad_j in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}', '{"a": '):
            with self.assertRaises(ValueError):
                json.loads(bad_j, object_pairs_hook=gn._strict_json_pairs, parse_constant=gn._reject_json_constant)

        # CLI usage/arg validation on guest_npp.py and npp_desktop_test.py (zero QEMU).
        r_gn = _run_py(GUEST_NPP_PY)
        self.assertNotEqual(r_gn.returncode, 0)
        self.assertNotIn("Traceback", r_gn.stderr)

        r_skip = _run_py(NPP_DESKTOP_TEST_PY)
        self.assertEqual(r_skip.returncode, 77)
        for bad_t in ("0", "-1", "86401"):
            r_t = _run_py(NPP_DESKTOP_TEST_PY, "--timeout", bad_t)
            self.assertEqual(r_t.returncode, 2)
            self.assertNotIn("Traceback", r_t.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-npp-neg-") as tmp:
            td = Path(tmp)
            sentinel = td / "sentinel.bin"
            sentinel.write_bytes(b"NPP_SENTINEL\n")
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.bin"
            sym_file.symlink_to(sentinel)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            unreadable = td / "mode0000.log"
            unreadable.write_text("secret\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                # Both guest_npp and npp_desktop_test _assert_safe_path refuse unsafe paths.
                for mod in (gn, nd):
                    for bad_p in (
                        "",
                        "   ",
                        f"{td}/bad\x07",
                        f"{td}/../escape",
                        "/proc/version",
                        "/dev/null",
                        "/sys/kernel",
                        str(sym_file),
                        str(sym_dir / "item"),
                        str(reg_file / "a" / "b"),
                    ):
                        with self.assertRaises(ValueError, msg=f"{mod.__name__} {bad_p!r}"):
                            mod._assert_safe_path(bad_p)

                # _read_regular_bytes refuses unreadable/non-regular/oversized files.
                with self.assertRaises(PermissionError):
                    gn._read_regular_bytes(unreadable, "test")
                with self.assertRaises(ValueError):
                    gn._read_regular_bytes(real_dir, "test")
                with self.assertRaises(ValueError):
                    gn._read_regular_bytes(sentinel, "test", max_bytes=2)

                # _atomic_write_bytes refuses symlink, dir, read-only dir without touching sentinel.
                for bad_out in (sym_file, real_dir, ro_dir / "out.bin"):
                    with self.assertRaises((OSError, ValueError)):
                        nd._atomic_write_bytes(bad_out, b"overwrite")

                # --verdict-only and --image reject unsafe paths -> rc=2, zero tracebacks.
                for flag in ("--verdict-only", "--image"):
                    for bad_p in (str(sym_file), str(sym_dir / "x"), str(reg_file / "a" / "b"), f"{td}/../esc", "/dev/null", "   ", f"{td}/bad\x07"):
                        r = _run_py(NPP_DESKTOP_TEST_PY, flag, bad_p)
                        self.assertEqual(r.returncode, 2, f"{flag} {bad_p!r}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                # --verdict-only on empty dir fails verdict cleanly (rc=1, not crash).
                r_empty_v = _run_py(NPP_DESKTOP_TEST_PY, "--verdict-only", str(real_dir))
                self.assertEqual(r_empty_v.returncode, 1)
                self.assertIn("NPP-DESKTOP: FAIL", r_empty_v.stdout)

                # User-path scrubbing on CLI stderr.
                fake_home = "/" + "home" + "/helen/private/../img.raw"
                r_scrub = _run_py(NPP_DESKTOP_TEST_PY, "--image", fake_home)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("helen", r_scrub.stderr)

                self.assertEqual(sentinel.read_bytes(), b"NPP_SENTINEL\n")
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass

    def test_03_guest_installer_gate_and_installer_gate_test_negative_edge_cases(self) -> None:
        gig = _load_module(GUEST_INST_GATE_PY, "wcos_test_guest_inst_gate")
        igt = _load_module(INST_GATE_TEST_PY, "wcos_test_inst_gate_test")

        # Strict JSON parser rejects truncated, duplicate keys, NaN, Infinity.
        for bad_j in ('{"a": 1', '{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}'):
            with self.assertRaises(ValueError):
                gig._strict_json_loads(bad_j)

        # _safe_basename rejects traversal, slashes, control chars, empty.
        for bad_bn in ("", ".", "..", "a/b", "a\\b", "bad\x07.exe"):
            with self.assertRaises(ValueError):
                gig._safe_basename(bad_bn)

        # judge_log flags malformed/duplicate/NaN RESULT and SUMMARY JSON and missing checks.
        bad_log = (
            'INST-GATE: RESULT {"phase": "baseline", "phase": "dup"}\n'
            'INST-GATE: RESULT {"phase": "gate-on", "x": NaN}\n'
            'INST-GATE: SUMMARY {"all_ok": true, "all_ok": false}\n'
        )
        problems, _ = igt.judge_log(bad_log)
        self.assertTrue(any("malformed RESULT JSON" in p for p in problems))
        self.assertTrue(any("malformed SUMMARY JSON" in p for p in problems))

        # CLI baseline: omitted --image returns 77 (SKIP); invalid numeric flags return 2.
        self.assertEqual(_run_py(INST_GATE_TEST_PY).returncode, 77)
        for args in (("--deadline", "0"), ("--deadline", "nan"), ("--delay", "-1"), ("--delay", "inf"), ("--timeout", "0"), ("--timeout", "86401")):
            r = _run_py(INST_GATE_TEST_PY, *args)
            self.assertEqual(r.returncode, 2, f"args {args}: expected rc=2, got {r.returncode}")
            self.assertNotIn("Traceback", r.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ig-neg-") as tmp:
            td = Path(tmp)
            sentinel = td / "sentinel.json"
            sentinel.write_text("IG_SENTINEL\n", encoding="utf-8")
            reg_file = td / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.json"
            sym_file.symlink_to(sentinel)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            try:
                for bad_p in (
                    "",
                    "   ",
                    f"{td}/bad\x07",
                    f"{td}/../escape",
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_file),
                    str(sym_dir / "item"),
                    str(reg_file / "a" / "b"),
                ):
                    with self.assertRaises(ValueError, msg=f"guest_installer_gate {bad_p!r}"):
                        gig._assert_safe_path(bad_p)

                # _atomic_write_text refuses symlink, dir, read-only dir without touching sentinel.
                for bad_out in (sym_file, real_dir, ro_dir / "out.json"):
                    with self.assertRaises((OSError, ValueError)):
                        gig._atomic_write_text(bad_out, "overwrite")

                # CLI path guards on --stage-only, --verdict-only, --image, --installer, --out-dir -> rc=2.
                for flag in ("--stage-only", "--verdict-only", "--image", "--installer", "--out-dir"):
                    for bad_p in (str(sym_file), str(sym_dir / "x"), str(reg_file / "a" / "b"), f"{td}/../esc", "/dev/null", "   ", f"{td}/bad\x07"):
                        r = _run_py(INST_GATE_TEST_PY, flag, bad_p)
                        self.assertEqual(r.returncode, 2, f"{flag} {bad_p!r}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                # --verdict-only with symlinked serial.log fails closed (rc=2).
                vdir = td / "vdir"
                vdir.mkdir()
                (vdir / "serial.log").symlink_to(sentinel)
                r_vsym = _run_py(INST_GATE_TEST_PY, "--verdict-only", str(vdir))
                self.assertEqual(r_vsym.returncode, 2)
                self.assertNotIn("Traceback", r_vsym.stderr)

                # User-path scrubbing on CLI stderr.
                fake_home = "/" + "home" + "/ivan/private/../stage"
                r_scrub = _run_py(INST_GATE_TEST_PY, "--stage-only", fake_home)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("ivan", r_scrub.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "IG_SENTINEL\n")
            finally:
                try:
                    os.chmod(ro_dir, 0o700)
                except OSError:
                    pass

    def test_04_watch_opens_negative_edge_cases(self) -> None:
        # Missing "--" prints usage and exits non-zero; empty FILE or COMMAND exits 2.
        self.assertNotEqual(_run_py(WATCH_OPENS_PY).returncode, 0)
        self.assertEqual(_run_py(WATCH_OPENS_PY, "--", "/bin/true").returncode, 2)
        self.assertEqual(_run_py(WATCH_OPENS_PY, "/etc/hostname", "--").returncode, 2)
        self.assertEqual(_run_py(WATCH_OPENS_PY, "/etc/hostname", "--", "bad\x07cmd").returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-wo-neg-") as tmp:
            td = Path(tmp)
            good_file = td / "target.bin"
            good_file.write_bytes(b"hello\n")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "f.bin").write_bytes(b"x")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.bin"
            sym_file.symlink_to(good_file)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.bin"
            unreadable.write_bytes(b"x")
            os.chmod(unreadable, 0o000)

            try:
                # Over _MAX_WATCH_FILES (257 args) exits 2.
                r_many = _run_py(WATCH_OPENS_PY, *([str(good_file)] * 257), "--", "/bin/true")
                self.assertEqual(r_many.returncode, 2)

                # Unsafe watch file paths all exit 2 with zero traceback.
                for label, bad_f in (
                    ("missing", str(td / "missing.bin")),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.bin"),
                    ("traversal", f"{td}/../escape.bin"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("symlink_file", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "f.bin")),
                    ("directory", str(real_dir)),
                    ("fifo", str(fifo_path)),
                    ("mode_0000", str(unreadable)),
                    ("nested_non_dir_anc", str(good_file / "a" / "b.bin")),
                ):
                    r = _run_py(WATCH_OPENS_PY, bad_f, "--", "/bin/true")
                    self.assertEqual(r.returncode, 2, f"watch {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # Stderr user-path scrubbing.
                fake_home = "/" + "home" + "/julia/private/../watch.bin"
                r_scrub = _run_py(WATCH_OPENS_PY, fake_home, "--", "/bin/true")
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("julia", r_scrub.stderr)

                # Valid regular file under non-root fails closed cleanly on fanotify_init (rc=1, zero traceback).
                if os.geteuid() != 0:
                    r_nr = _run_py(WATCH_OPENS_PY, str(good_file), "--", "/bin/true")
                    self.assertEqual(r_nr.returncode, 1)
                    self.assertIn("fanotify_init:", r_nr.stderr)
                    self.assertNotIn("Traceback", r_nr.stderr)
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
