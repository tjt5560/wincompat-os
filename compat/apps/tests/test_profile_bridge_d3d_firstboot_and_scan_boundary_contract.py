#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for profile_bridge, wcos_d3d,
wcos_firstboot, and wcos_scan.

Verifies fail-closed rejection of:
  - empty/NUL paths, parent (`..`) traversal, symlinks, symlinked ancestors
  - raw/resolved `/dev`, `/proc`, `/sys` paths
  - FIFOs (O_NONBLOCK + S_ISREG) and oversized metadata files
  - duplicate JSON keys and non-finite (`NaN`/`Infinity`) JSON constants
  - directory output targets, atomic `0700`/`0600` writes, clean+detections
    contradiction in scan verdict validation, and offline AST hygiene
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import stat
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BRIDGE_PATH = REPO_ROOT / "compat" / "launcher" / "profile_bridge.py"
D3D_PATH = REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py"
FIRSTBOOT_PATH = REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py"
SCAN_PATH = REPO_ROOT / "compat" / "launcher" / "wcos_scan.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeVariant:
    def __init__(self, signature: str, value) -> None:
        self.signature = signature
        self.value = value


class _FakeReply:
    def __init__(self, signature: str, body) -> None:
        self.signature = signature
        self.body = body


class TestProfileBridgeD3dFirstbootAndScanBoundaryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pb = _load("profile_bridge_bc", BRIDGE_PATH)
        cls.d3d = _load("wcos_d3d_bc", D3D_PATH)
        cls.fb = _load("wcos_firstboot_bc", FIRSTBOOT_PATH)
        cls.sc = _load("wcos_scan_bc", SCAN_PATH)

    def test_spdx_and_zero_network_ast_hygiene(self) -> None:
        for path in (BRIDGE_PATH, D3D_PATH, FIRSTBOOT_PATH, SCAN_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]), str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, str(path))

    def test_profile_bridge_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pb-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)

            for bad in (
                pathlib.Path("bad\x00path"),
                root / ".." / "escape",
                sym_dir / "hwcheck.json",
                pathlib.Path("/proc/version"),
                pathlib.Path("/dev/null"),
            ):
                with self.assertRaises(self.pb.BridgeError, msg=f"expected refusal for {bad}"):
                    self.pb._assert_safe_path(bad)

            # FIFO, duplicate JSON key, and NaN fail closed to fallback
            fifo = root / "hw.fifo"
            os.mkfifo(fifo)
            self.assertEqual(self.pb.read_hwcheck_tier(fifo, fallback="Unsupported"), "Unsupported")

            dup = root / "dup.json"
            dup.write_text('{"tier": "Full", "tier": "Unsupported"}\n', encoding="utf-8")
            self.assertEqual(self.pb.read_hwcheck_tier(dup, fallback="Unsupported"), "Unsupported")

            nan_f = root / "nan.json"
            nan_f.write_text('{"tier": "Full", "x": NaN}\n', encoding="utf-8")
            self.assertEqual(self.pb.read_hwcheck_tier(nan_f, fallback="Unsupported"), "Unsupported")

            # Non-finite scale_factor refused
            for bad_sf in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(self.pb.BridgeError):
                    self.pb.compute_dpi_scaling(scale_factor=bad_sf)

            # Directory target for .wcos-dpi.reg refused; regular write is 0600
            bad_pref = root / "bad_pref"
            bad_pref.mkdir()
            (bad_pref / ".wcos-dpi.reg").mkdir()
            with self.assertRaises(self.pb.BridgeError):
                self.pb.apply_logpixels_reg(bad_pref, 120)

            good_pref = root / "good_pref"
            good_pref.mkdir()
            out = self.pb.apply_logpixels_reg(good_pref, 120)
            self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o600)

    def test_wcos_d3d_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-d3d-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            sample = real_dir / "hw.json"
            sample.write_text('{"tier": "Full", "gpus": []}\n', encoding="utf-8")

            # Symlinked ancestor, traversal, NUL, /proc all fail closed
            for bad in (
                sym_dir / "hw.json",
                root / ".." / "escape.json",
                "bad\x00hw.json",
                "/proc/version",
            ):
                rep = self.d3d.read_hwcheck_report(bad)
                self.assertFalse(rep["valid"], f"expected fail-closed for {bad!r}")
                self.assertEqual(rep["tier"], "Unsupported")

            # Duplicate keys and NaN/Infinity fail closed to invalid_json
            dup = root / "dup.json"
            dup.write_text('{"tier": "Full", "tier": "Unsupported"}\n', encoding="utf-8")
            rep_dup = self.d3d.read_hwcheck_report(dup)
            self.assertFalse(rep_dup["valid"])
            self.assertEqual(rep_dup["error_code"], self.d3d.HWERR_INVALID_JSON)

            nan_f = root / "nan.json"
            nan_f.write_text('{"tier": "Full", "x": Infinity}\n', encoding="utf-8")
            rep_nan = self.d3d.read_hwcheck_report(nan_f)
            self.assertFalse(rep_nan["valid"])
            self.assertEqual(rep_nan["error_code"], self.d3d.HWERR_INVALID_JSON)

            # _sha256_regular_file refuses symlinked ancestor and FIFO
            fifo = root / "app.fifo"
            os.mkfifo(fifo)
            self.assertIsNone(self.d3d._sha256_regular_file(sym_dir / "hw.json"))
            self.assertIsNone(self.d3d._sha256_regular_file(fifo))

    def test_wcos_firstboot_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            exe = real_dir / "app.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)

            for bad in (
                str(sym_dir / "app.exe"),
                str(root / ".." / "escape.exe"),
                "/proc/version",
                "bad\x00app.exe",
            ):
                res = self.fb.classify_windows_target(bad)
                self.assertEqual(res["kind"], "invalid")
                self.assertEqual(res["code"], "unsafe-path")

            # _atomic_write_text refuses directory target & symlinked ancestor, writes 0700/0600
            with self.assertRaises(self.fb.PrefixError):
                self.fb._atomic_write_text(real_dir, "x")
            with self.assertRaises(self.fb.PrefixError):
                self.fb._atomic_write_text(sym_dir / "out.txt", "x")

            nested = root / "sub" / "marker.txt"
            self.fb._atomic_write_text(nested, "ok\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(nested).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(nested.parent).st_mode), 0o700)

            # _check_safe_xdg_dir refuses symlinked ancestor and /proc
            with self.assertRaises(ValueError):
                self.fb._check_safe_xdg_dir(sym_dir / "xdg")
            with self.assertRaises(ValueError):
                self.fb._check_safe_xdg_dir(pathlib.Path("/proc/self"))

            # FIFO mimeapps.list refused without blocking
            xdg = root / "xdg"
            apps = xdg / "applications"
            apps.mkdir(parents=True)
            os.mkfifo(apps / "mimeapps.list")
            with self.assertRaises(self.fb.PrefixError):
                self.fb._update_mimeapps(apps / "mimeapps.list", self.fb.DESKTOP_ENTRY_NAME, self.fb.ALL_WINDOWS_MIME_TYPES)

    def test_wcos_scan_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-scan-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            exe = real_dir / "test.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            fifo = root / "test.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                "bad\x00exe",
                str(root / ".." / "escape.exe"),
                str(sym_dir / "test.exe"),
                "/proc/version",
                str(fifo),
            ):
                with self.assertRaises(self.sc.Blocked, msg=f"open_exe should block {bad!r}"):
                    self.sc.open_exe(bad)

            # bus_settings rejects NaN/Inf timeouts and control chars in address
            for bad_t in ("nan", "inf", "-1", "0", "31"):
                with self.assertRaises(self.sc.NotAllowed):
                    self.sc.bus_settings(True, {self.sc.TIMEOUT_VAR: bad_t})
            with self.assertRaises(self.sc.NotAllowed):
                self.sc.bus_settings(True, {self.sc.ADDRESS_VAR: "unix:path=/tmp/a\nb"})

            # validate rejects contradictory clean verdict with non-empty detections
            contradictory = _FakeReply(
                "a{sv}",
                [
                    {
                        "verdict": _FakeVariant("s", "clean"),
                        "sha256": _FakeVariant("s", "0" * 64),
                        "detections": _FakeVariant("as", ["EICAR-Test"]),
                        "defs_version": _FakeVariant("s", "1"),
                        "reason_code": _FakeVariant("s", "ok"),
                    }
                ],
            )
            self.assertIsNone(self.sc.validate(contradictory, _FakeVariant))


if __name__ == "__main__":
    unittest.main()
