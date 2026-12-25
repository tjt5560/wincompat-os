#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for shell/mockup/{fonts,screenshot}.py
and shell/spike/harness/spike_harness.py.

Zero network, zero QEMU, zero browser launch.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FONTS_PY = REPO / "shell" / "mockup" / "fonts.py"
SCREENSHOT_PY = REPO / "shell" / "mockup" / "screenshot.py"
SPIKE_HARNESS_PY = REPO / "shell" / "spike" / "harness" / "spike_harness.py"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "websocket",
    "websockets",
    "paramiko",
})


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMockupAndSpikeHarnessStrictParity(unittest.TestCase):
    def test_fonts_py_strict_boundary_parity(self) -> None:
        fonts = _load_module("wcos_mockup_fonts_strict", FONTS_PY)
        src = FONTS_PY.read_text(encoding="utf-8")
        for token in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY", "S_ISREG"):
            self.assertIn(token, src)

        # Bad font names fail closed without spawning fc-match
        for bad_name in ("", "   ", "Inter\n", "Inter\x00", "-f", "--version", "A" * 200):
            fams, digest = fonts.fc_match(bad_name)
            self.assertEqual(fams, [""])
            self.assertEqual(digest, "")

        # Path validation & bounded regular-file SHA-256
        with tempfile.TemporaryDirectory(prefix="wcos-fonts-strict-") as td:
            td_path = Path(td)
            reg = td_path / "sample.ttf"
            payload = b"WCOS-FONT-SAMPLE-DATA"
            reg.write_bytes(payload)
            self.assertEqual(
                fonts._sha256_regular_file(str(reg)),
                hashlib.sha256(payload).hexdigest(),
            )
            with self.assertRaises(ValueError):
                fonts._sha256_regular_file(str(reg), max_bytes=4)

            sym = td_path / "link.ttf"
            os.symlink(reg, sym)
            sub = td_path / "realdir"
            sub.mkdir()
            (sub / "inside.ttf").write_bytes(payload)
            symdir = td_path / "symdir"
            os.symlink(sub, symdir)
            fifo = td_path / "pipe.ttf"
            os.mkfifo(fifo)

            for bad_path in (
                "",
                "   ",
                str(reg) + "\n",
                str(reg) + "\x7f",
                str(td_path / ".." / "etc" / "passwd"),
                "/dev/null",
                "/proc/self/cmdline",
                "/sys/kernel/notes",
                str(sym),
                str(symdir / "inside.ttf"),
                str(fifo),
            ):
                with self.assertRaises((ValueError, OSError), msg=f"accepted {bad_path!r}"):
                    fonts._sha256_regular_file(bad_path)

    def test_screenshot_py_strict_cli_and_io_boundary_parity(self) -> None:
        src = SCREENSHOT_PY.read_text(encoding="utf-8")
        for token in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "O_NOCTTY",
            "S_ISREG",
            "0o700",
            "0o600",
            "os.replace",
            "_validate_safe_path",
            "_write_bytes_atomic",
        ):
            self.assertIn(token, src, f"screenshot.py missing {token!r}")

        with tempfile.TemporaryDirectory(prefix="wcos-shot-strict-") as td:
            td_path = Path(td)
            reg_file = td_path / "not-a-dir"
            reg_file.write_text("x", encoding="utf-8")
            real_dir = td_path / "real"
            real_dir.mkdir()
            sym_dir = td_path / "sym"
            os.symlink(real_dir, sym_dir)

            for bad_out in (
                "",
                "   ",
                str(td_path / "bad\x07dir"),
                str(td_path / ".." / "escape"),
                "/dev/null",
                "/proc/self",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(reg_file),
            ):
                res = subprocess.run(
                    [sys.executable, str(SCREENSHOT_PY), "--out", bad_out],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for --out {bad_out!r}, got {res.returncode}: {res.stderr}",
                )

    def test_spike_harness_cli_strict_boundary_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-spike-cli-") as td:
            td_path = Path(td)
            real_dir = td_path / "real"
            real_dir.mkdir()
            sym_dir = td_path / "sym"
            os.symlink(real_dir, sym_dir)
            reg_file = td_path / "file.json"
            reg_file.write_text("{}", encoding="utf-8")
            sym_file = td_path / "sym.json"
            os.symlink(reg_file, sym_file)

            bad_invocations = [
                ["--score", ""],
                ["--score", str(td_path / ".." / "etc")],
                ["--score", "/proc/self"],
                ["--score", str(sym_dir)],
                ["--score", str(reg_file)],
                ["--out", ""],
                ["--out", str(td_path / "bad\x1bdir")],
                ["--out", "/dev/shm/nope"],
                ["--out", str(sym_dir)],
                ["--manual", ""],
                ["--manual", str(sym_file)],
                ["--candidates", ""],
                ["--candidates", "unknown"],
                ["--startup-runs", "0"],
                ["--startup-runs", "9999"],
                ["--repeats", "0"],
                ["--repeats", "999"],
                ["--idle-seconds", "0"],
                ["--idle-seconds", "nan"],
                ["--scroll-seconds", "-1"],
                ["--search-script", ""],
                ["--search-script", "abc\x07def"],
            ]
            for argv in bad_invocations:
                res = subprocess.run(
                    [sys.executable, str(SPIKE_HARNESS_PY), *argv],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {argv!r}, got {res.returncode}: {res.stderr}",
                )

    def test_spike_harness_score_dir_strict_json_and_atomic_io(self) -> None:
        harness = _load_module("wcos_spike_harness_strict", SPIKE_HARNESS_PY)
        src = SPIKE_HARNESS_PY.read_text(encoding="utf-8")
        for token in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "O_NOCTTY",
            "S_ISREG",
            "object_pairs_hook",
            "parse_constant",
            "allow_nan=False",
            "0o700",
            "0o600",
            "os.replace",
        ):
            self.assertIn(token, src, f"spike_harness.py missing {token!r}")

        with tempfile.TemporaryDirectory(prefix="wcos-spike-score-") as td:
            td_path = Path(td)
            raw = {
                "startup": [{"startup_ms": 120.0}],
                "mem_idle": [{"pss_mib": 25.0, "rss_mib": 40.0, "idle_cpu_pct": 0.1}],
                "scroll": [{"frames_ms": [16.0, 16.5]}],
                "search": [{"search_ms": [12.0]}],
                "non_final": False,
            }
            (td_path / "gtk.json").write_text(json.dumps(raw), encoding="utf-8")
            manual = td_path / "manual.json"
            manual.write_text(json.dumps({"gtk": {"rtl_points": 5, "gates": {}}}), encoding="utf-8")

            rc = harness.score_dir(str(td_path), str(manual))
            self.assertEqual(rc, 0)
            scores_path = td_path / "scores.json"
            self.assertTrue(scores_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(scores_path).st_mode), 0o600)

            # Duplicate keys rejected
            dup_dir = td_path / "dup"
            dup_dir.mkdir()
            (dup_dir / "gtk.json").write_text('{"non_final": false, "non_final": true}', encoding="utf-8")
            with self.assertRaises(ValueError):
                harness.score_dir(str(dup_dir), str(manual))

            # Non-finite NaN rejected
            nan_dir = td_path / "nan"
            nan_dir.mkdir()
            (nan_dir / "gtk.json").write_text('{"startup": [{"startup_ms": NaN}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                harness.score_dir(str(nan_dir), str(manual))

            # Symlinked JSON rejected
            sym_dir = td_path / "symcase"
            sym_dir.mkdir()
            os.symlink(td_path / "gtk.json", sym_dir / "gtk.json")
            with self.assertRaises((ValueError, OSError)):
                harness.score_dir(str(sym_dir), str(manual))

    def test_zero_network_and_spdx_hygiene(self) -> None:
        targets = (FONTS_PY, SCREENSHOT_PY, SPIKE_HARNESS_PY, Path(__file__))
        for path in targets:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing SPDX in {path}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if path == SCREENSHOT_PY and alias.name == "http.server":
                            continue
                        self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"forbidden import {alias.name} in {path}")
                        self.assertNotEqual(root, "http", f"forbidden http import in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    if path == SCREENSHOT_PY and node.module == "http.server":
                        continue
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"forbidden import {node.module} in {path}")
                    self.assertNotEqual(root, "http", f"forbidden http import in {path}")


if __name__ == "__main__":
    unittest.main()
