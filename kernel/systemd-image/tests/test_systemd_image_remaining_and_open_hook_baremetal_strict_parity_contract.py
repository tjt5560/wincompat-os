#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / clean git-archive / offline fail-closed strict-parity
contract across wcos_display_caps.py, wcos_file_history.py,
wcos_live_persistence.py, wcos_system_check.py, and
kernel/systemd-image/open-hook-compare/{open-hook-guest-test.sh,open_hook.c,ticker.c}
(host-only, zero network, zero QEMU)."""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

PY_TARGETS = (
    "kernel/systemd-image/wcos_display_caps.py",
    "kernel/systemd-image/wcos_file_history.py",
    "kernel/systemd-image/wcos_live_persistence.py",
    "kernel/systemd-image/wcos_system_check.py",
)
MIT_TARGETS = (
    "kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh",
    "kernel/systemd-image/open-hook-compare/open_hook.c",
    "kernel/systemd-image/open-hook-compare/ticker.c",
)


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HOME"] = "/nonexistent"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd),
        timeout=30,
        check=False,
    )


def _load_mod(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRemainingSystemdImageAndOpenHookStaticParity(unittest.TestCase):
    def test_spdx_preservation_and_static_guards(self) -> None:
        for rel in PY_TARGETS:
            with self.subTest(py=rel):
                text = (REPO / rel).read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn("ST_RDONLY", text)
                self.assertIn("0o444", text)
                self.assertIn("EOPNOTSUPP", text)
                self.assertIn("mnt", text)

        for rel in MIT_TARGETS:
            with self.subTest(mit=rel):
                text = (REPO / rel).read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MIT")

        sh_p = REPO / "kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh"
        sh_t = sh_p.read_text(encoding="utf-8")
        self.assertIn('home|Users|run[/\\\\]media|media|mnt', sh_t)
        self.assertIn("[A-Za-z]:[/\\\\]+Users", sh_t)
        self.assertIn("ST_RDONLY", sh_t)
        self.assertIn("8#222", sh_t)
        self.assertIn("[ ! -L", sh_t)
        for ln in sh_t.splitlines():
            s = ln.strip()
            if "chmod " in s and not s.startswith("#"):
                self.assertIn("|| true", s, f"non-FAT32-tolerant chmod: {s}")
        res = subprocess.run(["bash", "-n", str(sh_p)], text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Static checks on Win32 ticker.c (no mingw-w64 required on box)
        tk_t = (REPO / "kernel/systemd-image/open-hook-compare/ticker.c").read_text(encoding="utf-8")
        self.assertIn("parse_seconds", tk_t)
        self.assertNotIn("system(", tk_t)
        self.assertNotIn("popen(", tk_t)

    def test_python_modules_unified_pii_scrubbing(self) -> None:
        samples = [
            ("/home/alice_r/a", "alice_r"),
            ("/Users/bob_r/b", "bob_r"),
            ("/run/media/carol_r/usb/c", "carol_r"),
            ("/media/dave_r/d", "dave_r"),
            ("/mnt/eve_r/e", "eve_r"),
            (r"C:\Users\frank_r\f", "frank_r"),
            ("D:/Users/grace_r/g", "grace_r"),
        ]
        for idx, rel in enumerate(PY_TARGETS):
            mod = _load_mod(rel, f"wcos_rem_mod_{idx}")
            scrub = getattr(mod, "_redact_user_path", None) or getattr(mod, "scrub_text", None)
            self.assertIsNotNone(scrub, f"no scrub helper in {rel}")
            assert scrub is not None
            for raw, secret in samples:
                with self.subTest(module=rel, sample=secret):
                    out = scrub(raw)
                    self.assertNotIn(secret, out)


class TestRemainingSystemdImageAndOpenHookCleanArchiveFailClosed(unittest.TestCase):
    def _make_clean_export(self, root: Path) -> Path:
        export = root / "wcos-export"
        for rel in (*PY_TARGETS, *MIT_TARGETS):
            dst = export / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst)
        self.assertFalse((export / ".git").exists())
        return export

    def test_open_hook_c_strict_compile_and_fail_closed_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)
            c_src = export / "kernel/systemd-image/open-hook-compare/open_hook.c"
            oh_bin = tpath / "open_hook"

            comp = subprocess.run(
                ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(oh_bin), str(c_src)],
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            unr_dir = tpath / "unr_dir"
            unr_dir.mkdir()
            unr_dir.chmod(0o000)

            ok_dir = tpath / "ok_dir"
            ok_dir.mkdir()

            unr_cmd = tpath / "unr_cmd"
            unr_cmd.write_text("#!/bin/sh\n", encoding="utf-8")
            unr_cmd.chmod(0o000)

            fifo = tpath / "oh.fifo"
            os.mkfifo(fifo)

            try:
                # Backslash-normalized '..' traversal + /mnt/ PII scrubbing
                res = _run([str(oh_bin), "none", r"/mnt/alice_oh\..\dir", "/bin/true"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn("alice_oh", res.stderr)
                self.assertIn("/<user-dir>", res.stderr)

                # Windows user-profile PII scrubbing on missing dir
                res = _run([str(oh_bin), "none", r"C:\Users\bob_oh\dir", "/bin/true"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn("bob_oh", res.stderr)
                self.assertIn("/<user-dir>", res.stderr)

                # Repeated leading slash virtual-fs refusal (//proc/self)
                res = _run([str(oh_bin), "none", "//proc/self", "/bin/true"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("virtual system path", res.stderr)

                # 0o000 unreadable directory refusal
                res = _run([str(oh_bin), "none", str(unr_dir), "/bin/true"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("unreadable", res.stderr)

                # 0o000 unreadable command refusal
                res = _run([str(oh_bin), "none", str(ok_dir), str(unr_cmd)], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("unreadable", res.stderr)

                # FIFO refusal
                res = _run([str(oh_bin), "none", str(fifo), "/bin/true"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
            finally:
                unr_dir.chmod(0o755)
                unr_cmd.chmod(0o644)

    def test_open_hook_guest_test_sh_and_python_clis_clean_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            img = tpath / "fake.img"
            img.write_bytes(b"img")
            unr = tpath / "unr.img"
            unr.write_bytes(b"img")
            unr.chmod(0o000)
            fifo = tpath / "p.fifo"
            os.mkfifo(fifo)
            ro_dir = tpath / "ro_out"
            ro_dir.mkdir()

            try:
                # 1. open-hook-guest-test.sh
                sh = export / "kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh"
                res = _run(["bash", str(sh), r"/mnt/carol_sh\..\wcos.img", str(tpath / "out")], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("carol_sh", res.stderr)
                self.assertIn("/<user-dir>", res.stderr)

                res = _run(["bash", str(sh), str(unr), str(tpath / "out")], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run(["bash", str(sh), str(fifo), str(tpath / "out")], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                ro_dir.chmod(0o555)
                try:
                    res = _run(["bash", str(sh), str(img), str(ro_dir / "nested" / "out")], cwd=export)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_dir.iterdir()), [])
                finally:
                    ro_dir.chmod(0o755)

                # 2. wcos_system_check.py clean archive --out traversal + readonly refusal
                sc = export / "kernel/systemd-image/wcos_system_check.py"
                res = _run([sys.executable, str(sc), "--out", r"/mnt/dave_sc\..\report.txt"], cwd=export)
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn("dave_sc", res.stderr)

                ro_dir.chmod(0o555)
                try:
                    res = _run(
                        [sys.executable, str(sc), "--out", str(ro_dir / "nested" / "report.txt")],
                        cwd=export,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertEqual(list(ro_dir.iterdir()), [])
                finally:
                    ro_dir.chmod(0o755)
            finally:
                unr.chmod(0o644)


if __name__ == "__main__":
    unittest.main()
