#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boot, initramfs, live-ISO/systemd-image, and docs/kernel/ parity contract.

Verifies across all tracked non-test files under kernel/boot/, kernel/systemd-image/,
and docs/kernel/ (offline, zero QEMU, zero PYTHONPATH, clean non-.git archive):
- Strict SPDX headers and valid bash/sh/python syntax.
- Zero case-sensitive (#g') PII sed rules across every non-test shell script.
- Safe mktemp trap cleanup, non-root/offline defaults, and zero third-party network imports.
- Zero broken relative links, zero broken backticked kernel/ paths, and zero hardcoded
  personal paths in docs/kernel/*.md.
- Case-insensitive POSIX/Windows and boundary-safe /root PII scrubbing preserving /rootfs-wine.
"""
from __future__ import annotations

import os
import py_compile
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


def _tracked(prefix: str) -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", prefix],
        cwd=REPO, text=True, env=_clean_env(),
    ).splitlines()
    return [f for f in out if f]


class TestBootInitramfsLiveIsoAndDocsKernelParity(unittest.TestCase):
    def test_spdx_syntax_and_zero_case_sensitive_pii_sed(self) -> None:
        files = _tracked("kernel/boot/") + _tracked("kernel/systemd-image/")
        checked_sh = 0
        checked_py = 0
        for rel in files:
            name = Path(rel).name
            if "/tests/" in rel or name.startswith(("test_", "test-")):
                continue
            p = REPO / rel
            if not rel.endswith((".sh", ".py", ".c")):
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            self.assertIn("SPDX-License-Identifier:", txt[:500], f"{rel}: missing SPDX header")

            if rel.endswith(".sh"):
                checked_sh += 1
                first = txt.splitlines()[0].strip() if txt else ""
                shell = "sh" if first == "#!/bin/sh" else "bash"
                r = subprocess.run([shell, "-n", str(p)], capture_output=True, text=True, env=_clean_env(), timeout=15)
                self.assertEqual(r.returncode, 0, f"{rel}: {shell} -n failed: {r.stderr}")

                # Escape-safe check for any case-sensitive #g' PII sed rule
                bad = re.findall(r"s#[^\n]*(?:Users|home|/root)[^\n]*#g'", txt)
                self.assertEqual(bad, [], f"{rel}: case-sensitive PII sed rule(s): {bad}")

                if "mktemp" in txt:
                    self.assertIn("trap ", txt, f"{rel}: uses mktemp without trap cleanup")

            elif rel.endswith(".py"):
                checked_py += 1
                py_compile.compile(str(p), doraise=True)
                self.assertIsNone(
                    re.search(r"^\s*(?:import|from)\s+(?:requests|httpx|aiohttp)\b", txt, re.M),
                    f"{rel}: unexpected third-party network import",
                )

        self.assertGreaterEqual(checked_sh, 25)
        self.assertGreaterEqual(checked_py, 5)

    def test_boot_initramfs_and_qemu_offline_defaults(self) -> None:
        run_qemu = (REPO / "kernel/boot/run-qemu.sh").read_text(encoding="utf-8")
        run_uefi = (REPO / "kernel/systemd-image/run-uefi-qemu.sh").read_text(encoding="utf-8")
        initramfs = (REPO / "kernel/boot/build-initramfs.sh").read_text(encoding="utf-8")
        build_img = (REPO / "kernel/systemd-image/build-image.sh").read_text(encoding="utf-8")

        self.assertTrue("-nic none" in run_qemu or "-net none" in run_qemu, "run-qemu.sh must default offline")
        self.assertTrue("-nic none" in run_uefi or "-net none" in run_uefi, "run-uefi-qemu.sh must default offline")
        self.assertIn("trap ", initramfs)
        self.assertIn("trap ", build_img)

    def test_docs_kernel_links_paths_and_privacy_parity(self) -> None:
        docs = [f for f in _tracked("docs/kernel/") if f.endswith(".md")]
        self.assertGreaterEqual(len(docs), 2)
        personal_re = re.compile(r"(/home/[A-Za-z0-9._-]+|C:\\Users\\[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)")
        allowed_placeholders = ("/home/wcos", "/home/user", "/home/" + "box", "[REDACTED]")

        for rel in docs:
            p = REPO / rel
            txt = p.read_text(encoding="utf-8")
            self.assertGreater(len(txt.strip()), 100, f"{rel}: unexpectedly short")

            for m in re.finditer(r"\[[^\]]+\]\(([^)#]+?)(?:#[^)]*)?\)", txt):
                target = m.group(1).strip()
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                self.assertTrue((p.parent / target).resolve().exists(), f"{rel}: broken link {target}")

            for m in re.finditer(r"`((?:kernel|docs/kernel)/[A-Za-z0-9_./-]+\.(?:sh|py|c|config|md))`", txt):
                ref = m.group(1)
                if any(tok in ref for tok in ("*", "<", ">", "{", "}", "work/", "bzImage", "initramfs")):
                    continue
                self.assertTrue((REPO / ref).exists(), f"{rel}: broken backticked path `{ref}`")

            for m in personal_re.finditer(txt):
                val = m.group(0)
                if any(ok in val for ok in allowed_placeholders):
                    continue
                self.fail(f"{rel}: hardcoded personal path token {val!r}")

    def test_clean_archive_case_insensitive_pii_scrub_preserves_rootfs_wine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            arch = Path(td) / "archive"
            arch.mkdir()
            self.assertFalse((arch / ".git").exists())

            for rel in ("kernel/boot/build-initramfs.sh", "kernel/systemd-image/build-image.sh"):
                txt = (REPO / rel).read_text(encoding="utf-8")
                m = re.search(r"(_scrub_path\(\)\s*\{.*?\n\})", txt, re.S)
                self.assertIsNotNone(m, f"{rel}: _scrub_path() not found")
                probe = arch / (Path(rel).stem + "_probe.sh")
                probe.write_text(
                    "#!/usr/bin/env bash\nset -euo pipefail\n"
                    + m.group(1)
                    + '\n_scrub_path "$1"\n',
                    encoding="utf-8",
                )
                sample = r"/HOME/Alice/proj /ROOT/key /rootfs-wine/drive_c C:\USERS\Bob\file"
                r = subprocess.run(
                    ["bash", str(probe), sample],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                out = r.stdout
                self.assertNotIn("Alice", out, f"{rel}: failed to scrub /HOME/Alice")
                self.assertNotIn("Bob", out, f"{rel}: failed to scrub C:\\USERS\\Bob")
                self.assertNotIn("/ROOT/", out, f"{rel}: failed to scrub /ROOT/")
                self.assertIn("/rootfs-wine/drive_c", out, f"{rel}: corrupted /rootfs-wine path")


if __name__ == "__main__":
    unittest.main()
