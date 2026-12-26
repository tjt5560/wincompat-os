#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for kernel/baseline/, kernel/systemd-image/udev/, and open-hook-compare/."""

from __future__ import annotations

import ast
import os
import py_compile
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_DIRS = (
    "kernel/baseline/",
    "kernel/systemd-image/udev/",
    "kernel/systemd-image/open-hook-compare/",
)
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
    "socket",
})
FORBIDDEN_C_NET_RE = re.compile(
    r'#\s*include\s*[<"](?:sys/socket|netdb|arpa/inet|netinet/|winsock|wininet|winhttp|curl)[^>"\n]*[>"]',
    re.IGNORECASE,
)
PII_PATH_RE = re.compile(
    r"""(?:/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)


def _tracked_files() -> list[Path]:
    out = subprocess.check_output(
        ["git", "ls-files", *TARGET_DIRS],
        cwd=REPO_ROOT,
        text=True,
    )
    return [REPO_ROOT / rel for rel in out.splitlines() if rel.strip()]


class TestBaselineUdevAndOpenHookCompareParityContract(unittest.TestCase):
    def test_spdx_modes_syntax_and_zero_network_invariants(self) -> None:
        files = _tracked_files()
        self.assertGreaterEqual(len(files), 19)
        for path in files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            txt = path.read_text(encoding="utf-8")
            if path.suffix == ".md":
                continue
            self.assertIn(
                "SPDX-License-Identifier:",
                txt[:400],
                f"{rel}: missing SPDX header",
            )
            if txt.startswith("#!/"):
                self.assertTrue(
                    os.access(path, os.X_OK),
                    f"{rel}: shebang file must be executable (0755)",
                )
            if path.suffix == ".py" or path.name == "wcos-open-hook":
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".", 1)[0]
                            self.assertNotIn(top, FORBIDDEN_PY_NET, f"{rel}: network import {top}")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_PY_NET, f"{rel}: network import {top}")
            elif path.suffix == ".sh":
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{rel}: bash -n failed: {res.stderr}")
            elif path.suffix == ".c":
                self.assertIsNone(
                    FORBIDDEN_C_NET_RE.search(txt),
                    f"{rel}: forbidden network C header found",
                )

    def test_markdown_docs_links_paths_and_privacy_hygiene(self) -> None:
        md_files = [p for p in _tracked_files() if p.suffix == ".md"]
        self.assertEqual(len(md_files), 4)
        for path in md_files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            txt = path.read_text(encoding="utf-8")
            self.assertTrue(txt.strip(), f"{rel}: empty markdown doc")
            self.assertIsNone(PII_PATH_RE.search(txt), f"{rel}: hardcoded personal/host path")
            self.assertNotRegex(txt, r"https?://", f"{rel}: unexpected external URL")
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if link.startswith(("#", "mailto:")):
                    continue
                target = link.split("#", 1)[0]
                if target:
                    self.assertTrue(
                        (path.parent / target).exists(),
                        f"{rel}: broken relative link {link}",
                    )
            for ref in re.findall(
                r"`((?:kernel|compat|security|shell|testing|docs)/[A-Za-z0-9._/\-]+)`",
                txt,
            ):
                self.assertTrue(
                    (REPO_ROOT / ref).exists(),
                    f"{rel}: broken backticked repo path {ref}",
                )

    def test_gaming_hid_udev_rule_and_build_image_wiring(self) -> None:
        rules = REPO_ROOT / "kernel/systemd-image/udev/70-wcos-gaming-hid.rules"
        self.assertTrue(rules.is_file())
        self.assertTrue(rules.name.startswith("70-"))
        txt = rules.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200])
        active_lines = [
            line.strip()
            for line in txt.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertGreaterEqual(len(active_lines), 10)
        for line in active_lines:
            self.assertIn('MODE="0660"', line)
            self.assertIn('TAG+="uaccess"', line)
            self.assertNotIn('MODE="0666"', line)
            self.assertNotIn('GROUP="input"', line)
            self.assertNotIn("uinput", line)
            self.assertNotIn("ID_INPUT_KEYBOARD", line)
            self.assertNotIn("ID_INPUT_MOUSE", line)
        build_image = (REPO_ROOT / "kernel/systemd-image/build-image.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules", build_image)

    def test_baseline_and_open_hook_pii_scrub_unit_and_c_compile_contract(self) -> None:
        for name in ("compare-baselines.py", "measure-hardware-baseline.py", "phase6_constrained_tuning.py"):
            txt = (REPO_ROOT / "kernel/baseline" / name).read_text(encoding="utf-8")
            self.assertIn("re.IGNORECASE", txt, f"{name}: missing case-insensitive PII scrub")
            self.assertIn("/root(?=/|$)", txt, f"{name}: missing boundary-safe /root scrub")

        guest_test = (
            REPO_ROOT / "kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", guest_test)
        self.assertIn("umask 077", guest_test)
        self.assertIn("#gI'", guest_test)

        unit = (
            REPO_ROOT
            / "kernel/systemd-image/open-hook-compare/guest-root/etc/systemd/system/wcos-open-hook.service"
        ).read_text(encoding="utf-8")
        for token in (
            "# SPDX-License-Identifier: MPL-2.0",
            "Type=oneshot",
            "Before=wcos-selftest.service",
            "ExecStart=/usr/bin/python3 /usr/local/sbin/wcos-open-hook",
            "TimeoutStartSec=",
        ):
            self.assertIn(token, unit)

        guest_bin = (
            REPO_ROOT / "kernel/systemd-image/open-hook-compare/guest-root/usr/local/sbin/wcos-open-hook"
        ).read_text(encoding="utf-8")
        self.assertIn("p.wait(timeout=10)", guest_bin)

        open_hook_c = REPO_ROOT / "kernel/systemd-image/open-hook-compare/open_hook.c"
        self.assertIn('strncasecmp(p, "/root", 5)', open_hook_c.read_text(encoding="utf-8"))

        if shutil.which("gcc"):
            with tempfile.TemporaryDirectory() as tmp:
                exe = Path(tmp) / "open_hook"
                subprocess.run(
                    ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(exe), str(open_hook_c)],
                    check=True,
                )
                sh = os.path.realpath("/bin/sh")
                ok = subprocess.run(
                    [str(exe), "none", tmp, sh, "-c", "exit 0"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertRegex(ok.stdout, r"^HOOK mode=none ms=\d+ events=0 pe=0 rc=0$",)
                bad = subprocess.run(
                    [str(exe), "none", "/ROOT/secret-dir/../etc", sh, "-c", "exit 0"],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(bad.returncode, 0)
                self.assertNotIn("/ROOT", bad.stderr)
                self.assertIn("/<user-dir>", bad.stderr)


if __name__ == "__main__":
    unittest.main()
