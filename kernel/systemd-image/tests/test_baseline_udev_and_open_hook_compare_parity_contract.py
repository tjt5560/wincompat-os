#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for kernel/baseline/, kernel/systemd-image/udev/, and open-hook-compare/."""

from __future__ import annotations

import ast
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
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


def _doc_repo_path_valid(ref: str) -> bool:
    """Require source paths to exist; allow absent generated output under ignored work directories."""
    parts = ref.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if "work" in parts[1:]:
        idx = parts.index("work", 1)
        parent = REPO_ROOT.joinpath(*parts[:idx])
        if not parent.is_dir():
            return False
        generated = "/".join(parts[:idx + 1]) + "/"
        if (REPO_ROOT / ".git").exists():
            ignored = subprocess.run(
                ["git", "check-ignore", "-q", "--", generated],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            return ignored.returncode == 0
        # Source archives have no Git metadata; read the same ignore files directly.
        for directory in [REPO_ROOT, *[REPO_ROOT.joinpath(*parts[:i]) for i in range(1, idx + 1)]]:
            ignore = directory / ".gitignore"
            if ignore.is_file():
                relative = "/".join(parts[len(directory.relative_to(REPO_ROOT).parts):idx + 1]) + "/"
                rules = ignore.read_text(encoding="utf-8").splitlines()
                if any(rule.strip() in ("work/", relative, "/" + relative) for rule in rules):
                    return True
        return False
    return (REPO_ROOT / ref).exists()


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
                    _doc_repo_path_valid(ref),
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
            probe = (
                "import runpy, sys, json\n"
                "mod = runpy.run_path(sys.argv[1])\n"
                "print(json.dumps([mod['_redact_user_path'](x) for x in json.loads(sys.argv[2])]))\n"
            )
            samples = [
                ("/root", "/<user-dir>"),
                ("/root/private-file", "/<user-dir>"),
                ("see /ROOT, please", "see /<user-dir>, please"),
                ("file://localhost/root/private-file", "file://localhost/<user-dir>"),
                ("/rootfs/etc", "/rootfs/etc"),
                ("/root-backup/etc", "/root-backup/etc"),
                ("/tmp/rootfs-wine/etc", "/tmp/rootfs-wine/etc"),
            ]
            res = subprocess.run(
                [sys.executable, "-c", probe, str(REPO_ROOT / "kernel/baseline" / name),
                 json.dumps([raw for raw, _ in samples])],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(res.stdout), [expected for _, expected in samples], name)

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
        c_text = open_hook_c.read_text(encoding="utf-8")
        for token in (
            "(p[0] == '/' || p[0] == '\\\\') &&",
            'strncasecmp(p + 1, "root", 4) == 0',
            "is_root_after_boundary((unsigned char)p[5])",
        ):
            self.assertIn(token, c_text)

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
