#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for the 4 remaining kernel/boot/tests/*.sh harnesses.

Verifies functional/marker alignment between:
  - kernel/boot/tests/test-boot-test-console.sh
  - kernel/boot/tests/test-boot-test-initrd-line.sh
  - kernel/boot/tests/test-initramfs-no-stale-ko.sh
  - kernel/boot/tests/test-wine-prefix-template.sh
and their targets:
  - kernel/boot/boot-test.sh
  - kernel/boot/build-initramfs.sh
  - kernel/boot/init
  - kernel/boot/build-wine-prefix-template.sh
  - kernel/boot/guest/wcos-wine-tests.sh

Host-only, zero network, no QEMU, no sudo.
"""

from __future__ import annotations

import ast
import gzip
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
TESTS_DIR = BOOT_DIR / "tests"

TEST_CONSOLE = TESTS_DIR / "test-boot-test-console.sh"
TEST_INITRD = TESTS_DIR / "test-boot-test-initrd-line.sh"
TEST_NO_STALE_KO = TESTS_DIR / "test-initramfs-no-stale-ko.sh"
TEST_PREFIX_TPL = TESTS_DIR / "test-wine-prefix-template.sh"

BOOT_TEST_SH = BOOT_DIR / "boot-test.sh"
BUILD_INITRAMFS_SH = BOOT_DIR / "build-initramfs.sh"
BOOT_INIT = BOOT_DIR / "init"
BUILD_PREFIX_TPL_SH = BOOT_DIR / "build-wine-prefix-template.sh"
WINE_TESTS_SH = BOOT_DIR / "guest" / "wcos-wine-tests.sh"
SELF_PATH = Path(__file__).resolve()

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
})

FORBIDDEN_NET_CMD_RE = re.compile(
    r"(^|[^A-Za-z0-9_/-])(curl|wget|apt-get|pip|pip3|ssh|scp|rsync|ncat|git\s+clone)\b"
)
URL_RE = re.compile(r"https?://")

# Minimal SVR4 newc cpio shim used only on hosts without GNU cpio installed.
_CPIO_SHIM_PY = r'''
import os, stat, sys

def pad4(n):
    return (4 - (n % 4)) % 4

def hdr(name_b, mode, size):
    h = (
        f"07070100000000{mode:08x}0000000000000000"
        f"0000000100000000{size:08x}0000000000000000"
        f"0000000000000000{len(name_b) + 1:08x}00000000"
    ).encode("ascii")
    out = h + name_b + b"\x00"
    out += b"\x00" * pad4(len(out))
    return out

def do_create():
    out = sys.stdout.buffer
    for raw in sys.stdin.read().splitlines():
        p = raw.strip()
        if not p:
            continue
        st = os.lstat(p)
        data = b""
        if stat.S_ISREG(st.st_mode):
            with open(p, "rb") as fh:
                data = fh.read()
        out.write(hdr(p.encode("utf-8"), st.st_mode, len(data)))
        if data:
            out.write(data)
            out.write(b"\x00" * pad4(len(data)))
    out.write(hdr(b"TRAILER!!!", 0, 0))

def iter_entries(buf):
    pos = 0
    while pos + 110 <= len(buf):
        magic = buf[pos:pos + 6]
        if magic != b"070701":
            break
        mode = int(buf[pos + 14:pos + 22], 16)
        size = int(buf[pos + 54:pos + 62], 16)
        namesize = int(buf[pos + 94:pos + 102], 16)
        name_start = pos + 110
        name = buf[name_start:name_start + namesize - 1].decode("utf-8")
        data_start = name_start + namesize + pad4(110 + namesize)
        data = buf[data_start:data_start + size]
        pos = data_start + size + pad4(size)
        if name == "TRAILER!!!":
            break
        yield name, mode, data

args = set(sys.argv[1:])
if "-o" in args:
    do_create()
elif "-t" in args:
    for name, _, _ in iter_entries(sys.stdin.buffer.read()):
        print(name)
elif "-i" in args or "-id" in args:
    for name, mode, data in iter_entries(sys.stdin.buffer.read()):
        clean = name.lstrip("./")
        if not clean:
            continue
        if stat.S_ISDIR(mode):
            os.makedirs(clean, exist_ok=True)
        else:
            parent = os.path.dirname(clean)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(clean, "wb") as fh:
                fh.write(data)
'''


class TestBootConsoleInitrdAndPrefixTemplateContract(unittest.TestCase):
    """Contract alignment for console, initrd-line, stale-ko, and prefix-template harnesses."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.console_txt = TEST_CONSOLE.read_text(encoding="utf-8")
        cls.initrd_txt = TEST_INITRD.read_text(encoding="utf-8")
        cls.no_stale_txt = TEST_NO_STALE_KO.read_text(encoding="utf-8")
        cls.prefix_txt = TEST_PREFIX_TPL.read_text(encoding="utf-8")
        cls.boot_test_txt = BOOT_TEST_SH.read_text(encoding="utf-8")
        cls.build_initramfs_txt = BUILD_INITRAMFS_SH.read_text(encoding="utf-8")
        cls.boot_init_txt = BOOT_INIT.read_text(encoding="utf-8")
        cls.build_prefix_txt = BUILD_PREFIX_TPL_SH.read_text(encoding="utf-8")
        cls.wine_tests_txt = WINE_TESTS_SH.read_text(encoding="utf-8")

    def test_boot_test_console_and_initrd_line_alignment_and_live_run(self) -> None:
        """Verify boot-test.sh markers align with console & initrd-line harnesses and run both live."""
        expected_markers = (
            "WCOS-INIT: started on kernel",
            "Hello from a Windows PE executable",
            "hello_min.exe exit=42",
            "WCOS-BOOT-OK",
        )
        for marker in expected_markers:
            self.assertIn(marker, self.boot_test_txt, f"boot-test.sh missing marker: {marker}")
            self.assertIn(marker, self.console_txt, f"test-boot-test-console.sh missing marker: {marker}")
            self.assertIn(marker, self.initrd_txt, f"test-boot-test-initrd-line.sh missing marker: {marker}")

        for tok in (
            'expect "cpus ${QEMU_SMP:-4}[[:space:]]*\\$"',
            "module binfmt_misc:|section size must match",
            "ok   console free of stale-module messages",
            "FAIL console has stale-module kernel messages",
            'echo "boot-test: $pass passed, $fail failed"',
            'grep -a "^initrd .* sha256 " "$CLEAN" || echo "initrd: (no initrd line in log)"',
        ):
            self.assertIn(tok, self.boot_test_txt, f"boot-test.sh missing contract token: {tok}")

        self.assertIn("boot-test: 5 passed, 0 failed", self.console_txt)
        self.assertIn("boot-test: 5 passed, 1 failed", self.console_txt)
        self.assertIn("initrd: (no initrd line in log)", self.initrd_txt)

        for script, summary_prefix in (
            (TEST_CONSOLE, "test-boot-test-console:"),
            (TEST_INITRD, "test-boot-test-initrd-line:"),
        ):
            res = subprocess.run(
                ["bash", str(script)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"{script.name} failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}",
            )
            self.assertIn(summary_prefix, res.stdout)
            self.assertIn(", 0 failed", res.stdout)

    def test_initramfs_no_stale_ko_alignment_with_init_and_build_initramfs(self) -> None:
        """Verify stale-.ko detector aligns with kernel/boot/init & build-initramfs.sh and fails closed."""
        self.assertNotRegex(self.boot_init_txt, r"(^|[^A-Za-z0-9_])modprobe([^A-Za-z0-9_]|$)")
        for tok in (
            'KO="/lib/modules/$(uname -r)/binfmt_misc.ko"',
            'insmod "$KO"',
            "mount -t binfmt_misc",
            "WCOS-BOOT-OK",
        ):
            self.assertIn(tok, self.boot_init_txt, f"kernel/boot/init missing: {tok}")

        self.assertIn('cp "$HERE/init" "$STAGE/init"; chmod +x "$STAGE/init"', self.build_initramfs_txt)
        self.assertTrue('> "$WORK/initramfs.cpio.gz"' in self.build_initramfs_txt or 'mv -f -- "$TMP_OUT" "$WORK/initramfs.cpio.gz"' in self.build_initramfs_txt)
        self.assertIn('rm -rf "${STAGE:?}/lib"', self.build_initramfs_txt)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env = self._env_with_cpio(tmp_path)

            # 1) Missing initramfs: init checks + flat-.ko negative control pass, exit 77.
            res_skip = subprocess.run(
                ["bash", str(TEST_NO_STALE_KO), str(tmp_path / "missing.cpio.gz")],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(res_skip.returncode, 77, f"expected 77 on missing cpio:\n{res_skip.stdout}")
            self.assertIn("3 passed, 0 failed", res_skip.stdout)

            # 2) Clean synthetic initramfs (has init, zero .ko): passes rc=0.
            clean_root = tmp_path / "clean"
            clean_root.mkdir()
            (clean_root / "init").write_text("#!/bin/sh\n", encoding="utf-8")
            clean_cpio = tmp_path / "clean.cpio.gz"
            self._pack_cpio_gz(clean_root, clean_cpio, env)
            res_clean = subprocess.run(
                ["bash", str(TEST_NO_STALE_KO), str(clean_cpio)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(res_clean.returncode, 0, f"clean cpio failed:\n{res_clean.stdout}")
            self.assertIn("5 passed, 0 failed", res_clean.stdout)

            # 3) Polluted synthetic initramfs (contains a .ko): fails closed rc=1.
            bad_root = tmp_path / "bad"
            (bad_root / "lib" / "modules").mkdir(parents=True)
            (bad_root / "init").write_text("#!/bin/sh\n", encoding="utf-8")
            (bad_root / "lib" / "modules" / "binfmt_misc.ko").write_bytes(b"vermagic=6.12.0 SMP\0")
            bad_cpio = tmp_path / "bad.cpio.gz"
            self._pack_cpio_gz(bad_root, bad_cpio, env)
            res_bad = subprocess.run(
                ["bash", str(TEST_NO_STALE_KO), str(bad_cpio)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(res_bad.returncode, 1, f"polluted cpio must fail closed:\n{res_bad.stdout}")
            self.assertIn("FAIL WCOS initramfs contains:", res_bad.stdout)

    def test_wine_prefix_template_alignment_and_live_run(self) -> None:
        """Verify Wine prefix template builder, guest runtime fallback, and live unit harness."""
        for tok in (
            'TPL="$D/usr/share/wcos/wine-prefix-template"',
            'STAMP="$TPL/.wcos-template-version"',
            "APP_ID=1001",
            "APP_HOME=/var/lib/wcos-app",
            'WINEDLLOVERRIDES="mscoree,mshtml="',
            "wineboot -i && wineserver -w",
            'symlink leaks $BUILD_REL',
            'sudo chown -Rh 0:0 "$TPL"',
            'sudo chmod -R a+rX,go-w "$TPL"',
        ):
            self.assertIn(tok, self.build_prefix_txt, f"build-wine-prefix-template.sh missing: {tok}")

        self.assertIn(
            'TPL="${WCOS_WINE_TEMPLATE:-/usr/share/wcos/wine-prefix-template}"',
            self.wine_tests_txt,
        )
        self.assertIn(".wcos-template-version", self.wine_tests_txt)

        res = subprocess.run(
            ["bash", str(TEST_PREFIX_TPL)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"test-wine-prefix-template.sh failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}",
        )
        self.assertIn("test-wine-prefix-template:", res.stdout)
        self.assertIn(", 0 failed", res.stdout)

    def test_shell_syntax_modes_and_spdx_headers(self) -> None:
        """Verify bash/sh syntax, executable mode, and MPL-2.0 SPDX headers on covered scripts."""
        bash_scripts = (
            TEST_CONSOLE,
            TEST_INITRD,
            TEST_NO_STALE_KO,
            TEST_PREFIX_TPL,
            BOOT_TEST_SH,
            BUILD_PREFIX_TPL_SH,
        )
        for path in bash_scripts:
            mode = path.stat().st_mode
            self.assertTrue(bool(mode & stat.S_IXUSR), f"{path.name} must be executable")
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {path.name}: {res.stderr}")
            header = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, f"{path.name} missing MPL-2.0 SPDX")

        res_init = subprocess.run(["sh", "-n", str(BOOT_INIT)], capture_output=True, text=True, check=False)
        self.assertEqual(res_init.returncode, 0, f"sh -n failed on kernel/boot/init: {res_init.stderr}")

        self_header = "\n".join(SELF_PATH.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_header)

    def test_zero_network_guarantees_and_ast_hygiene(self) -> None:
        """Verify zero network AST imports in this test and zero network tools/URLs in covered scripts."""
        tree = ast.parse(SELF_PATH.read_text(encoding="utf-8"), filename=str(SELF_PATH))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"forbidden network import: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"forbidden network import: {node.module}")

        for path in (
            TEST_CONSOLE,
            TEST_INITRD,
            TEST_NO_STALE_KO,
            TEST_PREFIX_TPL,
            BOOT_TEST_SH,
            BUILD_PREFIX_TPL_SH,
            BOOT_INIT,
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(URL_RE.search(text), f"external URL found in {path.name}")
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                self.assertIsNone(
                    FORBIDDEN_NET_CMD_RE.search(line),
                    f"network tool reference in {path.name}:{lineno}: {line}",
                )

    @staticmethod
    def _env_with_cpio(tmp_path: Path) -> dict[str, str]:
        env = os.environ.copy()
        if shutil.which("cpio"):
            return env
        shim_dir = tmp_path / "shim-bin"
        shim_dir.mkdir(exist_ok=True)
        shim = shim_dir / "cpio"
        shim.write_text(f"#!{sys.executable}\n{_CPIO_SHIM_PY}", encoding="utf-8")
        shim.chmod(0o755)
        env["PATH"] = f"{shim_dir}:{env.get('PATH', '')}"
        return env

    @staticmethod
    def _pack_cpio_gz(root: Path, out_path: Path, env: dict[str, str]) -> None:
        files = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
        cpio_proc = subprocess.run(
            ["cpio", "-o", "-H", "newc", "--quiet"],
            input=("\n".join(files) + "\n").encode("utf-8"),
            cwd=str(root),
            env=env,
            capture_output=True,
            check=True,
        )
        out_path.write_bytes(gzip.compress(cpio_proc.stdout))


if __name__ == "__main__":
    unittest.main()
