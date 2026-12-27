#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for kernel/preview/ and kernel/minipc/ launchers and release notes.

Covers:
  - kernel/preview/: package-vm-preview.sh, verify-preview-release.sh,
    generate-release-notes.sh, run-wcos-vm.sh, run-wcos-vm.ps1,
    check_test_only.py, README.md
  - kernel/minipc/: make-bundle.sh, run-wcos.sh, run-wcos.ps1,
    setup-check.ps1, README.md
Verifies --strict-release / test-only guard parity (DN-0002), offline QEMU flags,
bundle/launcher/README contract parity, SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
import importlib.util
import io
import py_compile
import re
import struct
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PREVIEW_DIR = REPO_ROOT / "kernel" / "preview"
MINIPC_DIR = REPO_ROOT / "kernel" / "minipc"

PREVIEW_FILES = {
    "package": PREVIEW_DIR / "package-vm-preview.sh",
    "verify": PREVIEW_DIR / "verify-preview-release.sh",
    "relnotes": PREVIEW_DIR / "generate-release-notes.sh",
    "run_sh": PREVIEW_DIR / "run-wcos-vm.sh",
    "run_ps1": PREVIEW_DIR / "run-wcos-vm.ps1",
    "check_test_only": PREVIEW_DIR / "check_test_only.py",
    "readme": PREVIEW_DIR / "README.md",
}

MINIPC_FILES = {
    "make_bundle": MINIPC_DIR / "make-bundle.sh",
    "run_sh": MINIPC_DIR / "run-wcos.sh",
    "run_ps1": MINIPC_DIR / "run-wcos.ps1",
    "setup_check": MINIPC_DIR / "setup-check.ps1",
    "readme": MINIPC_DIR / "README.md",
}

BASH_SCRIPTS = [
    PREVIEW_FILES["package"],
    PREVIEW_FILES["verify"],
    PREVIEW_FILES["relnotes"],
    PREVIEW_FILES["run_sh"],
    MINIPC_FILES["make_bundle"],
    MINIPC_FILES["run_sh"],
]

PS1_SCRIPTS = [
    PREVIEW_FILES["run_ps1"],
    MINIPC_FILES["run_ps1"],
    MINIPC_FILES["setup_check"],
]

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def _load_check_test_only():
    path = PREVIEW_FILES["check_test_only"]
    spec = importlib.util.spec_from_file_location("wcos_check_test_only_ro", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_synthetic_gpt_image(path: Path, part_name: str | None, ext4_label: str | None) -> None:
    """Create a tiny 2 MiB sparse raw disk with GPT + optional ext4 root-x86-64 partition."""
    mib = 1 << 20
    buf = bytearray(2 * mib)
    # GPT header at LBA 1 (offset 512): signature, entries LBA=2, count=4, entry size=128
    buf[512:520] = b"EFI PART"
    struct.pack_into("<QII", buf, 512 + 72, 2, 4, 128)
    if part_name is not None:
        entry_off = 2 * 512
        # Partition starts at LBA 2048 (1 MiB)
        struct.pack_into("<Q", buf, entry_off + 32, 2048)
        encoded = part_name.encode("utf-16-le")
        buf[entry_off + 56 : entry_off + 56 + len(encoded)] = encoded
        if ext4_label is not None:
            sb_off = mib + 1024
            buf[sb_off + 56 : sb_off + 58] = b"\x53\xef"
            label_bytes = ext4_label.encode("ascii")[:16]
            buf[sb_off + 120 : sb_off + 120 + len(label_bytes)] = label_bytes
    path.write_bytes(buf)


class TestPreviewMinipcLaunchersAndReleaseNotesContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.preview = {k: p.read_text(encoding="utf-8") for k, p in PREVIEW_FILES.items()}
        cls.minipc = {k: p.read_text(encoding="utf-8") for k, p in MINIPC_FILES.items()}
        cls.check_test_only = _load_check_test_only()

    def test_shell_python_ps1_syntax_and_spdx_headers(self) -> None:
        """Verify all 12 files exist, bash/python syntax passes, and SPDX MPL-2.0 headers are present."""
        for path in (*PREVIEW_FILES.values(), *MINIPC_FILES.values()):
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            self.assertGreater(path.stat().st_size, 0, f"Empty file: {path}")

        for script in BASH_SCRIPTS:
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script.name}: {res.stderr}")
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, f"Missing SPDX in {script.name}")
            self.assertRegex(text, r"set -e?uo pipefail", f"Missing strict pipefail in {script.name}")

        py_compile.compile(str(PREVIEW_FILES["check_test_only"]), doraise=True)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self.preview["check_test_only"])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", Path(__file__).read_text(encoding="utf-8"))

        for ps1 in PS1_SCRIPTS:
            text = ps1.read_text(encoding="utf-8")
            self.assertIn("[CmdletBinding()]", text, f"Missing [CmdletBinding()] in {ps1.name}")
            self.assertIn("param(", text, f"Missing param( block in {ps1.name}")

    def test_strict_release_and_test_only_guard_parity(self) -> None:
        """Verify --strict-release, git_dirty fail-closed gates, and check_test_only.py behavior."""
        # package-vm-preview.sh wires check_test_only.py on both input and verify_bundle
        for tok in (
            'TEST_ONLY_CHECK="$HERE/check_test_only.py"',
            'python3 "$TEST_ONLY_CHECK" "$SRC_IMG"',
            'python3 "$TEST_ONLY_CHECK" "$q"',
            "--from-git-ref",
            "--dry-run",
            "SOURCE_DATE_EPOCH",
            "MANIFEST.json",
            "SHA256SUMS",
        ):
            self.assertIn(tok, self.preview["package"], f"package-vm-preview.sh missing: {tok}")

        # verify-preview-release.sh enforces --strict-release, check_test_only.py, and safe tar paths
        for tok in (
            "--strict-release) STRICT_RELEASE=1; REQUIRE_SIDECAR=1; shift ;;",
            'assert m.get("git_dirty") is False',
            'gc != "unknown"',
            'python3 "$ROOT/kernel/preview/check_test_only.py" "$q"',
            'if p.startswith("/") or ".." in p.split("/"):',
            "stray/untracked files in bundle",
        ):
            self.assertIn(tok, self.preview["verify"], f"verify-preview-release.sh missing: {tok}")

        # generate-release-notes.sh fails closed on dirty trees, missing sidecars, and mixed metadata
        for tok in (
            "sha256sum -c",
            'if allow_dirty_s != "1" and m.get("git_dirty") is True:',
            "mixed preview_version values",
            "mixed git_commit values",
            "bash kernel/preview/verify-preview-release.sh --strict-release",
        ):
            self.assertIn(tok, self.preview["relnotes"], f"generate-release-notes.sh missing: {tok}")

        # README.md documents --strict-release, --from-git-ref, and all release scripts
        for tok in (
            "package-vm-preview.sh",
            "verify-preview-release.sh --strict-release",
            "generate-release-notes.sh",
            "--from-git-ref",
            "run-wcos-vm.sh",
            "run-wcos-vm.ps1",
        ):
            self.assertIn(tok, self.preview["readme"], f"kernel/preview/README.md missing: {tok}")

        # Exercise check_test_only.py directly on synthetic raw disk images
        self.assertEqual(self.check_test_only.TEST_ONLY_LABEL, "WCOS-TEST-ONLY")
        self.assertEqual(self.check_test_only.ROOT_PARTITION, "root-x86-64")

        with tempfile.TemporaryDirectory(prefix="wcos-test-only-guard-") as td:
            root = Path(td)
            non_gpt = root / "standin.img"
            non_gpt.write_bytes(b"\x00" * 4096)

            marked = root / "desktop-test-only.img"
            _make_synthetic_gpt_image(marked, "root-x86-64", "WCOS-TEST-ONLY")

            clean = root / "release-ok.img"
            _make_synthetic_gpt_image(clean, "root-x86-64", "wcos-root")

            no_root = root / "gpt-no-root.img"
            _make_synthetic_gpt_image(no_root, "esp", None)

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(self.check_test_only.main([]), 2)
                self.assertEqual(self.check_test_only.main([str(non_gpt)]), 0)
                self.assertEqual(self.check_test_only.main([str(marked)]), 1)
                self.assertEqual(self.check_test_only.main([str(clean)]), 0)
                self.assertEqual(self.check_test_only.main([str(no_root)]), 2)

    def test_preview_launchers_and_release_notes_offline_qemu_parity(self) -> None:
        """Verify Linux and Windows preview launchers enforce overlay, SHA256SUMS, and offline QEMU flags."""
        for tok in (
            "sha256sum -c --quiet SHA256SUMS",
            "wcos-vm-check: OK",
            "qemu-img create -q -f qcow2 -b",
            '-machine "q35,accel=$ACCEL"',
            "-cpu max",
            "-device i6300esb",
            "-nic none",
            "-nographic",
            "-no-reboot",
            "if=pflash,format=raw,unit=0,readonly=on",
            '*wine*) MEM="3G"',
            '*) MEM="2G"',
        ):
            self.assertIn(tok, self.preview["run_sh"], f"run-wcos-vm.sh missing: {tok}")

        for tok in (
            "Test-Sha256Sums",
            "wcos-vm-check: OK",
            "overlay.qcow2",
            '"-machine", "q35"',
            '"-nographic"',
            '"-device", "i6300esb,id=wdt0"',
            '"-no-reboot"',
            "if=pflash,format=raw,readonly=on",
            'if ($imgBase -like "*wine*") { 3072 } else { 2048 }',
        ):
            self.assertIn(tok, self.preview["run_ps1"], f"run-wcos-vm.ps1 missing: {tok}")

        # Release notes quickstart matches both launchers' check flags
        self.assertIn("./run-wcos-vm.sh --check", self.preview["relnotes"])
        self.assertIn(".\\\\run-wcos-vm.ps1 -Check", self.preview["relnotes"])

        # Neither preview launcher enables user-mode or bridged QEMU networking
        net_qemu_re = re.compile(r"(?:-netdev\s+user|-nic\s+user|-net\s+user|-netdev\s+tap|-netdev\s+bridge)")
        for name in ("run_sh", "run_ps1"):
            self.assertIsNone(net_qemu_re.search(self.preview[name]), f"Networked QEMU flag in preview {name}")

    def test_minipc_bundle_launchers_and_readme_contract_parity(self) -> None:
        """Verify kernel/minipc bundle contents, ON-HOLD PowerShell isolation, and QEMU/marker parity."""
        # make-bundle.sh dereferences bzImage-wcos, round-trip verifies zstd, excludes ON-HOLD .ps1
        for tok in (
            'cp --dereference -- "$K" "$OUT/bzImage-wcos"',
            '[ ! -L "$OUT/bzImage-wcos" ] || die "bzImage-wcos copy is a symlink"',
            'truncate -s 64M "$OUT/results.tar"',
            "zstd -t -q",
            "sha_roundtrip=",
            "for f in run-wcos.sh README.md; do",
            "sha256sum -c SHA256SUMS --ignore-missing",
        ):
            self.assertIn(tok, self.minipc["make_bundle"], f"make-bundle.sh missing: {tok}")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kernel = base / "real-kernel"
            kernel.write_bytes(b"synthetic kernel")
            link = base / "-linked-kernel"
            link.symlink_to(kernel)
            out = base / "bundle"
            out.mkdir()
            copy_lines = [
                line for line in self.minipc["make_bundle"].splitlines()
                if line.startswith('cp --dereference') or line.startswith('[ ! -L "$OUT/bzImage-wcos" ]')
            ]
            self.assertEqual(len(copy_lines), 2)
            res = subprocess.run(
                ["bash", "-c", 'set -euo pipefail\nK="$1"; OUT="$2"\ndie() { echo "$*" >&2; exit 1; }\n'
                 + "\n".join(copy_lines), "_", str(link), str(out)],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            copied = out / "bzImage-wcos"
            self.assertFalse(copied.is_symlink())
            self.assertTrue(copied.is_file())
            self.assertEqual(copied.read_bytes(), b"synthetic kernel")
        self.assertNotIn('cp "$HERE/run-wcos.ps1"', self.minipc["make_bundle"])
        self.assertNotIn('cp "$HERE/setup-check.ps1"', self.minipc["make_bundle"])

        # README.md documents ON HOLD status for PS1 scripts and the WCOS-RUN contract
        for tok in (
            "ON HOLD: `run-wcos.ps1` and `setup-check.ps1`",
            "make-bundle.sh",
            "run-wcos.sh",
            "WCOS-RUN: test=<boot|wine> accel=<kvm|tcg> exit=<code> secs=<n>",
            "sha256sum -c SHA256SUMS --ignore-missing",
        ):
            self.assertIn(tok, self.minipc["readme"], f"kernel/minipc/README.md missing: {tok}")

        # run-wcos.sh & run-wcos.ps1 share offline QEMU flags and boot/wine markers
        shared_markers = (
            "WCOS-BOOT-OK",
            "WCOS-WINE: wine-10",
            "WCOS-WINE: 7zr add rc=0",
            "WCOS-WINE: 7zr extract rc=0",
            "WCOS-WINE: 7zr checksum verify PASS",
            "WCOS-WINE: done",
            "-no-reboot",
            "-snapshot",
            "snapshot=off",
            "init=/sbin/wcos-guest-init",
        )
        for tok in shared_markers:
            self.assertIn(tok, self.minipc["run_sh"], f"run-wcos.sh missing: {tok}")
            self.assertIn(tok, self.minipc["run_ps1"], f"run-wcos.ps1 missing: {tok}")

        self.assertIn("pgrep -a qemu-system", self.minipc["run_sh"])
        self.assertIn("WCOS-RUN: test=", self.minipc["run_sh"])
        self.assertIn("WCOS-RUN: test=", self.minipc["run_ps1"])
        self.assertIn("WCOS-SETUP: qemu=$qemuState whpx=$whpx free_gb=$freeGb", self.minipc["setup_check"])

        net_qemu_re = re.compile(r"(?:-netdev\s+user|-nic\s+user|-net\s+user|-netdev\s+tap|-netdev\s+bridge)")
        for name in ("run_sh", "run_ps1"):
            self.assertIsNone(net_qemu_re.search(self.minipc[name]), f"Networked QEMU flag in minipc {name}")

    def test_zero_network_invariants_and_ast_hygiene(self) -> None:
        """Verify zero network module imports in Python and zero network tools/cmdlets in shell/PS1 scripts."""
        for py_path in (PREVIEW_FILES["check_test_only"], Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"Forbidden network imports in {py_path.name}: {sorted(found)}")

        sh_net_cmd_re = re.compile(r"\b(?:curl|wget|ncat|netcat|ssh|scp|rsync|ftp)\b")
        url_re = re.compile(r"https?://[^\s)\"'>]+")
        allowed_advisory_prefix = "https://github.com/systemd/systemd/security/advisories/GHSA-"

        for script in BASH_SCRIPTS:
            code_lines = [
                ln for ln in script.read_text(encoding="utf-8").splitlines()
                if not ln.lstrip().startswith("#")
            ]
            code = "\n".join(code_lines)
            self.assertIsNone(sh_net_cmd_re.search(code), f"Network command found in {script.name}")
            for url in url_re.findall(code):
                if script == PREVIEW_FILES["relnotes"] and url.startswith(allowed_advisory_prefix):
                    continue
                self.fail(f"Unexpected URL in {script.name}: {url}")

        ps1_net_re = re.compile(
            r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|Net\.WebClient|HttpClient|curl|wget)\b|https?://",
            re.IGNORECASE,
        )
        for ps1 in PS1_SCRIPTS:
            text = ps1.read_text(encoding="utf-8")
            self.assertIsNone(ps1_net_re.search(text), f"Network API/URL found in {ps1.name}")


if __name__ == "__main__":
    unittest.main()
