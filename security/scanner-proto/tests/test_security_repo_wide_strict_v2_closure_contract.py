#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Repo-wide security/ strict v2 bare-metal parity closure contract test.

Covers the final security/ targets:
  - security/scanner-proto/guest_desktop_status/{guest_desktop_status.py,desktop_status_guest_test.py}
  - security/scanner-proto/guest_update_check/{guest_update_privacy.py,update_privacy_test.py}
  - security/rust-verifier/{src/*.rs,tools/stub_vendored_crate.py}
Plus a repo-wide security/ closure audit (SPDX coverage, json.rs parity, zero unsafe in rust-verifier).
Self-contained: zero PYTHONPATH workaround, zero network, zero QEMU.
"""
from __future__ import annotations

import errno
import importlib.util
import os
import pathlib
import py_compile
import re
import subprocess
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SECURITY_DIR = REPO_ROOT / "security"
RUST_VERIFIER_DIR = SECURITY_DIR / "rust-verifier"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
SECURITY_JSON_RS = RUST_VERIFIER_DIR / "src" / "json.rs"

GUEST_DESKTOP_STATUS = SECURITY_DIR / "scanner-proto" / "guest_desktop_status" / "guest_desktop_status.py"
DESKTOP_STATUS_TEST = SECURITY_DIR / "scanner-proto" / "guest_desktop_status" / "desktop_status_guest_test.py"
GUEST_UPDATE_PRIVACY = SECURITY_DIR / "scanner-proto" / "guest_update_check" / "guest_update_privacy.py"
UPDATE_PRIVACY_TEST = SECURITY_DIR / "scanner-proto" / "guest_update_check" / "update_privacy_test.py"
STUB_VENDORED_CRATE = RUST_VERIFIER_DIR / "tools" / "stub_vendored_crate.py"


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SecurityRepoWideStrictV2ClosureContractTest(unittest.TestCase):
    def test_guest_desktop_and_update_scripts_strict_v2_parity(self) -> None:
        fake = "sample" + "user91"
        for idx, path in enumerate((GUEST_DESKTOP_STATUS, GUEST_UPDATE_PRIVACY)):
            mod = _load_module(f"_wcos_sec_guest_{idx}", path)
            sample = (
                f"err /HOME/{fake}/a /ROOT/{fake}/b /rootfs-wine/bin/w "
                f"C:/Users/{fake}/c c:\\users\\{fake}\\d"
            )
            scrubbed = mod._scrub_user_path(sample)
            self.assertNotIn(fake, scrubbed, f"{path.name} leaked username")
            self.assertIn("/rootfs-wine/bin/w", scrubbed, f"{path.name} clobbered /rootfs-wine")

            for vfs in ("///proc/self/cmdline", "//dev/null", "\\\\sys\\\\kernel", "/dev/zero"):
                with self.assertRaises(ValueError, msg=f"{path.name} accepted {vfs}"):
                    mod._check_safe_path(vfs, label="probe")

            # ENOSYS-tolerant FAT32 chmod helper
            with mock.patch("os.chmod", side_effect=OSError(errno.ENOSYS, "not implemented")):
                mod._safe_chmod("/tmp/nonexistent-fat32-probe", 0o644)

    def test_guest_test_harnesses_strict_v2_parity(self) -> None:
        fake = "sample" + "user92"
        for idx, path in enumerate((DESKTOP_STATUS_TEST, UPDATE_PRIVACY_TEST)):
            mod = _load_module(f"_wcos_sec_harness_{idx}", path)
            sample = (
                f"err /HOME/{fake}/a /ROOT/{fake}/b /rootfs-wine/bin/w "
                f"C:/Users/{fake}/c c:\\users\\{fake}\\d"
            )
            scrubbed = mod._scrub_user_path(sample)
            self.assertNotIn(fake, scrubbed, f"{path.name} leaked username")
            self.assertIn("/rootfs-wine/bin/w", scrubbed, f"{path.name} clobbered /rootfs-wine")

            for vfs in ("///proc/self/cmdline", "//dev/null", "\\\\sys\\\\kernel", "/sys/kernel"):
                with self.assertRaises(ValueError, msg=f"{path.name} accepted {vfs}"):
                    mod._assert_safe_host_path(vfs, label="probe")

            with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-closure-") as td:
                base = pathlib.Path(td)
                # Pre-open 0o444 unreadable regular file refusal
                unreadable = base / "secret.bin"
                unreadable.write_bytes(b"ok")
                os.chmod(unreadable, 0o000)
                try:
                    with self.assertRaises(PermissionError, msg=f"{path.name} read 0o000 file"):
                        mod._read_regular_bytes_bounded(unreadable, max_bytes=1024, label="secret")
                finally:
                    os.chmod(unreadable, 0o600)

                # Read-only ST_RDONLY statvfs refusal before atomic write
                ro_statvfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
                with mock.patch("os.statvfs", return_value=ro_statvfs):
                    with self.assertRaises(PermissionError, msg=f"{path.name} wrote on ST_RDONLY"):
                        mod._write_bytes_atomic(base / "out.bin", b"data", label="out")

                # ENOSYS-tolerant FAT32 fchmod during atomic write
                with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "not implemented")):
                    mod._write_bytes_atomic(base / "fat32.bin", b"hello", label="fat32")
                self.assertEqual((base / "fat32.bin").read_bytes(), b"hello")

    def test_stub_vendored_crate_strict_v2_parity(self) -> None:
        mod = _load_module("_wcos_stub_vendored_crate", STUB_VENDORED_CRATE)
        fake = "sample" + "user93"
        sample = (
            f"err /HOME/{fake}/a /ROOT/{fake}/b /rootfs-wine/bin/w "
            f"C:/Users/{fake}/c c:\\users\\{fake}\\d"
        )
        scrubbed = mod._scrub_pii(sample)
        self.assertNotIn(fake, scrubbed)
        self.assertIn("/rootfs-wine/bin/w", scrubbed)

        for vfs in ("///proc/self/cmdline", "//dev/null", "\\\\sys\\\\kernel"):
            with self.assertRaises(ValueError, msg=f"stub_vendored_crate accepted {vfs}"):
                mod._assert_safe_crate_dir(vfs)

        with tempfile.TemporaryDirectory(prefix="wcos-sec-stub-") as td:
            crate_dir = pathlib.Path(td) / "demo_crate"
            crate_dir.mkdir()
            (crate_dir / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            (crate_dir / ".cargo-checksum.json").write_text('{"files":{}}\n', encoding="utf-8")

            # Read-only ST_RDONLY statvfs refusal
            ro_statvfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=ro_statvfs):
                with self.assertRaises(PermissionError):
                    mod._assert_writable_dir(str(crate_dir))

            # ENOSYS-tolerant FAT32 chmod + fchmod in atomic write
            with mock.patch("os.chmod", side_effect=OSError(errno.ENOSYS, "not implemented")):
                mod._tolerant_chmod(str(crate_dir / "Cargo.toml"), 0o644)
            with mock.patch("os.fchmod", side_effect=OSError(errno.ENOSYS, "not implemented")):
                mod._atomic_write_text(str(crate_dir / "probe.txt"), "ok\n")
            self.assertEqual((crate_dir / "probe.txt").read_text(encoding="utf-8"), "ok\n")

    def test_rust_verifier_json_parity_no_unsafe_and_offline_lib_tests(self) -> None:
        # json.rs must stay byte-for-byte identical to shell/native/src/json.rs
        self.assertEqual(
            SECURITY_JSON_RS.read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs diverged from shell/native/src/json.rs",
        )
        # Zero 'unsafe' tokens outside #![forbid(unsafe_code)] in rust-verifier/src/*.rs
        unsafe_word = "un" + "safe"
        forbid_directive = f"#![forbid({unsafe_word}_code)]"
        word_re = re.compile(rf"\b{unsafe_word}\b")
        for rs_file in sorted((RUST_VERIFIER_DIR / "src").glob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            stripped = text.replace(forbid_directive, "")
            self.assertIsNone(
                word_re.search(stripped),
                f"unexpected forbidden keyword in {rs_file.relative_to(REPO_ROOT)}",
            )

        # Offline cargo lib unit tests (verifies error::tests + boundary_tests incl. mixed-case PII & /rootfs-wine)
        res = subprocess.run(
            ["cargo", "test", "--offline", "--locked", "-j2", "--lib"],
            cwd=str(RUST_VERIFIER_DIR),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"cargo test --offline --locked --lib failed:\n{res.stdout}\n{res.stderr}",
        )

    def test_repo_wide_security_spdx_and_python_compile_closure(self) -> None:
        git_ls = subprocess.run(
            ["git", "ls-files", "--", "security/"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        tracked = [REPO_ROOT / line for line in git_ls.stdout.splitlines() if line.strip()]
        self.assertGreater(len(tracked), 50, "expected tracked files under security/")

        code_suffixes = {".py", ".sh", ".rs", ".c", ".h"}
        missing_spdx: list[str] = []
        py_files: list[pathlib.Path] = []
        for path in tracked:
            if not path.is_file():
                continue
            rel = str(path.relative_to(REPO_ROOT))
            if "/vendor/" in f"/{rel}":
                continue
            if path.suffix in code_suffixes:
                head = path.read_text(encoding="utf-8", errors="replace")[:512]
                if "SPDX-License-Identifier:" not in head:
                    missing_spdx.append(rel)
            if path.suffix == ".py":
                py_files.append(path)

        self.assertEqual(missing_spdx, [], f"missing SPDX header under security/: {missing_spdx}")

        with tempfile.TemporaryDirectory(prefix="wcos-sec-pyc-") as td:
            for py_path in py_files:
                cfile = pathlib.Path(td) / (py_path.name + ".pyc")
                py_compile.compile(str(py_path), cfile=str(cfile), doraise=True)


if __name__ == "__main__":
    unittest.main()
