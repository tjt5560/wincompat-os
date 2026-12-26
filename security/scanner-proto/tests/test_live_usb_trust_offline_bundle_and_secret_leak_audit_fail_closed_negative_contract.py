#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for
live_usb_trust.py, offline_bundle.py, and secret_leak_audit.py.

Standalone executable (0755, zero PYTHONPATH, HOME=/nonexistent, temp dirs only).
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
LIVE_USB_PY = PROTO / "live_usb_trust.py"
OFFLINE_BUNDLE_PY = PROTO / "offline_bundle.py"
SECRET_AUDIT_PY = PROTO / "secret_leak_audit.py"


def _load_mod(name: str, path: Path):
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.pop("PYTHONPATH", None)
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _make_tar_gz(dest: Path, builder) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        builder(tf)
    dest.write_bytes(buf.getvalue())


class LiveUsbTrustFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_live_usb_trust_neg_contract", LIVE_USB_PY)

    def test_manifest_parser_rejects_malformed_duplicate_nonfinite_and_oversized(self) -> None:
        m = self.mod
        # Duplicate JSON key
        with self.assertRaises(m.LiveUsbTrustError) as ctx:
            m.parse_live_usb_manifest_bytes(b'{"format": 1, "format": 1}')
        self.assertEqual(ctx.exception.code, "bad_manifest")

        # Non-finite JSON constant (NaN / Infinity)
        for bad_json in (b'{"format": NaN}', b'{"format": Infinity}', b'{"format": -Infinity}'):
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.parse_live_usb_manifest_bytes(bad_json)
            self.assertEqual(ctx.exception.code, "bad_manifest")

        # Non-object root & invalid UTF-8
        for bad_raw in (b"[]", b'"str"', b"\xff\xfe", b"{"):
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.parse_live_usb_manifest_bytes(bad_raw)
            self.assertEqual(ctx.exception.code, "bad_manifest")

        # Oversized payload
        with self.assertRaises(m.LiveUsbTrustError) as ctx:
            m.parse_live_usb_manifest_bytes(b" " * (m.MAX_MANIFEST_BYTES + 1))
        self.assertEqual(ctx.exception.code, "bad_manifest")

    def test_save_redacted_log_rejects_bad_filenames_symlinks_dirs_fifos_and_scrubs(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-liveusb-neg-") as td:
            root = Path(td)
            usb_dir = root / "usb"
            usb_dir.mkdir()
            usb_link = root / "usb-link"
            usb_link.symlink_to(usb_dir)
            reg_file = root / "not-a-dir"
            reg_file.write_text("x", encoding="utf-8")

            # Symlink usb_dir, non-dir usb_dir, forbidden system path
            for bad_dir in (str(usb_link), str(reg_file), "/proc/self"):
                with self.assertRaises(m.LiveUsbTrustError) as ctx:
                    m.save_redacted_log_to_usb("ok line\n", bad_dir)
                self.assertEqual(ctx.exception.code, "io")

            # Unsafe filenames: empty, whitespace-only, control chars, traversal, slash
            for bad_name in ("", "   ", "\t", "bad\x07.log", "bad\n.log", "bad\x7f.log", "..", ".", "a/b.log", "a\\b.log"):
                with self.assertRaises(m.LiveUsbTrustError) as ctx:
                    m.save_redacted_log_to_usb("ok line\n", str(usb_dir), filename=bad_name)
                self.assertEqual(ctx.exception.code, "io")

            # Destination symlink, directory, and FIFO must fail closed before write
            dst_link = usb_dir / "link.log"
            dst_link.symlink_to(reg_file)
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.save_redacted_log_to_usb("ok\n", str(usb_dir), filename="link.log")
            self.assertEqual(ctx.exception.code, "io")

            dst_dir = usb_dir / "dir.log"
            dst_dir.mkdir()
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.save_redacted_log_to_usb("ok\n", str(usb_dir), filename="dir.log")
            self.assertEqual(ctx.exception.code, "io")

            dst_fifo = usb_dir / "fifo.log"
            os.mkfifo(dst_fifo)
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.save_redacted_log_to_usb("ok\n", str(usb_dir), filename="fifo.log")
            self.assertEqual(ctx.exception.code, "io")

            # Error scrubbing must hide user paths
            fake_user_dir = "/home/" + "alice/nonexistent-usb-dir"
            with self.assertRaises(m.LiveUsbTrustError) as ctx:
                m.save_redacted_log_to_usb("ok\n", fake_user_dir)
            self.assertNotIn("alice", ctx.exception.detail)

    def test_cli_offline_non_root_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-liveusb-cli-") as td:
            root = Path(td)
            real_log = root / "in.log"
            real_log.write_text("mac 00:11:22:33:44:55\n", encoding="utf-8")
            link_log = root / "link.log"
            link_log.symlink_to(real_log)

            # Symlink input to audit-log -> exit 2
            res = _run_cli(LIVE_USB_PY, ["audit-log", "--log", str(link_log)])
            self.assertEqual(res.returncode, 2)
            payload = json.loads(res.stderr)
            self.assertEqual(payload["status"], "rejected")

            # Unredacted MAC in audit-log -> exit 2 with redaction_leak
            res2 = _run_cli(LIVE_USB_PY, ["audit-log", "--log", str(real_log)])
            self.assertEqual(res2.returncode, 2)
            payload2 = json.loads(res2.stderr)
            self.assertEqual(payload2["code"], "redaction_leak")

            # Forbidden path to verify-usb -> exit 2
            res3 = _run_cli(LIVE_USB_PY, ["verify-usb", "--usb-root", "/proc/self", "--keys", str(root)])
            self.assertEqual(res3.returncode, 2)


class OfflineBundleFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_offline_bundle_neg_contract", OFFLINE_BUNDLE_PY)

    def test_safe_path_and_case_insensitive_scrubbing(self) -> None:
        m = self.mod
        # Case-insensitive Unix and Windows user path scrubbing
        unix_sample = "/users/" + "alice/bundle.tar.gz"
        win_sample = "c:\\users\\" + "bob\\bundle.tar.gz"
        self.assertNotIn("alice", m._scrub_user_path(unix_sample))
        self.assertNotIn("bob", m._scrub_user_path(win_sample))

        with tempfile.TemporaryDirectory(prefix="wcos-bundle-path-") as td:
            root = Path(td)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym = root / "symlink"
            sym.symlink_to(reg)

            # Rejects null, control char, .., forbidden system path, symlink leaf/ancestor
            for bad in ("a\x00b", "a\x07b", str(root / ".." / "x"), "/proc/self", str(sym), str(sym / "child")):
                with self.assertRaises(m.BundleError):
                    m._check_safe_path(bad, code="io", label="test")

            # Nested non-directory ancestor must fail closed with BundleError (not uncaught NotADirectoryError)
            with self.assertRaises(m.BundleError):
                m._check_safe_path(str(reg / "nested" / "leaf"), code="io", label="test")

    def test_extract_verify_import_reject_malicious_archives_and_symlinks(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-bundle-neg-") as td:
            root = Path(td)
            staging = root / "staging"
            staging.mkdir()
            keys_dir = root / "keys"
            keys_dir.mkdir()
            keys_link = root / "keys-link"
            keys_link.symlink_to(keys_dir)
            store_dir = root / "store"
            store_dir.mkdir()
            store_link = root / "store-link"
            store_link.symlink_to(store_dir)
            rv_file = root / "rv"
            rv_file.write_text("#!/bin/sh\n", encoding="utf-8")
            rv_link = root / "rv-link"
            rv_link.symlink_to(rv_file)

            # 1. Corrupt non-gzip bundle
            corrupt = root / "corrupt.tar.gz"
            corrupt.write_bytes(b"not a gzip stream at all")
            with self.assertRaises(m.BundleError):
                m.extract_bundle_safe(str(corrupt), str(staging))

            # 2. Traversal member in tar
            trav = root / "trav.tar.gz"
            def _add_trav(tf: tarfile.TarFile) -> None:
                ti = tarfile.TarInfo("../escape.txt")
                data = b"nope"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            _make_tar_gz(trav, _add_trav)
            with self.assertRaises(m.BundleError):
                m.extract_bundle_safe(str(trav), str(staging))

            # 3. Symlink member in tar
            symtar = root / "sym.tar.gz"
            def _add_sym(tf: tarfile.TarFile) -> None:
                ti = tarfile.TarInfo("evil-link")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            _make_tar_gz(symtar, _add_sym)
            with self.assertRaises(m.BundleError):
                m.extract_bundle_safe(str(symtar), str(staging))

            # 4. Symlink bundle file
            sym_bundle = root / "bundle-link.tar.gz"
            sym_bundle.symlink_to(trav)
            with self.assertRaises(m.BundleError):
                m.extract_bundle_safe(str(sym_bundle), str(staging))

            # 5. verify_bundle / import_bundle reject symlink keys_dir, rust_verifier_bin, store_dir
            with self.assertRaises(m.BundleError):
                m.verify_bundle(str(corrupt), str(keys_link))
            with self.assertRaises(m.BundleError):
                m.verify_bundle(str(corrupt), str(keys_dir), rust_verifier_bin=str(rv_link))
            with self.assertRaises(m.BundleError):
                m.import_bundle(str(corrupt), str(store_link), str(keys_dir))
            with self.assertRaises(m.BundleError):
                m.import_bundle(str(corrupt), str(store_dir), str(keys_link))

            # 6. CLI verify fails closed under HOME=/nonexistent without leaking user paths
            fake_path = "/users/" + "carol/missing.tar.gz"
            res = _run_cli(OFFLINE_BUNDLE_PY, ["verify", "--bundle", fake_path, "--keys", str(keys_dir)])
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("carol", res.stderr)


class SecretLeakAuditFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_secret_leak_audit_neg_contract", SECRET_AUDIT_PY)

    def test_safe_path_scrubbing_and_reject_symlink_repo_root_and_out(self) -> None:
        m = self.mod
        # Case-insensitive scrubbing
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/secret.txt"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\secret.txt"))

        with tempfile.TemporaryDirectory(prefix="wcos-secretaudit-neg-") as td:
            root = Path(td)
            real_repo = root / "repo"
            real_repo.mkdir()
            sym_repo = root / "repo-link"
            sym_repo.symlink_to(real_repo)
            reg = root / "plainfile"
            reg.write_text("x", encoding="utf-8")
            sym_bundle = root / "bundle-link"
            sym_bundle.symlink_to(real_repo)
            sym_out = root / "out-link.json"
            sym_out.symlink_to(reg)
            dir_out = root / "out-dir"
            dir_out.mkdir()

            # Nested non-directory ancestor must fail closed with ValueError (not uncaught NotADirectoryError)
            with self.assertRaises(ValueError):
                m._check_safe_path(reg / "nested" / "leaf", "test")

            # Symlink repo_root must fail closed BEFORE .resolve()!
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(sym_repo)

            # Non-directory repo_root and traversal repo_root
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(reg)
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(real_repo / ".." / "repo")

            # Symlink staged_bundle_dir, symlink out_path, directory out_path
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(real_repo, staged_bundle_dir=sym_bundle)
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(real_repo, out_path=sym_out)
            with self.assertRaises(ValueError):
                m.run_secret_leak_audit(real_repo, out_path=dir_out)

            # CLI rejects symlink --repo-root, forbidden --repo-root, symlink --out
            for cli_args in (
                ["--repo-root", str(sym_repo)],
                ["--repo-root", "/proc/self"],
                ["--repo-root", str(real_repo), "--out", str(sym_out)],
            ):
                res = _run_cli(SECRET_AUDIT_PY, cli_args)
                self.assertEqual(res.returncode, 2)
                self.assertIn("PHASE6-SECRET-LEAK-AUDIT: FAIL", res.stderr)


class StaticHygieneContractTests(unittest.TestCase):
    def test_spdx_zero_network_and_strict_json_in_all_three_modules(self) -> None:
        for path in (LIVE_USB_PY, OFFLINE_BUNDLE_PY, SECRET_AUDIT_PY):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text, f"missing SPDX in {path.name}")
            self.assertNotIn("shell=True", text, f"shell=True forbidden in {path.name}")
            for net_tok in ("import urllib", "import requests", "import http.client", "import socket"):
                self.assertNotIn(net_tok, text, f"network import {net_tok!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
