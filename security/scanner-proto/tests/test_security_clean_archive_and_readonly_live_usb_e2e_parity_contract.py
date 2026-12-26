#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-subsystem clean git-archive + 0o555 read-only Live USB + HOME=/nonexistent
offline E2E parity contract across `security/scanner-proto/` and `security/rust-verifier/`.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
RV = REPO / "security" / "rust-verifier"
RV_SRC = RV / "src"
STUB_PY = RV / "tools" / "stub_vendored_crate.py"
SHELL_JSON_RS = REPO / "shell" / "native" / "src" / "json.rs"
VERIFIER_BIN = RV / "target" / "debug" / "wcos-verify"

sys.dont_write_bytecode = True
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))
if str(SP / "tests") not in sys.path:
    sys.path.insert(0, str(SP / "tests"))

import defs_fixtures as fx  # noqa: E402


def _minimal_live_usb_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent/config",
        "XDG_DATA_HOME": "/nonexistent/data",
        "XDG_CACHE_HOME": "/nonexistent/cache",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _ensure_verifier_bin() -> pathlib.Path:
    if VERIFIER_BIN.is_file() and os.access(VERIFIER_BIN, os.X_OK):
        return VERIFIER_BIN
    cp = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-j2"],
        cwd=str(RV),
        capture_output=True,
        text=True,
        timeout=180,
    )
    if cp.returncode != 0 or not VERIFIER_BIN.is_file():
        raise RuntimeError(f"offline cargo build failed: {cp.stderr}")
    return VERIFIER_BIN


def _fake_user() -> str:
    return "sample" + "user" + "94"


class TestSecurityCleanArchiveAndReadonlyLiveUsbE2eParity(unittest.TestCase):
    def test_static_rust_verifier_spdx_json_parity_no_network_and_safe_rust(self) -> None:
        self.assertEqual(
            (RV_SRC / "json.rs").read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        for rs in sorted(RV_SRC.glob("*.rs")):
            txt = rs.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt.splitlines()[0], rs.name)
            for forbidden in ("std::net", "reqwest", "TcpStream", "UdpSocket"):
                self.assertNotIn(forbidden, txt, f"{rs.name} must stay offline")
            cleaned = txt.replace("#![forbid(unsafe_code)]", "")
            self.assertIsNone(
                re.search(r"\bunsafe\b", cleaned),
                f"{rs.name} must not contain standalone unsafe token",
            )

        stub_txt = STUB_PY.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(stub_txt.splitlines()[:3]))
        for forbidden in ("urllib.request", "http.client", "socket.create_connection"):
            self.assertNotIn(forbidden, stub_txt)

    def test_rust_verifier_clean_archive_readonly_live_usb_and_fail_closed_e2e(self) -> None:
        binary = _ensure_verifier_bin()
        env = _minimal_live_usb_env()
        fake = _fake_user()
        key = fx.TestKey()

        with tempfile.TemporaryDirectory(prefix="wcos-sec-rv-e2e-") as td:
            root = pathlib.Path(td)
            self.assertFalse((root / ".git").exists())

            keys_dir = root / "keys"
            keys_dir.mkdir()
            key.write_pub(str(keys_dir))
            bundle_dir = root / "bundle"
            bundle_dir.mkdir()
            fx.make_set(str(bundle_dir), key, sequence=1)

            # 1. Read-only 0o555 Live USB bundle & keys verify cleanly under HOME=/nonexistent.
            os.chmod(keys_dir, 0o555)
            os.chmod(bundle_dir, 0o555)
            try:
                cp_ok = subprocess.run(
                    [str(binary), "defs", "--source", str(bundle_dir), "--keys", str(keys_dir)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_ok.returncode, 0, cp_ok.stderr)
                self.assertIn("wcos-verify: ok sequence=1", cp_ok.stdout)
            finally:
                os.chmod(keys_dir, 0o700)
                os.chmod(bundle_dir, 0o700)

            # 2. 0o000 unreadable key directory fails closed with exit 2.
            locked_keys = root / "locked_keys"
            locked_keys.mkdir()
            os.chmod(locked_keys, 0o000)
            try:
                cp_lk = subprocess.run(
                    [str(binary), "defs", "--source", str(bundle_dir), "--keys", str(locked_keys)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_lk.returncode, 2)
                self.assertNotIn("Traceback", cp_lk.stderr)
            finally:
                os.chmod(locked_keys, 0o700)

            # 3. 0o000 unreadable key file fails closed with exit 2.
            key_file = next(keys_dir.glob("*.pub"))
            os.chmod(key_file, 0o000)
            try:
                cp_kf = subprocess.run(
                    [str(binary), "defs", "--source", str(bundle_dir), "--keys", str(keys_dir)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_kf.returncode, 2)
            finally:
                os.chmod(key_file, 0o600)

            # 4. Backslash-normalized '..' traversal and '//proc/self' fail closed with exit 2.
            for bad in (r"/tmp\..\etc", "//proc/self", "///dev/null"):
                cp_bad = subprocess.run(
                    [str(binary), "defs", "--source", bad, "--keys", str(keys_dir)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_bad.returncode, 2, f"expected exit 2 for {bad!r}: {cp_bad.stderr}")

            # 5. Unified POSIX (/mnt) + Windows user-profile PII path scrubbing on stderr.
            for pii_path in (
                f"/mnt/{fake}/usb/bundle",
                f"/home/{fake}/bundle",
                "C:" + "\\" + "Users" + "\\" + fake + "\\" + "defs",
                "C:/Users/" + fake + "/defs",
            ):
                cp_pii = subprocess.run(
                    [str(binary), "defs", "--source", pii_path, "--keys", str(keys_dir)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_pii.returncode, 2)
                self.assertNotIn(fake, cp_pii.stderr, f"PII leaked for {pii_path!r}: {cp_pii.stderr}")

    def test_stub_vendored_crate_clean_archive_readonly_and_unreadable_e2e(self) -> None:
        env = _minimal_live_usb_env()
        fake = _fake_user()
        with tempfile.TemporaryDirectory(prefix="wcos-sec-stub-e2e-") as td:
            root = pathlib.Path(td)
            self.assertFalse((root / ".git").exists())
            dst_stub = root / "stub_vendored_crate.py"
            shutil.copy2(STUB_PY, dst_stub)

            def _make_crate(name: str) -> pathlib.Path:
                cdir = root / name
                (cdir / "src").mkdir(parents=True)
                (cdir / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
                (cdir / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
                (cdir / ".cargo-checksum.json").write_text(
                    json.dumps({"files": {}, "package": "abc123"}), encoding="utf-8"
                )
                return cdir

            # 1. Clean non-.git execution succeeds under HOME=/nonexistent.
            ok_crate = _make_crate("ok-crate")
            cp_ok = subprocess.run(
                [sys.executable, str(dst_stub), str(ok_crate)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stderr)
            self.assertIn("compile_error!", (ok_crate / "src" / "lib.rs").read_text(encoding="utf-8"))

            # 2. 0o555 read-only crate dir fails closed with zero .tmp residue.
            ro_crate = _make_crate("ro-crate")
            before = sorted(p.name for p in ro_crate.iterdir())
            os.chmod(ro_crate, 0o555)
            try:
                cp_ro = subprocess.run(
                    [sys.executable, str(dst_stub), str(ro_crate)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_ro.returncode, 2)
                self.assertNotIn("Traceback", cp_ro.stderr)
                after = sorted(p.name for p in ro_crate.iterdir())
                self.assertEqual(before, after)
            finally:
                os.chmod(ro_crate, 0o700)

            # 3. 0o000 unreadable Cargo.toml fails closed BEFORE mutating crate contents.
            locked_crate = _make_crate("locked-crate")
            cargo_toml = locked_crate / "Cargo.toml"
            os.chmod(cargo_toml, 0o000)
            try:
                cp_lk = subprocess.run(
                    [sys.executable, str(dst_stub), str(locked_crate)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_lk.returncode, 2)
                self.assertTrue((locked_crate / "src" / "lib.rs").is_file())
            finally:
                os.chmod(cargo_toml, 0o600)

            # 4. Backslash '..' traversal and PII scrubbing (/mnt + Windows Users).
            for bad in (
                r"a\..\b",
                f"/mnt/{fake}/crate/..",
                "C:" + "\\" + "Users" + "\\" + fake + "\\" + "crate" + "\\" + "..",
            ):
                cp_bad = subprocess.run(
                    [sys.executable, str(dst_stub), bad],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(cp_bad.returncode, 2)
                self.assertNotIn(fake, cp_bad.stderr)

    def test_scanner_proto_clean_archive_readonly_live_usb_e2e(self) -> None:
        env = _minimal_live_usb_env()
        with tempfile.TemporaryDirectory(prefix="wcos-sec-sp-e2e-") as td:
            root = pathlib.Path(td)
            self.assertFalse((root / ".git").exists())
            dst_sp = root / "security" / "scanner-proto"
            dst_sp.mkdir(parents=True)
            for py in SP.glob("*.py"):
                shutil.copy2(py, dst_sp / py.name)
            if (SP / "rules").is_dir():
                shutil.copytree(SP / "rules", dst_sp / "rules")
            if (SP / "hashes.json").is_file():
                shutil.copy2(SP / "hashes.json", dst_sp / "hashes.json")

            # 1. wcos_scan.py scans a benign file cleanly in a non-.git tree under HOME=/nonexistent.
            sample = root / "hello.txt"
            sample.write_text("benign content\n", encoding="utf-8")
            cp_scan = subprocess.run(
                [sys.executable, str(dst_sp / "wcos_scan.py"), "scan", "--json", str(sample)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(cp_scan.returncode, 0, cp_scan.stderr)
            payload = json.loads(cp_scan.stdout)
            self.assertEqual(payload["results"][0]["verdict"], "clean")

            # 2. 0o555 read-only state parent refuses writes with zero created subdirs or .tmp residue.
            ro_parent = root / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            try:
                nested_state = ro_parent / "sub" / "rollback"
                cp_rb = subprocess.run(
                    [
                        sys.executable,
                        str(dst_sp / "crash_rollback.py"),
                        "--state-dir",
                        str(nested_state),
                        "record-boot",
                        "--slot",
                        "A",
                    ],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(cp_rb.returncode, 0)
                self.assertNotIn("Traceback", cp_rb.stderr)
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                os.chmod(ro_parent, 0o700)

            # 3. 0o000 unreadable image file fails closed in installer_security_gate.py under HOME=/nonexistent.
            locked_img = root / "locked.img"
            locked_img.write_bytes(b"data")
            os.chmod(locked_img, 0o000)
            try:
                cp_gate = subprocess.run(
                    [
                        sys.executable,
                        str(dst_sp / "installer_security_gate.py"),
                        "--image",
                        str(locked_img),
                        "--sha256",
                        "0" * 64,
                    ],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(cp_gate.returncode, 0)
                self.assertNotIn("Traceback", cp_gate.stderr)
            finally:
                os.chmod(locked_img, 0o600)


if __name__ == "__main__":
    unittest.main()
