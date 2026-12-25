#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for security/rust-verifier/."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / "security" / "rust-verifier"
SRC = CRATE / "src"
PARITY_PY = CRATE / "tests" / "parity.py"
STUB_PY = CRATE / "tools" / "stub_vendored_crate.py"
SP = REPO / "security" / "scanner-proto"
SHELL_JSON_RS = REPO / "shell" / "native" / "src" / "json.rs"
VERIFIER_BIN = CRATE / "target" / "debug" / "wcos-verify"

sys.dont_write_bytecode = True
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))
if str(SP / "tests") not in sys.path:
    sys.path.insert(0, str(SP / "tests"))

import defs_fixtures as fx  # noqa: E402


def _ensure_verifier_bin() -> Path:
    if VERIFIER_BIN.is_file() and os.access(VERIFIER_BIN, os.X_OK):
        return VERIFIER_BIN
    cp = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-j2"],
        cwd=str(CRATE),
        capture_output=True,
        text=True,
        timeout=180,
    )
    if cp.returncode != 0 or not VERIFIER_BIN.is_file():
        raise RuntimeError(f"offline cargo build failed: {cp.stderr}")
    return VERIFIER_BIN


def _make_fake_user() -> str:
    return "sample" + "user" + "91"


class RustVerifierBaremetalStrictParityContract(unittest.TestCase):
    def test_spdx_json_parity_no_network_and_toctou_markers(self):
        for p in sorted(SRC.glob("*.rs")):
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt.splitlines()[0], p.name)
            self.assertNotIn("std::net", txt, p.name)
            self.assertNotIn("reqwest", txt, p.name)

        self.assertEqual(
            (SRC / "json.rs").read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )

        for py in (PARITY_PY, STUB_PY):
            head = "\n".join(py.read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, py.name)

        lib_txt = (SRC / "lib.rs").read_text(encoding="utf-8")
        keys_txt = (SRC / "keys.rs").read_text(encoding="utf-8")
        verify_txt = (SRC / "verify.rs").read_text(encoding="utf-8")
        main_txt = (SRC / "main.rs").read_text(encoding="utf-8")
        for label, txt in (("lib.rs", lib_txt), ("keys.rs", keys_txt), ("verify.rs", verify_txt)):
            self.assertIn("O_NOFOLLOW", txt, label)
            self.assertIn("O_NONBLOCK", txt, label)
            self.assertIn("O_CLOEXEC", txt, label)
            self.assertIn("0o444", txt, label)
        self.assertIn("pub fn scrub_user_path", lib_txt)
        self.assertIn("scrub_user_path", main_txt)
        self.assertIn("scrub_user_path", keys_txt)

    def test_wcos_verify_readonly_liveusb_and_unreadable_pii_scrubbed_refusal(self):
        binary = _ensure_verifier_bin()
        fake = _make_fake_user()
        tmp = Path(tempfile.mkdtemp(prefix="wcos-rv-bm-"))
        key = fx.TestKey()
        try:
            keys_dir = tmp / "keys"
            keys_dir.mkdir()
            key.write_pub(str(keys_dir))
            pub_file = keys_dir / f"{key.key_id}.pub"

            bundle = tmp / "bundle"
            bundle.mkdir()
            fx.make_set(str(bundle), key, sequence=7)

            # Lock bundle and keys read-only (Live USB simulation): must verify ok with zero writes.
            before_bundle = sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob("*"))
            for p in bundle.rglob("*"):
                if p.is_file():
                    os.chmod(p, 0o444)
            os.chmod(bundle, 0o555)
            os.chmod(pub_file, 0o444)
            os.chmod(keys_dir, 0o555)

            cp_ok = subprocess.run(
                [str(binary), "defs", "--source", str(bundle), "--keys", str(keys_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stderr)
            self.assertTrue(cp_ok.stdout.startswith("wcos-verify: ok sequence=7 "), cp_ok.stdout)
            self.assertEqual(cp_ok.stderr, "")
            after_bundle = sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob("*"))
            self.assertEqual(before_bundle, after_bundle)

            # Restore perms for negative tests.
            os.chmod(bundle, 0o755)
            for p in bundle.rglob("*"):
                if p.is_file():
                    os.chmod(p, 0o644)
            os.chmod(keys_dir, 0o755)
            os.chmod(pub_file, 0o644)

            # 0o000 unreadable key file must fail closed with exit 2 (io).
            os.chmod(pub_file, 0o000)
            cp_key0 = subprocess.run(
                [str(binary), "defs", "--source", str(bundle), "--keys", str(keys_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(pub_file, 0o644)
            self.assertEqual(cp_key0.returncode, 2, cp_key0.stderr)
            self.assertIn("wcos-verify: io:", cp_key0.stderr)

            # 0o000 unreadable manifest.json must fail closed with exit 2 (io).
            mf = bundle / "manifest.json"
            os.chmod(mf, 0o000)
            cp_mf0 = subprocess.run(
                [str(binary), "defs", "--source", str(bundle), "--keys", str(keys_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(mf, 0o644)
            self.assertEqual(cp_mf0.returncode, 2, cp_mf0.stderr)
            self.assertIn("wcos-verify: io:", cp_mf0.stderr)

            # Symlinked source dir and FIFO manifest must fail closed.
            sym_bundle = tmp / "sym-bundle"
            os.symlink(bundle, sym_bundle)
            cp_sym = subprocess.run(
                [str(binary), "defs", "--source", str(sym_bundle), "--keys", str(keys_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_sym.returncode, 2, cp_sym.stderr)

            fifo_bundle = tmp / "fifo-bundle"
            fifo_bundle.mkdir()
            os.mkfifo(fifo_bundle / "manifest.json")
            cp_fifo = subprocess.run(
                [str(binary), "defs", "--source", str(fifo_bundle), "--keys", str(keys_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertIn(cp_fifo.returncode, (1, 2), cp_fifo.stderr)

            # PII scrubbing on stderr for /home, /Users, /run/media, /media.
            for pfx in ("/home", "/Users", "/run/media", "/media"):
                fake_dir = f"{pfx}/{fake}/missing-keys"
                cp_pii = subprocess.run(
                    [str(binary), "defs", "--source", str(bundle), "--keys", fake_dir],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(cp_pii.returncode, 2)
                self.assertNotIn(fake, cp_pii.stderr)
                self.assertIn("/<user-dir>", cp_pii.stderr)
        finally:
            key.cleanup()
            for root, dirs, files in os.walk(tmp, topdown=False):
                for n in files:
                    p = os.path.join(root, n)
                    if not os.path.islink(p):
                        try:
                            os.chmod(p, 0o600)
                        except OSError:
                            pass
                for n in dirs:
                    p = os.path.join(root, n)
                    if not os.path.islink(p):
                        try:
                            os.chmod(p, 0o700)
                        except OSError:
                            pass
            shutil.rmtree(tmp, ignore_errors=True)

    def test_stub_vendored_crate_readonly_unreadable_symlink_fifo_and_pii_scrubbing(self):
        fake = _make_fake_user()
        tmp = Path(tempfile.mkdtemp(prefix="wcos-stub-bm-"))
        try:
            def make_crate(name: str) -> Path:
                c = tmp / name
                (c / "src").mkdir(parents=True)
                (c / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
                (c / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
                ck = {"files": {}, "package": "0" * 64}
                (c / ".cargo-checksum.json").write_text(json.dumps(ck), encoding="utf-8")
                return c

            # 1. Read-only 0o555 crate dir -> exit 2, zero modifications, zero .tmp residue.
            ro = make_crate("ro-crate")
            before = sorted(p.relative_to(ro).as_posix() for p in ro.rglob("*"))
            os.chmod(ro, 0o555)
            cp_ro = subprocess.run(
                [sys.executable, str(STUB_PY), str(ro)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(ro, 0o755)
            self.assertEqual(cp_ro.returncode, 2, cp_ro.stderr)
            self.assertNotIn("Traceback", cp_ro.stderr)
            after = sorted(p.relative_to(ro).as_posix() for p in ro.rglob("*"))
            self.assertEqual(before, after)
            self.assertFalse(any(".tmp" in p.name for p in ro.rglob("*")))

            # 2. 0o000 unreadable .cargo-checksum.json -> exit 2.
            u0 = make_crate("unreadable-crate")
            ck0 = u0 / ".cargo-checksum.json"
            os.chmod(ck0, 0o000)
            cp_u0 = subprocess.run(
                [sys.executable, str(STUB_PY), str(u0)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(ck0, 0o600)
            self.assertEqual(cp_u0.returncode, 2, cp_u0.stderr)
            self.assertNotIn("Traceback", cp_u0.stderr)

            # 3. Symlink crate dir -> exit 2.
            sym = tmp / "sym-crate"
            os.symlink(u0, sym)
            cp_sym = subprocess.run(
                [sys.executable, str(STUB_PY), str(sym)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_sym.returncode, 2, cp_sym.stderr)

            # 4. FIFO .cargo-checksum.json -> exit 2.
            fc = make_crate("fifo-crate")
            (fc / ".cargo-checksum.json").unlink()
            os.mkfifo(fc / ".cargo-checksum.json")
            cp_fifo = subprocess.run(
                [sys.executable, str(STUB_PY), str(fc)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_fifo.returncode, 2, cp_fifo.stderr)

            # 5. PII-scrubbed stderr for fake user paths.
            cp_pii = subprocess.run(
                [sys.executable, str(STUB_PY), f"/home/{fake}/missing-crate"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_pii.returncode, 2)
            self.assertNotIn(fake, cp_pii.stderr)
            self.assertNotIn("Traceback", cp_pii.stderr)

            # 6. Writable crate succeeds cleanly with zero .tmp residue.
            okc = make_crate("ok-crate")
            cp_ok = subprocess.run(
                [sys.executable, str(STUB_PY), str(okc)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stderr)
            self.assertFalse(any(".tmp" in p.name for p in okc.rglob("*")))
            ck_out = json.loads((okc / ".cargo-checksum.json").read_text(encoding="utf-8"))
            self.assertEqual(
                ck_out["files"]["src/lib.rs"],
                hashlib.sha256((okc / "src" / "lib.rs").read_bytes()).hexdigest(),
            )
        finally:
            for root, dirs, files in os.walk(tmp, topdown=False):
                for n in dirs:
                    try:
                        os.chmod(os.path.join(root, n), 0o700)
                    except OSError:
                        pass
            shutil.rmtree(tmp, ignore_errors=True)

    def test_parity_py_rejects_bad_bin_with_pii_scrubbed_exit2(self):
        fake = _make_fake_user()
        tmp = Path(tempfile.mkdtemp(prefix="wcos-parity-bm-"))
        try:
            # Missing path with PII prefix
            cp_miss = subprocess.run(
                [sys.executable, str(PARITY_PY), "--bin", f"/run/media/{fake}/wcos-verify"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_miss.returncode, 2)
            self.assertNotIn(fake, cp_miss.stderr)
            self.assertNotIn("Traceback", cp_miss.stderr)

            # 0o000 unreadable bin
            b0 = tmp / "bin0"
            b0.write_bytes(b"x")
            os.chmod(b0, 0o000)
            cp_b0 = subprocess.run(
                [sys.executable, str(PARITY_PY), "--bin", str(b0)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            os.chmod(b0, 0o600)
            self.assertEqual(cp_b0.returncode, 2)
            self.assertNotIn("Traceback", cp_b0.stderr)

            # Symlink bin & FIFO bin
            sym = tmp / "sym-bin"
            os.symlink(b0, sym)
            cp_sym = subprocess.run(
                [sys.executable, str(PARITY_PY), "--bin", str(sym)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_sym.returncode, 2)

            fifo = tmp / "fifo-bin"
            os.mkfifo(fifo)
            cp_fifo = subprocess.run(
                [sys.executable, str(PARITY_PY), "--bin", str(fifo)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cp_fifo.returncode, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    def test_rust_verifier_and_fuzz_cargo_fmt_check(self):
        if shutil.which("cargo") is None:
            self.skipTest("cargo not available")
        for manifest in (CRATE / "Cargo.toml", CRATE / "fuzz" / "Cargo.toml"):
            cp = subprocess.run(
                ["cargo", "fmt", "--manifest-path", str(manifest), "--", "--check"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(cp.returncode, 0, f"cargo fmt --check failed for {manifest}:\n{cp.stdout}{cp.stderr}")

if __name__ == "__main__":
    unittest.main()
