#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract test for installer_image_verify.py and installer_security_gate.py."""

from __future__ import annotations

import ast
import base64
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
TESTS_DIR = SCANNER_DIR / "tests"
IMG_VERIFY_PATH = SCANNER_DIR / "installer_image_verify.py"
SEC_GATE_PATH = SCANNER_DIR / "installer_security_gate.py"
SEC_JSON_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
})

for _p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


defs = _load_module("wcos_defs_inst_neg_test", SCANNER_DIR / "definitions.py")
iv = _load_module("wcos_iv_neg_test", IMG_VERIFY_PATH)
sg = _load_module("wcos_sg_neg_test", SEC_GATE_PATH)
fx = _load_module("wcos_fx_inst_neg_test", TESTS_DIR / "defs_fixtures.py")


def _imported_top_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".", 1)[0])
    return found


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        timeout=15,
        check=False,
    )


class InstallerVerifyAndSecurityGateFailClosedNegativeContractTest(unittest.TestCase):
    def test_zero_network_imports_spdx_and_json_rs_parity(self) -> None:
        for path in (IMG_VERIFY_PATH, SEC_GATE_PATH):
            head = path.read_text(encoding="utf-8")[:200]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, msg=str(path))
            imports = _imported_top_modules(path)
            self.assertEqual(imports & FORBIDDEN_NET_MODULES, set(), msg=str(path))
        self.assertEqual(SEC_JSON_RS.read_bytes(), SHELL_JSON_RS.read_bytes())

    def test_installer_image_verify_fail_closed_negative_and_cli_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys_dir = root / "keys"
            keys_dir.mkdir()
            sk = fx.TestKey(use_openssl=True)
            untrusted_sk = fx.TestKey(use_openssl=True)
            self.addCleanup(sk.cleanup)
            self.addCleanup(untrusted_sk.cleanup)
            sk.write_pub(str(keys_dir))
            trusted_keys = defs.load_keys(str(keys_dir))

            bundle = root / "bundle"
            bundle.mkdir()
            img_name = "wcos-desktop.img"
            img_path = bundle / img_name
            img_bytes = b"WCOS-SYNTHETIC-IMG-BLOCK\x00" * 512
            img_path.write_bytes(img_bytes)

            doc = iv.build_signed_image_manifest(
                str(bundle),
                img_name,
                image_version="0.1.0-preview",
                key_id=sk.key_id,
                sign_fn=sk.sign,
                security_epoch=3,
            )
            orig_manifest = (bundle / "manifest.json").read_bytes()
            orig_sig = (bundle / "manifest.sig").read_bytes()

            def _restore_valid() -> None:
                if img_path.is_symlink() or img_path.exists():
                    img_path.unlink()
                img_path.write_bytes(img_bytes)
                for fn, data in (("manifest.json", orig_manifest), ("manifest.sig", orig_sig)):
                    p = bundle / fn
                    if p.is_symlink() or p.exists():
                        p.unlink()
                    p.write_bytes(data)

            def _sign_raw(raw: bytes, *, signer=sk, domain: bytes = iv.IMAGE_MANIFEST_DOMAIN) -> None:
                sig = signer.sign(domain + raw)
                (bundle / "manifest.json").write_bytes(raw)
                sig_line = (
                    f"{iv.IMAGE_SIG_MAGIC} {signer.key_id} "
                    f"{base64.b64encode(sig).decode('ascii')}\n"
                ).encode("ascii")
                (bundle / "manifest.sig").write_bytes(sig_line)

            # Positive baseline via API and CLI.
            verified = iv.verify_image_for_install(str(bundle), trusted_keys)
            self.assertEqual(verified["image_sha256"], doc["image_sha256"])
            ok_res = _run_cli(
                IMG_VERIFY_PATH,
                ["verify", "--bundle", str(bundle), "--keys", str(keys_dir)],
            )
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr)
            self.assertIn("INSTALLER-IMAGE-VERIFY: OK", ok_res.stdout)

            # 1. Tampered image (1-byte flip), truncated image, missing image, symlink image.
            img_path.write_bytes(bytes([img_bytes[0] ^ 0xFF]) + img_bytes[1:])
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)
            self.assertEqual(
                _run_cli(IMG_VERIFY_PATH, ["verify", "--bundle", str(bundle), "--keys", str(keys_dir)]).returncode,
                2,
            )

            img_path.write_bytes(img_bytes[:-17])
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)
            self.assertEqual(
                _run_cli(IMG_VERIFY_PATH, ["verify", "--bundle", str(bundle), "--keys", str(keys_dir)]).returncode,
                2,
            )

            img_path.unlink()
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)

            decoy_img = root / "decoy.img"
            decoy_img.write_bytes(img_bytes)
            img_path.symlink_to(decoy_img)
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)
            self.assertEqual(
                _run_cli(IMG_VERIFY_PATH, ["verify", "--bundle", str(bundle), "--keys", str(keys_dir)]).returncode,
                2,
            )
            _restore_valid()

            # 2. Signature tamper, untrusted key, wrong domain, missing/symlink manifest.sig.
            parts = orig_sig.decode("ascii").strip().split(" ")
            raw_sig_bytes = bytearray(base64.b64decode(parts[2]))
            raw_sig_bytes[0] ^= 0x01
            bad_sig_line = f"{parts[0]} {parts[1]} {base64.b64encode(bytes(raw_sig_bytes)).decode('ascii')}\n"
            (bundle / "manifest.sig").write_text(bad_sig_line, encoding="ascii")
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)
            self.assertEqual(
                _run_cli(IMG_VERIFY_PATH, ["verify", "--bundle", str(bundle), "--keys", str(keys_dir)]).returncode,
                2,
            )

            _sign_raw(orig_manifest, signer=untrusted_sk)
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)

            _sign_raw(orig_manifest, signer=sk, domain=b"WRONG-DOMAIN\x00")
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)

            (bundle / "manifest.sig").unlink()
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)

            decoy_sig = root / "decoy.sig"
            decoy_sig.write_bytes(orig_sig)
            (bundle / "manifest.sig").symlink_to(decoy_sig)
            with self.assertRaises(iv.InstallerTrustError):
                iv.verify_image_for_install(str(bundle), trusted_keys)
            _restore_valid()

            # 3. Malformed manifests & ADR-0005 privacy violations (even if re-signed by trusted key).
            for bad_raw in (
                b"{truncated json",
                b'{"format": 1, "format": 1}',
                orig_manifest.replace(b'"format": 1', b'"format": NaN'),
                json.dumps({**doc, "unexpected_key": "nope"}).encode("utf-8"),
                json.dumps({k: v for k, v in doc.items() if k != "image_sha256"}).encode("utf-8"),
                json.dumps({**doc, "image_file": "../escape.img"}).encode("utf-8"),
                json.dumps({
                    **doc,
                    "privacy_defaults": {**doc["privacy_defaults"], "telemetry_enabled": True},
                }).encode("utf-8"),
                json.dumps({
                    **doc,
                    "privacy_defaults": {**doc["privacy_defaults"], "installer_network_egress": "https"},
                }).encode("utf-8"),
            ):
                _sign_raw(bad_raw, signer=sk)
                with self.assertRaises(iv.InstallerTrustError, msg=f"bad_raw={bad_raw[:80]!r}"):
                    iv.verify_image_for_install(str(bundle), trusted_keys)
            _restore_valid()

            # 4. Symlink / traversal / system-root paths for --bundle, --keys, and check-privacy.
            sym_bundle = root / "sym_bundle"
            sym_bundle.symlink_to(bundle)
            sym_keys = root / "sym_keys"
            sym_keys.symlink_to(keys_dir)
            for cli_args in (
                ["verify", "--bundle", str(sym_bundle), "--keys", str(keys_dir)],
                ["verify", "--bundle", str(bundle), "--keys", str(sym_keys)],
                ["verify", "--bundle", str(bundle / ".." / "bundle"), "--keys", str(keys_dir)],
                ["verify", "--bundle", "/proc/self", "--keys", str(keys_dir)],
                ["verify", "--bundle", str(bundle), "--keys", "/dev/null"],
            ):
                res = _run_cli(IMG_VERIFY_PATH, cli_args)
                self.assertEqual(res.returncode, 2, msg=f"args={cli_args} stderr={res.stderr!r}")

            priv_ok = root / "priv_ok.json"
            priv_ok.write_text(json.dumps(iv.default_privacy_defaults()), encoding="utf-8")
            self.assertEqual(
                _run_cli(IMG_VERIFY_PATH, ["check-privacy", "--file", str(priv_ok)]).returncode,
                0,
            )
            sym_priv = root / "sym_priv.json"
            sym_priv.symlink_to(priv_ok)
            priv_bad = root / "priv_bad.json"
            priv_bad.write_text(
                json.dumps({**iv.default_privacy_defaults(), "ads_and_promotions": True}),
                encoding="utf-8",
            )
            for bad_priv_path in (
                str(priv_bad),
                str(sym_priv),
                str(root / ".." / root.name / "priv_ok.json"),
                "/proc/self/cmdline",
            ):
                res = _run_cli(IMG_VERIFY_PATH, ["check-privacy", "--file", bad_priv_path])
                self.assertEqual(res.returncode, 2, msg=f"bad_priv_path={bad_priv_path!r}")

    def test_installer_security_gate_fail_closed_negative_and_cli_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_policy = sg.default_installer_security_policy()
            policy_path = root / "policy.json"
            policy_path.write_text(json.dumps(base_policy, indent=2), encoding="utf-8")

            # Positive baseline via API and CLI.
            validated = sg.load_and_validate_policy_file(str(policy_path))
            self.assertEqual(validated["schema"], sg.POLICY_SCHEMA)
            ok_res = _run_cli(SEC_GATE_PATH, ["validate-policy", "--policy", str(policy_path)])
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr)
            self.assertIn("INSTALLER-SECURITY-POLICY: PASS", ok_res.stdout)

            # 1. Malformed JSON, duplicate keys, NaN, symlink, traversal, /proc, /dev.
            sym_pol = root / "sym_policy.json"
            sym_pol.symlink_to(policy_path)
            for bad_path in (
                str(sym_pol),
                str(root / ".." / root.name / "policy.json"),
                "/proc/self/cmdline",
                "/dev/null",
                str(root / "missing_policy.json"),
            ):
                with self.assertRaises(sg.InstallerSecurityGateError, msg=f"bad_path={bad_path!r}"):
                    sg.load_and_validate_policy_file(bad_path)
                self.assertEqual(
                    _run_cli(SEC_GATE_PATH, ["validate-policy", "--policy", bad_path]).returncode,
                    2,
                )

            bad_json_path = root / "bad_policy.json"
            for raw in (
                b"{truncated",
                b'{"schema": "wcos-installer-security-policy-v1", "schema": "wcos-installer-security-policy-v1"}',
                json.dumps(base_policy).encode("utf-8").replace(b"512", b"NaN", 1),
                json.dumps({**base_policy, "schema": "wcos-installer-security-policy-v999"}).encode("utf-8"),
                json.dumps({**base_policy, "extra_top": True}).encode("utf-8"),
            ):
                bad_json_path.write_bytes(raw)
                with self.assertRaises(sg.InstallerSecurityGateError, msg=f"raw={raw[:80]!r}"):
                    sg.load_and_validate_policy_file(str(bad_json_path))
                self.assertEqual(
                    _run_cli(SEC_GATE_PATH, ["validate-policy", "--policy", str(bad_json_path)]).returncode,
                    2,
                )

            # 2. Encryption, updates, ADR-0005 privacy, account, and secret-key policy violations.
            def _mut(section: str, key: str, value) -> dict:
                copy = json.loads(json.dumps(base_policy))
                copy[section][key] = value
                return copy

            violating_policies = [
                _mut("encryption", "enabled", False),
                _mut("encryption", "target_partitions", ["WCOS-ESP"]),
                _mut("encryption", "cipher", "aes-ecb-insecure"),
                _mut("encryption", "kdf", "pbkdf2"),
                _mut("updates", "updates_enabled", False),
                _mut("privacy", "telemetry_enabled", True),
                _mut("privacy", "ads_and_promotions", True),
                _mut("privacy", "installer_network_egress", "allowed"),
                _mut("account", "online_account_required", True),
                _mut("account", "username", "root"),
                _mut("encryption", "passphrase", "not-allowed-in-policy"),
                _mut("account", "email", "user@example.invalid"),
            ]
            for idx, pol in enumerate(violating_policies):
                with self.assertRaises(sg.InstallerSecurityGateError, msg=f"policy_case={idx}"):
                    sg.validate_installer_security_policy(pol)

            # 3. Secret-leak log audit fail-closed & path checks.
            clean_log = root / "clean.log"
            clean_log.write_text("installer: step=verify status=ok\n", encoding="utf-8")
            self.assertEqual(_run_cli(SEC_GATE_PATH, ["audit-log", "--log", str(clean_log)]).returncode, 0)

            leaky_log = root / "leaky.log"
            synth_rk = "-".join(["A1B2", "C3D4", "E5F6", "0718", "293A", "4B5C", "6D7E", "8F90"])
            leaky_log.write_text(f"installer: exported {synth_rk}\n", encoding="utf-8")
            self.assertTrue(sg.audit_installer_log_no_secrets(leaky_log.read_text(encoding="utf-8")))
            self.assertEqual(_run_cli(SEC_GATE_PATH, ["audit-log", "--log", str(leaky_log)]).returncode, 2)

            sym_log = root / "sym.log"
            sym_log.symlink_to(clean_log)
            for bad_log in (str(sym_log), str(root / ".." / root.name / "clean.log"), "/proc/self/cmdline"):
                self.assertEqual(_run_cli(SEC_GATE_PATH, ["audit-log", "--log", bad_log]).returncode, 2)

            # 4. Recovery-key export fail-closed on symlink/traversal/system paths + valid 0600 export.
            rk_dir = root / "rk_out"
            rk_dir.mkdir()
            sym_rk_dir = root / "sym_rk_out"
            sym_rk_dir.symlink_to(rk_dir)
            for bad_out, bad_fn in (
                (str(sym_rk_dir), "rk.txt"),
                (str(rk_dir / ".." / "rk_out"), "rk.txt"),
                (str(rk_dir), "../escape.txt"),
                ("/proc/self", "rk.txt"),
            ):
                res = _run_cli(
                    SEC_GATE_PATH,
                    ["export-recovery-key", "--out-dir", bad_out, "--filename", bad_fn],
                )
                self.assertEqual(res.returncode, 2, msg=f"out={bad_out} fn={bad_fn}")
            self.assertEqual(list(rk_dir.iterdir()), [])
            self.assertFalse((root / "escape.txt").exists())

            ok_rk = _run_cli(
                SEC_GATE_PATH,
                ["export-recovery-key", "--out-dir", str(rk_dir), "--filename", "rk.txt", "--json"],
            )
            self.assertEqual(ok_rk.returncode, 0, msg=ok_rk.stderr)
            receipt = json.loads(ok_rk.stdout)
            exported_file = rk_dir / "rk.txt"
            self.assertTrue(exported_file.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(exported_file).st_mode), 0o600)
            self.assertEqual(sg.audit_installer_log_no_secrets(json.dumps(receipt)), [])


if __name__ == "__main__":
    unittest.main()
