#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration contract for combining all three optional Security Center diagnostics."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTO_DIR = ROOT / "security/scanner-proto"
STATUS_CLI = PROTO_DIR / "security_center_status.py"
WCOS_DEFS = PROTO_DIR / "wcos_defs.py"

HARDWARE_CHECK_IDS = (
    "address_space_randomization",
    "kernel_pointer_restriction",
    "ptrace_restriction",
    "kernel_lockdown",
    "cpu_vulnerabilities",
)


def _gen_ed25519_keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub


def _write_key(keys_dir: Path, pub: bytes) -> str:
    keys_dir.mkdir(parents=True, exist_ok=True)
    kid = hashlib.sha256(pub).hexdigest()[:16]
    (keys_dir / f"{kid}.pub").write_text(
        f"ed25519 {base64.b64encode(pub).decode('ascii')}\n",
        encoding="utf-8",
    )
    return kid


def _build_signed_defs_source(src_dir: Path, priv, kid: str) -> None:
    rules_dir = src_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_bytes = (
        'rule SyntheticCombinedOptDiagRule {\n'
        '    strings:\n'
        '        $a = "WCOS_COMBINED_OPTIONAL_DIAG_1"\n'
        '    condition:\n'
        '        $a\n'
        '}\n'
    ).encode("utf-8")
    (rules_dir / "synthetic.yar").write_bytes(rule_bytes)
    hashes_bytes = b'{"format": 1, "sha256": {}}\n'
    (src_dir / "hashes.json").write_bytes(hashes_bytes)

    files = [
        {
            "path": rel,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "license": "MPL-2.0",
            "source": "synthetic-test",
        }
        for rel, data in (("hashes.json", hashes_bytes), ("rules/synthetic.yar", rule_bytes))
    ]
    now = datetime.datetime.now(datetime.timezone.utc)
    manifest = {
        "type": "wcos-definitions",
        "format": 1,
        "min_engine": 1,
        "sequence": 1,
        "version": "2026.12.28-1",
        "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (now + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_id": kid,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (src_dir / "manifest.json").write_bytes(manifest_bytes)
    sig = priv.sign(b"WCOS-DEFS-MANIFEST-v1\x00" + manifest_bytes)
    (src_dir / "manifest.sig").write_text(
        f"wcos-sig-v1 {kid} {base64.b64encode(sig).decode('ascii')}\n",
        encoding="utf-8",
    )


def _populate_hardware_root(root: Path, *, warn: bool = False) -> None:
    files = {
        "proc/sys/kernel/randomize_va_space": "0\n" if warn else "2\n",
        "proc/sys/kernel/kptr_restrict": "0\n" if warn else "2\n",
        "proc/sys/kernel/yama/ptrace_scope": "0\n" if warn else "1\n",
        "sys/kernel/security/lockdown": (
            "[none] integrity confidentiality\n"
            if warn
            else "none [integrity] confidentiality\n"
        ),
        "sys/devices/system/cpu/vulnerabilities/meltdown": (
            "Vulnerable\n" if warn else "Not affected\n"
        ),
        "sys/devices/system/cpu/vulnerabilities/spectre_v1": (
            "Mitigation: usercopy/swapgs barriers and __user pointer sanitization\n"
        ),
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _write_collected_firewall(
    directory: Path,
    name: str,
    *,
    state: str,
    reason: str,
    stale: bool = False,
) -> Path:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    now_wall = time.time()
    now_boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    if stale:
        now_wall = max(0.0, now_wall - 600.0)
        now_boot = max(0.0, now_boot - 600.0)
    status = "pass" if state == "matching" else "unknown" if state == "unknown" else "warn"
    fw_report = {
        "schema": "wcos.security_firewall_live.v1",
        "status": status,
        "state": state,
        "reason": reason,
    }
    if state == "matching":
        fw_report["counts"] = {
            "expected_rules": 12,
            "loaded_rules": 12,
            "missing_rules": 0,
            "changed_rules": 0,
            "extra_rules": 0,
            "missing_chains": 0,
            "changed_chains": 0,
            "extra_chains": 0,
            "extra_object_lines": 0,
        }
    doc = {
        "schema": "wcos.security_firewall_collected.v1",
        "collected_at": now_wall,
        "collected_boottime": now_boot,
        "boot_id": boot_id,
        "firewall_live": fw_report,
    }
    out = directory / name
    out.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    out.chmod(0o600)
    return out


class SecurityCenterCombinedOptionalDiagnosticsIntegrationContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-sc-combined-opt-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.keys_dir = self.tmp / "keys"
        self.store_dir = self.tmp / "store"
        self.quar_dir = self.tmp / "quarantine"
        self.quar_dir.mkdir(mode=0o700)
        self.quar_dir.chmod(0o700)
        self.broker_json = self.tmp / "broker-status.json"
        self.broker_json.write_text(
            json.dumps({"state": "ready", "degraded_reason": "", "capabilities": ["scan"]}),
            encoding="utf-8",
        )
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self._chmod_restore: list[tuple[Path, int]] = []
        self.addCleanup(self._restore_modes)

        self.priv, self.pub = _gen_ed25519_keypair()
        self.kid = _write_key(self.keys_dir, self.pub)
        src = self.tmp / "defs-src"
        _build_signed_defs_source(src, self.priv, self.kid)
        p_apply = self._run_py(
            WCOS_DEFS,
            [
                "apply",
                "--source", str(src),
                "--store", str(self.store_dir),
                "--keys", str(self.keys_dir),
                "--json",
            ],
        )
        self.assertEqual(p_apply.returncode, 0, p_apply.stdout + p_apply.stderr)

    def _restore_modes(self) -> None:
        for path, mode in reversed(self._chmod_restore):
            if path.exists():
                path.chmod(mode)

    def _run_py(self, script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _run_status(self, extra_args: list[str]) -> dict:
        res = self._run_py(
            STATUS_CLI,
            [
                "--broker-status", str(self.broker_json),
                "--defs-dir", str(self.store_dir),
                "--keys-dir", str(self.keys_dir),
                "--quarantine-dir", str(self.quar_dir),
                *extra_args,
            ],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return json.loads(res.stdout)

    def _build_pack(self, pack_dir: Path, *, yara_build: str | None = None) -> None:
        from cryptography.hazmat.primitives import serialization

        priv_b64 = base64.b64encode(
            self.priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ).decode("ascii")
        code = (
            "import base64, sys; "
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
            f"sys.path.insert(0, {str(PROTO_DIR)!r}); "
            "import definitions as d, precompiled_rules as pr; "
            f"priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode({priv_b64!r})); "
            f"keys = d.load_keys({str(self.keys_dir)!r}); "
            f"store = d.DefinitionStore({str(self.store_dir)!r}, keys); "
            "slot_dir = store.slot_path(store.load_state()['active']); "
            f"pr.build_pack(slot_dir, {str(pack_dir)!r}, key_id={self.kid!r}, "
            f"sign_fn=lambda msg: priv.sign(msg), keys=keys, yara_build={yara_build!r})"
        )
        res = subprocess.run(
            [sys.executable, "-B", "-I", "-c", code],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_default_omits_all_three_optional_sections(self) -> None:
        doc = self._run_status([])
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertFalse(doc["protection"]["degraded"])
        self.assertNotIn("firewall_live", doc)
        self.assertNotIn("hardware_diagnostics", doc)
        self.assertNotIn("pack_status", doc)

    def test_combined_healthy_optional_fixtures_stay_protected_with_all_schemas_intact(self) -> None:
        fw_file = _write_collected_firewall(
            self.tmp / "fw-healthy",
            "result.json",
            state="matching",
            reason="policy_matches",
            stale=False,
        )
        hw_pass = self.tmp / "hw-pass"
        _populate_hardware_root(hw_pass, warn=False)
        valid_pack = self.tmp / "pack-valid"
        self._build_pack(valid_pack)

        self.store_dir.chmod(0o555)
        self._chmod_restore.append((self.store_dir, 0o700))

        args = [
            "--firewall-collected", str(fw_file),
            "--hardware-diagnostics",
            "--hardware-root", str(hw_pass),
            "--pack-status",
            "--compiled-pack-dir", str(valid_pack),
        ]
        doc1 = self._run_status(args)
        doc2 = self._run_status(args)

        for doc in (doc1, doc2):
            self.assertEqual(doc["overall"], "protected")
            self.assertEqual(doc["reasons"], [])
            self.assertFalse(doc["protection"]["degraded"])
            self.assertFalse(doc["telemetry_enabled"])
            self.assertFalse(doc["network_io"])

            self.assertEqual(
                doc["firewall_live"],
                {
                    "schema": "wcos.security_firewall_live.v1",
                    "status": "pass",
                    "state": "matching",
                    "reason": "policy_matches",
                    "counts": {
                        "expected_rules": 12,
                        "loaded_rules": 12,
                        "missing_rules": 0,
                        "changed_rules": 0,
                        "extra_rules": 0,
                        "missing_chains": 0,
                        "changed_chains": 0,
                        "extra_chains": 0,
                        "extra_object_lines": 0,
                    },
                },
            )
            self.assertEqual(doc["hardware_diagnostics"]["schema"], "wcos.security_hardware_diagnostics.v1")
            self.assertEqual(doc["hardware_diagnostics"]["status"], "pass")
            self.assertEqual(
                tuple(c["id"] for c in doc["hardware_diagnostics"]["checks"]),
                HARDWARE_CHECK_IDS,
            )
            self.assertEqual(doc["pack_status"]["schema"], "wcos.defs.pack_status.v1")
            self.assertEqual(doc["pack_status"]["status"], "valid")
            self.assertTrue(doc["pack_status"]["yara_build_match"])

        for section in ("firewall_live", "hardware_diagnostics", "pack_status", "reasons"):
            self.assertEqual(doc1[section], doc2[section], section)

    def test_combined_degraded_warn_mismatch_and_stale_aggregate_reasons_deterministically(self) -> None:
        fw_fallback = _write_collected_firewall(
            self.tmp / "fw-fallback",
            "result.json",
            state="fallback",
            reason="builtin_fallback",
            stale=False,
        )
        fw_stale = _write_collected_firewall(
            self.tmp / "fw-stale",
            "result.json",
            state="matching",
            reason="policy_matches",
            stale=True,
        )
        hw_warn = self.tmp / "hw-warn"
        _populate_hardware_root(hw_warn, warn=True)
        hw_missing = self.tmp / "hw-missing"
        hw_missing.mkdir()

        mismatch_pack = self.tmp / "pack-mismatch"
        self._build_pack(mismatch_pack, yara_build="x86_64:" + ("c" * 64))

        invalid_pack = self.tmp / "pack-invalid"
        self._build_pack(invalid_pack)
        rb = invalid_pack / "rules.bin"
        tampered = bytearray(rb.read_bytes())
        tampered[0] ^= 0xFF
        rb.write_bytes(bytes(tampered))

        # 1. All three attention-level (fallback + warn + mismatch).
        attn_args = [
            "--firewall-collected", str(fw_fallback),
            "--hardware-diagnostics", "--hardware-root", str(hw_warn),
            "--pack-status", "--compiled-pack-dir", str(mismatch_pack),
        ]
        attn1 = self._run_status(attn_args)
        attn2 = self._run_status(attn_args)
        self.assertEqual(attn1["overall"], "attention")
        self.assertFalse(attn1["protection"]["degraded"])
        self.assertEqual(
            attn1["reasons"],
            ["firewall_live_fallback", "hardware_diagnostics_warn", "pack_status_mismatch"],
        )
        self.assertEqual(attn1["reasons"], attn2["reasons"])

        # 2. Stale firewall collector + warn hardware + mismatch pack.
        stale_args = [
            "--firewall-collected", str(fw_stale),
            "--hardware-diagnostics", "--hardware-root", str(hw_warn),
            "--pack-status", "--compiled-pack-dir", str(mismatch_pack),
        ]
        stale1 = self._run_status(stale_args)
        stale2 = self._run_status(stale_args)
        self.assertEqual(stale1["overall"], "degraded")
        self.assertFalse(stale1["protection"]["degraded"])
        self.assertEqual(stale1["firewall_live"]["status"], "unknown")
        self.assertEqual(stale1["firewall_live"]["reason"], "collector_stale")
        self.assertEqual(
            stale1["reasons"],
            ["firewall_live_unknown", "hardware_diagnostics_warn", "pack_status_mismatch"],
        )
        self.assertEqual(stale1["reasons"], stale2["reasons"])

        # 3. Stale firewall + unknown hardware + invalid (tampered) pack.
        inv_doc = self._run_status([
            "--firewall-collected", str(fw_stale),
            "--hardware-diagnostics", "--hardware-root", str(hw_missing),
            "--pack-status", "--compiled-pack-dir", str(invalid_pack),
        ])
        self.assertEqual(inv_doc["overall"], "degraded")
        self.assertFalse(inv_doc["protection"]["degraded"])
        self.assertEqual(
            inv_doc["reasons"],
            ["firewall_live_unknown", "hardware_diagnostics_unknown", "pack_status_invalid"],
        )


if __name__ == "__main__":
    unittest.main()
