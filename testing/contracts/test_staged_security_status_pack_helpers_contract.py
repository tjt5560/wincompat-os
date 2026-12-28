#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for pack-status helper staging in stage_security_status.py."""
from __future__ import annotations

import ast
import base64
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCANNER_PROTO = ROOT / "security/scanner-proto"
STAGER = ROOT / "kernel/systemd-image/desktop/stage_security_status.py"
WCOS_DEFS_SRC = SCANNER_PROTO / "wcos_defs.py"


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
        'rule SyntheticPackHelperContractRule {\n'
        '    strings:\n'
        '        $a = "WCOS_PACK_HELPER_CONTRACT_1"\n'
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


def _declared_stager_modules() -> tuple[str, ...]:
    tree = ast.parse(STAGER.read_text(encoding="utf-8"), filename=str(STAGER))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "MODULES":
                    value = ast.literal_eval(node.value)
                    return tuple(str(x) for x in value)
    raise AssertionError("MODULES tuple not found in stage_security_status.py")


class StagedSecurityStatusPackHelpersContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-stage-pack-helpers-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()

        gid = os.getgid()
        app_gid = gid + 1
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{app_gid}:\n",
            encoding="utf-8",
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{app_gid}::/:/bin/false\n",
            encoding="utf-8",
        )

        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        res = subprocess.run(
            [sys.executable, "-B", str(STAGER), str(self.root)],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        self.sec_dir = self.root / "usr/lib/wcos/security"
        self.center = self.sec_dir / "security_center_status.py"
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

        priv, pub = _gen_ed25519_keypair()
        kid = _write_key(self.keys_dir, pub)
        src = self.tmp / "defs-src"
        _build_signed_defs_source(src, priv, kid)
        apply_res = subprocess.run(
            [
                sys.executable,
                "-B",
                str(WCOS_DEFS_SRC),
                "apply",
                "--source", str(src),
                "--store", str(self.store_dir),
                "--keys", str(self.keys_dir),
                "--json",
            ],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(apply_res.returncode, 0, apply_res.stdout + apply_res.stderr)

    def _run_staged_center(self, extra_args: list[str]) -> tuple[int, dict]:
        res = subprocess.run(
            [
                sys.executable,
                "-B",
                "-W",
                "error::ResourceWarning",
                str(self.center),
                "--broker-status", str(self.broker_json),
                "--defs-dir", str(self.store_dir),
                "--keys-dir", str(self.keys_dir),
                "--quarantine-dir", str(self.quar_dir),
                *extra_args,
            ],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertTrue(res.stdout.strip(), res.stderr)
        return res.returncode, json.loads(res.stdout)

    def test_stager_helper_inventory_and_pack_status_behavior(self) -> None:
        modules = _declared_stager_modules()
        wcos_defs_staged = (self.sec_dir / "wcos_defs.py").is_file() and not (
            self.sec_dir / "wcos_defs.py"
        ).is_symlink()
        precompiled_staged = (self.sec_dir / "precompiled_rules.py").is_file() and not (
            self.sec_dir / "precompiled_rules.py"
        ).is_symlink()

        # Declared MODULES must match what stage_security_status.py actually writes.
        self.assertEqual("wcos_defs" in modules, wcos_defs_staged)
        self.assertEqual("precompiled_rules" in modules, precompiled_staged)

        # Default staged output always omits pack_status and keeps core protection healthy.
        rc_default, default_doc = self._run_staged_center([])
        self.assertEqual(rc_default, 0, default_doc)
        self.assertEqual(default_doc["overall"], "protected")
        self.assertEqual(default_doc["reasons"], [])
        self.assertFalse(default_doc["protection"]["degraded"])
        self.assertNotIn("pack_status", default_doc)

        # Staged --pack-status either works (when both helpers are staged) or fails closed cleanly.
        absent_pack = self.tmp / "absent-pack"
        rc_pack, pack_doc = self._run_staged_center(
            ["--pack-status", "--compiled-pack-dir", str(absent_pack)]
        )
        self.assertEqual(rc_pack, 0, pack_doc)
        self.assertFalse(pack_doc["protection"]["degraded"])
        pk = pack_doc["pack_status"]
        self.assertEqual(pk["schema"], "wcos.defs.pack_status.v1")

        if wcos_defs_staged and precompiled_staged:
            self.assertEqual(pack_doc["overall"], "protected")
            self.assertEqual(pack_doc["reasons"], [])
            self.assertEqual(pk["status"], "absent")
            self.assertEqual(pk["reason"], "pack_absent")

            # Also verify removing wcos_defs.py fails closed cleanly without crashing.
            (self.sec_dir / "wcos_defs.py").unlink()
            rc_missing, missing_doc = self._run_staged_center(
                ["--pack-status", "--compiled-pack-dir", str(absent_pack)]
            )
            self.assertEqual(rc_missing, 0, missing_doc)
            self.assertFalse(missing_doc["protection"]["degraded"])
            self.assertEqual(missing_doc["overall"], "attention")
            self.assertEqual(missing_doc["pack_status"]["status"], "unknown")
            self.assertEqual(
                missing_doc["pack_status"]["reason"],
                "pack_status_module_unavailable",
            )
        else:
            self.assertEqual(pack_doc["overall"], "attention")
            self.assertIn("pack_status_unknown", pack_doc["reasons"])
            self.assertEqual(pk["status"], "unknown")
            if not wcos_defs_staged:
                self.assertEqual(pk["reason"], "pack_status_module_unavailable")
            else:
                self.assertEqual(pk["reason"], "pack_status_error")


if __name__ == "__main__":
    unittest.main()
