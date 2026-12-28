#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for optional disabled-by-default --pack-status in security_center_status.py."""

from __future__ import annotations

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
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
STATUS_CLI = PROTO_DIR / "security_center_status.py"
WCOS_DEFS = PROTO_DIR / "wcos_defs.py"
DOC_PATH = REPO_ROOT / "docs" / "security" / "PRECOMPILED_RULES_DESIGN.md"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import definitions as d  # noqa: E402
import precompiled_rules as pr  # noqa: E402
import security_center_status as scs  # noqa: E402


def _gen_ed25519_keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub


def _write_key(keys_dir: Path, pub: bytes) -> str:
    keys_dir.mkdir(parents=True, exist_ok=True)
    kid = d.key_id_of(pub)
    (keys_dir / f"{kid}.pub").write_text(
        f"ed25519 {base64.b64encode(pub).decode('ascii')}\n",
        encoding="utf-8",
    )
    return kid


def _build_signed_defs_source(src_dir: Path, priv, kid: str, *, sequence: int, version: str, rule_name: str) -> None:
    rules_dir = src_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_bytes = (
        f'rule {rule_name} {{\n'
        f'    strings:\n'
        f'        $a = "WCOS_SC_PACK_STATUS_SYNTHETIC_{sequence}"\n'
        f'    condition:\n'
        f'        $a\n'
        f'}}\n'
    ).encode("utf-8")
    (rules_dir / "synthetic.yar").write_bytes(rule_bytes)
    hashes_bytes = b'{"format": 1, "sha256": {}}\n'
    (src_dir / "hashes.json").write_bytes(hashes_bytes)

    files = []
    for rel, data in (("hashes.json", hashes_bytes), ("rules/synthetic.yar", rule_bytes)):
        files.append({
            "path": rel,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "license": "MPL-2.0",
            "source": "synthetic-test",
        })
    now = datetime.datetime.now(datetime.timezone.utc)
    manifest = {
        "type": "wcos-definitions",
        "format": 1,
        "min_engine": 1,
        "sequence": sequence,
        "version": version,
        "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (now + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_id": kid,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (src_dir / "manifest.json").write_bytes(manifest_bytes)
    sig = priv.sign(d.DOMAIN + manifest_bytes)
    (src_dir / "manifest.sig").write_text(
        f"wcos-sig-v1 {kid} {base64.b64encode(sig).decode('ascii')}\n",
        encoding="utf-8",
    )


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestSecurityCenterPackStatusContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-sc-pack-status-")
        self.addCleanup(self._td.cleanup)
        self.base = Path(self._td.name).resolve()
        self.keys_dir = self.base / "keys"
        self.store_dir = self.base / "store"
        self.quar_dir = self.base / "quarantine"
        self.quar_dir.mkdir()
        self.broker_json = self.base / "broker-status.json"
        self.broker_json.write_text(
            json.dumps({"state": "ready", "degraded_reason": "", "capabilities": ["scan"]}),
            encoding="utf-8",
        )
        self.priv, self.pub = _gen_ed25519_keypair()
        self.kid = _write_key(self.keys_dir, self.pub)
        src1 = self.base / "src1"
        _build_signed_defs_source(src1, self.priv, self.kid, sequence=1, version="2026.12.28-1", rule_name="SyntheticScPackRule1")
        p_apply = _run_py(WCOS_DEFS, ["apply", "--source", str(src1), "--store", str(self.store_dir), "--keys", str(self.keys_dir), "--json"])
        self.assertEqual(p_apply.returncode, 0, p_apply.stderr)

    def _base_cli_args(self) -> list[str]:
        return [
            "--broker-status", str(self.broker_json),
            "--defs-dir", str(self.store_dir),
            "--keys-dir", str(self.keys_dir),
            "--quarantine-dir", str(self.quar_dir),
        ]

    def _build_pack(self, pack_dir: Path, *, yara_build: str | None = None) -> dict:
        keys = d.load_keys(str(self.keys_dir))
        store = d.DefinitionStore(str(self.store_dir), keys)
        slot_dir = store.slot_path(store.load_state()["active"])
        return pr.build_pack(
            slot_dir,
            str(pack_dir),
            key_id=self.kid,
            sign_fn=lambda msg: self.priv.sign(msg),
            keys=keys,
            yara_build=yara_build,
        )

    def test_default_output_omits_pack_status_and_doc_updated(self) -> None:
        self.assertTrue(DOC_PATH.is_file())
        self.assertIn("--pack-status", DOC_PATH.read_text(encoding="utf-8"))

        p = _run_py(STATUS_CLI, self._base_cli_args())
        self.assertEqual(p.returncode, 0, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertFalse(doc["protection"]["degraded"])
        self.assertNotIn("pack_status", doc)

    def test_absent_and_valid_pack_readonly_without_yara_load(self) -> None:
        missing_pack = self.base / "missing-pack"
        p_abs = _run_py(STATUS_CLI, self._base_cli_args() + ["--pack-status", "--compiled-pack-dir", str(missing_pack)])
        self.assertEqual(p_abs.returncode, 0, p_abs.stderr)
        d_abs = json.loads(p_abs.stdout)
        self.assertEqual(d_abs["overall"], "protected")
        self.assertEqual(d_abs["reasons"], [])
        self.assertFalse(d_abs["protection"]["degraded"])
        self.assertEqual(d_abs["pack_status"]["status"], "absent")
        self.assertEqual(d_abs["pack_status"]["reason"], "pack_absent")

        pack_dir = self.base / "valid-pack"
        self._build_pack(pack_dir)
        p_direct = _run_py(WCOS_DEFS, [
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(pack_dir), "--json",
        ])
        self.assertEqual(p_direct.returncode, 0, p_direct.stderr)
        direct_doc = json.loads(p_direct.stdout)

        os.chmod(self.store_dir, 0o555)
        try:
            with mock.patch("yara.load", side_effect=AssertionError("must not call yara.load")):
                doc = scs.build_status(
                    broker_status_path=str(self.broker_json),
                    defs_dir=str(self.store_dir),
                    keys_dir=str(self.keys_dir),
                    quarantine_dir=str(self.quar_dir),
                    pack_status=True,
                    compiled_pack_dir=str(pack_dir),
                )
        finally:
            os.chmod(self.store_dir, 0o700)

        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertFalse(doc["protection"]["degraded"])
        pk = doc["pack_status"]
        for key in ("status", "reason", "rule_count", "pack_yara_build", "local_yara_build", "yara_build_match", "pack_sha256", "pack_size", "skipped"):
            self.assertEqual(pk[key], direct_doc[key], key)

    def test_skipped_mismatch_invalid_and_unconfigured_never_degrade_core_protection(self) -> None:
        # 1. Skipped pack via skip record
        pack_dir = self.base / "skip-pack"
        meta = self._build_pack(pack_dir)
        skip_file = self.base / "skip.json"
        pr.BadPackGuard(str(skip_file)).mark_trying(meta["sha256"], meta["definitions_sha256"], meta["yara_build"])
        p_skip = _run_py(STATUS_CLI, self._base_cli_args() + [
            "--pack-status", "--compiled-pack-dir", str(pack_dir), "--pack-skip-record", str(skip_file),
        ])
        self.assertEqual(p_skip.returncode, 0, p_skip.stderr)
        d_skip = json.loads(p_skip.stdout)
        self.assertEqual(d_skip["overall"], "attention")
        self.assertFalse(d_skip["protection"]["degraded"])
        self.assertEqual(d_skip["pack_status"]["status"], "skipped")
        self.assertIn("pack_status_skipped", d_skip["reasons"])

        # 2. Mismatch (yara_build)
        yb_pack = self.base / "yb-pack"
        self._build_pack(yb_pack, yara_build="x86_64:" + ("b" * 64))
        p_mm = _run_py(STATUS_CLI, self._base_cli_args() + ["--pack-status", "--compiled-pack-dir", str(yb_pack)])
        self.assertEqual(p_mm.returncode, 0, p_mm.stderr)
        d_mm = json.loads(p_mm.stdout)
        self.assertEqual(d_mm["overall"], "attention")
        self.assertFalse(d_mm["protection"]["degraded"])
        self.assertEqual(d_mm["pack_status"]["status"], "mismatch")
        self.assertFalse(d_mm["pack_status"]["yara_build_match"])

        # 3. Invalid (tampered rules.bin)
        inv_pack = self.base / "inv-pack"
        self._build_pack(inv_pack)
        rb = inv_pack / "rules.bin"
        raw = bytearray(rb.read_bytes())
        raw[0] ^= 0xFF
        rb.write_bytes(bytes(raw))
        p_inv = _run_py(STATUS_CLI, self._base_cli_args() + ["--pack-status", "--compiled-pack-dir", str(inv_pack)])
        self.assertEqual(p_inv.returncode, 0, p_inv.stderr)
        d_inv = json.loads(p_inv.stdout)
        self.assertEqual(d_inv["overall"], "attention")
        self.assertFalse(d_inv["protection"]["degraded"])
        self.assertEqual(d_inv["pack_status"]["status"], "invalid")
        self.assertEqual(d_inv["pack_status"]["reason"], "rules_sha256_mismatch")

        # 4. Unconfigured (--pack-status without --compiled-pack-dir)
        p_unc = _run_py(STATUS_CLI, self._base_cli_args() + ["--pack-status"])
        self.assertEqual(p_unc.returncode, 0, p_unc.stderr)
        d_unc = json.loads(p_unc.stdout)
        self.assertEqual(d_unc["overall"], "attention")
        self.assertFalse(d_unc["protection"]["degraded"])
        self.assertEqual(d_unc["pack_status"]["status"], "unknown")
        self.assertEqual(d_unc["pack_status"]["reason"], "pack_dir_not_configured")

    def test_flag_and_path_guardrails_fail_closed(self) -> None:
        real_dir = self.base / "real-pack"
        real_dir.mkdir()
        link_dir = self.base / "link-pack"
        link_dir.symlink_to(real_dir)

        p_no_flag = _run_py(STATUS_CLI, self._base_cli_args() + ["--compiled-pack-dir", str(real_dir)])
        self.assertEqual(p_no_flag.returncode, 2)

        p_link = _run_py(STATUS_CLI, self._base_cli_args() + ["--pack-status", "--compiled-pack-dir", str(link_dir)])
        self.assertEqual(p_link.returncode, 2)

        p_out_inside = _run_py(STATUS_CLI, self._base_cli_args() + [
            "--pack-status", "--compiled-pack-dir", str(real_dir),
            "--output", str(real_dir / "status.json"),
        ])
        self.assertEqual(p_out_inside.returncode, 2)


if __name__ == "__main__":
    unittest.main()
