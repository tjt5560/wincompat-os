#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for the read-only `wcos_defs.py pack-status` subcommand."""

from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.util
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
WCOS_DEFS = PROTO_DIR / "wcos_defs.py"
DOC_PATH = REPO_ROOT / "docs" / "security" / "PRECOMPILED_RULES_DESIGN.md"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import definitions as d  # noqa: E402
import precompiled_rules as pr  # noqa: E402

_WCOS_DEFS_MOD = None


def _load_wcos_defs():
    global _WCOS_DEFS_MOD
    if _WCOS_DEFS_MOD is not None:
        return _WCOS_DEFS_MOD
    spec = importlib.util.spec_from_file_location("_wcos_defs_pack_status_test", WCOS_DEFS)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _WCOS_DEFS_MOD = mod
    return mod


def _gen_ed25519_keypair() -> tuple[object, bytes]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub


def _sign_fn(priv):
    return lambda msg: priv.sign(msg)


def _write_key(keys_dir: Path, pub: bytes) -> str:
    keys_dir.mkdir(parents=True, exist_ok=True)
    kid = d.key_id_of(pub)
    key_file = keys_dir / f"{kid}.pub"
    key_file.write_text(f"ed25519 {base64.b64encode(pub).decode('ascii')}\n", encoding="utf-8")
    return kid


def _build_signed_defs_source(src_dir: Path, priv, kid: str, *, sequence: int, version: str, rule_name: str) -> None:
    rules_dir = src_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_bytes = (
        f'rule {rule_name} {{\n'
        f'    strings:\n'
        f'        $a = "WCOS_PACK_STATUS_SYNTHETIC_{sequence}"\n'
        f'    condition:\n'
        f'        $a\n'
        f'}}\n'
    ).encode("utf-8")
    (rules_dir / "synthetic.yar").write_bytes(rule_bytes)
    hashes_bytes = b'{"format": 1, "sha256": {}}\n'
    (src_dir / "hashes.json").write_bytes(hashes_bytes)

    files = []
    for rel, data in (("hashes.json", hashes_bytes), ("rules/synthetic.yar", rule_bytes)):
        files.append({"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "license": "MPL-2.0", "source": "synthetic-test"})
    manifest = {
        "type": "wcos-definitions",
        "format": 1,
        "min_engine": 1,
        "sequence": sequence,
        "version": version,
        "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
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


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(WCOS_DEFS), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


def _snapshot_tree(root: Path) -> list[tuple[str, int, int]]:
    snap = []
    for cur, dirs, files in os.walk(root):
        dirs.sort()
        files.sort()
        for name in files:
            fp = Path(cur) / name
            st = os.lstat(fp)
            snap.append((str(fp.relative_to(root)), st.st_size, st.st_mtime_ns))
    return snap


class TestWcosDefsPackStatusContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-pack-status-")
        self.addCleanup(self._td.cleanup)
        self.base = Path(self._td.name).resolve()
        self.keys_dir = self.base / "keys"
        self.store_dir = self.base / "store"
        self.priv, self.pub = _gen_ed25519_keypair()
        self.kid = _write_key(self.keys_dir, self.pub)
        self.src1 = self.base / "src1"
        _build_signed_defs_source(self.src1, self.priv, self.kid, sequence=1, version="2026.12.28-1", rule_name="SyntheticPackStatusRule1")

        p_apply = _run_cli(["apply", "--source", str(self.src1), "--store", str(self.store_dir), "--keys", str(self.keys_dir), "--json"])
        self.assertEqual(p_apply.returncode, 0, p_apply.stderr)

    def _build_pack_for_active(self, pack_dir: Path, *, yara_build: str | None = None) -> dict:
        keys = d.load_keys(str(self.keys_dir))
        store = d.DefinitionStore(str(self.store_dir), keys)
        slot_dir = store.slot_path(store.load_state()["active"])
        return pr.build_pack(
            slot_dir,
            str(pack_dir),
            key_id=self.kid,
            sign_fn=_sign_fn(self.priv),
            keys=keys,
            yara_build=yara_build,
        )

    def test_status_output_unchanged_and_doc_updated(self) -> None:
        self.assertTrue(DOC_PATH.is_file())
        self.assertIn("pack-status", DOC_PATH.read_text(encoding="utf-8"))

        p = _run_cli(["status", "--store", str(self.store_dir), "--keys", str(self.keys_dir), "--json"])
        self.assertEqual(p.returncode, 0, p.stderr)
        doc = json.loads(p.stdout)
        self.assertIn("active", doc)
        self.assertIn("active_valid", doc)
        self.assertNotIn("pack_status", doc)
        self.assertNotIn("compiled_pack", doc)

    def test_absent_valid_skipped_and_readonly_without_yara_load(self) -> None:
        mod = _load_wcos_defs()
        missing_pack = self.base / "no-pack"
        empty_pack = self.base / "empty-pack"
        empty_pack.mkdir()

        for target in (missing_pack, empty_pack):
            p = _run_cli([
                "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
                "--compiled-pack-dir", str(target), "--json",
            ])
            self.assertEqual(p.returncode, 0, p.stderr)
            doc = json.loads(p.stdout)
            self.assertEqual(doc["schema"], "wcos.defs.pack_status.v1")
            self.assertEqual(doc["status"], "absent")
            self.assertEqual(doc["reason"], "pack_absent")
            self.assertIsNone(doc["rule_count"])
            self.assertIsNone(doc["yara_build_match"])

        pack_dir = self.base / "pack-valid"
        meta = self._build_pack_for_active(pack_dir)
        before_store = _snapshot_tree(self.store_dir)

        # Must not call yara.load() and must not write to store_dir (even if read-only)
        os.chmod(self.store_dir, 0o555)
        try:
            with mock.patch("yara.load", side_effect=AssertionError("pack-status must never call yara.load")):
                res = mod.inspect_pack_status(str(self.store_dir), str(self.keys_dir), str(pack_dir))
            self.assertEqual(res["status"], "valid")
            self.assertEqual(res["reason"], "ok")
            self.assertEqual(res["rule_count"], meta["rule_count"])
            self.assertTrue(res["yara_build_match"])
            self.assertFalse(res["skipped"])
        finally:
            os.chmod(self.store_dir, 0o700)

        self.assertEqual(_snapshot_tree(self.store_dir), before_store)

        # Skip record matching active pack -> status == "skipped"
        skip_file = self.base / "skip.json"
        guard = pr.BadPackGuard(str(skip_file))
        guard.mark_trying(meta["sha256"], meta["definitions_sha256"], meta["yara_build"])
        p_skip = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(pack_dir), "--skip-record", str(skip_file), "--json",
        ])
        self.assertEqual(p_skip.returncode, 0, p_skip.stderr)
        d_skip = json.loads(p_skip.stdout)
        self.assertEqual(d_skip["status"], "skipped")
        self.assertEqual(d_skip["reason"], "bad_pack_skipped")
        self.assertTrue(d_skip["skipped"])
        self.assertTrue(d_skip["skip_record_checked"])
        self.assertEqual(d_skip["rule_count"], meta["rule_count"])
        self.assertTrue(d_skip["yara_build_match"])

        # Non-matching skip record -> still "valid"
        guard.mark_trying("0" * 64, meta["definitions_sha256"], meta["yara_build"])
        p_ok = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(pack_dir), "--skip-record", str(skip_file), "--json",
        ])
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(json.loads(p_ok.stdout)["status"], "valid")

    def test_mismatch_and_invalid_states(self) -> None:
        # 1. yara_build mismatch
        yb_pack = self.base / "pack-bad-yb"
        fake_yb = "x86_64:" + ("a" * 64)
        self._build_pack_for_active(yb_pack, yara_build=fake_yb)
        p_yb = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(yb_pack), "--json",
        ])
        self.assertEqual(p_yb.returncode, 0, p_yb.stderr)
        d_yb = json.loads(p_yb.stdout)
        self.assertEqual(d_yb["status"], "mismatch")
        self.assertEqual(d_yb["reason"], "yara_build_mismatch")
        self.assertFalse(d_yb["yara_build_match"])
        self.assertEqual(d_yb["rule_count"], 1)

        # 2. definitions_sha256 mismatch (build pack for seq 1, then apply seq 2)
        defs_pack = self.base / "pack-old-defs"
        self._build_pack_for_active(defs_pack)
        src2 = self.base / "src2"
        _build_signed_defs_source(src2, self.priv, self.kid, sequence=2, version="2026.12.28-2", rule_name="SyntheticPackStatusRule2")
        p_apply2 = _run_cli(["apply", "--source", str(src2), "--store", str(self.store_dir), "--keys", str(self.keys_dir), "--json"])
        self.assertEqual(p_apply2.returncode, 0, p_apply2.stderr)

        p_dm = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(defs_pack), "--json",
        ])
        self.assertEqual(p_dm.returncode, 0, p_dm.stderr)
        d_dm = json.loads(p_dm.stdout)
        self.assertEqual(d_dm["status"], "mismatch")
        self.assertEqual(d_dm["reason"], "definitions_mismatch")
        self.assertTrue(d_dm["yara_build_match"])
        self.assertEqual(d_dm["rule_count"], 1)

        # 3. Tampered rules.bin (SHA-256 mismatch, size mismatch, missing)
        t_pack = self.base / "pack-tamper"
        self._build_pack_for_active(t_pack)
        rules_bin = t_pack / "rules.bin"
        raw = bytearray(rules_bin.read_bytes())
        raw[0] ^= 0xFF
        rules_bin.write_bytes(bytes(raw))
        p_sha = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(t_pack), "--json",
        ])
        self.assertEqual(p_sha.returncode, 0, p_sha.stderr)
        d_sha = json.loads(p_sha.stdout)
        self.assertEqual(d_sha["status"], "invalid")
        self.assertEqual(d_sha["reason"], "rules_sha256_mismatch")

        rules_bin.write_bytes(bytes(raw[:-1]))
        p_sz = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(t_pack), "--json",
        ])
        self.assertEqual(json.loads(p_sz.stdout)["reason"], "rules_size_mismatch")

        rules_bin.unlink()
        p_miss = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(t_pack), "--json",
        ])
        self.assertEqual(json.loads(p_miss.stdout)["reason"], "rules_missing")

        # 4. Bad signature
        sig_pack = self.base / "pack-bad-sig"
        self._build_pack_for_active(sig_pack)
        (sig_pack / "pack.json").write_text((sig_pack / "pack.json").read_text(encoding="utf-8") + " ", encoding="utf-8")
        p_sig = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(sig_pack), "--json",
        ])
        d_sig = json.loads(p_sig.stdout)
        self.assertEqual(d_sig["status"], "invalid")
        self.assertEqual(d_sig["reason"], "bad_sig")

    def test_unsafe_paths_fail_closed_exit_2(self) -> None:
        real_dir = self.base / "real-pack"
        real_dir.mkdir()
        link_dir = self.base / "link-pack"
        link_dir.symlink_to(real_dir)

        p_link = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(link_dir), "--json",
        ])
        self.assertEqual(p_link.returncode, 2)

        p_skip_dir = _run_cli([
            "pack-status", "--store", str(self.store_dir), "--keys", str(self.keys_dir),
            "--compiled-pack-dir", str(real_dir), "--skip-record", str(real_dir), "--json",
        ])
        self.assertEqual(p_skip_dir.returncode, 2)


if __name__ == "__main__":
    unittest.main()
