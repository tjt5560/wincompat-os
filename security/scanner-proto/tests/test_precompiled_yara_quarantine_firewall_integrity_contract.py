# SPDX-License-Identifier: MPL-2.0
"""Host-only offline integrity contract test for precompiled YARA, quarantine, and firewall.

Verifies strict 0600 permissions, fail-closed rejection of symlinks, path traversal,
and truncated/tampered rule blobs across precompiled_rules.py, quarantine.py,
fw_policy.py, and wcos_fw.py, with zero network imports.
"""
from __future__ import annotations

import ast
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
TESTS_DIR = PROTO_DIR / "tests"
FW_DIR = REPO_ROOT / "security" / "firewall"

for p in (PROTO_DIR, TESTS_DIR, FW_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import fw_policy  # noqa: E402
import precompiled_rules as pr  # noqa: E402
import quarantine  # noqa: E402
import wcos_fw  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "aiohttp",
    "asyncio",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "urllib",
    "urllib3",
    "websocket",
    "websockets",
    "xmlrpc",
})


def _find_forbidden_net_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                    hits.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                hits.append(node.module)
    return sorted(set(hits))


class PrecompiledYaraQuarantineFirewallIntegrityContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        audited = [
            PROTO_DIR / "precompiled_rules.py",
            PROTO_DIR / "quarantine.py",
            PROTO_DIR / "definitions.py",
            FW_DIR / "fw_policy.py",
            FW_DIR / "wcos_fw.py",
            Path(__file__).resolve(),
        ]
        for path in audited:
            self.assertTrue(path.is_file(), f"missing audited module: {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, str(path))
            self.assertEqual(_find_forbidden_net_imports(path), [], str(path))

    @unittest.skipUnless(pr.yara is not None, "yara-python not installed on this host")
    def test_precompiled_yara_symlink_truncation_tamper_and_traversal_fail_closed(self) -> None:
        tmp = tempfile.mkdtemp(prefix="wcos-yara-integrity-")
        sk = fx.TestKey(use_openssl=True)
        try:
            keys_dir = os.path.join(tmp, "keys")
            sk.write_pub(keys_dir)
            keys = defs.load_keys(keys_dir)

            # Build synthetic rule (never raw EICAR in source).
            marker = "WCOS_INTEGRITY_" + "SENTINEL_77"
            rules_src = f'rule integrity_sentinel {{ strings: $m = "{marker}" condition: $m }}\n'
            defs_dir = os.path.join(tmp, "defs")
            fx.make_set(defs_dir, sk, sequence=1, rules=rules_src)
            pack_dir = os.path.join(tmp, "pack")
            meta = pr.build_pack(defs_dir, pack_dir, key_id=sk.key_id, sign_fn=sk.sign, keys=keys)

            # 1. Clean pack verifies, loads via sealed memfd, and matches sentinel.
            verified_meta = pr.verify_pack_metadata(pack_dir, keys, meta["definitions_sha256"])
            self.assertEqual(verified_meta["definitions_sha256"], meta["definitions_sha256"])
            mfd = pr.copy_rules_to_sealed_memfd(pack_dir, verified_meta)
            try:
                pr.verify_memfd_seals(mfd)
                loaded = pr.load_rules_from_memfd(mfd, verified_meta["rule_count"])
                self.assertEqual([m.rule for m in loaded.match(data=marker.encode())], ["integrity_sentinel"])
            finally:
                os.close(mfd)

            # 2. Symlink pack_dir fails closed (O_NOFOLLOW).
            sym_pack_dir = os.path.join(tmp, "pack-link")
            os.symlink(pack_dir, sym_pack_dir)
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(sym_pack_dir, keys, meta["definitions_sha256"])

            # 3. Truncated rules.yarac fails closed.
            trunc_dir = os.path.join(tmp, "pack-trunc")
            shutil.copytree(pack_dir, trunc_dir)
            yarac_path = Path(trunc_dir) / "rules.bin"
            raw_yarac = yarac_path.read_bytes()
            yarac_path.write_bytes(raw_yarac[: max(1, len(raw_yarac) // 3)])
            with self.assertRaises(pr.PrecompiledRulesError):
                m = pr.verify_pack_metadata(trunc_dir, keys, meta["definitions_sha256"])
                fd = pr.copy_rules_to_sealed_memfd(trunc_dir, m)
                os.close(fd)

            # 4. 1-byte tampered rules.yarac fails closed.
            tamper_dir = os.path.join(tmp, "pack-tamper")
            shutil.copytree(pack_dir, tamper_dir)
            t_yarac = Path(tamper_dir) / "rules.bin"
            t_bytes = bytearray(t_yarac.read_bytes())
            t_bytes[len(t_bytes) // 2] ^= 0xFF
            t_yarac.write_bytes(bytes(t_bytes))
            with self.assertRaises(pr.PrecompiledRulesError):
                m = pr.verify_pack_metadata(tamper_dir, keys, meta["definitions_sha256"])
                fd = pr.copy_rules_to_sealed_memfd(tamper_dir, m)
                os.close(fd)

            # 5. Symlinked rules.yarac inside pack fails closed.
            sym_file_dir = os.path.join(tmp, "pack-symfile")
            shutil.copytree(pack_dir, sym_file_dir)
            ext_blob = Path(tmp) / "ext.yarac"
            ext_blob.write_bytes(raw_yarac)
            (Path(sym_file_dir) / "rules.bin").unlink()
            (Path(sym_file_dir) / "rules.bin").symlink_to(ext_blob)
            with self.assertRaises(pr.PrecompiledRulesError):
                m = pr.verify_pack_metadata(sym_file_dir, keys, meta["definitions_sha256"])
                fd = pr.copy_rules_to_sealed_memfd(sym_file_dir, m)
                os.close(fd)

            # 6. Tampered pack.json signature/metadata fails closed.
            bad_meta_dir = os.path.join(tmp, "pack-badmeta")
            shutil.copytree(pack_dir, bad_meta_dir)
            pjson = Path(bad_meta_dir) / "pack.json"
            pjson.write_text(pjson.read_text(encoding="utf-8") + " ", encoding="utf-8")
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(bad_meta_dir, keys, meta["definitions_sha256"])
        finally:
            sk.cleanup()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_quarantine_0600_symlink_traversal_and_tamper_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-q-integrity-") as td:
            root = Path(td)
            store = root / "qstore"
            quarantine.ensure_store(str(store))
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o700)

            # 1. Quarantine a regular file -> strict 0600 on both .bin and .json.
            sample = root / "sample.bin"
            sample_bytes = b"WCOS-QUARANTINE-TEST-PAYLOAD"
            sample.write_bytes(sample_bytes)
            rec = quarantine.quarantine_file(str(sample), str(store), detections=["synth:test"])
            qid = rec["id"]
            self.assertFalse(sample.exists())

            bin_files = list(store.glob(f"{qid}*"))
            self.assertGreaterEqual(len(bin_files), 2)
            for f in bin_files:
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, f"expected 0600 on {f}")

            # 2. Symlink source file refused without touching target.
            sentinel = root / "sentinel.txt"
            sentinel.write_text("DO-NOT-MOVE", encoding="utf-8")
            sym_src = root / "sym-src.txt"
            sym_src.symlink_to(sentinel)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sym_src), str(store))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO-NOT-MOVE")

            # 3. Symlink destination on restore refused without clobbering target.
            sym_dst = root / "sym-dst.txt"
            sym_dst.symlink_to(sentinel)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store), qid, dest=str(sym_dst), overwrite=True)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO-NOT-MOVE")

            # 4. Path traversal qid refused on restore and delete.
            for bad_qid in ("../escape", "a/b", "/etc/passwd", ".."):
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine.restore_file(str(store), bad_qid, dest=str(root / "out.bin"))
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine.delete_file(str(store), bad_qid)

            # 5. Tampered quarantined blob fails restore closed (SHA-256 mismatch).
            blob_path = store / f"{qid}.bin"
            if not blob_path.exists():
                blob_path = next(p for p in bin_files if p.suffix != ".json")
            bdata = bytearray(blob_path.read_bytes())
            bdata[0] ^= 0xFF
            blob_path.write_bytes(bytes(bdata))
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store), qid, dest=str(root / "restored.bin"))
            self.assertFalse((root / "restored.bin").exists())

    def test_firewall_policy_0600_symlink_traversal_and_malformed_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-integrity-") as td:
            root = Path(td)
            valid_toml = (
                "version = 1\n"
                "[outbound]\n"
                'default = "allow"\n'
                'deny_mode = "reject"\n'
            )
            pol_path = root / "policy.toml"
            pol_path.write_text(valid_toml, encoding="utf-8")
            pol = fw_policy.load_policy(str(pol_path))
            self.assertEqual(pol.outbound_default, "allow")
            self.assertEqual(pol.deny_mode, "reject")

            # 1. Symlink policy file fails closed.
            sym_pol = root / "policy-link.toml"
            sym_pol.symlink_to(pol_path)
            with self.assertRaises((fw_policy.PolicyError, OSError)):
                fw_policy.load_policy(str(sym_pol))

            # 2. Truncated / malformed TOML and unknown keys fail closed.
            for bad_payload in (
                b"version = 1\n[defaults\ninbound = \"drop\"\n",
                b"version = 99\n",
                b"version = 1\n[defaults]\nunknown_key = true\n",
            ):
                with self.assertRaises(fw_policy.PolicyError):
                    fw_policy.parse_policy(bad_payload)

            # 3. Path traversal in cgroup path fails closed.
            for bad_cg in (
                "wcos.slice/../escape",
                "/wcos.slice/app",
                "wcos.slice//app",
                "wcos.slice/app\x00evil",
            ):
                with self.assertRaises(fw_policy.PolicyError):
                    fw_policy.validate_cgroup_path(bad_cg)

            # 4. wcos_fw._atomic_write enforces 0600 permissions and does not clobber symlink targets.
            state_file = root / "last.nft"
            wcos_fw._atomic_write(str(state_file), "# test ruleset\n")
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

            sentinel = root / "fw-sentinel.txt"
            sentinel.write_text("KEEP-FW", encoding="utf-8")
            sym_state = root / "state-link.nft"
            sym_state.symlink_to(sentinel)
            try:
                wcos_fw._atomic_write(str(sym_state), "# overwritten\n")
            except (fw_policy.PolicyError, wcos_fw.FirewallError, OSError):
                pass
            # Atomic rename replaces the symlink itself or refuses; sentinel target must remain untouched.
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-FW")


if __name__ == "__main__":
    unittest.main()
