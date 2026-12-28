#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration contract for staged Security Center --pack-status and wcos_defs pack-status."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCANNER_PROTO = ROOT / "security/scanner-proto"
STAGER = ROOT / "kernel/systemd-image/desktop/stage_security_status.py"

PARITY_KEYS = (
    "status",
    "reason",
    "rule_count",
    "pack_yara_build",
    "local_yara_build",
    "yara_build_match",
    "pack_sha256",
    "pack_size",
    "skipped",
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


def _key_id(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def _write_key(keys_dir: Path, pub: bytes) -> str:
    keys_dir.mkdir(parents=True, exist_ok=True)
    kid = _key_id(pub)
    (keys_dir / f"{kid}.pub").write_text(
        f"ed25519 {base64.b64encode(pub).decode('ascii')}\n",
        encoding="utf-8",
    )
    return kid


def _build_signed_defs_source(
    src_dir: Path,
    priv,
    kid: str,
    *,
    sequence: int,
    version: str,
    rule_name: str,
) -> None:
    rules_dir = src_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_bytes = (
        f"rule {rule_name} {{\n"
        f"    strings:\n"
        f'        $a = "WCOS_STAGED_PACK_STATUS_SYNTHETIC_{sequence}"\n'
        f"    condition:\n"
        f"        $a\n"
        f"}}\n"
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
    sig = priv.sign(b"WCOS-DEFS-MANIFEST-v1\x00" + manifest_bytes)
    (src_dir / "manifest.sig").write_text(
        f"wcos-sig-v1 {kid} {base64.b64encode(sig).decode('ascii')}\n",
        encoding="utf-8",
    )


def _snapshot_tree(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for cur, dirs, files in os.walk(root):
        dirs.sort()
        files.sort()
        base = Path(cur)
        for name in dirs:
            rel = str((base / name).relative_to(root)) + "/"
            snap[rel] = "dir"
        for name in files:
            p = base / name
            rel = str(p.relative_to(root))
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


class StagedSecurityCenterPackStatusIntegrationContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-staged-sc-pack-")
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
        self._chmod_restore: list[tuple[Path, int]] = []
        self.addCleanup(self._restore_modes)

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
        self.wcos_defs = self.sec_dir / "wcos_defs.py"
        self.precompiled = self.sec_dir / "precompiled_rules.py"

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

        self.priv, self.pub = _gen_ed25519_keypair()
        self.kid = _write_key(self.keys_dir, self.pub)

    def _restore_modes(self) -> None:
        for path, mode in reversed(self._chmod_restore):
            if path.exists():
                path.chmod(mode)

    def _stage_pack_helpers(self) -> None:
        for name in ("wcos_defs.py", "precompiled_rules.py"):
            dest = self.sec_dir / name
            if not dest.exists():
                shutil.copyfile(SCANNER_PROTO / name, dest)
                dest.chmod(0o644)

    def _run_py(self, script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _base_status_args(self) -> list[str]:
        return [
            "--broker-status", str(self.broker_json),
            "--defs-dir", str(self.store_dir),
            "--keys-dir", str(self.keys_dir),
            "--quarantine-dir", str(self.quar_dir),
        ]

    def _apply_initial_defs(self) -> None:
        self._stage_pack_helpers()
        src = self.tmp / "defs-src-1"
        _build_signed_defs_source(
            src,
            self.priv,
            self.kid,
            sequence=1,
            version="2026.12.28-1",
            rule_name="SyntheticStagedPackRule1",
        )
        res = self._run_py(
            self.wcos_defs,
            [
                "apply",
                "--source", str(src),
                "--store", str(self.store_dir),
                "--keys", str(self.keys_dir),
                "--json",
            ],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def _build_pack_via_staged_modules(self, pack_dir: Path, *, yara_build: str | None = None) -> dict:
        from cryptography.hazmat.primitives import serialization

        priv_b64 = base64.b64encode(
            self.priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ).decode("ascii")
        code = (
            "import base64, json, sys; "
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
            f"sys.path.insert(0, {str(self.sec_dir)!r}); "
            "import definitions as d, precompiled_rules as pr; "
            f"priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode({priv_b64!r})); "
            f"keys = d.load_keys({str(self.keys_dir)!r}); "
            f"store = d.DefinitionStore({str(self.store_dir)!r}, keys); "
            "slot_dir = store.slot_path(store.load_state()['active']); "
            f"meta = pr.build_pack(slot_dir, {str(pack_dir)!r}, key_id={self.kid!r}, "
            "sign_fn=lambda msg: priv.sign(msg), keys=keys, "
            f"yara_build={yara_build!r}); "
            "print(json.dumps(meta))"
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
        return json.loads(res.stdout)

    def _write_skip_record_via_staged_module(self, skip_file: Path, meta: dict) -> None:
        code = (
            "import sys; "
            f"sys.path.insert(0, {str(self.sec_dir)!r}); "
            "import precompiled_rules as pr; "
            f"pr.BadPackGuard({str(skip_file)!r}).mark_trying("
            f"{meta['sha256']!r}, {meta['definitions_sha256']!r}, {meta['yara_build']!r})"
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

    def test_default_omits_pack_status_and_staged_modules_have_no_repo_imports(self) -> None:
        self._apply_initial_defs()

        probe = subprocess.run(
            [
                sys.executable,
                "-B",
                "-I",
                "-c",
                (
                    "import json, sys; "
                    f"sys.path.insert(0, {str(self.sec_dir)!r}); "
                    "import definitions, precompiled_rules, wcos_defs, security_center_status; "
                    "loaded = {k: getattr(m, '__file__', None) "
                    "for k, m in sys.modules.items() if getattr(m, '__file__', None)}; "
                    "print(json.dumps(loaded))"
                ),
            ],
            cwd=self.tmp,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(probe.returncode, 0, probe.stderr)
        loaded = json.loads(probe.stdout)
        repo_prefix = str(ROOT) + os.sep
        leaked = {
            k: v for k, v in loaded.items()
            if v == str(ROOT) or str(v).startswith(repo_prefix)
        }
        self.assertEqual(leaked, {}, f"staged modules imported repo files: {leaked}")
        for mod in ("definitions", "precompiled_rules", "wcos_defs", "security_center_status"):
            self.assertTrue(
                str(loaded[mod]).startswith(str(self.sec_dir) + os.sep),
                (mod, loaded[mod]),
            )

        res = self._run_py(self.center, self._base_status_args())
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertFalse(doc["protection"]["degraded"])
        self.assertNotIn("pack_status", doc)

    def test_pack_status_matches_wcos_defs_across_all_states_on_readonly_store(self) -> None:
        self._apply_initial_defs()

        absent_dir = self.tmp / "pack-absent"
        valid_dir = self.tmp / "pack-valid"
        self._build_pack_via_staged_modules(valid_dir)

        mismatch_dir = self.tmp / "pack-mismatch"
        self._build_pack_via_staged_modules(mismatch_dir, yara_build="x86_64:" + ("b" * 64))

        skipped_dir = self.tmp / "pack-skipped"
        skipped_meta = self._build_pack_via_staged_modules(skipped_dir)
        skip_file = self.tmp / "pack-skip.json"
        self._write_skip_record_via_staged_module(skip_file, skipped_meta)

        invalid_dir = self.tmp / "pack-invalid"
        self._build_pack_via_staged_modules(invalid_dir)
        rules_bin = invalid_dir / "rules.bin"
        tampered = bytearray(rules_bin.read_bytes())
        tampered[0] ^= 0xFF
        rules_bin.write_bytes(bytes(tampered))

        before_snap = _snapshot_tree(self.store_dir)
        self.store_dir.chmod(0o555)
        self._chmod_restore.append((self.store_dir, 0o700))

        # Default run on 0555 store still omits pack_status and stays protected.
        res_def = self._run_py(self.center, self._base_status_args())
        self.assertEqual(res_def.returncode, 0, res_def.stderr)
        def_doc = json.loads(res_def.stdout)
        self.assertNotIn("pack_status", def_doc)
        self.assertEqual(def_doc["overall"], "protected")
        self.assertFalse(def_doc["protection"]["degraded"])

        cases = [
            ("absent", absent_dir, None, "protected", None),
            ("valid", valid_dir, None, "protected", None),
            ("mismatch", mismatch_dir, None, "attention", "pack_status_mismatch"),
            ("skipped", skipped_dir, skip_file, "attention", "pack_status_skipped"),
            ("invalid", invalid_dir, None, "attention", "pack_status_invalid"),
        ]
        for expected_status, pack_dir, skip_arg, expected_overall, expected_reason in cases:
            with self.subTest(state=expected_status):
                defs_args = [
                    "pack-status",
                    "--store", str(self.store_dir),
                    "--keys", str(self.keys_dir),
                    "--compiled-pack-dir", str(pack_dir),
                    "--json",
                ]
                sc_args = self._base_status_args() + [
                    "--pack-status",
                    "--compiled-pack-dir", str(pack_dir),
                ]
                if skip_arg is not None:
                    defs_args.extend(["--skip-record", str(skip_arg)])
                    sc_args.extend(["--pack-skip-record", str(skip_arg)])

                p_defs = self._run_py(self.wcos_defs, defs_args)
                self.assertEqual(p_defs.returncode, 0, p_defs.stdout + p_defs.stderr)
                direct_doc = json.loads(p_defs.stdout)

                p_sc = self._run_py(self.center, sc_args)
                self.assertEqual(p_sc.returncode, 0, p_sc.stdout + p_sc.stderr)
                sc_doc = json.loads(p_sc.stdout)

                self.assertFalse(sc_doc["protection"]["degraded"])
                self.assertEqual(sc_doc["overall"], expected_overall)
                if expected_reason is None:
                    self.assertEqual(sc_doc["reasons"], [])
                else:
                    self.assertIn(expected_reason, sc_doc["reasons"])

                pk = sc_doc["pack_status"]
                self.assertEqual(pk["schema"], "wcos.defs.pack_status.v1")
                self.assertEqual(pk["status"], expected_status)
                for key in PARITY_KEYS:
                    self.assertEqual(pk[key], direct_doc[key], (expected_status, key))

        after_snap = _snapshot_tree(self.store_dir)
        self.assertEqual(before_snap, after_snap, "0555 store must remain unmodified")

    def test_missing_or_symlinked_staged_helpers_fail_closed_without_crashing(self) -> None:
        self._apply_initial_defs()
        pack_dir = self.tmp / "pack-fail-closed"
        self._build_pack_via_staged_modules(pack_dir)

        # 1. Missing wcos_defs.py fails closed to pack_status_module_unavailable.
        self.wcos_defs.unlink()
        p_missing = self._run_py(
            self.center,
            self._base_status_args() + ["--pack-status", "--compiled-pack-dir", str(pack_dir)],
        )
        self.assertEqual(p_missing.returncode, 0, p_missing.stderr)
        d_missing = json.loads(p_missing.stdout)
        self.assertFalse(d_missing["protection"]["degraded"])
        self.assertEqual(d_missing["overall"], "attention")
        self.assertEqual(d_missing["pack_status"]["status"], "unknown")
        self.assertEqual(d_missing["pack_status"]["reason"], "pack_status_module_unavailable")

        # 2. Symlinked wcos_defs.py fails closed without executing the symlink target.
        sentinel = self.tmp / "poison-sentinel.txt"
        poison = self.tmp / "poison_wcos_defs.py"
        poison.write_text(
            f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran')\n",
            encoding="utf-8",
        )
        self.wcos_defs.symlink_to(poison)
        p_sym = self._run_py(
            self.center,
            self._base_status_args() + ["--pack-status", "--compiled-pack-dir", str(pack_dir)],
        )
        self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
        d_sym = json.loads(p_sym.stdout)
        self.assertFalse(d_sym["protection"]["degraded"])
        self.assertEqual(d_sym["pack_status"]["status"], "unknown")
        self.assertEqual(d_sym["pack_status"]["reason"], "pack_status_module_unavailable")
        self.assertFalse(sentinel.exists(), "symlinked wcos_defs.py must never execute")

        # 3. Restored wcos_defs.py with missing precompiled_rules.py fails closed cleanly.
        self.wcos_defs.unlink()
        shutil.copyfile(SCANNER_PROTO / "wcos_defs.py", self.wcos_defs)
        self.wcos_defs.chmod(0o644)
        self.precompiled.unlink()
        p_no_pr = self._run_py(
            self.center,
            self._base_status_args() + ["--pack-status", "--compiled-pack-dir", str(pack_dir)],
        )
        self.assertEqual(p_no_pr.returncode, 0, p_no_pr.stderr)
        d_no_pr = json.loads(p_no_pr.stdout)
        self.assertFalse(d_no_pr["protection"]["degraded"])
        self.assertEqual(d_no_pr["overall"], "attention")
        self.assertEqual(d_no_pr["pack_status"]["status"], "unknown")
        self.assertEqual(d_no_pr["pack_status"]["reason"], "pack_status_error")


if __name__ == "__main__":
    unittest.main()
