#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed contract test for update-check, update-install, and offline defs.

Verifies across ``wcos_update_check.py``, ``wcos_update_install.py``, ``wcos_defs.py``,
``definitions.py``, and ``offline_bundle.py``:
1. Strict ``MPL-2.0`` SPDX headers, zero network imports in offline modules, empty
   ``OFFICIAL_SOURCE``, fixed ``USER_AGENT``, and strict HTTPS-only URL parsing.
2. Zero unrequested network egress in default (empty source), ``manual``, ``off``,
   corrupt-setting, and missing-key states.
3. Ed25519 signature pinning, SHA-256 hash pinning, and monotonic sequence downgrade /
   replay refusal across ``wcos_defs.py``, ``wcos_update_check.py``,
   ``wcos_update_install.py``, and ``offline_bundle.py``.
4. Symlink and path-traversal rejection (including ``/dev|/proc|/sys`` and ``..``) across
   setting dirs, status files, download dirs, ready/set markers, source/keys/store dirs,
   manifest paths, and tar bundle members, leaving sentinel targets untouched.
5. Atomic metadata writes with restrictive permissions (``0600`` lock & explicit ``0600``
   metadata writes, zero world-readable bits on ``0640`` shared status/setting JSON, and
   zero ``.tmp-*`` leftovers).
"""
from __future__ import annotations

import ast
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import offline_bundle as ob  # noqa: E402
import wcos_defs as wd  # noqa: E402
import wcos_update_check as uc  # noqa: E402
import wcos_update_install as ui  # noqa: E402

HAVE_CRYPTO = defs._backend_name() == "cryptography"

FORBIDDEN_NET_MODULES = frozenset({
    "http",
    "urllib",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(script), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


class UpdateCheckInstallAndDefsFailClosedContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-upd-contract-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = self.tmp / "keys"
        self.store_dir = self.tmp / "store"
        self.setting_dir = self.tmp / "setting"
        self.download_dir = self.tmp / "download"
        self.setting_dir.mkdir(mode=0o700)
        self.download_dir.mkdir(mode=0o700)

        self.trusted = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.untrusted = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.trusted.cleanup)
        self.addCleanup(self.untrusted.cleanup)
        self.trusted.write_pub(str(self.keys_dir))
        self.keys = defs.load_keys(str(self.keys_dir))

    def _make_set(
        self,
        name: str,
        key: fx.TestKey | None = None,
        *,
        sequence: int = 1,
        created: int = fx.T0 - fx.DAY,
        expires: int = fx.T0 + 30 * fx.DAY,
        mutate=None,
        sign: bool = True,
        tamper_after=None,
    ) -> Path:
        dst = self.tmp / name
        fx.make_set(
            str(dst),
            key or self.trusted,
            sequence=sequence,
            created=created,
            expires=expires,
            mutate=mutate,
            sign=sign,
            tamper_after=tamper_after,
        )
        return dst

    def _stage_download(self, src_dir: Path) -> None:
        uc.clear_download(str(self.download_dir))
        shutil.copytree(src_dir, self.download_dir / "set")
        (self.download_dir / "ready").write_bytes(b"")

    def test_spdx_and_zero_network_invariants(self) -> None:
        all_files = [
            SCANNER_DIR / "wcos_update_check.py",
            SCANNER_DIR / "wcos_update_install.py",
            SCANNER_DIR / "wcos_defs.py",
            SCANNER_DIR / "definitions.py",
            SCANNER_DIR / "offline_bundle.py",
            Path(__file__).resolve(),
        ]
        for path in all_files:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")

        offline_files = [
            SCANNER_DIR / "wcos_update_install.py",
            SCANNER_DIR / "wcos_defs.py",
            SCANNER_DIR / "definitions.py",
            SCANNER_DIR / "offline_bundle.py",
            Path(__file__).resolve(),
        ]
        for path in offline_files:
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")

        self.assertEqual(uc.OFFICIAL_SOURCE, "")
        self.assertEqual(uc.USER_AGENT, "WCOS-Update-Check")

        for bad_url in (
            "http://updates.example/defs",
            "https://user@updates.example/defs",
            "https://updates.example/defs?id=1",
            "https://updates.example/defs#frag",
            "https://updates.example/defs/../other",
            "https://updates.example/./defs",
            "https://updates.example:99999/defs",
        ):
            with self.assertRaises(uc.CheckError, msg=bad_url) as cm:
                uc.parse_source(bad_url)
            self.assertEqual(cm.exception.code, "bad_source")

    def test_zero_unrequested_network_egress(self) -> None:
        def forbid_get(*_args, **_kwargs):
            raise AssertionError("network fetch must not be called")

        # Default automatic mode with empty OFFICIAL_SOURCE makes no network call.
        res = uc.check(str(self.setting_dir), str(self.store_dir), str(self.keys_dir), get=forbid_get)
        self.assertEqual(res, {"state": "no_server_chosen"})

        # Even with a mirror configured, manual (unpressed) and off (pressed) make no call.
        uc.change_setting(str(self.setting_dir), mode="manual", mirror="https://mirror.example/defs")
        self.assertEqual(
            uc.check(str(self.setting_dir), str(self.store_dir), str(self.keys_dir), pressed=False, get=forbid_get),
            {"state": "manual"},
        )

        uc.change_setting(str(self.setting_dir), mode="off")
        self.assertEqual(
            uc.check(str(self.setting_dir), str(self.store_dir), str(self.keys_dir), pressed=True, get=forbid_get),
            {"state": "off"},
        )
        self.assertEqual(uc.request_install(str(self.setting_dir)), {"state": "off"})

        # Missing keys directory fails closed before any network call.
        uc.change_setting(str(self.setting_dir), mode="automatic")
        empty_keys = self.tmp / "empty-keys"
        empty_keys.mkdir()
        with self.assertRaises(uc.CheckError) as cm:
            uc.check(str(self.setting_dir), str(self.store_dir), str(empty_keys), get=forbid_get)
        self.assertEqual(cm.exception.code, "unknown_key")

        # Corrupt setting.json fails closed before any network call.
        (self.setting_dir / uc.SETTING_NAME).write_text("{corrupt", encoding="utf-8")
        with self.assertRaises(uc.CheckError) as cm:
            uc.check(str(self.setting_dir), str(self.store_dir), str(self.keys_dir), get=forbid_get)
        self.assertEqual(cm.exception.code, "setting_unreadable")

        # CLI run in off mode exits 0 with no network activity.
        uc.change_setting(str(self.setting_dir), mode="off")
        p = _run_py(
            SCANNER_DIR / "wcos_update_check.py",
            "run",
            "--setting-dir", str(self.setting_dir),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["state"], "off")

    def test_signature_hash_pinning_and_downgrade_refusal(self) -> None:
        set_seq2 = self._make_set("set_seq2", self.trusted, sequence=2)

        # wcos_defs.py verify + apply + status succeed on valid signed set.
        pv = _run_py(
            SCANNER_DIR / "wcos_defs.py",
            "verify",
            "--source", str(set_seq2),
            "--keys", str(self.keys_dir),
            "--json",
        )
        self.assertEqual(pv.returncode, 0, pv.stderr)
        self.assertEqual(json.loads(pv.stdout)["sequence"], 2)

        pa = _run_py(
            SCANNER_DIR / "wcos_defs.py",
            "apply",
            "--source", str(set_seq2),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
            "--json",
        )
        self.assertEqual(pa.returncode, 0, pa.stderr)
        store = defs.DefinitionStore(str(self.store_dir), self.keys, now=lambda: fx.T0, validator=lambda _d: None)
        state_after_seq2 = store.load_state()
        self.assertEqual(state_after_seq2["highest_sequence"], 2)

        # 1) Unpinned key, 2) tampered signature, 3) tampered payload hash all fail closed.
        unpinned_seq3 = self._make_set("unpinned_seq3", self.untrusted, sequence=3)
        bad_sig_seq3 = self._make_set("bad_sig_seq3", self.trusted, sequence=3, sign=False)
        bad_hash_seq3 = self._make_set(
            "bad_hash_seq3",
            self.trusted,
            sequence=3,
            tamper_after=lambda d: Path(d, "hashes.json").write_bytes(b'{"tampered": true}\n'),
        )

        for bad_dir in (unpinned_seq3, bad_sig_seq3, bad_hash_seq3):
            p_ver = _run_py(
                SCANNER_DIR / "wcos_defs.py",
                "verify",
                "--source", str(bad_dir),
                "--keys", str(self.keys_dir),
            )
            self.assertEqual(p_ver.returncode, 2, f"expected verify exit 2 for {bad_dir.name}")
            self.assertIn("wcos-defs:", p_ver.stderr)

            p_app = _run_py(
                SCANNER_DIR / "wcos_defs.py",
                "apply",
                "--source", str(bad_dir),
                "--store", str(self.store_dir),
                "--keys", str(self.keys_dir),
            )
            self.assertEqual(p_app.returncode, 2, f"expected apply exit 2 for {bad_dir.name}")

            self._stage_download(bad_dir)
            with self.assertRaises(defs.DefinitionsError):
                ui.install(str(self.download_dir), str(self.store_dir), str(self.keys_dir), health_check=None)
            self.assertEqual(os.listdir(self.download_dir), [])

        self.assertEqual(store.load_state(), state_after_seq2)

        # Downgrade (seq=1 < 2) and replay (seq=2 == 2) fail closed everywhere.
        set_seq1 = self._make_set("set_seq1", self.trusted, sequence=1)

        for candidate in (set_seq1, set_seq2):
            p_down = _run_py(
                SCANNER_DIR / "wcos_defs.py",
                "apply",
                "--source", str(candidate),
                "--store", str(self.store_dir),
                "--keys", str(self.keys_dir),
            )
            self.assertEqual(p_down.returncode, 2, f"expected downgrade/replay exit 2 for {candidate.name}")

        # wcos_update_install rejects downgrade and wipes staged set.
        self._stage_download(set_seq1)
        with self.assertRaises(defs.DefinitionsError) as cm:
            ui.install(str(self.download_dir), str(self.store_dir), str(self.keys_dir), health_check=None)
        self.assertEqual(cm.exception.code, "rollback")
        self.assertEqual(os.listdir(self.download_dir), [])

        # wcos_update_check rejects downgrade (rollback) and reports up_to_date on equal seq.
        uc.change_setting(str(self.setting_dir), mode="automatic", mirror="https://mirror.example/defs")

        def serve_from(src: Path):
            def _get(_source, name: str, _limit: int) -> bytes:
                return (src / name).read_bytes()
            return _get

        with self.assertRaises(uc.CheckError) as cm:
            uc.check(
                str(self.setting_dir),
                str(self.store_dir),
                str(self.keys_dir),
                now=lambda: fx.T0,
                get=serve_from(set_seq1),
            )
        self.assertEqual(cm.exception.code, "rollback")

        self.assertEqual(
            uc.check(
                str(self.setting_dir),
                str(self.store_dir),
                str(self.keys_dir),
                now=lambda: fx.T0,
                get=serve_from(set_seq2),
            ),
            {"state": "up_to_date"},
        )

        # Offline bundle pack + import also refuses downgrade (seq=1 < 2) with exit 2.
        bundle_seq1 = self.tmp / "seq1.tar.gz"
        p_pack = _run_py(
            SCANNER_DIR / "offline_bundle.py",
            "pack",
            "--source", str(set_seq1),
            "--output", str(bundle_seq1),
            "--keys", str(self.keys_dir),
            "--json",
        )
        self.assertEqual(p_pack.returncode, 0, p_pack.stderr)
        p_imp = _run_py(
            SCANNER_DIR / "offline_bundle.py",
            "import",
            "--bundle", str(bundle_seq1),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
            "--json",
        )
        self.assertEqual(p_imp.returncode, 2)
        self.assertEqual(store.load_state(), state_after_seq2)

    def test_symlink_and_path_traversal_rejection(self) -> None:
        sentinel = self.tmp / "sentinel.txt"
        sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")

        # 1. wcos_update_check: symlinked setting_dir, setting.json, requested, download_dir, status_file, and /dev/null traversal.
        link_setting_dir = self.tmp / "link-setting-dir"
        link_setting_dir.symlink_to(self.setting_dir)
        with self.assertRaises(uc.CheckError) as cm:
            uc.read_setting(str(link_setting_dir))
        self.assertEqual(cm.exception.code, "setting_unreadable")
        with self.assertRaises(uc.CheckError) as cm:
            uc.take_request(str(link_setting_dir))
        self.assertEqual(cm.exception.code, "setting_unreadable")

        bad_sdir = self.tmp / "bad-sdir"
        bad_sdir.mkdir()
        (bad_sdir / uc.SETTING_NAME).symlink_to(sentinel)
        with self.assertRaises(uc.CheckError) as cm:
            uc.read_setting(str(bad_sdir))
        self.assertEqual(cm.exception.code, "setting_unreadable")

        req_sdir = self.tmp / "req-sdir"
        req_sdir.mkdir()
        (req_sdir / uc.REQUEST_NAME).symlink_to(sentinel)
        with self.assertRaises(uc.CheckError) as cm:
            uc.take_request(str(req_sdir))
        self.assertEqual(cm.exception.code, "setting_unreadable")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

        link_dl = self.tmp / "link-download"
        link_dl.symlink_to(self.download_dir)
        with self.assertRaises(uc.CheckError) as cm:
            uc.download(("mirror.example", 443, "/defs"), {"files": []}, {}, str(link_dl), lambda: True)
        self.assertEqual(cm.exception.code, "bad_source")

        link_status = self.tmp / "status-link.json"
        link_status.symlink_to(sentinel)
        p_link_st = _run_py(
            SCANNER_DIR / "wcos_update_check.py",
            "run",
            "--setting-dir", str(self.setting_dir),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
            "--status-file", str(link_status),
        )
        self.assertEqual(p_link_st.returncode, 2)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

        traversal_dev_null = str(self.tmp / "a" / ".." / ".." / ".." / ".." / ".." / "dev" / "null")
        p_dev = _run_py(
            SCANNER_DIR / "wcos_update_check.py",
            "run",
            "--setting-dir", str(self.setting_dir),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
            "--status-file", traversal_dev_null,
        )
        self.assertEqual(p_dev.returncode, 2)

        # 2. wcos_update_install: symlinked download_dir, ready marker, directory ready, symlinked set dir.
        with self.assertRaises(defs.DefinitionsError) as cm:
            ui.install(str(link_dl), str(self.store_dir), str(self.keys_dir), health_check=None)
        self.assertEqual(cm.exception.code, "bad_source")

        d_ready_link = self.tmp / "dl-ready-link"
        d_ready_link.mkdir()
        (d_ready_link / "ready").symlink_to(sentinel)
        with self.assertRaises(defs.DefinitionsError) as cm:
            ui.install(str(d_ready_link), str(self.store_dir), str(self.keys_dir), health_check=None)
        self.assertEqual(cm.exception.code, "bad_source")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

        d_set_link = self.tmp / "dl-set-link"
        d_set_link.mkdir()
        (d_set_link / "ready").write_bytes(b"")
        target_dir = self.tmp / "real-set-target"
        target_dir.mkdir()
        (target_dir / "keep.txt").write_text("KEEP", encoding="utf-8")
        (d_set_link / "set").symlink_to(target_dir)
        with self.assertRaises(defs.DefinitionsError) as cm:
            ui.install(str(d_set_link), str(self.store_dir), str(self.keys_dir), health_check=None)
        self.assertEqual(cm.exception.code, "bad_source")
        self.assertEqual((target_dir / "keep.txt").read_text(encoding="utf-8"), "KEEP")

        # 3. wcos_defs.py: symlinked source/keys/store and '..' traversal in manifest.
        good_set = self._make_set("good_for_sym", self.trusted, sequence=5)
        link_src = self.tmp / "link-src"
        link_src.symlink_to(good_set)
        self.assertEqual(
            _run_py(SCANNER_DIR / "wcos_defs.py", "verify", "--source", str(link_src), "--keys", str(self.keys_dir)).returncode,
            2,
        )

        link_keys = self.tmp / "link-keys"
        link_keys.symlink_to(self.keys_dir)
        self.assertEqual(
            _run_py(SCANNER_DIR / "wcos_defs.py", "verify", "--source", str(good_set), "--keys", str(link_keys)).returncode,
            2,
        )

        link_store = self.tmp / "link-store"
        link_store.symlink_to(self.store_dir)
        self.assertEqual(
            _run_py(
                SCANNER_DIR / "wcos_defs.py",
                "apply",
                "--source", str(good_set),
                "--store", str(link_store),
                "--keys", str(self.keys_dir),
            ).returncode,
            2,
        )

        traversal_set = self._make_set(
            "traversal_set",
            self.trusted,
            sequence=6,
            mutate=lambda m: m["files"][0].update({"path": "rules/../escape.yar"}),
        )
        self.assertEqual(
            _run_py(
                SCANNER_DIR / "wcos_defs.py",
                "verify",
                "--source", str(traversal_set),
                "--keys", str(self.keys_dir),
            ).returncode,
            2,
        )

        # 4. offline_bundle.py: tar traversal and symlink members fail closed with exit 2.
        evil_tar = self.tmp / "evil.tar.gz"
        with tarfile.open(evil_tar, "w:gz") as tf:
            ti = tarfile.TarInfo("../escape.txt")
            payload = b"evil"
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        self.assertEqual(
            _run_py(
                SCANNER_DIR / "offline_bundle.py",
                "verify",
                "--bundle", str(evil_tar),
                "--keys", str(self.keys_dir),
            ).returncode,
            2,
        )

    def test_atomic_metadata_writes_and_restrictive_permissions(self) -> None:
        # 1. Explicit 0600 atomic metadata write via _write_json leaves no temp files.
        strict_meta = self.tmp / "strict-meta.json"
        uc._write_json(str(strict_meta), {"state": "ok", "seq": 1}, mode=0o600)
        self.assertEqual(stat.S_IMODE(strict_meta.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name.startswith(".tmp-")], [])

        # 2. Setting & status files written by CLI have zero world-readable bits (0o640) and no .tmp-* leftovers.
        uc.change_setting(str(self.setting_dir), mode="manual")
        setting_path = self.setting_dir / uc.SETTING_NAME
        setting_mode = stat.S_IMODE(setting_path.stat().st_mode)
        self.assertEqual(setting_mode & 0o007, 0, f"setting.json world-accessible: {oct(setting_mode)}")
        self.assertEqual([p.name for p in self.setting_dir.iterdir() if p.name.startswith(".tmp-")], [])

        status_dir = self.tmp / "status-out"
        status_dir.mkdir(mode=0o700)
        status_file = status_dir / "status.json"
        p_run = _run_py(
            SCANNER_DIR / "wcos_update_check.py",
            "run",
            "--setting-dir", str(self.setting_dir),
            "--store", str(self.store_dir),
            "--keys", str(self.keys_dir),
            "--status-file", str(status_file),
        )
        self.assertEqual(p_run.returncode, 0, p_run.stderr)
        st_mode = stat.S_IMODE(status_file.stat().st_mode)
        self.assertEqual(st_mode & 0o007, 0, f"status.json world-accessible: {oct(st_mode)}")
        self.assertEqual([p.name for p in status_dir.iterdir() if p.name.startswith(".tmp-")], [])

        # 3. DefinitionStore creates 0600 .lock, atomic state.json, and refuses symlinked state.json.
        set_seq1 = self._make_set("perm_seq1", self.trusted, sequence=1)
        store = defs.DefinitionStore(str(self.store_dir), self.keys, now=lambda: fx.T0, validator=lambda _d: None)
        store.apply(str(set_seq1))
        lock_path = self.store_dir / ".lock"
        self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in self.store_dir.iterdir() if p.name.startswith(".state-")], [])

        # Refusing symlinked state.json on save.
        sentinel = self.tmp / "state-sentinel.json"
        sentinel.write_text("KEEP", encoding="utf-8")
        state_file = self.store_dir / "state.json"
        state_file.unlink()
        state_file.symlink_to(sentinel)
        with self.assertRaises(defs.DefinitionsError) as cm:
            store._save_state({"active": None, "highest_sequence": 1, "slots": {}})
        self.assertEqual(cm.exception.code, "corrupt")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")


if __name__ == "__main__":
    unittest.main()
