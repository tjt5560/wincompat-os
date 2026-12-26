#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline firewall, quarantine & archive-scan fail-closed boundary contract test.

Audits across security/firewall/ and security/scanner-proto/:
  1. nftables firewall default-drop inbound / egress invariants, malformed policy rejection,
     and safe-path/symlink refusal in fw_policy.py + wcos_fw.py.
  2. Quarantine path-traversal, virtual-fs, symlink, non-regular file, and invalid qid
     fail-closed guards plus non-executable scrambled storage in quarantine.py.
  3. Archive-scan resource caps (max_depth, max_members, max_member_size, max_ratio) and
     safe-path/symlink refusal in archive_scan.py using benign in-memory ZIP fixtures.
  4. Offline zero-telemetry defaults, json.rs parity, and strict SPDX across
     security/firewall/ and security/scanner-proto/.

Self-contained: zero PYTHONPATH workaround, zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SECURITY_DIR = REPO_ROOT / "security"
FIREWALL_DIR = SECURITY_DIR / "firewall"
SCANNER_DIR = SECURITY_DIR / "scanner-proto"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
SECURITY_JSON_RS = SECURITY_DIR / "rust-verifier" / "src" / "json.rs"

FORBIDDEN_NET_TELEMETRY = frozenset(
    {
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
        "sentry_sdk",
        "posthog",
        "mixpanel",
        "analytics",
        "boto3",
        "paramiko",
    }
)


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_zip(entries: list[tuple[str, bytes]], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


class FirewallQuarantineAndArchiveScanFailClosedBoundaryTest(unittest.TestCase):
    def test_firewall_policy_invariants_and_fail_closed_parsing(self) -> None:
        fw_policy = _load_module("fw_policy", FIREWALL_DIR / "fw_policy.py")
        wcos_fw = _load_module("_wcos_boundary_wcos_fw", FIREWALL_DIR / "wcos_fw.py")

        # 1. Valid shipped policies enforce inbound drop + wineserver deny + lint clean
        for stem in ("default-allow", "default-deny"):
            pol = fw_policy.load_policy(str(FIREWALL_DIR / "examples" / f"{stem}.toml"))
            script, _skipped = wcos_fw.generate(pol)
            wcos_fw.lint_script(script)
            self.assertIn("type filter hook input priority 0; policy drop;", script)

        fb = wcos_fw.fallback_script()
        wcos_fw.lint_script(fb)
        self.assertIn("type filter hook input priority 0; policy drop;", fb)

        # 2. Malformed policies fail closed
        bad_policies = [
            b'version = 99\n',
            b'version = 1\n[outbound]\ndefault = "maybe"\n',
            b'version = 1\n[outbound]\ndeny_mode = "allow"\n',
            b'version = 1\n[wineserver]\nnetwork = "open"\n',
            b'version = 1\n[[app]]\nid = "../bad"\naction = "allow"\n',
            b'version = 1\n[[app]]\nid = "a"\naction = "allow"\ncgroup = "../etc/passwd"\n',
            b'version = 1\nunknown_section = true\n',
        ]
        for raw in bad_policies:
            with self.assertRaises(Exception, msg=f"accepted malformed policy: {raw!r}"):
                fw_policy.parse_policy(raw)

        # 3. Safe-path / symlink / virtual-fs refusal on load_policy
        for bad_path in ("///proc/self/cmdline", "//dev/null", "\\\\sys\\\\kernel", "/tmp/../etc/passwd"):
            with self.assertRaises(Exception, msg=f"load_policy accepted {bad_path}"):
                fw_policy.load_policy(bad_path)

        with tempfile.TemporaryDirectory(prefix="wcos-fw-bound-") as td:
            real_p = pathlib.Path(td) / "real.toml"
            real_p.write_text((FIREWALL_DIR / "examples" / "default-allow.toml").read_text(encoding="utf-8"), encoding="utf-8")
            link_p = pathlib.Path(td) / "link.toml"
            link_p.symlink_to(real_p)
            with self.assertRaises(Exception, msg="load_policy accepted symlink"):
                fw_policy.load_policy(str(link_p))

    def test_quarantine_fail_closed_traversal_symlink_and_storage_guards(self) -> None:
        quarantine = _load_module("_wcos_boundary_quarantine", SCANNER_DIR / "quarantine.py")

        with tempfile.TemporaryDirectory(prefix="wcos-q-bound-") as td:
            base = pathlib.Path(td)
            store = base / "vault"
            quarantine.ensure_store(str(store))
            self.assertEqual(stat.S_IMODE(os.lstat(store).st_mode), 0o700)

            # Virtual-fs, traversal, directory, symlink, and 0o000 file must fail closed
            for bad in ("///proc/self/cmdline", "//dev/null", str(base / ".." / "etc" / "passwd")):
                with self.assertRaises(Exception, msg=f"quarantine_file accepted {bad}"):
                    quarantine.quarantine_file(bad, str(store))

            sub_dir = base / "subdir"
            sub_dir.mkdir()
            with self.assertRaises(Exception, msg="quarantine_file accepted directory"):
                quarantine.quarantine_file(str(sub_dir), str(store))

            benign = base / "sample.bin"
            benign.write_bytes(b"WCOS-BENIGN-QUARANTINE-PROBE")
            sym = base / "sample.link"
            sym.symlink_to(benign)
            with self.assertRaises(Exception, msg="quarantine_file accepted symlink"):
                quarantine.quarantine_file(str(sym), str(store))

            unreadable = base / "noperm.bin"
            unreadable.write_bytes(b"abc")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(Exception, msg="quarantine_file accepted 0o000 file"):
                    quarantine.quarantine_file(str(unreadable), str(store))
            finally:
                os.chmod(unreadable, 0o600)

            # Valid quarantine stores non-executable scrambled blob and rejects traversal qid/dest on restore
            rec = quarantine.quarantine_file(str(benign), str(store), detections=["probe:benign"])
            qid = rec["id"]
            self.assertFalse(benign.exists(), "quarantined source file should be removed")
            blob_path = store / f"{qid}.qbin"
            self.assertTrue(blob_path.is_file(), "expected .qbin in quarantine store")
            self.assertEqual(stat.S_IMODE(os.lstat(blob_path).st_mode) & 0o111, 0, "blob must be non-executable")
            self.assertNotEqual(blob_path.read_bytes(), b"WCOS-BENIGN-QUARANTINE-PROBE", "blob must be scrambled")

            for bad_qid in ("../escape", "a/b", "..", ""):
                with self.assertRaises(Exception, msg=f"restore_file accepted bad qid {bad_qid!r}"):
                    quarantine.restore_file(str(store), bad_qid, dest=str(base / "out.bin"))

            for bad_dest in ("///proc/self/cmdline", str(base / ".." / "escape.bin"), str(sym)):
                with self.assertRaises(Exception, msg=f"restore_file accepted bad dest {bad_dest!r}"):
                    quarantine.restore_file(str(store), qid, dest=bad_dest)

    def test_archive_scan_resource_caps_and_fail_closed_path_guards(self) -> None:
        archive_scan = _load_module("_wcos_boundary_archive_scan", SCANNER_DIR / "archive_scan.py")

        # 1. Default Limits sanity bounds
        default_limits = archive_scan.Limits()
        self.assertLessEqual(default_limits.max_depth, 5)
        self.assertLessEqual(default_limits.max_members, 10_000)
        self.assertLessEqual(default_limits.max_total_expanded, 256 * 1024 * 1024)
        self.assertLessEqual(default_limits.max_member_size, 64 * 1024 * 1024)
        self.assertLessEqual(default_limits.max_ratio, 200)

        def clean_blob(_blob: bytes) -> list:
            return []

        # 2. Depth cap (max_depth=1 with 2 nested zip layers)
        inner = _make_zip([("leaf.txt", b"hello")])
        mid = _make_zip([("inner.zip", inner)])
        outer = _make_zip([("mid.zip", mid)])
        res_depth = archive_scan.scan_archive(outer, clean_blob, limits=archive_scan.Limits(max_depth=1))
        self.assertIsNotNone(res_depth)
        self.assertTrue(any("limit" in pr.get("code", "") for pr in res_depth.get("problems", [])), f"expected depth limit stop, got {res_depth}")

        # 3. Member count cap (max_members=3 with 5 files)
        many = _make_zip([(f"f{i}.txt", b"x") for i in range(5)])
        res_members = archive_scan.scan_archive(many, clean_blob, limits=archive_scan.Limits(max_members=3))
        self.assertIsNotNone(res_members)
        self.assertTrue(any("limit" in pr.get("code", "") for pr in res_members.get("problems", [])), f"expected member limit stop, got {res_members}")

        # 4. Member size cap (max_member_size=256 with 2048-byte file)
        big = _make_zip([("big.bin", b"A" * 2048)])
        res_size = archive_scan.scan_archive(big, clean_blob, limits=archive_scan.Limits(max_member_size=256))
        self.assertIsNotNone(res_size)
        self.assertTrue(any("limit" in pr.get("code", "") for pr in res_size.get("problems", [])), f"expected member size limit stop, got {res_size}")

        # 5. Compression ratio cap (max_ratio=10, ratio_floor=1024 with 64 KiB of zero bytes)
        compressible = _make_zip([("zeros.bin", b"\x00" * 65536)])
        res_ratio = archive_scan.scan_archive(
            compressible,
            clean_blob,
            limits=archive_scan.Limits(max_ratio=10, ratio_floor=1024),
        )
        self.assertIsNotNone(res_ratio)
        self.assertTrue(any("limit" in pr.get("code", "") for pr in res_ratio.get("problems", [])), f"expected ratio limit stop, got {res_ratio}")

        # 6. Safe-path / symlink refusal on scan_archive_file
        for bad in ("///proc/self/cmdline", "//dev/null", "/tmp/../etc/passwd"):
            with self.assertRaises(Exception, msg=f"scan_archive_file accepted {bad}"):
                archive_scan.scan_archive_file(bad, clean_blob)

        with tempfile.TemporaryDirectory(prefix="wcos-arch-bound-") as td:
            real_z = pathlib.Path(td) / "real.zip"
            real_z.write_bytes(inner)
            link_z = pathlib.Path(td) / "link.zip"
            link_z.symlink_to(real_z)
            with self.assertRaises(Exception, msg="scan_archive_file accepted symlink"):
                archive_scan.scan_archive_file(str(link_z), clean_blob)

    def test_offline_zero_telemetry_json_parity_and_spdx(self) -> None:
        self.assertEqual(SECURITY_JSON_RS.read_bytes(), SHELL_JSON_RS.read_bytes())

        open_gate = json.loads((SCANNER_DIR / "dbus" / "open-gate.json").read_text(encoding="utf-8"))
        self.assertIs(open_gate.get("enabled"), False)

        uc_src = (SCANNER_DIR / "wcos_update_check.py").read_text(encoding="utf-8")
        self.assertIn('OFFICIAL_SOURCE = ""', uc_src)

        # Zero forbidden network/telemetry imports & strict SPDX across security/firewall/ and security/scanner-proto/
        git_ls = subprocess.run(
            ["git", "ls-files", "--", "security/firewall/", "security/scanner-proto/"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        missing_spdx: list[str] = []
        bad_imports: list[tuple[str, str]] = []
        for rel in git_ls.stdout.splitlines():
            p = REPO_ROOT / rel
            if not p.is_file():
                continue
            if p.suffix in {".py", ".sh", ".c", ".h"}:
                if "SPDX-License-Identifier:" not in p.read_text(encoding="utf-8", errors="replace")[:512]:
                    missing_spdx.append(rel)
            if p.suffix == ".py" and "/tests/" not in rel and not p.name.startswith("test_") and not p.name.endswith("_test.py"):
                tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
                for node in ast.walk(tree):
                    mods = (
                        [a.name.split(".")[0] for a in node.names]
                        if isinstance(node, ast.Import)
                        else ([node.module.split(".")[0]] if isinstance(node, ast.ImportFrom) and node.module else [])
                    )
                    for m in mods:
                        if m in FORBIDDEN_NET_TELEMETRY:
                            bad_imports.append((rel, m))

        self.assertEqual(missing_spdx, [], f"missing SPDX: {missing_spdx}")
        self.assertEqual(bad_imports, [], f"forbidden imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
