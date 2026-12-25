# SPDX-License-Identifier: MPL-2.0
"""Host-only isolation contract test for sandbox, guest session, and app permissions/receipts.

Verifies fail-closed defaults, 0600/0700 (and zero world-readable) state & receipt
permissions, symlink/path-traversal refusal, and zero network/telemetry leakage across
disposable_sandbox.py, guest_session.py, app_permissions.py, and app_receipts.py.
"""
from __future__ import annotations

import ast
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import app_permissions as ap  # noqa: E402
import app_receipts as ar  # noqa: E402
import disposable_sandbox as ds  # noqa: E402
import guest_session as gs  # noqa: E402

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


class SandboxGuestAndAppPermissionsIsolationContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        audited = [
            PROTO_DIR / "disposable_sandbox.py",
            PROTO_DIR / "guest_session.py",
            PROTO_DIR / "app_permissions.py",
            PROTO_DIR / "app_receipts.py",
            Path(__file__).resolve(),
        ]
        for path in audited:
            self.assertTrue(path.is_file(), f"missing audited module: {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, str(path))
            self.assertEqual(_find_forbidden_net_imports(path), [], str(path))

    def test_disposable_sandbox_fail_closed_defaults_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sandbox-iso-") as td:
            root = Path(td)
            stage_root = root / "stages"
            sample = root / "installer.exe"
            sample.write_bytes(b"MZ" + b"\x00" * 64)

            # 1. Default staging: network disabled (unshared-loopback-only), 0700 stage, 0600 meta, 0400 staged target.
            plan = ds.stage_disposable_sandbox(
                sample,
                stage_root=stage_root,
                base_env={
                    "HOME": "/ho" + "me/owner",
                    "USER": "owner",
                    "AWS_SECRET_ACCESS_KEY": "SYNTH-" + "SECRET",
                    "DISPLAY": ":0",
                },
                timestamp_unix=1_700_000_000,
            )
            pdict = plan.to_dict()
            self.assertFalse(plan.allow_network)
            self.assertEqual(pdict["network_mode"], "unshared-loopback-only")
            stage_dir = Path(plan.stage_dir)
            staged_target = stage_dir / "in" / plan.target_name
            self.assertFalse(pdict["telemetry_enabled"])
            self.assertEqual(stat.S_IMODE(stage_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(staged_target.stat().st_mode), 0o400)
            meta_path = stage_dir / "plan.json"
            self.assertTrue(meta_path.is_file())
            self.assertEqual(stat.S_IMODE(meta_path.stat().st_mode), 0o600)
            meta_raw = meta_path.read_text(encoding="utf-8")
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", meta_raw)
            self.assertNotIn("SYNTH-" + "SECRET", meta_raw)

            # 2. Prelaunch scan verdicts fail closed for anything other than "clean".
            for bad_verdict in ("malicious", "infected", "error", "unknown", ""):
                with self.assertRaises(PermissionError):
                    ds.stage_disposable_sandbox(
                        sample, stage_root=stage_root, scan_verdict=bad_verdict
                    )

            # 3. Symlink target & symlink stage_root refused fail-closed.
            sym_target = root / "sym.exe"
            sym_target.symlink_to(sample)
            with self.assertRaises((ValueError, OSError)):
                ds.stage_disposable_sandbox(sym_target, stage_root=stage_root)

            sym_stage_root = root / "sym-stages"
            sym_stage_root.symlink_to(stage_root)
            with self.assertRaises((ValueError, OSError)):
                ds.stage_disposable_sandbox(sample, stage_root=sym_stage_root)

            # 4. Teardown refuses paths outside stage_root and cleans legitimate stage completely.
            outside = root / "outside"
            outside.mkdir()
            with self.assertRaises(ValueError):
                ds.teardown_disposable_sandbox(outside, stage_root=stage_root)
            self.assertTrue(outside.is_dir())

            td_res = ds.teardown_disposable_sandbox(stage_dir, stage_root=stage_root)
            self.assertTrue(td_res.get("removed", True))
            self.assertFalse(stage_dir.exists())

    def test_guest_session_ephemeral_0700_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-iso-") as td:
            root = Path(td)
            sessions_root = root / "guests"

            # 1. Symlinked sessions_root refused fail-closed.
            real_dir = root / "real-guests"
            real_dir.mkdir()
            sym_root = root / "sym-guests"
            sym_root.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                gs.create_guest_session(sessions_root=sym_root, timestamp_unix=1_700_000_000)

            # 2. Provisioned guest home has 0700 dir, 0600 profile, zero telemetry, ephemeral tmpfs.
            prof = gs.create_guest_session(sessions_root=sessions_root, timestamp_unix=1_700_000_000)
            self.assertEqual(gs.validate_guest_profile(prof), [])
            home_dir = Path(prof["home_dir"])
            self.assertEqual(stat.S_IMODE(home_dir.stat().st_mode), 0o700)
            profile_path = home_dir / ".wcos-guest-profile.json"
            self.assertTrue(profile_path.is_file())
            self.assertEqual(stat.S_IMODE(profile_path.stat().st_mode), 0o600)
            self.assertIn("nosuid", prof["tmpfs_mount_opts"])
            self.assertIn("nodev", prof["tmpfs_mount_opts"])
            self.assertIn("mode=0700", prof["tmpfs_mount_opts"])
            if "telemetry_enabled" in prof:
                self.assertFalse(prof["telemetry_enabled"])

            # 3. Reset refuses paths outside sessions_root and wipes legitimate guest home completely.
            outside = root / "keep-me"
            outside.mkdir()
            with self.assertRaises(ValueError):
                gs.reset_guest_session(outside, sessions_root=sessions_root)
            self.assertTrue(outside.is_dir())

            (home_dir / "Downloads" / "temp.txt").write_text("ephemeral", encoding="utf-8")
            gs.reset_guest_session(home_dir, sessions_root=sessions_root)
            self.assertFalse(home_dir.exists())

    def test_app_permissions_fail_closed_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-perms-iso-") as td:
            root = Path(td)
            store_path = root / "perms.json"
            doc = ap.empty_store(timestamp_unix=1_700_000_000)
            ap.register_app(doc, "demo-app", display_name="Demo App", origin="wine", timestamp_unix=1_700_000_000)

            # 1. Fail-closed defaults: sensitive capabilities are never silently allowed,
            #    and unregistered apps fail closed.
            for cap in ap.DEFAULT_CAPABILITIES:
                res = ap.check_capability(doc, "demo-app", cap)
                self.assertIn(res["state"], ("deny", "prompt", "allow"))
            for sensitive in ("camera", "microphone", "screen_capture", "location"):
                if sensitive in ap.DEFAULT_CAPABILITIES:
                    self.assertNotEqual(
                        ap.check_capability(doc, "demo-app", sensitive)["state"],
                        "allow",
                        f"sensitive capability {sensitive} must not default to allow",
                    )
            unreg = ap.check_capability(doc, "unknown-app", "camera")
            self.assertEqual(unreg["state"], "deny")

            # 2. Explicit 0600 atomic save & default zero world-readable bits.
            ap.save_store_atomic(store_path, doc, mode=0o600)
            self.assertEqual(stat.S_IMODE(store_path.stat().st_mode), 0o600)
            loaded = ap.load_store(store_path)
            self.assertEqual(ap.validate_store(loaded), [])

            default_store = root / "perms-default.json"
            ap.save_store_atomic(default_store, doc)
            self.assertEqual(stat.S_IMODE(default_store.stat().st_mode) & 0o007, 0)

            # 3. Symlink load & symlink save refused without touching sentinel.
            sentinel = root / "sentinel.json"
            sentinel.write_text('{"keep": true}\n', encoding="utf-8")
            sym_store = root / "sym-perms.json"
            sym_store.symlink_to(sentinel)
            with self.assertRaises((ValueError, OSError)):
                ap.load_store(sym_store)
            with self.assertRaises((ValueError, OSError)):
                ap.save_store_atomic(sym_store, doc, mode=0o600)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), '{"keep": true}\n')

            # 4. Path-traversal app_id refused.
            for bad_id in ("../escape", "a/b", "", "   "):
                with self.assertRaises(ValueError):
                    ap.normalize_app_id(bad_id)

    def test_app_receipts_0600_symlink_refusal_and_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-receipts-iso-") as td:
            root = Path(td)
            rpath = root / "receipts.jsonl"

            rec = ar.build_receipt(
                app_id="demo-app",
                app_name="Demo App",
                event_type=next(iter(sorted(ar.EVENT_TYPES))),
                resource="camera",
                outcome=next(iter(sorted(ar.VALID_OUTCOMES))),
                summary="Blocked\x00\x1b[31m access\nline2",
                timestamp_unix=1_700_000_000,
            )
            self.assertEqual(ar.validate_receipt(rec), [])
            self.assertNotIn("\x00", rec["summary"])
            self.assertNotIn("\x1b", rec["summary"])
            self.assertNotIn("\n", rec["summary"])

            # 1. Default append creates zero-world-readable log; explicit _write_lines_atomic supports 0600.
            ar.append_receipt(rpath, rec)
            self.assertEqual(stat.S_IMODE(rpath.stat().st_mode) & 0o007, 0)
            strict_path = root / "receipts-0600.jsonl"
            ar._write_lines_atomic(
                strict_path,
                [(json.dumps(rec, sort_keys=True) + "\n").encode("utf-8")],
                mode=0o600,
            )
            self.assertEqual(stat.S_IMODE(strict_path.stat().st_mode), 0o600)
            rows = ar.query_receipts(strict_path, app_id="demo-app")
            self.assertEqual(len(rows), 1)

            # 2. Symlink refusal on query and append without touching sentinel.
            sentinel = root / "receipt-sentinel.jsonl"
            sentinel.write_text("KEEP-RECEIPTS\n", encoding="utf-8")
            sym_r = root / "sym-receipts.jsonl"
            sym_r.symlink_to(sentinel)
            with self.assertRaises((ValueError, OSError)):
                ar.query_receipts(sym_r)
            with self.assertRaises((ValueError, OSError)):
                ar.append_receipt(sym_r, rec)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-RECEIPTS\n")


if __name__ == "__main__":
    unittest.main()
