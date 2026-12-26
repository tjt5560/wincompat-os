#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean git archive / offline fail-closed parity contract
for security/scanner-proto/{archive_scan,definitions,engine_worker,event_consumer,
guest_session,ipc,license_inventory,live_usb_trust}.py."""
from __future__ import annotations

import ast
import errno
import io
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
sys.path.insert(0, str(PROTO_DIR))

import archive_scan  # noqa: E402
import definitions  # noqa: E402
import engine_worker  # noqa: E402
import event_consumer  # noqa: E402
import guest_session  # noqa: E402
import ipc  # noqa: E402
import license_inventory  # noqa: E402
import live_usb_trust  # noqa: E402

TARGET_MODULES = [
    ("archive_scan.py", archive_scan),
    ("definitions.py", definitions),
    ("engine_worker.py", engine_worker),
    ("event_consumer.py", event_consumer),
    ("guest_session.py", guest_session),
    ("ipc.py", ipc),
    ("license_inventory.py", license_inventory),
    ("live_usb_trust.py", live_usb_trust),
]

FORBIDDEN_HTTP_IMPORTS = {
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "aiohttp",
    "httpx",
}


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _make_clean_archive(dst_root: Path) -> Path:
    dst_proto = dst_root / "security" / "scanner-proto"
    shutil.copytree(
        PROTO_DIR,
        dst_proto,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git", "tests"),
    )
    assert not (dst_root / ".git").exists()
    return dst_proto


class CoreScannerRuntimeAndTrustBaremetalStrictParityContract(unittest.TestCase):
    def test_static_spdx_zero_http_imports_and_json_rs_identity(self) -> None:
        for fname, _mod in TARGET_MODULES:
            path = PROTO_DIR / fname
            head = path.read_text(encoding="utf-8").splitlines()[:3]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in head),
                f"missing MPL-2.0 SPDX header in {fname}",
            )
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_HTTP_IMPORTS, f"{fname} imports {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_HTTP_IMPORTS, f"{fname} imports {top}")

        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        sh_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        self.assertEqual(sec_json.read_bytes(), sh_json.read_bytes())

    def test_unified_pii_scrubbing_across_all_8_modules(self) -> None:
        tok = "corepii" + "user84"
        samples = [
            f"/home/{tok}/file.bin",
            f"/Users/{tok}/file.bin",
            f"/run/media/{tok}/usb/file.bin",
            f"/media/{tok}/usb/file.bin",
            f"/mnt/{tok}/usb/file.bin",
            "C:" + "\\" + "Users" + "\\" + tok + "\\file.bin",
            "C:" + "\\\\" + "Users" + "\\\\" + tok + "\\\\file.bin",
            f"C:/Users/{tok}/file.bin",
        ]
        for fname, mod in TARGET_MODULES:
            for s in samples:
                out = mod._scrub_user_path(s)
                self.assertNotIn(tok, out, f"{fname}._scrub_user_path leaked on {s!r}: {out!r}")

        class _BadObj:
            def __repr__(self) -> str:
                return f"/home/{tok}/secret"

        with self.assertRaises(ipc.IpcError) as ctx:
            ipc.encode({"bad": _BadObj()})
        self.assertNotIn(tok, str(ctx.exception))

    def test_st_rdonly_not_swallowed_and_fat32_tolerant_chmod(self) -> None:
        ro_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(PermissionError):
                    event_consumer._assert_writable_parent(str(d / "sub" / "out.jsonl"))
                with self.assertRaises(PermissionError):
                    guest_session._assert_writable_dir(d / "sub" / "guest")
                with self.assertRaises(PermissionError):
                    license_inventory._assert_writable_dir(d / "sub" / "inv")
                self.assertTrue(definitions._is_readonly_dir(str(d / "sub" / "store")))
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust._assert_writable_dir(str(d / "sub" / "usb"))

        for err_no in (errno.EPERM, errno.EOPNOTSUPP, errno.EINVAL):
            with mock.patch("os.fchmod", side_effect=OSError(err_no, "unsupported")):
                definitions._best_effort_fchmod(3, 0o600)
                guest_session._best_effort_fchmod(3, 0o600)
                license_inventory._best_effort_fchmod(3, 0o600)
            with mock.patch("os.chmod", side_effect=OSError(err_no, "unsupported")):
                guest_session._best_effort_chmod(Path("/tmp/x"), 0o700)
                live_usb_trust._best_effort_chmod("/tmp/x", 0o644)

    def test_fail_closed_traversal_virtual_fs_0o000_0o555_and_clean_archive_cli(self) -> None:
        tok = "corearch" + "user31"
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fifo = td_p / "pipe.fifo"
            os.mkfifo(fifo)

            # 1. archive_scan: backslash '..', //proc, FIFO, 0o000
            with self.assertRaises(ValueError) as ctx:
                archive_scan._check_safe_archive_path(f"/home/{tok}\\..\\a.zip")
            self.assertNotIn(tok, str(ctx.exception))
            with self.assertRaises(ValueError):
                archive_scan._check_safe_archive_path("//proc/self/cmdline")
            with self.assertRaises(ValueError):
                archive_scan._check_safe_archive_path(str(fifo))

            unr_zip = td_p / "unr.zip"
            unr_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            os.chmod(unr_zip, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    archive_scan.scan_archive_file(str(unr_zip), lambda _b, _m: None)
            finally:
                os.chmod(unr_zip, 0o600)

            # 2. definitions: backslash '..', //proc, FIFO, 0o555 zero-residue
            with self.assertRaises(definitions.DefinitionsError) as ctx:
                definitions._check_safe_path(f"C:/Users/{tok}/../defs")
            self.assertNotIn(tok, str(ctx.exception))
            with self.assertRaises(definitions.DefinitionsError):
                definitions._check_safe_path("///proc/self/cmdline")
            with self.assertRaises(definitions.DefinitionsError):
                definitions._check_safe_path(str(fifo))

            ro_dir = td_p / "ro_base"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                # definitions store write on 0o555 -> zero residue
                with self.assertRaises(definitions.DefinitionsError):
                    definitions._write_file(str(ro_dir / "nested" / "state.json"), b"{}")
                self.assertEqual(list(ro_dir.iterdir()), [])

                # event_consumer on 0o555 -> zero residue
                consumer = event_consumer.EventConsumer()
                with self.assertRaises(PermissionError):
                    consumer.consume_jsonl_stream(io.BytesIO(b""), events_out_path=str(ro_dir / "nested" / "ev.jsonl"))
                self.assertEqual(list(ro_dir.iterdir()), [])

                # guest_session on 0o555 -> zero residue
                with self.assertRaises(PermissionError):
                    guest_session.create_guest_session(sessions_root=ro_dir / "nested" / "sessions")
                self.assertEqual(list(ro_dir.iterdir()), [])

                # license_inventory on 0o555 -> zero residue
                with self.assertRaises(PermissionError):
                    license_inventory._atomic_write_json_0600(ro_dir / "nested" / "inv.json", {"ok": True})
                self.assertEqual(list(ro_dir.iterdir()), [])

                # live_usb_trust on 0o555 -> zero residue
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust.save_redacted_log_to_usb("clean log\n", str(ro_dir / "nested" / "usb"))
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # 3. engine_worker: //proc + 0o000 fd refusal
            with self.assertRaises(ValueError):
                engine_worker._validate_worker_path("//proc/self/exe")
            unr_fd_file = td_p / "unr_fd.bin"
            unr_fd_file.write_bytes(b"hello")
            fd = os.open(str(unr_fd_file), os.O_RDONLY)
            try:
                os.fchmod(fd, 0o000)
                data, reason = engine_worker.read_fd(fd, 1024)
                self.assertIsNone(data)
                self.assertEqual(reason, "file is not readable")
            finally:
                os.fchmod(fd, 0o600)
                os.close(fd)

            # 4. license_inventory: PII scrubbed on traversal + //proc
            with self.assertRaises(ValueError) as ctx:
                license_inventory._check_safe_path(Path(f"/mnt/{tok}\\..\\inv.json"), "out_path")
            self.assertNotIn(tok, str(ctx.exception))
            with self.assertRaises(ValueError):
                license_inventory._check_safe_path(Path("///sys/kernel"), "out_path")

            # 5. Clean non-.git archive + HOME=/nonexistent subprocess checks (guest_session + live_usb_trust)
            arch_root = td_p / "clean_archive"
            arch_proto = _make_clean_archive(arch_root)

            unr_prof = td_p / "unr_prof.json"
            unr_prof.write_text("{}", encoding="utf-8")
            os.chmod(unr_prof, 0o000)
            try:
                p_gs = subprocess.run(
                    [sys.executable, str(arch_proto / "guest_session.py"), "validate", str(unr_prof)],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_gs.returncode, 0)

                p_lu = subprocess.run(
                    [sys.executable, str(arch_proto / "live_usb_trust.py"), "audit-log", str(unr_prof)],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_lu.returncode, 0)
            finally:
                os.chmod(unr_prof, 0o600)


if __name__ == "__main__":
    unittest.main()
