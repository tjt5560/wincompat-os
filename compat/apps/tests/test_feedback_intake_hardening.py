#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests hardening offline tester-feedback intake across compat_cli, tester_bundle, and feedback_triage."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_cli as cli  # noqa: E402
import compat_report as cr  # noqa: E402
import feedback_triage as ft  # noqa: E402
import tester_bundle as tb  # noqa: E402

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
})


def _clean_report(app_id: str = "putty-0.85", status: str = "works", comment: str = "Clean run.") -> dict[str, object]:
    return cr.build_report_preview(
        app_id=app_id,
        app_version="0.85",
        wcos_version="wcos-live",
        wine_version="wine-offline",
        observed_status=status,
        gpu_tier="Desktop-only",
        comment=comment,
    )


class FeedbackIntakeHardeningTests(unittest.TestCase):
    def test_clean_bundle_cli_and_triage_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-intake-ok-") as td:
            base = pathlib.Path(td)
            bundle_dir = base / "tester-bundle"
            reports_dir = base / "reports"
            reports_dir.mkdir()

            tb.stage_tester_bundle(bundle_dir)
            verify = tb.verify_tester_bundle(bundle_dir)
            self.assertTrue(verify["ok"])
            self.assertEqual(len(verify["verified_files"]), 9)
            self.assertIn("HOW_TO_REPORT_APP_COMPAT.md", verify["verified_files"])

            # Generate clean reports through the staged offline compat_cli.py
            r1 = reports_dir / "r1.json"
            r2 = reports_dir / "r2.json"
            for out_path, app, st_val, comment in (
                (r1, "putty-0.85", "works", "Opened cleanly; user alice@example.com on /home/alice"),
                (r2, "sqlitebrowser-3.13.1-x86", "unstable", "Known unstable; fallback sqlite-tools worked"),
            ):
                cp = subprocess.run(
                    [
                        sys.executable,
                        str(bundle_dir / "compat_cli.py"),
                        "--compat-center",
                        str(bundle_dir / "compat_center.json"),
                        "report",
                        "--app",
                        app,
                        "--status",
                        st_val,
                        "--comment",
                        comment,
                        "--save",
                        str(out_path),
                        "--opt-in",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual(stat.S_IMODE(os.lstat(out_path).st_mode), 0o600)
                raw = out_path.read_text(encoding="utf-8")
                self.assertNotIn("alice@example.com", raw)
                self.assertNotIn("/home/alice", raw)

            out_json = base / "triage.json"
            out_md = base / "triage.md"
            rc = ft.main([
                str(reports_dir),
                "--compat-center",
                str(bundle_dir / "compat_center.json"),
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
            ])
            self.assertEqual(rc, 0)
            summary = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["total_reports"], 2)
            self.assertEqual(summary["counts"]["confirmed_works"], 1)
            self.assertEqual(summary["counts"]["known_unstable"], 1)
            self.assertEqual(summary["counts"]["new_regression"], 0)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)

    def test_rejects_malformed_schema_extra_keys_and_bad_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-intake-malformed-") as td:
            base = pathlib.Path(td)
            bad_schema = _clean_report()
            bad_schema["schema"] = "wrong-schema-v99"

            extra_key = _clean_report()
            extra_key["unexpected_field"] = "injected"

            bad_status = _clean_report()
            bad_status["observed_status"] = "totally_invalid"

            cases = {
                "not_json.json": "{broken json",
                "empty.json": "",
                "wrong_schema.json": json.dumps(bad_schema),
                "extra_key.json": json.dumps(extra_key),
                "bad_status.json": json.dumps(bad_status),
            }
            for name, content in cases.items():
                p = base / name
                p.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"expected fail-closed rejection for {name}"):
                    ft.triage_feedback([p])

    def test_rejects_oversized_report_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-intake-big-") as td:
            p = pathlib.Path(td) / "oversized.json"
            payload = _clean_report(comment="ok")
            raw = json.dumps(payload) + (" " * (ft.MAX_REPORT_BYTES + 64))
            p.write_text(raw, encoding="utf-8")
            rep, errs = cr.load_and_verify_report_file(p)
            self.assertIsNone(rep)
            self.assertTrue(any("exceeds" in e for e in errs))
            with self.assertRaises(ValueError):
                ft.triage_feedback([p])

    def test_rejects_symlinks_non_regular_and_system_paths_across_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-intake-fs-") as td:
            base = pathlib.Path(td)
            real = base / "clean.json"
            real.write_text(json.dumps(_clean_report()), encoding="utf-8")

            link = base / "link.json"
            link.symlink_to(real)

            # Symlink directly to feedback_triage
            with self.assertRaises(ValueError):
                ft.triage_feedback([link])

            # Symlink hidden inside an input directory
            dir_with_link = base / "dir_with_link"
            dir_with_link.mkdir()
            (dir_with_link / "sneaky.json").symlink_to(real)
            with self.assertRaises(ValueError):
                ft.triage_feedback([dir_with_link])

            # FIFO / non-regular file
            fifo = base / "pipe.json"
            os.mkfifo(str(fifo))
            with self.assertRaises(ValueError):
                ft.triage_feedback([fifo])

            # System device paths
            with self.assertRaises(ValueError):
                ft.triage_feedback([pathlib.Path("/dev/null")])
            with self.assertRaises(ValueError):
                cli.check_file(pathlib.Path("/dev/null"))
            with self.assertRaises(ValueError):
                cli.build_and_optionally_save_report(
                    app_query="putty-0.85",
                    status="works",
                    save_path=base / "no_opt_in.json",
                    opt_in=False,
                )

            # Symlinked output path in feedback_triage
            out_link = base / "out_link.json"
            out_link.symlink_to(base / "target.json")
            rc = ft.main([str(real), "--out-json", str(out_link)])
            self.assertEqual(rc, 2)

            # Tampered / symlinked tester_bundle fails closed
            bdir = base / "bundle"
            tb.stage_tester_bundle(bdir)
            (bdir / "HOW_TO_REPORT_APP_COMPAT.md").unlink()
            (bdir / "HOW_TO_REPORT_APP_COMPAT.md").symlink_to(real)
            vres = tb.verify_tester_bundle(bdir)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("symlink" in e.lower() for e in vres["errors"]), vres["errors"])

    def test_rejects_pii_tainted_reports_fail_closed(self) -> None:
        pii_samples = {
            "email": "Contact tester@example.org for logs",
            "unix_home": "Ran from /home/alice/Downloads/app.exe",
            "win_user": r"Copied from C:\Users\Bob\Desktop\app.exe",
            "ipv4": "Host address 192.168.1.42",
            "mac": "NIC aa:bb:cc:dd:ee:ff",
            "uuid": "Machine 12345678-1234-1234-1234-123456789abc",
            "api_token": "Token " + "_".join(("ghp", "1234567890abcdef" * 2 + "1234")),
            "private_key": " ".join(("-----BEGIN", "PRIVATE", "KEY-----")),
        }
        with tempfile.TemporaryDirectory(prefix="wcos-intake-pii-") as td:
            base = pathlib.Path(td)
            for label, tainted_text in pii_samples.items():
                payload = _clean_report()
                payload["comment"] = tainted_text
                p = base / f"pii_{label}.json"
                p.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"PII sample {label!r} was not rejected fail-closed"):
                    ft.triage_feedback([p])

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
