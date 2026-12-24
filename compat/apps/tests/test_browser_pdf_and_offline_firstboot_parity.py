#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity tests for browser/PDF feasibility, offline first-boot, and compat-report CLI.

Verifies that:
  - docs/compat/BROWSER_AND_PDF_FEASIBILITY.md stays aligned with compat/apps/corpus.toml
    (including sumatrapdf-3.6.1-x64 pinned metadata and verified Works status),
    compat/apps/compat_center.json, and compat_cli.suggest_alternatives().
  - docs/compat/OFFLINE_FIRST_BOOT.md matches compat/launcher/wcos_firstboot.py
    (OFFLINE_WINEDLLOVERRIDES, offline_wine_env, init_offline_prefix, validate_prefix_dir,
    install_file_associations, and .exe/.msi classify_windows_target fail-closed policy).
  - docs/compat/HOW_TO_REPORT_APP_COMPAT.md matches compat_report.py (exact 10-key
    wcos-compat-report-v1 schema, status/GPU allow-lists, 16 KiB cap), feedback_triage.py
    buckets, and relative doc links.
  - compat_cli.py report and compat_report.py preview/verify CLI flags enforce live
    PII/path/token redaction, strict --opt-in gating, and mode 0600 local export.
  - Static AST check confirms zero network imports across the test and target modules.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib
import types
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_APPS_DIR = REPO_ROOT / "compat" / "apps"
COMPAT_LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
DOCS_COMPAT_DIR = REPO_ROOT / "docs" / "compat"

CORPUS_TOML = COMPAT_APPS_DIR / "corpus.toml"
COMPAT_CENTER_JSON = COMPAT_APPS_DIR / "compat_center.json"

DOC_BROWSER_PDF = DOCS_COMPAT_DIR / "BROWSER_AND_PDF_FEASIBILITY.md"
DOC_OFFLINE_FIRSTBOOT = DOCS_COMPAT_DIR / "OFFLINE_FIRST_BOOT.md"
DOC_HOW_TO_REPORT = DOCS_COMPAT_DIR / "HOW_TO_REPORT_APP_COMPAT.md"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")

NETWORK_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
})


def _load_py(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BrowserPdfAndOfflineFirstbootParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        cls.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.apps_by_id = {str(a["id"]): a for a in cls.compat_center["apps"]}

        cls.compat_cli = _load_py("compat_cli", COMPAT_APPS_DIR / "compat_cli.py")
        cls.compat_report = _load_py("compat_report", COMPAT_APPS_DIR / "compat_report.py")
        cls.feedback_triage = _load_py("feedback_triage", COMPAT_APPS_DIR / "feedback_triage.py")
        cls.wcos_firstboot = _load_py("wcos_firstboot", COMPAT_LAUNCHER_DIR / "wcos_firstboot.py")

    def test_browser_pdf_feasibility_matches_corpus_and_alternatives(self) -> None:
        """BROWSER_AND_PDF_FEASIBILITY.md matches corpus.toml (sumatrapdf-3.6.1-x64) and alternatives."""
        doc = DOC_BROWSER_PDF.read_text(encoding="utf-8")
        self.assertIn("sumatrapdf-3.6.1-x64", doc)
        self.assertIn("Do not add a Windows browser to the Phase 6 offline Live ISO", doc)

        all_entries = list(self.corpus.get("app", [])) + list(self.corpus.get("bundle", []))
        self.assertEqual(len(all_entries), 24)
        self.assertEqual(len(self.apps_by_id), 24)

        by_corpus_id = {str(e["id"]): e for e in all_entries}
        self.assertIn("sumatrapdf-3.6.1-x64", by_corpus_id)
        sumatra = by_corpus_id["sumatrapdf-3.6.1-x64"]
        self.assertEqual(sumatra["version"], "3.6.1")
        self.assertEqual(sumatra["arch"], "x64")
        self.assertEqual(sumatra["kind"], "gui")
        self.assertEqual(sumatra["file"], "SumatraPDF.exe")
        self.assertRegex(str(sumatra["sha256"]), SHA256_RE)
        self.assertRegex(str(sumatra["member_sha256"]), SHA256_RE)

        cc_sumatra = self.apps_by_id["sumatrapdf-3.6.1-x64"]
        self.assertEqual(cc_sumatra["status"], "works")
        self.assertEqual(cc_sumatra["arch"], "x64")

        # Corpus count parity: 23 Works, 1 Unstable (sqlitebrowser-3.13.1-x86).
        works = [a for a in self.compat_center["apps"] if a["status"] == "works"]
        unstable = [a for a in self.compat_center["apps"] if a["status"] == "unstable"]
        self.assertEqual(len(works), 23)
        self.assertEqual(len(unstable), 1)
        self.assertEqual(unstable[0]["id"], "sqlitebrowser-3.13.1-x86")
        self.assertEqual(unstable[0]["alternative"]["id"], "sqlite-tools-3.55.0")

        # No Windows web browser is bundled into the Phase 6 offline corpus.
        browser_tokens = ("firefox", "chromium", "chrome", "msedge", "brave")
        for app_id, entry in by_corpus_id.items():
            haystack = f"{app_id} {entry.get('name', '')} {entry.get('file', '')}".lower()
            for tok in browser_tokens:
                self.assertNotIn(tok, haystack, f"unexpected Windows browser in offline corpus: {app_id}")

        # Alternatives lookup for PDF readers returns sumatrapdf-3.6.1-x64 (Works).
        for query in ("PDF reader", "Adobe Acrobat", "Foxit"):
            res = self.compat_cli.suggest_alternatives(query, compat_center_path=COMPAT_CENTER_JSON)
            self.assertTrue(res["ok"])
            ids = [s["id"] for s in res["suggestions"]]
            self.assertIn("sumatrapdf-3.6.1-x64", ids, f"missing SumatraPDF alternative for {query!r}")
            for s in res["suggestions"]:
                self.assertEqual(s["status"], "works")

        # Alternatives lookup for web browser states honestly that no Windows browser is verified yet
        # and returns only verified Works offline document viewers.
        web_res = self.compat_cli.suggest_alternatives("web browser", compat_center_path=COMPAT_CENTER_JSON)
        self.assertTrue(web_res["ok"])
        self.assertIn("No Windows web browser is verified Works", web_res["note"])
        web_ids = [s["id"] for s in web_res["suggestions"]]
        self.assertIn("sumatrapdf-3.6.1-x64", web_ids)
        for s in web_res["suggestions"]:
            self.assertEqual(s["status"], "works")

    def test_offline_firstboot_doc_matches_wcos_firstboot_contract(self) -> None:
        """OFFLINE_FIRST_BOOT.md matches wcos_firstboot.py prefix, XDG, and .exe/.msi policy."""
        doc = DOC_OFFLINE_FIRSTBOOT.read_text(encoding="utf-8")
        fb = self.wcos_firstboot

        # Section 1: zero-network DLL overrides and offline env.
        self.assertEqual(fb.OFFLINE_WINEDLLOVERRIDES, "mscoree,mshtml=;winemenubuilder.exe=d")
        self.assertIn(fb.OFFLINE_WINEDLLOVERRIDES, doc)
        self.assertIn("wcos-offline-prefix-v1", doc)

        env = fb.offline_wine_env("/home/wcos-user", "/home/wcos-user/.wcos/prefix")
        self.assertEqual(env["WINEDLLOVERRIDES"], fb.OFFLINE_WINEDLLOVERRIDES)
        self.assertEqual(env["no_proxy"], "*")
        for proxy_var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            self.assertEqual(env[proxy_var], "")

        with tempfile.TemporaryDirectory(prefix="wcos-firstboot-parity-") as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            prefix = home / ".wcos" / "prefix"

            # Fresh skeleton initialization (zero network).
            res = fb.init_offline_prefix(str(home), str(prefix))
            self.assertEqual(res["mode"], "skeleton")
            self.assertEqual(stat.S_IMODE(os.stat(prefix).st_mode), 0o700)
            self.assertTrue((prefix / "drive_c").is_dir())
            self.assertEqual(os.readlink(prefix / "dosdevices" / "c:"), "../drive_c")
            self.assertEqual(os.readlink(prefix / "dosdevices" / "z:"), "/")

            user_reg = (prefix / "user.reg").read_text(encoding="utf-8")
            self.assertTrue(user_reg.startswith("WINE REGISTRY Version 2\n"))
            for disabled in ('"mscoree"=""', '"mshtml"=""', '"winemenubuilder.exe"=""'):
                self.assertIn(disabled, user_reg)

            marker = json.loads((prefix / ".wcos-offline").read_text(encoding="utf-8"))
            self.assertEqual(marker["schema"], "wcos-offline-prefix-v1")
            self.assertIs(marker["network_downloads"], False)
            self.assertEqual(marker["winedlloverrides"], fb.OFFLINE_WINEDLLOVERRIDES)
            self.assertEqual(marker["suppressed"], ["mscoree", "mshtml", "winemenubuilder.exe"])

            # Fail-closed validation: missing home, symlinked prefix, corrupt user.reg.
            with self.assertRaises(fb.PrefixError) as cm_missing:
                fb.validate_prefix_dir(str(root / "no-such-home"), str(root / "no-such-home" / "prefix"))
            self.assertEqual(cm_missing.exception.code, "app-data-missing")
            self.assertIn("app-data-missing", doc)

            sym_prefix = home / ".wcos" / "symlink-prefix"
            os.symlink(str(prefix), str(sym_prefix))
            with self.assertRaises(fb.PrefixError) as cm_sym:
                fb.validate_prefix_dir(str(home), str(sym_prefix))
            self.assertEqual(cm_sym.exception.code, "prefix-corrupt")
            self.assertIn("prefix-corrupt", doc)

            (prefix / "user.reg").write_text("CORRUPT HEADER\n", encoding="utf-8")
            with self.assertRaises(fb.PrefixError) as cm_corrupt:
                fb.validate_prefix_dir(str(home), str(prefix))
            self.assertEqual(cm_corrupt.exception.code, "prefix-corrupt")

            # Section 2: XDG file associations (.desktop, mimeapps.list, MIME XML).
            xdg = root / "xdg_data"
            apps_dir = xdg / "applications"
            apps_dir.mkdir(parents=True)
            (apps_dir / "mimeapps.list").write_text(
                "[Default Applications]\ntext/plain=org.example.editor.desktop\n",
                encoding="utf-8",
            )
            assoc = fb.install_file_associations(xdg)
            desktop_path = Path(assoc["desktop_file"])
            self.assertEqual(desktop_path.name, "wcos-open-windows.desktop")
            desktop_text = desktop_path.read_text(encoding="utf-8")
            self.assertIn("Exec=/usr/bin/wcos-open start %f", desktop_text)
            self.assertIn("NoDisplay=true", desktop_text)
            for mt in (
                "application/vnd.microsoft.portable-executable",
                "application/x-ms-dos-executable",
                "application/x-msdownload",
                "application/x-msi",
            ):
                self.assertIn(mt, desktop_text)
                self.assertIn(mt, doc)

            mimeapps_text = Path(assoc["mimeapps"]).read_text(encoding="utf-8")
            self.assertIn("text/plain=org.example.editor.desktop", mimeapps_text)
            self.assertIn("[Default Applications]", mimeapps_text)
            self.assertIn("[Added Associations]", mimeapps_text)

            mime_xml_text = Path(assoc["mime_package"]).read_text(encoding="utf-8")
            self.assertEqual(Path(assoc["mime_package"]).name, "wcos-windows-exec.xml")
            self.assertIn('pattern="*.exe"', mime_xml_text)
            self.assertIn('pattern="*.msi"', mime_xml_text)

            # Section 3: .exe supported, .msi refused fail-closed (msi-unsupported).
            exe_file = root / "sample.exe"
            exe_file.write_bytes(b"MZ" + b"\x00" * 64)
            exe_cls = fb.classify_windows_target(str(exe_file))
            self.assertEqual(exe_cls["kind"], "exe")
            self.assertIs(exe_cls["supported"], True)

            msi_file = root / "installer.msi"
            msi_file.write_bytes(fb.OLE2_MSI_MAGIC + b"\x00" * 64)
            msi_cls = fb.classify_windows_target(str(msi_file))
            self.assertEqual(msi_cls["kind"], "msi")
            self.assertIs(msi_cls["supported"], False)
            self.assertEqual(msi_cls["code"], "msi-unsupported")
            self.assertIn("msi-unsupported", doc)

            ole2_as_exe = root / "disguised.exe"
            ole2_as_exe.write_bytes(fb.OLE2_MSI_MAGIC + b"\x00" * 64)
            ole2_cls = fb.classify_windows_target(str(ole2_as_exe))
            self.assertEqual(ole2_cls["code"], "msi-unsupported")
            self.assertIs(ole2_cls["supported"], False)

    def test_how_to_report_doc_matches_schema_and_triage_contract(self) -> None:
        """HOW_TO_REPORT_APP_COMPAT.md matches compat_report.py 10-key schema, triage buckets, and links."""
        doc = DOC_HOW_TO_REPORT.read_text(encoding="utf-8")
        cr = self.compat_report

        self.assertEqual(cr.SCHEMA, "wcos-compat-report-v1")
        self.assertEqual(len(cr.ALLOWED_KEYS), 10)
        self.assertEqual(cr.MAX_REPORT_BYTES, 16 * 1024)
        self.assertIn("wcos-compat-report-v1", doc)
        self.assertIn("16 KiB", doc)

        for key in cr.ALLOWED_KEYS:
            self.assertIn(f"`{key}`", doc, f"schema key `{key}` missing from HOW_TO_REPORT_APP_COMPAT.md")

        for status_val in cr.ALLOWED_STATUSES:
            self.assertIn(f"`{status_val}`", doc, f"status `{status_val}` missing from HOW_TO_REPORT_APP_COMPAT.md")

        for doc_gpu_tier in ("Full", "Desktop-only", "virtual-kms", "unknown"):
            self.assertIn(f"`{doc_gpu_tier}`", doc)
            self.assertIn(doc_gpu_tier, cr.ALLOWED_GPU_TIERS)

        # Triage schema and bucket names documented in Section 5 match feedback_triage.py.
        self.assertEqual(self.feedback_triage.SCHEMA_VERSION, "wcos-compat-feedback-triage-v1")
        self.assertIn("wcos-compat-feedback-triage-v1", doc)
        for bucket in ("confirmed_works", "known_unstable", "new_regression", "unknown_app"):
            self.assertIn(f"`{bucket}`", doc)

        # All relative Markdown links in HOW_TO_REPORT_APP_COMPAT.md resolve to real files.
        for target in MD_LINK_RE.findall(doc):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (DOC_HOW_TO_REPORT.parent / target).resolve()
            self.assertTrue(resolved.exists(), f"broken relative link in HOW_TO_REPORT_APP_COMPAT.md: {target}")

    def test_compat_report_cli_redaction_and_opt_in_flags(self) -> None:
        """compat_cli.py report and compat_report.py preview/verify scrub PII and enforce --opt-in."""
        sensitive_comment = (
            "Tested /home/alice/Downloads/app.exe and C:\\Users\\bob\\Desktop\\app.exe; "
            "contact alice@example.org from 192.168.1.42 mac aa:bb:cc:dd:ee:ff "
            "uuid 123e4567-e89b-12d3-a456-426614174000 token ghp_1234567890abcdefghijklmnopqrstuvwx"
        )
        forbidden_leaks = (
            "/home/alice",
            "C:\\Users\\bob",
            "alice@example.org",
            "192.168.1.42",
            "aa:bb:cc:dd:ee:ff",
            "123e4567-e89b-12d3-a456-426614174000",
            "ghp_1234567890abcdefghijklmnopqrstuvwx",
        )

        # 1. compat_cli.py report preview (no --save): prints redacted 10-key JSON, writes nothing.
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = self.compat_cli.main([
                "--compat-center", str(COMPAT_CENTER_JSON),
                "report",
                "--app", "putty-0.85",
                "--status", "works",
                "--comment", sensitive_comment,
            ])
        self.assertEqual(rc, 0, err_buf.getvalue())
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(set(payload.keys()), set(self.compat_report.ALLOWED_KEYS))
        self.assertEqual(payload["app_id"], "putty-0.85")
        self.assertEqual(self.compat_report.verify_report_privacy(payload), [])
        for leak in forbidden_leaks:
            self.assertNotIn(leak, out_buf.getvalue(), f"PII leak in compat_cli report preview: {leak}")

        with tempfile.TemporaryDirectory(prefix="wcos-cli-report-") as td:
            cli_out = Path(td) / "cli-report.json"

            # 2. compat_cli.py report --save WITHOUT --opt-in fails closed and writes nothing.
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_no_opt = self.compat_cli.main([
                    "--compat-center", str(COMPAT_CENTER_JSON),
                    "report",
                    "--app", "putty-0.85",
                    "--status", "works",
                    "--comment", sensitive_comment,
                    "--save", str(cli_out),
                ])
            self.assertEqual(rc_no_opt, 2)
            self.assertIn("--opt-in", err_buf.getvalue())
            self.assertFalse(cli_out.exists())

            # 3. compat_cli.py report --save WITH --opt-in writes mode 0600 file passing verify CLI.
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_opt = self.compat_cli.main([
                    "--compat-center", str(COMPAT_CENTER_JSON),
                    "report",
                    "--app", "putty-0.85",
                    "--status", "works",
                    "--comment", sensitive_comment,
                    "--save", str(cli_out),
                    "--opt-in",
                ])
            self.assertEqual(rc_opt, 0, err_buf.getvalue())
            self.assertTrue(cli_out.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(cli_out).st_mode), 0o600)
            saved_text = cli_out.read_text(encoding="utf-8")
            for leak in forbidden_leaks:
                self.assertNotIn(leak, saved_text)

            ver_out, ver_err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(ver_out), contextlib.redirect_stderr(ver_err):
                rc_ver = self.compat_report.main(["verify", str(cli_out)])
            self.assertEqual(rc_ver, 0, ver_err.getvalue())
            self.assertIn("PASS", ver_out.getvalue())

            # 4. compat_report.py preview --write WITHOUT --opt-in fails closed; WITH --opt-in writes 0600.
            direct_out = Path(td) / "direct-report.json"
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_dir_no = self.compat_report.main([
                    "preview",
                    "--app-id", "sumatrapdf-3.6.1-x64",
                    "--app-version", "3.6.1",
                    "--status", "works",
                    "--gpu-tier", "Desktop-only",
                    "--comment", sensitive_comment,
                    "--write", str(direct_out),
                ])
            self.assertEqual(rc_dir_no, 2)
            self.assertFalse(direct_out.exists())

            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_dir_yes = self.compat_report.main([
                    "preview",
                    "--app-id", "sumatrapdf-3.6.1-x64",
                    "--app-version", "3.6.1",
                    "--status", "works",
                    "--gpu-tier", "Desktop-only",
                    "--comment", sensitive_comment,
                    "--write", str(direct_out),
                    "--opt-in",
                ])
            self.assertEqual(rc_dir_yes, 0, err_buf.getvalue())
            self.assertTrue(direct_out.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(direct_out).st_mode), 0o600)
            direct_data, findings = self.compat_report.load_and_verify_report_file(direct_out)
            self.assertEqual(findings, [])
            self.assertIsNotNone(direct_data)
            for leak in forbidden_leaks:
                self.assertNotIn(leak, direct_out.read_text(encoding="utf-8"))

    def test_zero_network_imports_across_parity_targets(self) -> None:
        """Static AST check confirms zero network imports in this test and its target modules."""
        targets = (
            Path(__file__).resolve(),
            COMPAT_APPS_DIR / "compat_cli.py",
            COMPAT_APPS_DIR / "compat_report.py",
            COMPAT_LAUNCHER_DIR / "wcos_firstboot.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in NETWORK_IMPORTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in NETWORK_IMPORTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"unexpected network imports in {path.name}: {found}")


if __name__ == "__main__":
    unittest.main()
