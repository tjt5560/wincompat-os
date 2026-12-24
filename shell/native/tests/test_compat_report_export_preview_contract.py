#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for Compatibility Center's opt-in wcos-compat-report-v1 export preview.

Verifies:
  - Exact PII-redacted `wcos-compat-report-v1` preview schema parity with `compat/apps/compat_report.py`.
  - Strict opt-in default, `0600` atomic file export, `O_NOFOLLOW`, and fail-closed refusal of
    symlinks, non-regular targets, and `/dev`, `/proc`, `/sys`.
  - Plain-language accessible recovery banner in `center.rs` + `compat_report.rs` for corrupt,
    symlinked, blocked, and unwritable report paths.
  - Real `compat_report.py` `load_and_verify_report_file()` parity check on `0600`, symlink,
    and corrupt-JSON payloads.
  - Strict `MPL-2.0` SPDX, safe Rust (zero `unsafe`), and zero-network invariants.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import re
import stat
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_REPORT_RS = REPO_ROOT / "shell" / "native" / "src" / "compat_report.rs"
CENTER_RS = REPO_ROOT / "shell" / "native" / "src" / "center.rs"
COMPAT_REPORT_PY = REPO_ROOT / "compat" / "apps" / "compat_report.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load_compat_report_py():
    spec = importlib.util.spec_from_file_location("wcos_compat_report_py", str(COMPAT_REPORT_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rust_prod_code(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


class TestCompatReportExportPreviewContract(unittest.TestCase):
    def test_preview_schema_and_pii_redaction_parity_with_compat_report_py(self) -> None:
        cr_py = _load_compat_report_py()
        rs_prod = _rust_prod_code(COMPAT_REPORT_RS)

        self.assertIn(f'pub const SCHEMA: &str = "{cr_py.SCHEMA}";', rs_prod)
        self.assertIn(f"pub const MAX_COMMENT_CHARS: usize = {cr_py.MAX_COMMENT_CHARS};", rs_prod)
        self.assertIn("pub const MAX_REPORT_BYTES: usize = 16 * 1024;", rs_prod)
        self.assertEqual(cr_py.MAX_REPORT_BYTES, 16 * 1024)

        for status in cr_py.ALLOWED_STATUSES:
            self.assertIn(f'"{status}"', rs_prod, f"compat_report.rs missing status {status!r}")
        for tier in cr_py.ALLOWED_GPU_TIERS:
            self.assertIn(f'"{tier}"', rs_prod, f"compat_report.rs missing GPU tier {tier!r}")

        # Exact 10-key wcos-compat-report-v1 allow-list in build_report_preview().
        m = re.search(r"pub fn build_report_preview\b.*?\n\}", rs_prod, re.DOTALL)
        self.assertIsNotNone(m, "build_report_preview() not found in compat_report.rs")
        preview_fn = m.group(0)
        emitted_keys = set(re.findall(r'\\"([a-z_]+)\\":', preview_fn))
        self.assertEqual(
            emitted_keys,
            set(cr_py.ALLOWED_KEYS),
            f"build_report_preview() keys {emitted_keys!r} != ALLOWED_KEYS {set(cr_py.ALLOWED_KEYS)!r}",
        )

        # Every PII redaction marker must be emitted by compat_report.rs.
        for marker in (
            "[REDACTED-EMAIL]",
            "[REDACTED-PATH]",
            "[REDACTED-IP]",
            "[REDACTED-ID]",
            "[REDACTED-MAC]",
            "[REDACTED-TOKEN]",
            "[REDACTED-SECRET]",
            "[REDACTED-HOST]",
        ):
            self.assertIn(marker, rs_prod, f"compat_report.rs missing redaction marker {marker!r}")

    def test_opt_in_0600_and_symlink_system_path_refusal_contract(self) -> None:
        rs_prod = _rust_prod_code(COMPAT_REPORT_RS)
        center_prod = _rust_prod_code(CENTER_RS)

        # Save function enforces opt-in, 0600, O_NOFOLLOW, symlink & system-path refusal.
        for snippet in (
            "if !opt_in {",
            "is_forbidden_system_path(path)",
            "is_forbidden_system_path(parent)",
            "meta.file_type().is_symlink()",
            "if !meta.file_type().is_file()",
            ".create_new(true)",
            ".mode(0o600)",
            ".custom_flags(0x20000)",
            "f.sync_all()",
            "fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(",
            "fs::rename(&tmp_path, path)",
        ):
            self.assertIn(snippet, rs_prod, f"compat_report.rs missing safety guard {snippet!r}")
        self.assertNotIn(
            "let _ = fs::set_permissions(",
            rs_prod,
            "compat_report.rs must not discard set_permissions(0o600) errors",
        )

        # UI enforces opt-in default false, read-only preview, and transparent destination label.
        for ui_snippet in (
            '"Exact JSON preview (wcos-compat-report-v1):"',
            '"Destination file (0600): {}"',
            "preview_view.set_editable(false);",
            "opt_in_check.set_active(false);",
            "save_btn.set_sensitive(false);",
            "save_report_opt_in(&dest_path, &json, opt_in_check.is_active())",
        ):
            self.assertIn(ui_snippet, center_prod, f"center.rs missing preview/opt-in guard {ui_snippet!r}")

    def test_plain_language_recovery_banner_on_corrupt_and_unwritable_paths(self) -> None:
        rs_prod = _rust_prod_code(COMPAT_REPORT_RS)
        center_prod = _rust_prod_code(CENTER_RS)

        for variant in (
            "Ready,",
            "ForbiddenSystemPath,",
            "SymlinkTarget,",
            "CorruptExistingReport,",
            "UnwritablePath(String),",
        ):
            self.assertIn(variant, rs_prod, f"ReportPathStatus missing variant {variant!r}")

        for helper in (
            "pub fn inspect_report_path(",
            "pub fn report_path_recovery_banner(",
            "pub fn recovery_banner_for_save_error(",
        ):
            self.assertIn(helper, rs_prod, f"compat_report.rs missing helper {helper!r}")

        # Recovery banner must be wired into Compatibility Center's export dialog with AT-SPI region label.
        for ui_snippet in (
            "let report_recovery_banner = gtk::Box::builder()",
            ".accessible_role(gtk::AccessibleRole::Region)",
            'Property::Label(\n        "Report export recovery notice",',
            'report_recovery_banner.add_css_class("wcos-tray-card");',
            "report_path_recovery_banner(&inspect_report_path(&dest_path))",
            "recovery_banner_for_save_error(&err)",
            "report_recovery_banner.set_visible(true);",
            "report_recovery_banner.set_visible(false);",
        ):
            self.assertIn(ui_snippet, center_prod, f"center.rs missing recovery banner wiring {ui_snippet!r}")

        # User-facing recovery banner copy must stay plain-language (no raw errno codes).
        m = re.search(
            r"pub fn report_path_recovery_banner\b.*?\npub fn save_report_opt_in",
            rs_prod,
            re.DOTALL,
        )
        self.assertIsNotNone(m)
        banner_src = m.group(0)
        for jargon in ("os error", "EACCES", "EROFS", "ELOOP", "EISDIR"):
            self.assertNotIn(jargon, banner_src, f"recovery banner leaks raw OS jargon {jargon!r}")

    def test_cross_verifier_0600_symlink_and_corrupt_report_behavior(self) -> None:
        cr_py = _load_compat_report_py()
        rs_full = COMPAT_REPORT_RS.read_text(encoding="utf-8")

        # Confirm Rust unit tests cover preview redaction, 0600/symlink/dev refusal, and recovery banners.
        for fn_name in (
            "fn preview_emits_exact_v1_schema_and_redacts_pii()",
            "fn save_refuses_without_opt_in_and_refuses_symlinks_and_dev()",
            "fn inspect_and_recovery_banner_handle_corrupt_symlink_and_unwritable_paths()",
        ):
            self.assertIn(fn_name, rs_full, f"compat_report.rs missing unit test {fn_name}")

        # Exercise compat_report.py's live verifier on a payload matching build_report_preview() exactly.
        sample_payload = {
            "schema": "wcos-compat-report-v1",
            "app_id": "sqlitebrowser-3.13.1-x86",
            "app_version": "3.13.1",
            "wcos_version": "wcos-live",
            "wine_version": "wine-offline",
            "gpu_tier": "Desktop-only",
            "observed_status": "unstable",
            "failed_checks": [],
            "alternative_installed": True,
            "comment": "Crashed opening [REDACTED-PATH] for [REDACTED-EMAIL] from [REDACTED-IP]",
        }
        with tempfile.TemporaryDirectory(prefix="wcos-compat-report-contract-") as td:
            root = pathlib.Path(td)
            valid_path = root / "valid.json"
            valid_path.write_text(json.dumps(sample_payload, indent=2) + "\n", encoding="utf-8")
            os.chmod(valid_path, 0o600)
            self.assertEqual(stat.S_IMODE(valid_path.stat().st_mode), 0o600)

            verified, findings = cr_py.load_and_verify_report_file(valid_path)
            self.assertIsNotNone(verified)
            self.assertEqual(findings, [], f"Valid wcos-compat-report-v1 failed verification: {findings}")

            # Symlink target must be rejected fail-closed.
            sym_path = root / "symlink.json"
            sym_path.symlink_to(valid_path)
            sym_verified, sym_findings = cr_py.load_and_verify_report_file(sym_path)
            self.assertIsNone(sym_verified)
            self.assertTrue(sym_findings, "Symlink report path must be rejected")

            # Corrupt JSON must be rejected fail-closed.
            corrupt_path = root / "corrupt.json"
            corrupt_path.write_text("{corrupt", encoding="utf-8")
            os.chmod(corrupt_path, 0o600)
            corrupt_verified, corrupt_findings = cr_py.load_and_verify_report_file(corrupt_path)
            self.assertIsNone(corrupt_verified)
            self.assertTrue(corrupt_findings, "Corrupt report JSON must be rejected")

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        for path in (COMPAT_REPORT_RS, CENTER_RS, this_file):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{path.name} missing MPL-2.0 SPDX")

        for rs_path in (COMPAT_REPORT_RS, CENTER_RS):
            src = rs_path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\bunsafe\b", src), f"{rs_path.name} must contain zero unsafe code")
            for forbidden in ("std::net", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, src, f"{rs_path.name} contains forbidden network token {forbidden!r}")

        tree = ast.parse(this_file.read_text(encoding="utf-8"), filename=str(this_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
