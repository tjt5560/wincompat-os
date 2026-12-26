#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract tests for
compat/apps/compat_report.py and compat/apps/compat_system_check.py.

Verifies:
  1. Zero network imports and MPL-2.0 SPDX headers in both modules.
  2. compat_report.py:
     - Clean HOME=/nonexistent baseline preview with PII/host-path/secret
       scrubbing, fail-closed opt-in gate (--write without --opt-in), mode 0600
       atomic export with --opt-in, and passing verify.
     - Fail-closed verify on missing, truncated, invalid-UTF-8, duplicate-key,
       NaN/Infinity, unknown-schema, extra-key, unredacted-PII, oversized,
       symlinked-file, symlinked-parent, traversal, system-path, and
       NUL/control-char paths.
     - Fail-closed --write --opt-in on traversal, symlinked file (sentinel
       untouched), symlinked parent, directory target, /proc & /dev paths, and
       NUL/control-char paths, with user-path scrubbing on stderr.
  3. compat_system_check.py:
     - Clean HOME=/nonexistent baseline (--json --out) writing mode 0600 JSON
       with zero temp-file residue and zero raw host-path leaks, plus direct
       PII/user-path scrubbing checks on _redact_path/_scrub_user_path.
     - Fail-closed checks on malformed/corrupt/duplicate-key/NaN/symlinked/
       missing/traversal/system-path --hwcheck-report, raw-Wine & unsafe
       --binfmt-conf / --binfmt-entry, non-socket & symlinked --wayland-socket,
       and unsafe/missing --peload / --sample-pe.
     - Fail-closed --out (rc=2) on traversal, symlinked file (sentinel
       untouched), symlinked parent, directory target, /proc & /dev paths, and
       NUL/control-char paths.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"
COMPAT_SYSCHK = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
    "xmlrpc",
    "paramiko",
})

HOST_HOME_PREFIX = "/home/" + "box"


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )


def _valid_report_payload() -> dict[str, Any]:
    return {
        "schema": "wcos-compat-report-v1",
        "app_id": "7zip-24.09-x64",
        "app_version": "24.09",
        "wcos_version": "0.1.0",
        "wine_version": "10.0",
        "gpu_tier": "virtual-kms",
        "observed_status": "works",
        "failed_checks": [],
        "alternative_installed": False,
        "comment": "Clean offline verification.",
    }


class TestCompatReportAndSystemCheckFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (COMPAT_REPORT, COMPAT_SYSCHK):
            self.assertTrue(script.is_file(), f"missing script: {script}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            tree = ast.parse(src, filename=str(script))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            forbidden = sorted(imported & FORBIDDEN_NET_IMPORTS)
            self.assertEqual(forbidden, [], f"{script.name} imports network modules: {forbidden}")

    def test_02_compat_report_negative_edge_cases_and_pii_scrubbing(self) -> None:
        mod = _load_module("_wcos_compat_report_neg_test", COMPAT_REPORT)
        synth_email = "tester" + "@" + "example.invalid"
        synth_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        synth_unix = "/home/" + "alice/secret/app.log"
        synth_win = "C:\\" + "Users\\alice\\Documents\\notes.txt"
        synth_ip = "192.0.2.42"
        synth_mac = "02:00:00:aa:bb:cc"
        synth_uuid = "12345678-1234-5678-1234-567812345678"
        noisy_comment = (
            f"Contact {synth_email} at {synth_ip} mac {synth_mac} id {synth_uuid} "
            f"path {synth_unix} win {synth_win} tok {synth_token}"
        )

        with tempfile.TemporaryDirectory(prefix="wcos-compat-report-neg-") as td:
            root = pathlib.Path(td)
            out_ok = root / "report.json"

            # 1. Preview scrubs all PII/host-path/secret patterns without writing
            r_prev = _run_py(
                COMPAT_REPORT,
                "preview",
                "--app-id",
                "7zip-24.09-x64",
                "--status",
                "works",
                "--gpu-tier",
                "virtual-kms",
                "--comment",
                noisy_comment,
            )
            self.assertEqual(r_prev.returncode, 0, r_prev.stderr)
            preview = json.loads(r_prev.stdout)
            for raw_secret in (synth_email, synth_token, synth_unix, synth_win, synth_ip, synth_mac, synth_uuid):
                self.assertNotIn(raw_secret, r_prev.stdout)
            self.assertIn("[REDACTED-EMAIL]", preview["comment"])
            self.assertIn("[REDACTED-IP]", preview["comment"])
            self.assertIn("[REDACTED-MAC]", preview["comment"])
            self.assertIn("[REDACTED-PATH]", preview["comment"])
            self.assertIn("[REDACTED-TOKEN]", preview["comment"])
            self.assertFalse(out_ok.exists())

            # 2. --write without --opt-in fails closed (rc=2, no file created)
            r_no_opt = _run_py(
                COMPAT_REPORT,
                "preview",
                "--app-id",
                "7zip-24.09-x64",
                "--status",
                "works",
                "--write",
                str(out_ok),
            )
            self.assertEqual(r_no_opt.returncode, 2)
            self.assertFalse(out_ok.exists())

            # 3. --write WITH --opt-in succeeds (mode 0600) and verify passes
            r_opt = _run_py(
                COMPAT_REPORT,
                "preview",
                "--app-id",
                "7zip-24.09-x64",
                "--status",
                "works",
                "--gpu-tier",
                "virtual-kms",
                "--comment",
                noisy_comment,
                "--write",
                str(out_ok),
                "--opt-in",
            )
            self.assertEqual(r_opt.returncode, 0, r_opt.stderr)
            self.assertTrue(out_ok.is_file())
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
            r_ver_ok = _run_py(COMPAT_REPORT, "verify", str(out_ok))
            self.assertEqual(r_ver_ok.returncode, 0, r_ver_ok.stderr)

            # 4. Malformed / corrupt / duplicate-key / NaN / oversized / PII verify inputs fail closed
            missing_p = root / "does_not_exist.json"
            trunc_p = root / "trunc.json"
            trunc_p.write_text('{"schema": "wcos-compat-report-v1"', encoding="utf-8")

            bad_utf8_p = root / "bad_utf8.json"
            bad_utf8_p.write_bytes(b"\xff\xfe\xfd")

            dup_key_p = root / "dup_key.json"
            base_body = json.dumps(_valid_report_payload())
            dup_key_p.write_text('{"schema": "wcos-compat-report-v1", ' + base_body[1:], encoding="utf-8")

            nan_p = root / "nan.json"
            nan_p.write_text(
                base_body.replace('"alternative_installed": false', '"alternative_installed": NaN'),
                encoding="utf-8",
            )

            bad_schema = _valid_report_payload()
            bad_schema["schema"] = "wcos-compat-report-v999"
            bad_schema_p = root / "bad_schema.json"
            bad_schema_p.write_text(json.dumps(bad_schema), encoding="utf-8")

            extra_key = _valid_report_payload()
            extra_key["unexpected_field"] = "nope"
            extra_key_p = root / "extra_key.json"
            extra_key_p.write_text(json.dumps(extra_key), encoding="utf-8")

            pii_leak = _valid_report_payload()
            pii_leak["comment"] = f"leaked {synth_email}"
            pii_leak_p = root / "pii_leak.json"
            pii_leak_p.write_text(json.dumps(pii_leak), encoding="utf-8")

            oversized_p = root / "oversized.json"
            oversized_p.write_bytes(b"{" + b" " * (mod.MAX_REPORT_BYTES + 128) + b"}")

            sym_file = root / "sym_report.json"
            sym_file.symlink_to(out_ok)

            real_dir = root / "real_dir"
            real_dir.mkdir()
            (real_dir / "nested.json").write_text(json.dumps(_valid_report_payload()), encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            for bad_input in (
                missing_p,
                trunc_p,
                bad_utf8_p,
                dup_key_p,
                nan_p,
                bad_schema_p,
                extra_key_p,
                pii_leak_p,
                oversized_p,
                sym_file,
                sym_dir / "nested.json",
                root / ".." / "escape.json",
                pathlib.Path("/proc/version"),
                pathlib.Path("/dev/null"),
            ):
                r_bad = _run_py(COMPAT_REPORT, "verify", str(bad_input))
                self.assertEqual(r_bad.returncode, 1, f"expected rc=1 for verify {bad_input}, got {r_bad.returncode}")

            # NUL byte path via Python API and control-char/whitespace via CLI
            data_nul, findings_nul = mod.load_and_verify_report_file(pathlib.Path(str(root) + "/bad\x00.json"))
            self.assertIsNone(data_nul)
            self.assertTrue(findings_nul)

            r_ctrl = _run_py(COMPAT_REPORT, "verify", str(root / "bad\x07.json"))
            self.assertEqual(r_ctrl.returncode, 2)

            # 5. Unsafe --write --opt-in output paths fail closed with sentinel untouched
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_ME_INTACT", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            dir_target = root / "dir_target"
            dir_target.mkdir()
            escaped = root.parent / f"wcos-escaped-report-{os.getpid()}.json"

            for unsafe_out in (
                root / ".." / escaped.name,
                sym_out,
                sym_dir / "out.json",
                dir_target,
                pathlib.Path("/proc/self/wcos_report_test.json"),
                pathlib.Path("/dev/null"),
                pathlib.Path(str(root / "ctrl\x07.json")),
                pathlib.Path("   "),
            ):
                r_out = _run_py(
                    COMPAT_REPORT,
                    "preview",
                    "--app-id",
                    "7zip-24.09-x64",
                    "--status",
                    "works",
                    "--write",
                    str(unsafe_out),
                    "--opt-in",
                )
                self.assertEqual(r_out.returncode, 2, f"expected rc=2 for --write {unsafe_out!r}")

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME_INTACT")
            self.assertFalse(escaped.exists())

            # NUL byte output path via Python API
            with self.assertRaises(ValueError):
                mod.export_opt_in_report(
                    _valid_report_payload(),
                    pathlib.Path(str(root) + "/out\x00.json"),
                    opt_in=True,
                )

            # Scrubbing check: synthetic /home/<user> path in error output is scrubbed
            r_home_err = _run_py(
                COMPAT_REPORT,
                "preview",
                "--app-id",
                "7zip-24.09-x64",
                "--status",
                "works",
                "--write",
                "/home/" + "alice/../escape.json",
                "--opt-in",
            )
            self.assertEqual(r_home_err.returncode, 2)
            self.assertNotIn("/home/" + "alice", r_home_err.stderr)
            self.assertIn("/<user-dir>", r_home_err.stderr)

    def test_03_compat_system_check_negative_edge_cases_and_scrubbing(self) -> None:
        mod = _load_module("_wcos_compat_syschk_neg_test", COMPAT_SYSCHK)

        # Direct scrubbing invariants
        self.assertNotIn("alice", mod._scrub_user_path("/home/" + "alice/file.json"))
        self.assertNotIn("alice", mod._scrub_user_path("C:\\" + "Users\\alice\\file.json"))
        self.assertNotIn("alice", mod._redact_path("/home/" + "alice/sub/socket") or "")
        self.assertNotIn("alice", mod._redact_path("/run/media/alice/usb/report.json") or "")

        with tempfile.TemporaryDirectory(prefix="wcos-compat-syschk-neg-") as td:
            root = pathlib.Path(td)

            # Prepare valid minimal temp fixtures for baseline
            good_hw = root / "hwcheck_good.json"
            good_hw.write_text(
                json.dumps({"tier": "virtual-kms", "gpus": [{"vendor": "virtio", "driver": "virtio_gpu"}]}),
                encoding="utf-8",
            )
            good_binfmt = root / "wcos-wine.conf"
            good_binfmt.write_text(":wcos-wine:M::MZ::/usr/bin/wcos-run:F\n", encoding="utf-8")
            out_ok = root / "syschk_out.json"

            # 1. Clean offline baseline under HOME=/nonexistent with atomic 0600 --out
            r_base = _run_py(
                COMPAT_SYSCHK,
                "--json",
                "--hwcheck-report",
                str(good_hw),
                "--binfmt-conf",
                str(good_binfmt),
                "--out",
                str(out_ok),
            )
            self.assertIn(r_base.returncode, (0, 1), r_base.stderr)
            rep = json.loads(r_base.stdout)
            self.assertEqual(rep["schema_version"], "1")
            self.assertEqual(rep["component"], "compat")
            self.assertEqual([c["id"] for c in rep["checks"]], [
                "wine_binfmt",
                "wayland_display",
                "gpu_tier",
                "peloader_sanity",
            ])
            self.assertTrue(out_ok.is_file())
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
            self.assertEqual(list(root.glob(".*.tmp.*")), [])
            self.assertNotIn(HOST_HOME_PREFIX, r_base.stdout)
            self.assertNotIn(HOST_HOME_PREFIX, out_ok.read_text(encoding="utf-8"))

            # 2. Malformed / corrupt / duplicate-key / NaN / symlinked / traversal /proc hwcheck reports fail closed
            trunc_hw = root / "hw_trunc.json"
            trunc_hw.write_text('{"tier": "Full"', encoding="utf-8")
            dup_hw = root / "hw_dup.json"
            dup_hw.write_text('{"tier": "Full", "tier": "Unsupported", "gpus": []}', encoding="utf-8")
            nan_hw = root / "hw_nan.json"
            nan_hw.write_text('{"tier": "Full", "score": NaN, "gpus": []}', encoding="utf-8")
            sym_hw = root / "hw_sym.json"
            sym_hw.symlink_to(good_hw)

            for bad_hw in (
                root / "hw_missing.json",
                trunc_hw,
                dup_hw,
                nan_hw,
                sym_hw,
                root / ".." / "hw.json",
                pathlib.Path("/proc/version"),
            ):
                chk = mod._check_gpu_tier(hwcheck_report=str(bad_hw))
                self.assertEqual(chk["status"], "fail", f"expected gpu_tier fail for {bad_hw}, got {chk}")

            # 3. Unsafe / raw-Wine binfmt_conf & binfmt_entry fail closed
            raw_wine_conf = root / "raw_wine.conf"
            raw_wine_conf.write_text(":wcos-wine:M::MZ::/usr/bin/wine:F\n", encoding="utf-8")
            sym_conf = root / "sym.conf"
            sym_conf.symlink_to(good_binfmt)

            for bad_conf in (raw_wine_conf, sym_conf, root / ".." / "b.conf", pathlib.Path("/proc/version")):
                chk = mod._check_wine_binfmt(binfmt_conf=str(bad_conf))
                self.assertEqual(chk["status"], "fail", f"expected wine_binfmt fail for conf {bad_conf}, got {chk}")

            raw_wine_entry = root / "raw_wine_entry"
            raw_wine_entry.write_text("enabled\ninterpreter /usr/bin/wine64\nmagic 4d5a\n", encoding="utf-8")
            sym_entry = root / "sym_entry"
            sym_entry.symlink_to(raw_wine_entry)
            for bad_entry in (raw_wine_entry, sym_entry, pathlib.Path("/proc/version")):
                chk = mod._check_wine_binfmt(binfmt_conf=str(good_binfmt), binfmt_entry=str(bad_entry))
                self.assertEqual(chk["status"], "fail", f"expected wine_binfmt fail for entry {bad_entry}, got {chk}")

            # 4. Unsafe / non-socket / symlinked wayland_socket fail closed
            reg_sock = root / "not_a_socket"
            reg_sock.write_text("plain file", encoding="utf-8")
            sym_sock = root / "sym_sock"
            sym_sock.symlink_to(reg_sock)
            for bad_sock in (reg_sock, sym_sock, root / ".." / "wl-0", pathlib.Path("/proc/version")):
                chk = mod._check_wayland_display(wayland_socket=str(bad_sock))
                self.assertEqual(chk["status"], "fail", f"expected wayland_display fail for {bad_sock}, got {chk}")

            # 5. Unsafe / symlinked / missing peload & sample_pe fail closed
            dummy_exe = root / "dummy.exe"
            dummy_exe.write_bytes(b"MZ" + b"\x00" * 16)
            sym_peload = root / "sym_peload"
            sym_peload.symlink_to(dummy_exe)
            for bad_pe_bin in (root / "missing_peload", sym_peload, root / ".." / "peload"):
                chk = mod._check_peloader_sanity(peload_bin=str(bad_pe_bin))
                self.assertEqual(chk["status"], "fail", f"expected peloader_sanity fail for {bad_pe_bin}, got {chk}")

            sym_sample = root / "sym_sample.exe"
            sym_sample.symlink_to(dummy_exe)
            for bad_sample in (sym_sample, root / ".." / "sample.exe"):
                chk = mod._check_peloader_sanity(sample_pe=str(bad_sample))
                self.assertEqual(chk["status"], "fail", f"expected peloader_sanity fail for sample {bad_sample}, got {chk}")

            # 6. Unsafe --out paths fail closed (rc=2) with sentinel untouched
            sentinel = root / "sentinel_syschk.txt"
            sentinel.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            real_sub = root / "real_sub"
            real_sub.mkdir()
            sym_dir = root / "sym_sub"
            sym_dir.symlink_to(real_sub)
            escaped = root.parent / f"wcos-escaped-syschk-{os.getpid()}.json"

            for unsafe_out in (
                root / ".." / escaped.name,
                sym_out,
                sym_dir / "out.json",
                real_sub,
                pathlib.Path("/proc/self/wcos_syschk_test.json"),
                pathlib.Path("/dev/null"),
                pathlib.Path(str(root / "ctrl\x07.json")),
                pathlib.Path("   "),
            ):
                r_bad_out = _run_py(
                    COMPAT_SYSCHK,
                    "--json",
                    "--hwcheck-report",
                    str(good_hw),
                    "--binfmt-conf",
                    str(good_binfmt),
                    "--out",
                    str(unsafe_out),
                )
                self.assertEqual(r_bad_out.returncode, 2, f"expected rc=2 for --out {unsafe_out!r}")

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")
            self.assertFalse(escaped.exists())

            # NUL byte --out path via Python API
            with self.assertRaises(mod.UnsafePathError):
                mod.write_report_atomic(str(root) + "/bad\x00.json", rep)

            # Synthetic /home/<user> path scrubbed from stderr on rejected --out
            r_home_out = _run_py(
                COMPAT_SYSCHK,
                "--json",
                "--hwcheck-report",
                str(good_hw),
                "--binfmt-conf",
                str(good_binfmt),
                "--out",
                "/home/" + "alice/../escape.json",
            )
            self.assertEqual(r_home_out.returncode, 2)
            self.assertNotIn("/home/" + "alice", r_home_out.stderr)


if __name__ == "__main__":
    unittest.main()
