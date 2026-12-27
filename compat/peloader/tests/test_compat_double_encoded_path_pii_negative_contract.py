#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only negative contract verifying double-encoded path separator and URI-encoded PII redaction across all 3 Compat C scrubbers and all 35 Compat Python scrubbers (including compat_report.redact_text and crash_explainer.scrub_pii) while preserving /rootfs, /root-cert.pem, their double-encoded forms, and 100%2525 ok unchanged."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
WIN32_C = REPO_ROOT / "compat" / "peloader" / "src" / "win32.c"
MAIN_C = REPO_ROOT / "compat" / "peloader" / "src" / "main.c"
WINTEXT_C = REPO_ROOT / "compat" / "apps" / "helpers" / "wcos-wintext.c"
COMPAT_REPORT_PY = REPO_ROOT / "compat" / "apps" / "compat_report.py"
CRASH_EXPLAINER_PY = REPO_ROOT / "compat" / "apps" / "crash_explainer.py"


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }


def _extract_c_block(path: pathlib.Path, start_marker: str, end_marker: str) -> str:
    txt = path.read_text(encoding="utf-8")
    i = txt.find(start_marker)
    assert i != -1, f"start marker {start_marker!r} not found in {path}"
    j = txt.find(end_marker, i)
    assert j != -1, f"end marker {end_marker!r} not found in {path}"
    return txt[i:j]


def _run_c_cases(tmp: pathlib.Path, snippet: str, fn_call: str, cases: list[tuple[str, str]]) -> list[tuple[str, str]]:
    harness = tmp / "harness.c"
    exe = tmp / "harness"
    code = (
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <strings.h>\n\n"
        + snippet
        + "\nint main(int argc, char **argv) {\n"
        "    if (argc != 2) return 2;\n"
        "    char out[512];\n"
        f"    {fn_call}(argv[1], out, sizeof(out));\n"
        "    fputs(out, stdout);\n"
        "    return 0;\n"
        "}\n"
    )
    harness.write_text(code, encoding="utf-8")
    comp = subprocess.run(
        ["gcc", "-Wall", "-Wextra", "-Werror", "-std=c11", "-D_POSIX_C_SOURCE=200809L", str(harness), "-o", str(exe)],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )
    assert comp.returncode == 0, f"gcc failed for {fn_call}: {comp.stderr}"
    out = []
    for lbl, sample in cases:
        proc = subprocess.run([str(exe), sample], capture_output=True, text=True, env=_clean_env(), check=True)
        out.append((lbl, proc.stdout))
    return out


def _build_cases() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    h, r = "ho" + "me", "ro" + "ot"
    u = "al" + "ice"
    pii_cases = [
        ("home_dbl_upper", f"open /{h}%252F{u}/x"),
        ("home_dbl_lower", f"open /{h}%252f{u}/x"),
        ("leading_dbl_home", f"open %252F{h}%252F{u}/x"),
        ("file_triple_dbl_r", "open file:///%2572oot/secret.txt"),
        ("file_localhost_dbl_r", "open file://localhost/%2572oot/secret.txt"),
        ("dbl_root_sub", f"open %252F{r}%252Fsecret.txt"),
    ]
    keep_cases = [
        ("literal_rootfs", f"mounted /{r}fs/etc/os-release ok"),
        ("literal_root_cert", f"loaded /{r}-cert.pem ok"),
        ("dbl_rootfs_prefix", f"mounted %252F{r}fs/etc/os-release ok"),
        ("dbl_file_rootfs", "open file:///%2572ootfs/etc/os-release"),
        ("dbl_root_cert", f"loaded %252F{r}-cert.pem ok"),
        ("dbl_file_root_cert", "open file:///%2572oot-cert.pem"),
        ("non_path_dbl_percent", "100%2525 ok"),
    ]
    return pii_cases, keep_cases


class TestCompatDoubleEncodedPathPii(unittest.TestCase):
    def test_01_three_c_scrubbers_redact_double_encoded_pii_and_preserve_rootfs(self) -> None:
        pii_cases, keep_cases = _build_cases()
        specs = [
            ("win32.c", WIN32_C, "static int win32_is_path_delim(", "/* user32!MessageBoxA", "win32_scrub_text"),
            ("main.c", MAIN_C, "static int is_ascii_alpha(", "static void usage(", "scrub_user_path"),
            ("wcos-wintext.c", WINTEXT_C, "static int wt_is_path_delim(", "static void sanitize_utf8_inplace(", "scrub_user_path_utf8"),
        ]
        for name, path, start_m, end_m, fn_call in specs:
            snippet = _extract_c_block(path, start_m, end_m)
            with tempfile.TemporaryDirectory(prefix=f"wcos_dbl_{name.replace('.', '_')}_") as td:
                tmp = pathlib.Path(td)
                for lbl, out in _run_c_cases(tmp, snippet, fn_call, pii_cases):
                    self.assertNotIn("alice", out.casefold(), f"{name}.{fn_call} {lbl}: {out}")
                    self.assertNotIn("/root", out.casefold(), f"{name}.{fn_call} {lbl}: {out}")
                    self.assertNotIn("%2572oot", out.casefold(), f"{name}.{fn_call} {lbl}: {out}")
                    self.assertIn("/<user-dir>", out, f"{name}.{fn_call} {lbl}: {out}")
                for (lbl, sample), (_, out) in zip(keep_cases, _run_c_cases(tmp, snippet, fn_call, keep_cases)):
                    self.assertEqual(out, sample, f"{name}.{fn_call} mangled {lbl}: {out}")

    def test_02_all_35_compat_python_scrubbers_redact_double_encoded_pii_and_preserve_rootfs(self) -> None:
        pii_cases, keep_cases = _build_cases()
        py_files: list[pathlib.Path] = []
        for p in sorted((REPO_ROOT / "compat").rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(REPO_ROOT))
            if "gate_installer" in rel or "/tests/" in rel or p.name.startswith("test_"):
                continue
            if p.suffix == ".py" or rel in {
                "compat/launcher/wcos-open",
                "compat/launcher/wcos-run",
                "compat/launcher/wcos-run-helper",
                "compat/launcher/wcos-scan-step",
            }:
                txt = p.read_text(encoding="utf-8", errors="replace")
                if re.search(r"^def\s+(_scrub_user_paths?)\s*\(", txt, re.M):
                    py_files.append(p)
        self.assertEqual(len(py_files), 35, f"Expected 35 Compat Python scrubbers, found {len(py_files)}")

        for p in py_files:
            rel = str(p.relative_to(REPO_ROOT))
            mod_name = "dbl_" + rel.replace("/", "_").replace("-", "_").replace(".", "_")
            loader = importlib.machinery.SourceFileLoader(mod_name, str(p))
            spec = importlib.util.spec_from_loader(mod_name, loader)
            assert spec is not None
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            fn = getattr(mod, "_scrub_user_path", None) or getattr(mod, "_scrub_user_paths")
            for lbl, sample in pii_cases:
                out = fn(sample)
                self.assertNotIn("alice", out.casefold(), f"{rel} {lbl}: {out}")
                self.assertNotIn("/root", out.casefold(), f"{rel} {lbl}: {out}")
                self.assertNotIn("%2572oot", out.casefold(), f"{rel} {lbl}: {out}")
            for lbl, sample in keep_cases:
                self.assertEqual(fn(sample), sample, f"{rel} mangled {lbl}")

        for mod_path, fn_name in [(COMPAT_REPORT_PY, "redact_text"), (CRASH_EXPLAINER_PY, "scrub_pii")]:
            spec = importlib.util.spec_from_file_location(f"dbl_extra_{fn_name}", str(mod_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, fn_name)
            for lbl, sample in pii_cases:
                out = fn(sample)
                self.assertNotIn("alice", out.casefold(), f"{mod_path.name}.{fn_name} {lbl}: {out}")
                self.assertNotIn("/root", out.casefold(), f"{mod_path.name}.{fn_name} {lbl}: {out}")
                self.assertNotIn("%2572oot", out.casefold(), f"{mod_path.name}.{fn_name} {lbl}: {out}")
            for lbl, sample in keep_cases:
                self.assertEqual(fn(sample), sample, f"{mod_path.name}.{fn_name} mangled {lbl}")


if __name__ == "__main__":
    unittest.main()
