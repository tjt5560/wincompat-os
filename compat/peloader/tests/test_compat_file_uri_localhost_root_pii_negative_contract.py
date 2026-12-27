#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only negative contract verifying file://localhost/root, file:///..., and //root/... PII redaction while preserving /rootfs and /root-cert.pem across all 3 Compat C scrubbers and compat_report.redact_text."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
WIN32_C = REPO_ROOT / "compat" / "peloader" / "src" / "win32.c"
MAIN_C = REPO_ROOT / "compat" / "peloader" / "src" / "main.c"
WINTEXT_C = REPO_ROOT / "compat" / "apps" / "helpers" / "wcos-wintext.c"
COMPAT_REPORT_PY = REPO_ROOT / "compat" / "apps" / "compat_report.py"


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


class TestCompatFileUriLocalhostRootPii(unittest.TestCase):
    def test_01_three_c_scrubbers_redact_file_localhost_and_preserve_rootfs(self) -> None:
        r, R, h = "/" + "root", "/" + "ROOT", "/" + "home"
        pii_cases = [
            ("file_localhost_root_sub", f"open file://localhost{r}/secret.txt"),
            ("file_localhost_root_bare", f"open file://localhost{r}"),
            ("file_LOCALHOST_ROOT_sub", f"open FILE://LOCALHOST{R}/secret.txt"),
            ("file_localhost_home_sub", f"open file://localhost{h}/alice/x"),
            ("file_triple_root_sub", f"open file://{r}/secret.txt"),
            ("file_triple_home_sub", f"open file://{h}/alice/x"),
            ("double_slash_root", f"open /{r}/secret.txt"),
            ("triple_slash_root", f"open //{r}/secret.txt"),
        ]
        keep_cases = [
            ("file_localhost_rootfs", "open file://localhost/" + "rootfs/etc/os-release"),
            ("file_triple_rootfs", "open file:///" + "rootfs/etc/os-release"),
            ("file_localhost_root_cert", "open file://localhost/" + "root-cert.pem"),
            ("bare_rootfs", "mounted /" + "rootfs/etc/os-release ok"),
            ("bare_root_cert", "loaded /" + "root-cert.pem ok"),
            ("tmp_root_control", "path /tmp" + r + " ok"),
        ]
        specs = [
            ("win32.c", WIN32_C, "static int win32_is_path_delim(", "/* user32!MessageBoxA", "win32_scrub_text"),
            ("main.c", MAIN_C, "static int is_ascii_alpha(", "static void usage(", "scrub_user_path"),
            ("wcos-wintext.c", WINTEXT_C, "static int wt_is_path_delim(", "static void sanitize_utf8_inplace(", "scrub_user_path_utf8"),
        ]
        for name, path, start_m, end_m, fn_call in specs:
            snippet = _extract_c_block(path, start_m, end_m)
            with tempfile.TemporaryDirectory(prefix=f"wcos_furi_{name.replace('.', '_')}_") as td:
                tmp = pathlib.Path(td)
                for lbl, out in _run_c_cases(tmp, snippet, fn_call, pii_cases):
                    self.assertNotIn("/root", out.casefold(), f"{name}.{fn_call} {lbl}: {out}")
                    self.assertNotIn("alice", out.casefold(), f"{name}.{fn_call} {lbl}: {out}")
                    self.assertIn("/<user-dir>", out, f"{name}.{fn_call} {lbl}: {out}")
                for (lbl, sample), (_, out) in zip(keep_cases, _run_c_cases(tmp, snippet, fn_call, keep_cases)):
                    self.assertEqual(out, sample, f"{name}.{fn_call} mangled {lbl}: {out}")

    def test_02_compat_report_redact_text_handles_file_uris_and_multi_slash_root(self) -> None:
        spec = importlib.util.spec_from_file_location("compat_report_furi", str(COMPAT_REPORT_PY))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        r, R, h = "/" + "root", "/" + "ROOT", "/" + "home"
        pii_cases = [
            f"see file://{r}",
            f"see file://{r}/secret.txt",
            f"see file://{h}/alice/x",
            f"see file://localhost{r}/secret.txt",
            f"see file://localhost{h}/alice/x",
            f"see FILE://LOCALHOST{R}/secret.txt",
            f"see /{r}/secret.txt",
            f"see //{r}/secret.txt",
        ]
        for sample in pii_cases:
            out = mod.redact_text(sample)
            self.assertNotIn("/root", out.casefold(), f"redact_text leaked: {sample} -> {out}")
            self.assertNotIn("alice", out.casefold(), f"redact_text leaked: {sample} -> {out}")
            self.assertIn("[REDACTED-PATH]", out, f"redact_text missing token: {sample} -> {out}")

        keep_cases = [
            "mounted /" + "rootfs/etc/os-release ok",
            "loaded /" + "root-cert.pem ok",
            "see file://localhost/" + "rootfs/etc/os-release",
            "see file:///" + "root-cert.pem",
            "see //" + "rootfs/etc/os-release",
        ]
        for sample in keep_cases:
            self.assertEqual(mod.redact_text(sample), sample, f"redact_text mangled: {sample}")


if __name__ == "__main__":
    unittest.main()
