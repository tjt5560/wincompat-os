#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only negative contract compiling and running the 3 Compat C scrubbers (win32.c, main.c, wcos-wintext.c) to verify generalized bare /root boundaries and /rootfs + /root-cert.pem preservation."""

from __future__ import annotations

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


def _build_and_run_harness(tmp: pathlib.Path, snippet: str, fn_call: str, cases: list[tuple[str, str]]) -> list[tuple[str, str]]:
    harness = tmp / "harness.c"
    exe = tmp / "harness"
    code = (
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <strings.h>\n"
        "\n"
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
    results = []
    for label, sample in cases:
        proc = subprocess.run([str(exe), sample], capture_output=True, text=True, env=_clean_env(), check=True)
        results.append((label, proc.stdout))
    return results


class TestCompatCScrubbersRootGeneralizedBoundaryPii(unittest.TestCase):
    def test_01_all_three_c_scrubbers_generalize_root_boundary_and_preserve_rootfs(self) -> None:
        r, R = "/" + "root", "/" + "ROOT"
        pii_cases = [
            ("bare_eos", f"err {r}"),
            ("bare_space", f"err {r} next"),
            ("period", f"err {r}."),
            ("exclaim", f"err {r}!"),
            ("question", f"err {r}?"),
            ("comma", f"err {r}, next"),
            ("semicolon", f"err {r}; next"),
            ("colon", f"err {r}:denied"),
            ("rparen", f"err {r})"),
            ("rbracket", f"err {r}]"),
            ("rbrace", f"err {r}}}"),
            ("parens", f"err ({r}) next"),
            ("brackets", f"err [{r}] next"),
            ("braces", f"err {{{r}}} next"),
            ("amp", f"err {r}&ok"),
            ("eq", f"err {r}=1"),
            ("hash", f"err {r}#tag"),
            ("at", f"err {r}@host"),
            ("pct", f"err {r}%20"),
            ("plus", f"err {r}+1"),
            ("star", f"err {r}*"),
            ("tilde", f"err {r}~"),
            ("upper_exclaim", f"err {R}!"),
            ("subpath", f"err {R}/secret.txt next"),
        ]
        preserve_cases = [
            ("rootfs_bare", "mounted /" + "rootfs ok"),
            ("rootfs_subpath", "mounted /" + "rootfs/etc/os-release ok"),
            ("root_cert", "loaded /" + "root-cert.pem ok"),
            ("root_underscore", "loaded /" + "root_dir/item ok"),
        ]

        specs = [
            (
                "win32.c",
                WIN32_C,
                "static int win32_is_path_delim(",
                "/* user32!MessageBoxA",
                "win32_scrub_text",
            ),
            (
                "main.c",
                MAIN_C,
                "static int is_ascii_alpha(",
                "static void usage(",
                "scrub_user_path",
            ),
            (
                "wcos-wintext.c",
                WINTEXT_C,
                "static int wt_is_path_delim(",
                "static void sanitize_utf8_inplace(",
                "scrub_user_path_utf8",
            ),
        ]

        for name, path, start_m, end_m, fn_call in specs:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, name)
            snippet = _extract_c_block(path, start_m, end_m)
            with tempfile.TemporaryDirectory(prefix=f"wcos_c_scrub_{name.replace('.', '_')}_") as td:
                tmp = pathlib.Path(td)
                for label, out in _build_and_run_harness(tmp, snippet, fn_call, pii_cases):
                    self.assertNotIn("/root", out.casefold(), f"{name}.{fn_call} {label}: {out}")
                    self.assertIn("/<user-dir>", out, f"{name}.{fn_call} {label}: {out}")
                for (label, sample), (_, out) in zip(preserve_cases, _build_and_run_harness(tmp, snippet, fn_call, preserve_cases)):
                    self.assertEqual(out, sample, f"{name}.{fn_call} mangled {label}: {out}")


if __name__ == "__main__":
    unittest.main()
