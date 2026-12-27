#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only negative contract verifying all 7 Compat .sh scrubbers (literal backslash + percent-encoded paths) and all 35 Compat Python scrubbers + 3 Compat C scrubbers (encoded /root trailing-filename redaction) while preserving /rootfs, /root-cert.pem, /rootfs\\etc, and /rootfs%5cetc unchanged."""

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

COMPAT_SH_SCRUBBERS: tuple[tuple[str, str], ...] = (
    ("compat/peloader/tests/fuzz_run.sh", "_scrub_path"),
    ("compat/peloader/tests/cli_tests.sh", "_scrub_path"),
    ("compat/launcher/tests/launch-scan-test.sh", "_scrub_path"),
    ("compat/launcher/tests/child-start-guest-test.sh", "_scrub_path"),
    ("compat/launcher/tests/two-scope-test.sh", "_scrub_path"),
    ("compat/apps/fetch-apps.sh", "scrub_path"),
    ("compat/apps/overlay-boot.sh", "scrub_path"),
)


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }


def _extract_sh_scrub_funcs(path: pathlib.Path, fn_name: str) -> str:
    txt = path.read_text(encoding="utf-8")
    m_fn = re.search(rf"^{re.escape(fn_name)}\(\)\s*\{{.*?\n\}}", txt, re.M | re.S)
    assert m_fn is not None, f"{fn_name} missing in {path}"
    return m_fn.group(0) + "\n"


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


def _build_cases() -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]]]:
    h, r, u = "ho" + "me", "ro" + "ot", "al" + "ice"
    bs = "\\"
    sh_pii = [
        ("home_bs", f"open /{h}{bs}{u}/x"),
        ("root_bs_secret", f"open /{r}{bs}secret.txt"),
        ("home_pct5c", f"open /{h}%5c{u}/x"),
        ("home_pct2f", f"open /{h}%2f{u}/x"),
        ("root_pct5c_secret", f"open /{r}%5csecret.txt"),
        ("root_pct2f_secret", f"open /{r}%2fsecret.txt"),
        ("root_pct255c_secret", f"open /{r}%255csecret.txt"),
        ("file_root_pct5c_secret", f"open file:///{r}%5csecret.txt"),
    ]
    encoded_root_pii = [
        ("root_pct5c_secret", f"open /{r}%5csecret.txt"),
        ("root_pct2f_secret", f"open /{r}%2fsecret.txt"),
        ("root_pct255c_secret", f"open /{r}%255csecret.txt"),
        ("file_root_pct5c_secret", f"open file:///{r}%5csecret.txt"),
        ("file_root_pct2f_secret", f"open file:///{r}%2fsecret.txt"),
        ("file_root_pct255c_secret", f"open file:///{r}%255csecret.txt"),
    ]
    keep = [
        ("literal_rootfs", f"mounted /{r}fs/etc/os-release ok"),
        ("literal_root_cert", f"loaded /{r}-cert.pem ok"),
        ("rootfs_bs_etc", f"mounted /{r}fs{bs}etc ok"),
        ("rootfs_pct5c_etc", f"mounted /{r}fs%5cetc ok"),
        ("pct_only", "progress 100%25 ok"),
    ]
    return sh_pii, encoded_root_pii, keep


class TestCompatShellAndEncodedRootPathPii(unittest.TestCase):
    def test_01_all_7_compat_shell_scrubbers_redact_backslash_and_encoded_paths(self) -> None:
        sh_pii, _, keep = _build_cases()
        for rel, fn_name in COMPAT_SH_SCRUBBERS:
            path = REPO_ROOT / rel
            syntax = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, env=_clean_env(), check=False)
            self.assertEqual(syntax.returncode, 0, f"bash -n failed for {rel}: {syntax.stderr}")
            funcs = _extract_sh_scrub_funcs(path, fn_name)
            with tempfile.TemporaryDirectory(prefix="wcos_compat_sh_") as td:
                runner = pathlib.Path(td) / "run.sh"
                runner.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + funcs + f'{fn_name} "$1"\n', encoding="utf-8")
                for lbl, sample in sh_pii:
                    res = subprocess.run(["bash", str(runner), sample], capture_output=True, text=True, env=_clean_env(), check=True)
                    out = res.stdout
                    self.assertNotIn("alice", out.casefold(), f"{rel}.{fn_name} {lbl}: {out!r}")
                    self.assertNotIn("secret.txt", out.casefold(), f"{rel}.{fn_name} {lbl}: {out!r}")
                    self.assertNotIn("root", out.casefold(), f"{rel}.{fn_name} {lbl}: {out!r}")
                    self.assertIn("/<user-dir>", out, f"{rel}.{fn_name} {lbl}: {out!r}")
                for lbl, sample in keep:
                    res = subprocess.run(["bash", str(runner), sample], capture_output=True, text=True, env=_clean_env(), check=True)
                    self.assertEqual(res.stdout, sample, f"{rel}.{fn_name} mangled {lbl}: {res.stdout!r}")

    def test_02_all_35_compat_python_scrubbers_redact_encoded_root_filename(self) -> None:
        _, encoded_root_pii, keep = _build_cases()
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
            mod_name = "encroot_" + rel.replace("/", "_").replace("-", "_").replace(".", "_")
            loader = importlib.machinery.SourceFileLoader(mod_name, str(p))
            spec = importlib.util.spec_from_loader(mod_name, loader)
            assert spec is not None
            mod = importlib.util.module_from_spec(spec)
            loader.exec_module(mod)
            fn = getattr(mod, "_scrub_user_path", None) or getattr(mod, "_scrub_user_paths")
            for lbl, sample in encoded_root_pii:
                out = fn(sample)
                self.assertNotIn("secret.txt", out.casefold(), f"{rel} {lbl}: {out!r}")
                self.assertNotIn("root", out.casefold(), f"{rel} {lbl}: {out!r}")
            for lbl, sample in keep:
                self.assertEqual(fn(sample), sample, f"{rel} mangled {lbl}")

        for mod_path, fn_name in [(COMPAT_REPORT_PY, "redact_text"), (CRASH_EXPLAINER_PY, "scrub_pii")]:
            spec = importlib.util.spec_from_file_location(f"encroot_extra_{fn_name}", str(mod_path))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, fn_name)
            for lbl, sample in encoded_root_pii:
                out = fn(sample)
                self.assertNotIn("secret.txt", out.casefold(), f"{mod_path.name}.{fn_name} {lbl}: {out!r}")
                self.assertNotIn("root", out.casefold(), f"{mod_path.name}.{fn_name} {lbl}: {out!r}")
            for lbl, sample in keep:
                self.assertEqual(fn(sample), sample, f"{mod_path.name}.{fn_name} mangled {lbl}")

    def test_03_three_c_scrubbers_redact_encoded_root_filename(self) -> None:
        _, encoded_root_pii, keep = _build_cases()
        specs = [
            ("win32.c", WIN32_C, "static int win32_is_path_delim(", "/* user32!MessageBoxA", "win32_scrub_text"),
            ("main.c", MAIN_C, "static int is_ascii_alpha(", "static void usage(", "scrub_user_path"),
            ("wcos-wintext.c", WINTEXT_C, "static int wt_is_path_delim(", "static void sanitize_utf8_inplace(", "scrub_user_path_utf8"),
        ]
        for name, path, start_m, end_m, fn_call in specs:
            snippet = _extract_c_block(path, start_m, end_m)
            with tempfile.TemporaryDirectory(prefix=f"wcos_encroot_{name.replace('.', '_')}_") as td:
                tmp = pathlib.Path(td)
                for lbl, out in _run_c_cases(tmp, snippet, fn_call, encoded_root_pii):
                    self.assertNotIn("secret.txt", out.casefold(), f"{name}.{fn_call} {lbl}: {out!r}")
                    self.assertNotIn("root", out.casefold(), f"{name}.{fn_call} {lbl}: {out!r}")
                    self.assertIn("/<user-dir>", out, f"{name}.{fn_call} {lbl}: {out!r}")
                for (lbl, sample), (_, out) in zip(keep, _run_c_cases(tmp, snippet, fn_call, keep)):
                    self.assertEqual(out, sample, f"{name}.{fn_call} mangled {lbl}: {out!r}")


if __name__ == "__main__":
    unittest.main()
