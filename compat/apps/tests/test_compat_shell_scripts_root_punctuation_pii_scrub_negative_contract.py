#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract verifying punctuation-terminated bare /root PII scrubbing and /rootfs + /root-cert.pem preservation across all 7 Compat shell scripts."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

SCRIPTS = [
    (REPO_ROOT / "compat" / "apps" / "fetch-apps.sh", "scrub_path", "MPL-2.0"),
    (REPO_ROOT / "compat" / "apps" / "overlay-boot.sh", "scrub_path", "MPL-2.0"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "child-start-guest-test.sh", "_scrub_path", "MIT"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "launch-scan-test.sh", "_scrub_path", "MIT"),
    (REPO_ROOT / "compat" / "launcher" / "tests" / "two-scope-test.sh", "_scrub_path", "MIT"),
    (REPO_ROOT / "compat" / "peloader" / "tests" / "cli_tests.sh", "_scrub_path", "MPL-2.0"),
    (REPO_ROOT / "compat" / "peloader" / "tests" / "fuzz_run.sh", "_scrub_path", "MPL-2.0"),
]


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }


def _extract_fn(path: pathlib.Path, fn_name: str) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = None
    for i, ln in enumerate(lines):
        if ln.startswith(f"{fn_name}()"):
            start = i
            break
    assert start is not None, f"{fn_name}() not found in {path}"
    body = []
    for ln in lines[start:]:
        body.append(ln)
        if ln.strip() == "}":
            break
    return "\n".join(body) + "\n"


def _run_scrub(fn_def: str, fn_name: str, sample: str) -> str:
    script = fn_def + f'{fn_name} "$1"\n'
    proc = subprocess.run(
        ["bash", "-c", script, "scrub-harness", sample],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=True,
    )
    return proc.stdout


class TestCompatShellScriptsRootPunctuationPiiScrub(unittest.TestCase):
    def test_01_all_seven_scripts_syntax_headers_and_punctuation_root_scrub(self) -> None:
        r, R = "/" + "root", "/" + "ROOT"
        pii_cases = [
            ("bare_eos", f"err {r}"),
            ("bare_space", f"err {r} next"),
            ("period", f"err {r}."),
            ("period_upper", f"err {R}."),
            ("comma", f"err {r}, next"),
            ("semicolon", f"err {r}; next"),
            ("colon", f"err {r}:denied"),
            ("parens", f"err ({r}) next"),
            ("brackets", f"err [{r}] next"),
            ("subpath", f"err {R}/sampleuser/app.exe next"),
        ]
        preserve_cases = [
            ("rootfs_bare", "mounted /" + "rootfs ok"),
            ("rootfs_subpath", "mounted /" + "rootfs/etc/os-release ok"),
            ("root_cert", "loaded /" + "root-cert.pem ok"),
        ]

        for path, fn_name, spdx in SCRIPTS:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(f"SPDX-License-Identifier: {spdx}", head, str(path))

            chk = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, env=_clean_env(), check=False)
            self.assertEqual(chk.returncode, 0, f"bash -n failed for {path}: {chk.stderr}")

            fn_def = _extract_fn(path, fn_name)
            for label, sample in pii_cases:
                out = _run_scrub(fn_def, fn_name, sample)
                self.assertNotIn("/root", out.casefold(), f"{path.name} {label}: {out}")
                self.assertNotIn("sampleuser", out.casefold(), f"{path.name} {label}: {out}")
                self.assertIn("/<user-dir>", out, f"{path.name} {label}: {out}")
            for label, sample in preserve_cases:
                out = _run_scrub(fn_def, fn_name, sample)
                self.assertEqual(out, sample, f"{path.name} mangled {label}: {out}")

    def test_02_fetch_apps_inline_python_scrubber_preserves_rootfs_and_scrubs_punct(self) -> None:
        txt = (REPO_ROOT / "compat" / "apps" / "fetch-apps.sh").read_text(encoding="utf-8")
        m = re.search(r'_USER_PATH_RE\s*=\s*re\.compile\(\n\s*r"([^"]+)"\s*,\n\s*re\.IGNORECASE,\n\)', txt)
        self.assertIsNotNone(m, "inline _USER_PATH_RE missing in fetch-apps.sh")
        pat = re.compile(m.group(1), re.IGNORECASE)
        r, R = "/" + "root", "/" + "ROOT"
        for sample in (f"err {r}.", f"err {r}, next", f"err {r}; next", f"err ({r})", f"err [{r}]", f"err {R}/sampleuser/app.exe"):
            out = pat.sub("/<user-dir>", sample)
            self.assertNotIn("/root", out.casefold(), out)
            self.assertNotIn("sampleuser", out.casefold(), out)
        for keep in ("mounted /" + "rootfs/etc/os-release ok", "loaded /" + "root-cert.pem ok"):
            self.assertEqual(pat.sub("/<user-dir>", keep), keep)


if __name__ == "__main__":
    unittest.main()
