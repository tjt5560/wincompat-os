#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative contract verifying /root! and /root? PII scrubbing and /rootfs + /root-cert.pem preservation across all 42 Compat Python and shell scrubbers."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

PY_TARGETS = [
    REPO_ROOT / "compat" / "apps" / "app_installer.py",
    REPO_ROOT / "compat" / "apps" / "compat_cli.py",
    REPO_ROOT / "compat" / "apps" / "compat_gate.py",
    REPO_ROOT / "compat" / "apps" / "compat_profile.py",
    REPO_ROOT / "compat" / "apps" / "compat_report.py",
    REPO_ROOT / "compat" / "apps" / "compat_system_check.py",
    REPO_ROOT / "compat" / "apps" / "controller_launch.py",
    REPO_ROOT / "compat" / "apps" / "crash_explainer.py",
    REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py",
    REPO_ROOT / "compat" / "apps" / "desktop" / "guest_npp.py",
    REPO_ROOT / "compat" / "apps" / "desktop" / "npp_desktop_test.py",
    REPO_ROOT / "compat" / "apps" / "desktop_metadata.py",
    REPO_ROOT / "compat" / "apps" / "feedback_triage.py",
    REPO_ROOT / "compat" / "apps" / "gen_compat_center.py",
    REPO_ROOT / "compat" / "apps" / "gpu_tiers.py",
    REPO_ROOT / "compat" / "apps" / "prefix_undo.py",
    REPO_ROOT / "compat" / "apps" / "setup_manifest.py",
    REPO_ROOT / "compat" / "apps" / "shader_cache.py",
    REPO_ROOT / "compat" / "apps" / "tester_bundle.py",
    REPO_ROOT / "compat" / "apps" / "triage_bridge.py",
    REPO_ROOT / "compat" / "apps" / "wayland_readiness.py",
    REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py",
    REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "watch_opens.py",
    REPO_ROOT / "compat" / "launcher" / "installer_preflight.py",
    REPO_ROOT / "compat" / "launcher" / "live_compat_check.py",
    REPO_ROOT / "compat" / "launcher" / "phase5_compat_preflight.py",
    REPO_ROOT / "compat" / "launcher" / "profile_bridge.py",
    REPO_ROOT / "compat" / "launcher" / "wcos-open",
    REPO_ROOT / "compat" / "launcher" / "wcos-run",
    REPO_ROOT / "compat" / "launcher" / "wcos-run-helper",
    REPO_ROOT / "compat" / "launcher" / "wcos-scan-step",
    REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_firstboot.py",
    REPO_ROOT / "compat" / "launcher" / "wcos_scan.py",
    REPO_ROOT / "compat" / "peloader" / "tools" / "corpus_coverage.py",
]

SH_TARGETS = [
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


def _load_mod(name: str, path: pathlib.Path):
    if path.suffix == ".py":
        spec = importlib.util.spec_from_file_location(name, str(path))
    else:
        loader = importlib.machinery.SourceFileLoader(name, str(path))
        spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _extract_fn(path: pathlib.Path, fn_name: str) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.startswith(f"{fn_name}()")), None)
    assert start is not None, f"{fn_name}() not found in {path}"
    body = []
    for ln in lines[start:]:
        body.append(ln)
        if ln.strip() == "}":
            break
    return "\n".join(body) + "\n"


def _cases() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    r, R = "/" + "root", "/" + "ROOT"
    pii = [
        ("exclaim", f"err {r}!"),
        ("exclaim_upper", f"err {R}!"),
        ("question", f"err {r}?"),
        ("question_upper", f"err {R}?"),
        ("exclaim_inline", f"err {r}! next"),
        ("question_inline", f"err {r}? next"),
        ("subpath", f"err {R}/sampleuser/app.exe next"),
    ]
    keep = [
        ("rootfs_bare", "mounted /" + "rootfs ok"),
        ("rootfs_subpath", "mounted /" + "rootfs/etc/os-release ok"),
        ("root_cert", "loaded /" + "root-cert.pem ok"),
    ]
    return pii, keep


class TestCompatAll42ScrubbersExclaimQuestionRootPii(unittest.TestCase):
    def test_01_all_35_python_scrubbers_redact_exclaim_question_and_preserve_rootfs(self) -> None:
        pii, keep = _cases()
        tokens = ("/<user-dir>", "<user-path>", "[REDACTED-PATH]", "/home/<user>", "<user>")
        for idx, path in enumerate(PY_TARGETS):
            mod = _load_mod(f"compat_eq_{idx}_{path.stem.replace('-', '_')}", path)
            fns = [
                (name, getattr(mod, name))
                for name in ("_scrub_user_path", "_scrub_user_paths", "scrub_pii", "redact_text")
                if callable(getattr(mod, name, None))
            ]
            self.assertTrue(fns, f"no scrubber found in {path}")
            for fname, fn in fns:
                for lbl, sample in pii:
                    out = fn(sample)
                    self.assertNotIn("/root", out.casefold(), f"{path.name}.{fname} {lbl}: {out}")
                    self.assertNotIn("sampleuser", out.casefold(), f"{path.name}.{fname} {lbl}: {out}")
                    self.assertTrue(any(t in out for t in tokens), f"{path.name}.{fname} {lbl}: {out}")
                for lbl, sample in keep:
                    self.assertEqual(fn(sample), sample, f"{path.name}.{fname} mangled {lbl}")

    def test_02_all_7_shell_scrubbers_and_inline_python_redact_exclaim_question(self) -> None:
        pii, keep = _cases()
        for path, fn_name, spdx in SH_TARGETS:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(f"SPDX-License-Identifier: {spdx}", head, str(path))
            chk = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, env=_clean_env(), check=False)
            self.assertEqual(chk.returncode, 0, f"bash -n failed for {path}: {chk.stderr}")
            fn_def = _extract_fn(path, fn_name)
            for lbl, sample in pii:
                proc = subprocess.run(
                    ["bash", "-c", fn_def + f'{fn_name} "$1"\n', "scrub-harness", sample],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=True,
                )
                self.assertNotIn("/root", proc.stdout.casefold(), f"{path.name} {lbl}: {proc.stdout}")
                self.assertIn("/<user-dir>", proc.stdout, f"{path.name} {lbl}: {proc.stdout}")
            for lbl, sample in keep:
                proc = subprocess.run(
                    ["bash", "-c", fn_def + f'{fn_name} "$1"\n', "scrub-harness", sample],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=True,
                )
                self.assertEqual(proc.stdout, sample, f"{path.name} mangled {lbl}: {proc.stdout}")

        txt = (REPO_ROOT / "compat" / "apps" / "fetch-apps.sh").read_text(encoding="utf-8")
        m = re.search(r'_USER_PATH_RE\s*=\s*re\.compile\(\n\s*r"([^"]+)"\s*,\n\s*re\.IGNORECASE,\n\)', txt)
        self.assertIsNotNone(m)
        pat = re.compile(m.group(1), re.IGNORECASE)
        for lbl, sample in pii:
            self.assertNotIn("/root", pat.sub("/<user-dir>", sample).casefold(), lbl)
        for lbl, sample in keep:
            self.assertEqual(pat.sub("/<user-dir>", sample), sample, lbl)


if __name__ == "__main__":
    unittest.main()
