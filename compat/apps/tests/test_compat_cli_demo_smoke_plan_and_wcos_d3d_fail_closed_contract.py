#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
- compat/apps/compat_cli.py
- compat/apps/demo_smoke_plan.py
- compat/launcher/wcos_d3d.py

Runs under HOME=/nonexistent with zero PYTHONPATH and zero network access,
verifying SPDX headers, zero network imports, clean baselines, fail-closed
exits/defaults, user-path scrubbing, and zero target mutation.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_CLI_PY = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
DEMO_SMOKE_PLAN_PY = REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py"
WCOS_D3D_PY = REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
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
    }
)


def _offline_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["LC_ALL"] = "C.UTF-8"
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".", 1)[0])
    return found


class TestCompatCliDemoSmokePlanAndWcosD3dFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (COMPAT_CLI_PY, DEMO_SMOKE_PLAN_PY, WCOS_D3D_PY):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing MPL-2.0 SPDX in {script.name}")
            imports = _top_level_imports(script)
            net_hits = sorted(imports & FORBIDDEN_NET_MODULES)
            self.assertEqual(net_hits, [], f"forbidden network imports in {script.name}: {net_hits}")

    def test_02_compat_cli_negative_edge_cases(self) -> None:
        # Clean HOME=/nonexistent baselines.
        r_s = _run_py(COMPAT_CLI_PY, "search", "7zip", "--json")
        self.assertEqual(r_s.returncode, 0, r_s.stderr)
        self.assertGreaterEqual(len(json.loads(r_s.stdout)), 1)

        r_a = _run_py(COMPAT_CLI_PY, "alternatives", "sqlite", "--json")
        self.assertEqual(r_a.returncode, 0, r_a.stderr)
        self.assertTrue(json.loads(r_a.stdout)["ok"])

        r_rep = _run_py(
            COMPAT_CLI_PY, "report", "--app", "putty-0.85", "--status", "works", "--comment", "clean"
        )
        self.assertEqual(r_rep.returncode, 0, r_rep.stderr)
        self.assertEqual(json.loads(r_rep.stdout)["schema"], "wcos-compat-report-v1")

        with tempfile.TemporaryDirectory(prefix="wcos-cli-neg-") as tmp:
            td = Path(tmp)
            sentinel = td / "sentinel.json"
            sentinel.write_text("SENTINEL_INTACT\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "cc.json").write_text('{"format": 1, "apps": []}\n', encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym.json"
            sym_file.symlink_to(sentinel)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            trunc = td / "trunc.json"
            trunc.write_text('{"format": 1, "apps": [', encoding="utf-8")
            bad_utf8 = td / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x80\x81")
            dup_key = td / "dup.json"
            dup_key.write_text('{"format": 1, "format": 2, "apps": []}\n', encoding="utf-8")
            nan_json = td / "nan.json"
            nan_json.write_text('{"format": NaN, "apps": []}\n', encoding="utf-8")
            unreadable = td / "mode0000.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(unreadable, 0o000)

            try:
                # search --compat-center fail-closed -> rc=2, no traceback.
                for label, bad_cc in (
                    ("missing", str(td / "missing.json")),
                    ("truncated", str(trunc)),
                    ("invalid_utf8", str(bad_utf8)),
                    ("dup_key", str(dup_key)),
                    ("nan", str(nan_json)),
                    ("symlink_file", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "cc.json")),
                    ("directory", str(real_dir)),
                    ("traversal", f"{td}/../compat_center.json"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.json"),
                ):
                    r = _run_py(COMPAT_CLI_PY, "--compat-center", bad_cc, "search", "7zip", "--json")
                    self.assertEqual(r.returncode, 2, f"search {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # check <bad_file> fail-closed -> rc=2, no traceback.
                for label, bad_exe in (
                    ("missing", str(td / "no.exe")),
                    ("directory", str(real_dir)),
                    ("symlink_file", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "cc.json")),
                    ("mode_0000", str(unreadable)),
                    ("traversal", f"{td}/../evil.exe"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.exe"),
                ):
                    r = _run_py(COMPAT_CLI_PY, "check", bad_exe)
                    self.assertEqual(r.returncode, 2, f"check {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # triage with zero inputs -> rc=2; triage --file with bad paths -> rc=2.
                r_t0 = _run_py(COMPAT_CLI_PY, "triage")
                self.assertEqual(r_t0.returncode, 2)
                self.assertNotIn("Traceback", r_t0.stderr)
                for bad_tf in (str(sym_file), f"{td}/../evil.exe", "/dev/null"):
                    r_tf = _run_py(COMPAT_CLI_PY, "triage", "--file", bad_tf)
                    self.assertEqual(r_tf.returncode, 2)
                    self.assertNotIn("Traceback", r_tf.stderr)

                # report --save without --opt-in refuses and does not write.
                no_opt = td / "no_optin.json"
                r_no = _run_py(
                    COMPAT_CLI_PY,
                    "report",
                    "--app",
                    "putty-0.85",
                    "--status",
                    "works",
                    "--save",
                    str(no_opt),
                )
                self.assertEqual(r_no.returncode, 2)
                self.assertFalse(no_opt.exists())

                # report --save <bad> --opt-in refuses with zero sentinel mutation.
                for label, bad_out in (
                    ("symlink_file", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "rep.json")),
                    ("directory", str(real_dir)),
                    ("readonly_parent", str(ro_dir / "rep.json")),
                    ("traversal", f"{td}/../rep.json"),
                    ("proc", "/proc/self/fd/1"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel/rep.json"),
                    ("ctrl_char", f"{td}/rep\x07.json"),
                ):
                    r = _run_py(
                        COMPAT_CLI_PY,
                        "report",
                        "--app",
                        "putty-0.85",
                        "--status",
                        "works",
                        "--save",
                        bad_out,
                        "--opt-in",
                    )
                    self.assertEqual(r.returncode, 2, f"report save {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)

                # manifest validate <bad> -> rc=2.
                for bad_m in (str(td / "no.json"), str(trunc), str(dup_key), str(nan_json), str(sym_file), f"{td}/../m.json", "/dev/null"):
                    r = _run_py(COMPAT_CLI_PY, "manifest", "validate", bad_m)
                    self.assertEqual(r.returncode, 2, f"manifest validate {bad_m}: expected rc=2, got {r.returncode}")
                    self.assertNotIn("Traceback", r.stderr)

                # triage-bundle <bad> -> rc=2 with sentinel untouched.
                for bad_tb in (str(td / "no.json"), str(trunc), str(dup_key), str(nan_json), str(sym_file), f"{td}/../tb.json"):
                    r = _run_py(COMPAT_CLI_PY, "triage-bundle", bad_tb, "--out-json", str(sym_file))
                    self.assertEqual(r.returncode, 2)
                    self.assertNotIn("Traceback", r.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "SENTINEL_INTACT\n")
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass

    def test_03_demo_smoke_plan_negative_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dsp-neg-") as tmp:
            td = Path(tmp)
            out_json = td / "plan.json"
            out_md = td / "plan.md"
            compat_list = td / "COMPATIBILITY_LIST.md"
            sentinel = td / "sentinel.txt"
            sentinel.write_text("KEEP_INTACT\n", encoding="utf-8")

            # Clean HOME=/nonexistent baseline + mode checks + roundtrip.
            r_ok = _run_py(
                DEMO_SMOKE_PLAN_PY,
                "--compat-center",
                str(COMPAT_CENTER_JSON),
                "--out-json",
                str(out_json),
                "--out-md",
                str(out_md),
                "--write-compat-list",
                str(compat_list),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_md.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(compat_list.stat().st_mode), 0o644)
            self.assertEqual(list(td.glob(".*.tmp.*")), [])
            plan = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(plan["schema"], "wcos-demo-smoke-plan-v1")

            r_chk = _run_py(
                DEMO_SMOKE_PLAN_PY,
                "--compat-center",
                str(COMPAT_CENTER_JSON),
                "--check-compat-list",
                str(compat_list),
            )
            self.assertEqual(r_chk.returncode, 0, r_chk.stderr)

            # Stale COMPATIBILITY_LIST.md fails closed -> rc=2.
            compat_list.write_text("# stale\n", encoding="utf-8")
            r_stale = _run_py(
                DEMO_SMOKE_PLAN_PY,
                "--compat-center",
                str(COMPAT_CENTER_JSON),
                "--check-compat-list",
                str(compat_list),
            )
            self.assertEqual(r_stale.returncode, 2)

            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "cc.json").write_text('{"format": 1, "apps": []}\n', encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_cc = td / "sym_cc.json"
            sym_cc.symlink_to(COMPAT_CENTER_JSON)
            sym_out = td / "sym_out"
            sym_out.symlink_to(sentinel)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            trunc = td / "trunc.json"
            trunc.write_text('{"format": 1, "apps": [', encoding="utf-8")
            bad_utf8 = td / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x80")
            dup_key = td / "dup.json"
            dup_key.write_text('{"format": 1, "format": 2, "apps": []}\n', encoding="utf-8")
            nan_json = td / "nan.json"
            nan_json.write_text('{"format": NaN, "apps": []}\n', encoding="utf-8")
            missing_alt = td / "missing_alt.json"
            missing_alt.write_text('{"format": 1, "apps": [{"id": "only-one", "status": "works"}]}\n', encoding="utf-8")
            unreadable = td / "mode0000.json"
            unreadable.write_text('{"format": 1, "apps": []}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                # Bad --compat-center inputs -> rc=2, zero output created.
                for label, bad_cc in (
                    ("missing", str(td / "missing.json")),
                    ("truncated", str(trunc)),
                    ("invalid_utf8", str(bad_utf8)),
                    ("dup_key", str(dup_key)),
                    ("nan", str(nan_json)),
                    ("missing_alt", str(missing_alt)),
                    ("mode_0000", str(unreadable)),
                    ("symlink_file", str(sym_cc)),
                    ("symlink_parent", str(sym_dir / "cc.json")),
                    ("directory", str(real_dir)),
                    ("traversal", f"{td}/../cc.json"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.json"),
                ):
                    r = _run_py(
                        DEMO_SMOKE_PLAN_PY,
                        "--compat-center",
                        bad_cc,
                        "--out-json",
                        str(td / "never.json"),
                    )
                    self.assertEqual(r.returncode, 2, f"cc {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertFalse((td / "never.json").exists())

                # Bad output/check targets -> rc=2, zero sentinel mutation.
                for flag in ("--out-json", "--out-md", "--write-compat-list", "--check-compat-list"):
                    for label, bad_t in (
                        ("symlink_file", str(sym_out)),
                        ("symlink_parent", str(sym_dir / "out")),
                        ("directory", str(real_dir)),
                        ("traversal", f"{td}/../out"),
                        ("proc", "/proc/version"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel/out"),
                        ("whitespace", "   "),
                        ("ctrl_char", f"{td}/out\x07"),
                    ):
                        r = _run_py(DEMO_SMOKE_PLAN_PY, "--compat-center", str(COMPAT_CENTER_JSON), flag, bad_t)
                        self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stderr}")

                for flag in ("--out-json", "--out-md", "--write-compat-list"):
                    r = _run_py(
                        DEMO_SMOKE_PLAN_PY,
                        "--compat-center",
                        str(COMPAT_CENTER_JSON),
                        flag,
                        str(ro_dir / "out"),
                    )
                    self.assertEqual(r.returncode, 2, f"{flag} readonly: expected rc=2, got {r.returncode}")

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_INTACT\n")

                # Stderr user-path scrubbing.
                fake_home = "/" + "home" + "/erica/private/cc.json"
                r_scrub = _run_py(DEMO_SMOKE_PLAN_PY, "--compat-center", fake_home, "--json")
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("erica", r_scrub.stderr)
                self.assertIn("<user-path>", r_scrub.stderr)
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass

    def test_04_wcos_d3d_negative_edge_cases(self) -> None:
        wcos_d3d = _load_module(WCOS_D3D_PY, "wcos_test_wcos_d3d")

        with tempfile.TemporaryDirectory(prefix="wcos-d3d-neg-") as tmp:
            td = Path(tmp)
            # Clean baselines: Full AMD, Full NVIDIA nouveau, software llvmpipe.
            hw_full = td / "hw_full.json"
            hw_full.write_text(
                json.dumps({"tier": "Full", "gpus": [{"vendor": "0x1002", "driver": "amdgpu", "tier": "Full"}]}),
                encoding="utf-8",
            )
            hw_nouveau = td / "hw_nouveau.json"
            hw_nouveau.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [
                            {
                                "vendor": "0x10de",
                                "driver": "nouveau",
                                "tier": "Full",
                                "driver_package": "nvidia-open-wcos",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            hw_sw = td / "hw_sw.json"
            hw_sw.write_text(
                json.dumps({"tier": "Full", "gpus": [{"vendor": "0x1af4", "driver": "llvmpipe", "tier": "Full"}]}),
                encoding="utf-8",
            )

            dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}
            sel_full = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_full)
            self.assertEqual(sel_full["effective_backend"], "dxvk")
            self.assertTrue(sel_full["dxvk_overrides_enabled"])

            sel_nv = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_nouveau)
            self.assertEqual(sel_nv["effective_backend"], "wined3d")
            self.assertTrue(sel_nv["nouveau_fallback"])
            self.assertFalse(sel_nv["dxvk_overrides_enabled"])

            sel_sw = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_sw)
            self.assertEqual(sel_sw["effective_backend"], "software")
            self.assertFalse(sel_sw["dxvk_overrides_enabled"])

            # Prepare corrupt/malformed/unsafe hwcheck inputs -> must fail closed to Unsupported / software.
            reg_file = td / "regular.txt"
            reg_file.write_text("not a dir\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "hw.json").write_text('{"tier": "Full", "gpus": []}\n', encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_hw = td / "sym_hw.json"
            sym_hw.symlink_to(hw_full)
            fifo_path = td / "hw.fifo"
            os.mkfifo(fifo_path)

            trunc = td / "trunc.json"
            trunc.write_text('{"tier": "Full",', encoding="utf-8")
            bad_utf8 = td / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x80")
            dup_key = td / "dup.json"
            dup_key.write_text('{"tier": "Full", "tier": "Unsupported"}\n', encoding="utf-8")
            nan_json = td / "nan.json"
            nan_json.write_text('{"tier": "Full", "score": NaN}\n', encoding="utf-8")
            list_root = td / "list.json"
            list_root.write_text("[]\n", encoding="utf-8")
            bad_tier = td / "bad_tier.json"
            bad_tier.write_text('{"tier": "WarpSpeed", "gpus": []}\n', encoding="utf-8")
            oversized = td / "oversized.json"
            oversized.write_bytes(b'{"tier":"Full","pad":"' + (b"x" * (1024 * 1024 + 64)) + b'"}')
            unreadable = td / "mode0000.json"
            unreadable.write_text('{"tier": "Full", "gpus": []}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)

            try:
                for label, bad_hw in (
                    ("missing", td / "missing.json"),
                    ("truncated", trunc),
                    ("invalid_utf8", bad_utf8),
                    ("dup_key", dup_key),
                    ("nan", nan_json),
                    ("list_root", list_root),
                    ("unknown_tier", bad_tier),
                    ("oversized", oversized),
                    ("mode_0000", unreadable),
                    ("symlink_file", sym_hw),
                    ("symlink_parent", sym_dir / "hw.json"),
                    ("directory", real_dir),
                    ("fifo", fifo_path),
                    ("nested_non_dir_ancestor", reg_file / "a" / "b.json"),
                    ("proc", Path("/proc/version")),
                    ("dev", Path("/dev/null")),
                    ("sys", Path("/sys/kernel")),
                ):
                    r = _run_py(WCOS_D3D_PY, "--hwcheck", str(bad_hw), "--compat-center", str(COMPAT_CENTER_JSON), "--json")
                    self.assertEqual(r.returncode, 0, f"hw {label}: expected rc=0 fail-closed, got {r.returncode}: {r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)
                    doc = json.loads(r.stdout)
                    self.assertEqual(doc["host_tier"], "Unsupported", f"hw {label}: must fail closed to Unsupported")
                    self.assertFalse(doc["hwcheck_valid"], f"hw {label}: hwcheck_valid must be False")
                    self.assertEqual(doc["effective_backend"], "software", f"hw {label}: must fall back to software")
                    self.assertFalse(doc["dxvk_overrides_enabled"], f"hw {label}: DXVK must stay disabled")
                    self.assertEqual(doc["reason_code"], "hwcheck_unavailable", f"hw {label}: wrong reason_code")

                # CLI path-guard rejections -> rc=2 with zero traceback.
                for flag in ("--hwcheck", "--compat-center", "--exe"):
                    for label, bad_arg in (
                        ("traversal", f"{td}/../escape.json"),
                        ("whitespace", "   "),
                        ("ctrl_char", f"{td}/bad\x07.json"),
                    ):
                        r = _run_py(WCOS_D3D_PY, flag, bad_arg)
                        self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                # --compat-center and --exe reject symlinks, virtual paths, and nested non-dir ancestors (rc=2).
                for flag in ("--compat-center", "--exe"):
                    for label, bad_arg in (
                        ("symlink_file", str(sym_hw)),
                        ("symlink_parent", str(sym_dir / "hw.json")),
                        ("nested_non_dir_ancestor", str(reg_file / "a" / "b.json")),
                        ("proc", "/proc/version"),
                        ("dev", "/dev/null"),
                        ("sys", "/sys/kernel"),
                    ):
                        r = _run_py(WCOS_D3D_PY, "--hwcheck", str(hw_full), flag, bad_arg)
                        self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertNotIn("Traceback", r.stderr)

                # lookup_app_metadata fails closed to None on corrupt/symlinked compat_center.json or exe.
                fake_exe = td / "putty.exe"
                fake_exe.write_bytes(b"MZ")
                for bad_cc in (trunc, dup_key, nan_json, sym_hw, reg_file / "a" / "b.json"):
                    self.assertIsNone(wcos_d3d.lookup_app_metadata(fake_exe, bad_cc))
                self.assertIsNone(wcos_d3d.lookup_app_metadata(sym_hw, COMPAT_CENTER_JSON))
                self.assertIsNone(wcos_d3d.lookup_app_metadata(unreadable, COMPAT_CENTER_JSON))
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
