#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
- compat/apps/desktop_metadata.py
- compat/apps/compat_profile.py
- compat/apps/gen_compat_center.py

Runs under HOME=/nonexistent with zero PYTHONPATH and zero network access,
verifying SPDX headers, zero network imports, clean baselines, user-path
redaction, and deterministic fail-closed exits with zero target mutation.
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
DESKTOP_METADATA_PY = REPO_ROOT / "compat" / "apps" / "desktop_metadata.py"
COMPAT_PROFILE_PY = REPO_ROOT / "compat" / "apps" / "compat_profile.py"
GEN_COMPAT_CENTER_PY = REPO_ROOT / "compat" / "apps" / "gen_compat_center.py"
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"
CORPUS_TOML = REPO_ROOT / "compat" / "apps" / "corpus.toml"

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


class TestDesktopMetadataCompatProfileAndGenCompatCenterFailClosedContract(unittest.TestCase):
    def test_01_spdx_headers_zero_network_imports_and_user_path_scrubbing(self) -> None:
        for script in (DESKTOP_METADATA_PY, COMPAT_PROFILE_PY, GEN_COMPAT_CENTER_PY):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing MPL-2.0 SPDX in {script.name}")
            imports = _top_level_imports(script)
            net_hits = sorted(imports & FORBIDDEN_NET_MODULES)
            self.assertEqual(net_hits, [], f"forbidden network imports in {script.name}: {net_hits}")

        # Regression guard for _USER_PATH_RE in gen_compat_center.py (previously broke
        # usernames containing letters in 're.IGNORECASE' and lacked re.IGNORECASE flag).
        gcc = _load_module(GEN_COMPAT_CENTER_PY, "wcos_test_gen_compat_center")
        home_sample = "/" + "home" + "/erica/work/corpus.toml"
        users_lower = "/" + "users" + "/alice/doc.txt"
        win_sample = "C:\\" + "Users" + "\\erica\\Desktop\\report.json"
        self.assertEqual(gcc._scrub_user_path(home_sample), "<user-path>/work/corpus.toml")
        self.assertEqual(gcc._scrub_user_path(users_lower), "<user-path>/doc.txt")
        self.assertEqual(gcc._scrub_user_path(win_sample), "<user-path>\\Desktop\\report.json")

    def test_02_desktop_metadata_negative_edge_cases(self) -> None:
        # Clean HOME=/nonexistent baseline against committed compat_center.json.
        base = _run_py(DESKTOP_METADATA_PY, "--compat-center", str(COMPAT_CENTER_JSON), "--json")
        self.assertEqual(base.returncode, 0, base.stderr)
        rep = json.loads(base.stdout)
        self.assertEqual(rep["schema"], "wcos-desktop-metadata-audit-v1")
        self.assertTrue(rep["ok"])
        self.assertGreaterEqual(rep["apps_checked"], 24)
        self.assertEqual(rep["problems"], [])

        with tempfile.TemporaryDirectory(prefix="wcos-dm-neg-") as tmp:
            td = Path(tmp)
            sentinel = td / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")

            # Corrupt / malformed / invalid JSON inputs -> rc=2.
            bad_inputs: list[tuple[str, Path]] = []

            missing = td / "missing.json"
            bad_inputs.append(("missing", missing))

            trunc = td / "trunc.json"
            trunc.write_text('{"format": 1, "apps": [', encoding="utf-8")
            bad_inputs.append(("truncated", trunc))

            bad_utf8 = td / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x80\x81")
            bad_inputs.append(("invalid_utf8", bad_utf8))

            dup_key = td / "dup.json"
            dup_key.write_text('{"format": 1, "format": 2, "apps": []}\n', encoding="utf-8")
            bad_inputs.append(("duplicate_key", dup_key))

            nan_json = td / "nan.json"
            nan_json.write_text('{"format": NaN, "apps": []}\n', encoding="utf-8")
            bad_inputs.append(("nan_constant", nan_json))

            bad_root = td / "list_root.json"
            bad_root.write_text("[]\n", encoding="utf-8")
            bad_inputs.append(("list_root", bad_root))

            bad_apps = td / "bad_apps.json"
            bad_apps.write_text('{"format": 1, "apps": "not-a-list"}\n', encoding="utf-8")
            bad_inputs.append(("bad_apps_type", bad_apps))

            unreadable = td / "mode0000.json"
            unreadable.write_text('{"format": 1, "apps": []}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            bad_inputs.append(("mode_0000", unreadable))

            sym_file = td / "sym.json"
            sym_file.symlink_to(COMPAT_CENTER_JSON)
            bad_inputs.append(("symlink_file", sym_file))

            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "cc.json").write_text('{"format": 1, "apps": []}\n', encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            bad_inputs.append(("symlink_parent", sym_dir / "cc.json"))

            bad_inputs.append(("directory", real_dir))
            bad_inputs.append(("traversal", Path(str(td) + "/../compat_center.json")))
            bad_inputs.append(("proc_path", Path("/proc/version")))
            bad_inputs.append(("dev_path", Path("/dev/null")))
            bad_inputs.append(("sys_path", Path("/sys/kernel")))

            try:
                for label, path in bad_inputs:
                    r = _run_py(DESKTOP_METADATA_PY, "--compat-center", str(path), "--json")
                    self.assertEqual(r.returncode, 2, f"{label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertEqual(r.stdout.strip(), "", f"{label}: unexpected stdout on error")

                for label, raw in (("whitespace", "   "), ("ctrl_char", f"{td}/bad\x07.json")):
                    r = _run_py(DESKTOP_METADATA_PY, "--compat-center", raw)
                    self.assertEqual(r.returncode, 2, f"{label}: expected rc=2, got {r.returncode}")

                # Semantically broken compat_center.json -> rc=1 (audit fails closed).
                broken_sem = td / "broken_sem.json"
                broken_sem.write_text(
                    json.dumps({"format": 1, "apps": [{"id": "empty-exe-app", "name": "Empty", "exe": "", "kind": "gui"}]}),
                    encoding="utf-8",
                )
                r_sem = _run_py(DESKTOP_METADATA_PY, "--compat-center", str(broken_sem), "--json")
                self.assertEqual(r_sem.returncode, 1, r_sem.stderr)
                sem_rep = json.loads(r_sem.stdout)
                self.assertFalse(sem_rep["ok"])
                self.assertTrue(len(sem_rep["problems"]) >= 2)

                # Library-level fail-closed checks: symlinks, unsafe IDs, zero sentinel mutation.
                dm = _load_module(DESKTOP_METADATA_PY, "wcos_test_desktop_metadata")
                for bad_id in ("", "../evil", "bad/id", "a..b", "has space"):
                    with self.assertRaises(ValueError):
                        dm.desktop_entry_filename(bad_id)

                sample_app = {
                    "id": "demo-gui-1",
                    "name": "Demo GUI",
                    "exe": "notepad++.exe",
                    "kind": "gui",
                    "status": "works",
                    "min_gpu_tier": "software",
                    "d3d_backend": "wined3d",
                }
                by_id = {"demo-gui-1": sample_app}

                # Refuses symlinked apps_dir without touching sentinel.
                with self.assertRaises(ValueError):
                    dm.register_desktop_entry(sample_app, "/opt/wcos/app/notepad++.exe", sym_dir, None, by_id)

                # Refuses symlinked target .desktop file without touching sentinel.
                apps_dir = td / "apps"
                apps_dir.mkdir()
                sym_desk = apps_dir / "wcos-demo-gui-1.desktop"
                sym_desk.symlink_to(sentinel)
                with self.assertRaises(ValueError):
                    dm.register_desktop_entry(sample_app, "/opt/wcos/app/notepad++.exe", apps_dir, None, by_id)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

                # unregister_desktop_entry refuses symlink target without unlinking sentinel.
                with self.assertRaises(ValueError):
                    dm.unregister_desktop_entry("demo-gui-1", apps_dir, None)
                self.assertTrue(sentinel.exists())
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")
                sym_desk.unlink()

                # Refuses symlinked mimeapps.list and rolls back the .desktop write.
                sym_mime = td / "mimeapps.list"
                sym_mime.symlink_to(sentinel)
                with self.assertRaises(ValueError):
                    dm.register_desktop_entry(sample_app, "/opt/wcos/app/notepad++.exe", apps_dir, sym_mime, by_id)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")
                self.assertFalse((apps_dir / "wcos-demo-gui-1.desktop").exists())

                # parse_installed_desktop_entries ignores symlinked apps_dir & corrupt/oversized files.
                self.assertEqual(dm.parse_installed_desktop_entries(sym_dir), [])
                (apps_dir / "wcos-oversized.desktop").write_text("[Desktop Entry]\n" + ("A" * 40000), encoding="utf-8")
                (apps_dir / "wcos-badexec.desktop").write_text(
                    "[Desktop Entry]\nX-WCOS-App=bad-exec\nExec=/bin/sh -c evil\n", encoding="utf-8"
                )
                (apps_dir / "wcos-sym.desktop").symlink_to(sentinel)
                self.assertEqual(dm.parse_installed_desktop_entries(apps_dir), [])
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass

    def test_03_compat_profile_negative_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cp-neg-") as tmp:
            td = Path(tmp)
            pdir = td / "profiles"
            sentinel = td / "sentinel.json"
            sentinel.write_text("SENTINEL_UNTOUCHED\n", encoding="utf-8")

            # Clean HOME=/nonexistent lifecycle: show -> set -> list -> env -> reset.
            r_show = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "show", "7zip-7zr-26.06")
            self.assertEqual(r_show.returncode, 0, r_show.stderr)
            self.assertEqual(json.loads(r_show.stdout)["d3d_backend"], "auto")

            r_set = _run_py(
                COMPAT_PROFILE_PY,
                "--profiles-dir",
                str(pdir),
                "set",
                "7zip-7zr-26.06",
                "--d3d-backend",
                "dxvk",
                "--gpu-preference",
                "discrete",
                "--hud-overlay",
                "fps",
                "--dpi-override",
                "144",
                "--windows-version",
                "win11",
            )
            self.assertEqual(r_set.returncode, 0, r_set.stderr)
            saved = pdir / "7zip-7zr-26.06.json"
            self.assertTrue(saved.is_file())
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in pdir.glob("*.tmp")], [])

            r_env = _run_py(
                COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "env", "7zip-7zr-26.06", "--gpu-tier", "software"
            )
            self.assertEqual(r_env.returncode, 0, r_env.stderr)
            self.assertEqual(json.loads(r_env.stdout)["WCOS_D3D_BACKEND"], "wined3d")

            r_rst = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "reset", "7zip-7zr-26.06")
            self.assertEqual(r_rst.returncode, 0, r_rst.stderr)
            self.assertTrue(json.loads(r_rst.stdout)["removed"])
            self.assertFalse(saved.exists())

            # Invalid app_id values -> rc=2.
            for bad_id in ("", "../evil", "UPPER", "a..b", "bad/id", "has space"):
                r = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "show", bad_id)
                self.assertEqual(r.returncode, 2, f"app_id={bad_id!r} expected rc=2, got {r.returncode}")

            # Unsafe --profiles-dir paths -> rc=2 with zero sentinel mutation.
            sym_pdir = td / "sym_profiles"
            sym_pdir.symlink_to(pdir)
            ro_dir = td / "ro_profiles"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                for label, bad_dir in (
                    ("symlink_dir", str(sym_pdir)),
                    ("symlink_parent", str(sym_pdir / "sub")),
                    ("traversal", f"{td}/../profiles"),
                    ("proc", "/proc/self"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07dir"),
                ):
                    r = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", bad_dir, "set", "demo-app", "--d3d-backend", "wined3d")
                    self.assertEqual(r.returncode, 2, f"{label}: expected rc=2, got {r.returncode}")

                r_ro = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(ro_dir), "set", "demo-app", "--d3d-backend", "wined3d")
                self.assertEqual(r_ro.returncode, 2, f"readonly dir expected rc=2, got {r_ro.returncode}")

                # Corrupt / malformed / invalid profile JSON files -> rc=2 on show & list.
                bad_payloads: list[tuple[str, bytes]] = [
                    ("truncated", b'{"schema": "wcos-compat-profile-v1",'),
                    ("invalid_utf8", b"\xff\xfe\x80"),
                    ("dup_key", b'{"schema": "wcos-compat-profile-v1", "schema": "wcos-compat-profile-v1", "app_id": "bad-app"}'),
                    ("nan_val", b'{"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "dpi_override": NaN}'),
                    ("unknown_key", json.dumps({"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "evil": 1}).encode()),
                    ("wrong_schema", json.dumps({"schema": "other-v9", "app_id": "bad-app"}).encode()),
                    ("id_mismatch", json.dumps({"schema": "wcos-compat-profile-v1", "app_id": "other-app"}).encode()),
                    ("bool_dpi", json.dumps({"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "dpi_override": True}).encode()),
                    ("oob_dpi", json.dumps({"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "dpi_override": 999}).encode()),
                    (
                        "forbidden_env",
                        json.dumps(
                            {
                                "schema": "wcos-compat-profile-v1",
                                "app_id": "bad-app",
                                "extra_env": {"LD_PRELOAD": "/tmp/evil.so"},
                            }
                        ).encode(),
                    ),
                    (
                        "empty_dll_ov",
                        json.dumps(
                            {"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "offline_dll_overrides": "   "}
                        ).encode(),
                    ),
                    ("oversized", b'{"schema": "wcos-compat-profile-v1", "app_id": "bad-app", "pad": "' + (b"x" * 70000) + b'"}'),
                ]
                bad_file = pdir / "bad-app.json"
                for label, blob in bad_payloads:
                    bad_file.write_bytes(blob)
                    r = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "show", "bad-app")
                    self.assertEqual(r.returncode, 2, f"{label}: show expected rc=2, got {r.returncode}: {r.stderr}")
                    r_lst = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "list")
                    self.assertEqual(r_lst.returncode, 2, f"{label}: list expected rc=2, got {r_lst.returncode}")
                bad_file.unlink()

                # Mode-0000 unreadable profile file -> rc=2.
                bad_file.write_text('{"schema": "wcos-compat-profile-v1", "app_id": "bad-app"}\n', encoding="utf-8")
                os.chmod(bad_file, 0o000)
                r_un = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "show", "bad-app")
                self.assertEqual(r_un.returncode, 2, r_un.stderr)
                os.chmod(bad_file, 0o600)
                bad_file.unlink()

                # Symlinked profile target -> rc=2 on show, set, list, reset; sentinel untouched.
                bad_file.symlink_to(sentinel)
                for subcmd in (("show", "bad-app"), ("set", "bad-app", "--d3d-backend", "wined3d"), ("list",), ("reset", "bad-app")):
                    r = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), *subcmd)
                    self.assertEqual(r.returncode, 2, f"symlink {subcmd}: expected rc=2, got {r.returncode}")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "SENTINEL_UNTOUCHED\n")
                bad_file.unlink()

                # Directory named <app_id>.json -> rc=2.
                bad_file.mkdir()
                r_dir = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", str(pdir), "set", "bad-app", "--d3d-backend", "wined3d")
                self.assertEqual(r_dir.returncode, 2, r_dir.stderr)
                bad_file.rmdir()

                # User-path scrubbing on stderr.
                fake_home = "/" + "home" + "/erica/secret-dir"
                r_scrub = _run_py(COMPAT_PROFILE_PY, "--profiles-dir", f"{fake_home}/../escape", "list")
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("erica", r_scrub.stderr)
            finally:
                try:
                    os.chmod(ro_dir, 0o700)
                except OSError:
                    pass

    def test_04_gen_compat_center_negative_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gcc-neg-") as tmp:
            td = Path(tmp)
            out_md = td / "COMPATIBILITY_STATUS.md"
            out_json = td / "compat_center.json"
            sentinel = td / "sentinel.txt"
            sentinel.write_text("KEEP_ME_INTACT\n", encoding="utf-8")

            # Clean HOME=/nonexistent baseline: --write then --check on temp outputs.
            r_w = _run_py(
                GEN_COMPAT_CENTER_PY,
                "--corpus",
                str(CORPUS_TOML),
                "--out",
                str(out_md),
                "--data",
                str(out_json),
                "--write",
            )
            self.assertEqual(r_w.returncode, 0, r_w.stderr)
            self.assertTrue(out_md.is_file() and out_json.is_file())
            self.assertEqual(list(td.glob(".*.tmp.*")), [])
            parsed_cc = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed_cc["format"], 1)
            self.assertGreaterEqual(len(parsed_cc["apps"]), 24)

            r_c = _run_py(
                GEN_COMPAT_CENTER_PY,
                "--corpus",
                str(CORPUS_TOML),
                "--out",
                str(out_md),
                "--data",
                str(out_json),
                "--check",
            )
            self.assertEqual(r_c.returncode, 0, r_c.stderr)

            # Corrupt / malformed / invalid --corpus inputs -> rc=2.
            bad_corpora: list[tuple[str, Path]] = []
            bad_corpora.append(("missing", td / "missing.toml"))

            trunc = td / "trunc.toml"
            trunc.write_text('[[app]]\nid = "unterminated\n', encoding="utf-8")
            bad_corpora.append(("truncated_toml", trunc))

            bad_utf8 = td / "bad_utf8.toml"
            bad_utf8.write_bytes(b"\xff\xfe\x80\x81")
            bad_corpora.append(("invalid_utf8", bad_utf8))

            dup_key = td / "dup_key.toml"
            dup_key.write_text('[[app]]\nid = "a"\nid = "b"\n', encoding="utf-8")
            bad_corpora.append(("duplicate_key_toml", dup_key))

            missing_id = td / "missing_id.toml"
            missing_id.write_text('[[app]]\nname = "No ID"\nstatus = "passes-in-guest"\n', encoding="utf-8")
            bad_corpora.append(("missing_id", missing_id))

            missing_summary = td / "missing_summary.toml"
            missing_summary.write_text(
                '[[app]]\nid = "broken-1"\nname = "Broken"\nversion = "1.0"\narch = "x64"\nkind = "gui"\nstatus = "unstable"\n',
                encoding="utf-8",
            )
            bad_corpora.append(("missing_status_summary", missing_summary))

            bad_alt = td / "bad_alt.toml"
            bad_alt.write_text(
                '[[app]]\nid = "broken-2"\nname = "Broken"\nversion = "1.0"\narch = "x64"\nkind = "gui"\n'
                'status = "unstable"\nstatus_summary = "crashes"\n'
                '[app.alternative]\napp = "nonexistent-app"\nreason = "test"\n',
                encoding="utf-8",
            )
            bad_corpora.append(("invalid_alternative", bad_alt))

            nan_toml = td / "nan.toml"
            nan_toml.write_text(
                '[[app]]\nid = "nan-1"\nname = "NaN"\nversion = nan\narch = "x64"\nkind = "console"\nstatus = "passes-in-guest"\n',
                encoding="utf-8",
            )
            bad_corpora.append(("nan_value", nan_toml))

            unreadable = td / "mode0000.toml"
            unreadable.write_text('[[app]]\nid = "a"\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            bad_corpora.append(("mode_0000", unreadable))

            sym_corpus = td / "sym_corpus.toml"
            sym_corpus.symlink_to(CORPUS_TOML)
            bad_corpora.append(("symlink_corpus", sym_corpus))

            real_dir = td / "real_dir"
            real_dir.mkdir()
            (real_dir / "c.toml").write_text('[[app]]\nid = "a"\n', encoding="utf-8")
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            bad_corpora.append(("symlink_parent_corpus", sym_dir / "c.toml"))
            bad_corpora.append(("directory_corpus", real_dir))
            bad_corpora.append(("traversal_corpus", Path(f"{td}/../corpus.toml")))
            bad_corpora.append(("proc_corpus", Path("/proc/version")))
            bad_corpora.append(("dev_corpus", Path("/dev/null")))
            bad_corpora.append(("sys_corpus", Path("/sys/kernel")))

            ro_dir = td / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            try:
                for label, cpath in bad_corpora:
                    r = _run_py(
                        GEN_COMPAT_CENTER_PY,
                        "--corpus",
                        str(cpath),
                        "--out",
                        str(td / "never.md"),
                        "--data",
                        str(td / "never.json"),
                        "--write",
                    )
                    self.assertEqual(r.returncode, 2, f"{label}: expected rc=2, got {r.returncode}: {r.stderr}")
                    self.assertFalse((td / "never.md").exists(), f"{label}: should not create output")
                    self.assertFalse((td / "never.json").exists(), f"{label}: should not create data output")

                for label, raw in (("whitespace", "   "), ("ctrl_char", f"{td}/bad\x07.toml")):
                    r = _run_py(GEN_COMPAT_CENTER_PY, "--corpus", raw, "--out", str(out_md), "--write")
                    self.assertEqual(r.returncode, 2, f"{label}: expected rc=2, got {r.returncode}")

                # Unsafe --out / --data targets -> rc=2 with zero sentinel mutation.
                sym_out = td / "sym_out.md"
                sym_out.symlink_to(sentinel)
                sym_data = td / "sym_data.json"
                sym_data.symlink_to(sentinel)

                for flag, label, target in (
                    ("--out", "symlink_file", str(sym_out)),
                    ("--out", "symlink_parent", str(sym_dir / "out.md")),
                    ("--out", "directory_target", str(real_dir)),
                    ("--out", "readonly_parent", str(ro_dir / "out.md")),
                    ("--out", "traversal", f"{td}/../escape.md"),
                    ("--out", "proc", "/proc/self/fd/1"),
                    ("--out", "dev", "/dev/null"),
                    ("--out", "sys", "/sys/kernel/out"),
                    ("--out", "whitespace", "   "),
                    ("--out", "ctrl_char", f"{td}/bad\x07.md"),
                    ("--data", "symlink_file", str(sym_data)),
                    ("--data", "symlink_parent", str(sym_dir / "out.json")),
                    ("--data", "directory_target", str(real_dir)),
                    ("--data", "readonly_parent", str(ro_dir / "out.json")),
                    ("--data", "traversal", f"{td}/../escape.json"),
                    ("--data", "proc", "/proc/version"),
                    ("--data", "dev", "/dev/null"),
                    ("--data", "sys", "/sys/kernel/out.json"),
                    ("--data", "whitespace", "   "),
                    ("--data", "ctrl_char", f"{td}/bad\x07.json"),
                ):
                    r = _run_py(GEN_COMPAT_CENTER_PY, "--corpus", str(CORPUS_TOML), flag, target, "--write")
                    self.assertEqual(r.returncode, 2, f"{flag} {label}: expected rc=2, got {r.returncode}: {r.stderr}")

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME_INTACT\n")

                # Verify user-path scrubbing on CLI stderr (no raw username leak).
                fake_home = "/" + "home" + "/erica/private/corpus.toml"
                r_scrub = _run_py(GEN_COMPAT_CENTER_PY, "--corpus", fake_home, "--out", str(out_md), "--write")
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("erica", r_scrub.stderr)
                self.assertIn("<user-path>", r_scrub.stderr)
            finally:
                for p, mode in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, mode)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
