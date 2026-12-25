#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for fetch-apps, Compatibility Center generator, and offline preflights.

Covers:
  - compat/apps/fetch-apps.sh
  - compat/apps/gen_compat_center.py
  - compat/apps/compat_center.json
  - compat/launcher/installer_preflight.py
  - compat/launcher/live_compat_check.py
  - compat/launcher/phase5_compat_preflight.py
  - compat/launcher/wcos_d3d.py

Complements test_bundle_file_manifests_contract.py and
test_launcher_scripts_and_hung_helper_contract.py without duplicating their checks.
Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
COMPAT_LAUNCHER = REPO / "compat" / "launcher"

FETCH_APPS = COMPAT_APPS / "fetch-apps.sh"
GEN_COMPAT_CENTER = COMPAT_APPS / "gen_compat_center.py"
COMPAT_CENTER_JSON = COMPAT_APPS / "compat_center.json"
CORPUS_TOML = COMPAT_APPS / "corpus.toml"

INSTALLER_PREFLIGHT = COMPAT_LAUNCHER / "installer_preflight.py"
LIVE_COMPAT_CHECK = COMPAT_LAUNCHER / "live_compat_check.py"
PHASE5_PREFLIGHT = COMPAT_LAUNCHER / "phase5_compat_preflight.py"
WCOS_D3D = COMPAT_LAUNCHER / "wcos_d3d.py"

OFFLINE_PY_MODULES = (
    GEN_COMPAT_CENTER,
    INSTALLER_PREFLIGHT,
    LIVE_COMPAT_CHECK,
    PHASE5_PREFLIGHT,
    WCOS_D3D,
)

SPDX_TARGETS = (
    FETCH_APPS,
    *OFFLINE_PY_MODULES,
    Path(__file__),
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HTTPS_URL_RE = re.compile(r"^https://([a-z0-9.-]+)/.+")

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)

FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")

# Disallowed third-party download aggregators / URL shorteners for official-source pinning.
FORBIDDEN_MIRROR_HOSTS = (
    "softonic.",
    "cnet.com",
    "filehippo.",
    "uptodown.",
    "dropbox.com",
    "drive.google.com",
    "bit.ly",
    "tinyurl.com",
)

REQUIRED_APP_KEYS = frozenset(
    {
        "id",
        "name",
        "version",
        "arch",
        "kind",
        "exe",
        "sha256",
        "status",
        "label",
        "summary",
        "alternative",
        "startup_wm_class",
        "mime_types",
        "terminal",
        "wayland_ready",
        "min_gpu_tier",
        "d3d_backend",
        "gpu_fallback_note",
    }
)

EXPECTED_GPU_TIERS = (
    ("Full", 4),
    ("virtual-kms", 3),
    ("Desktop-only", 2),
    ("virtual-basic", 1),
    ("Unsupported", 0),
)


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _extract_embedded_python(script_text: str) -> str:
    m = re.search(r"<<'PY'\n(.*?)\nPY\s*$", script_text, flags=re.DOTALL)
    if not m:
        raise AssertionError("fetch-apps.sh missing <<'PY' ... PY embedded Python block")
    return m.group(1)


class TestFetchAppsCompatCenterGenAndPreflightContract(unittest.TestCase):
    def test_fetch_apps_shell_syntax_sha256_and_official_source_pinning(self) -> None:
        self.assertTrue(FETCH_APPS.is_file(), f"missing {FETCH_APPS}")
        self.assertTrue(_is_executable(FETCH_APPS), "fetch-apps.sh must be executable")
        src = FETCH_APPS.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("set -euo pipefail", src)

        chk = subprocess.run(
            ["bash", "-n", str(FETCH_APPS)], capture_output=True, text=True, check=False
        )
        self.assertEqual(chk.returncode, 0, f"bash -n failed: {chk.stderr}")

        embedded_py = _extract_embedded_python(src)
        ast.parse(embedded_py, filename="fetch-apps.sh:<embedded>")

        # Mandatory SHA-256 verification, zip-slip protection, atomic staging, and reproducible helper flags.
        for token in (
            "hashlib.sha256",
            "sha(data) == want",
            'sha(out) != a["member_sha256"]',
            'sha(exe.read_bytes()) != b["exe_sha256"]',
            "def folder_manifest(",
            'n.startswith("/")',
            '".." in pathlib.PurePosixPath(n).parts',
            '":" in n',
            '".part"',
            "sys.exit(1 if bad else 0)",
            "-Wl,--no-insert-timestamp",
            "-ffile-prefix-map=",
        ):
            self.assertIn(token, embedded_py, f"fetch-apps.sh missing {token!r}")

        # Official-source HTTPS and SHA-256 pinning for every downloadable entry in corpus.toml.
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        total_pinned = 0
        for section in ("tool", "app", "bundle"):
            entries = corpus.get(section, [])
            self.assertGreater(len(entries), 0, f"corpus.toml missing [[{section}]] entries")
            for entry in entries:
                total_pinned += 1
                eid = entry["id"]
                url = entry["url"]
                m = HTTPS_URL_RE.match(url)
                self.assertIsNotNone(m, f"{section} {eid}: URL must use https:// ({url!r})")
                host = m.group(1).lower()
                for bad_host in FORBIDDEN_MIRROR_HOSTS:
                    self.assertNotIn(
                        bad_host, host, f"{section} {eid}: disallowed mirror host {host!r}"
                    )
                self.assertTrue(
                    url.rsplit("/", 1)[1], f"{section} {eid}: URL must end with a filename"
                )
                self.assertRegex(entry["sha256"], HEX64_RE, f"{section} {eid}: invalid sha256")
                if section == "app" and entry.get("archive"):
                    self.assertRegex(
                        entry["member_sha256"],
                        HEX64_RE,
                        f"app {eid}: invalid member_sha256",
                    )
        self.assertGreaterEqual(total_pinned, 25)

    def test_gen_compat_center_and_compat_center_json_schema_parity(self) -> None:
        self.assertTrue(GEN_COMPAT_CENTER.is_file())
        self.assertTrue(_is_executable(GEN_COMPAT_CENTER))
        self.assertTrue(COMPAT_CENTER_JSON.is_file())

        # Committed compat_center.json and COMPATIBILITY_STATUS.md must match corpus.toml.
        chk = subprocess.run(
            [sys.executable, str(GEN_COMPAT_CENTER), "--check"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(
            chk.returncode,
            0,
            f"gen_compat_center.py --check failed:\n{chk.stdout}\n{chk.stderr}",
        )

        gen_mod = _load_module("wcos_gen_compat_center_contract", GEN_COMPAT_CENTER)
        d3d_mod = _load_module("wcos_d3d_contract_schema", WCOS_D3D)

        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        data = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

        self.assertEqual(data.get("format"), 1)
        self.assertEqual(data.get("source"), "compat/apps/corpus.toml")

        tiers = data.get("gpu_tiers", [])
        self.assertEqual(
            [(t["tier"], t["rank"]) for t in tiers],
            list(EXPECTED_GPU_TIERS),
            "compat_center.json gpu_tiers must match canonical tier/rank order",
        )
        self.assertEqual(
            {t["tier"]: t["rank"] for t in tiers},
            d3d_mod._CANONICAL_TIERS,
            "compat_center.json gpu_tiers must stay aligned with wcos_d3d._CANONICAL_TIERS",
        )

        corpus_ids = {
            e["id"] for sec in ("app", "bundle") for e in corpus.get(sec, [])
        }
        apps = data.get("apps", [])
        self.assertEqual(len(apps), len(corpus_ids))
        self.assertEqual({a["id"] for a in apps}, corpus_ids)

        # Apps must be deterministically sorted by (name.casefold(), id).
        sort_keys = [(a["name"].casefold(), a["id"]) for a in apps]
        self.assertEqual(sort_keys, sorted(sort_keys))

        by_id = {a["id"]: a for a in apps}
        for app in apps:
            aid = app["id"]
            self.assertEqual(set(app.keys()), REQUIRED_APP_KEYS, f"{aid}: key mismatch")
            self.assertRegex(app["sha256"], HEX64_RE, f"{aid}: invalid sha256")
            self.assertIn(app["status"], gen_mod.LABEL, f"{aid}: unknown status")
            self.assertEqual(app["label"], gen_mod.LABEL[app["status"]], f"{aid}: label mismatch")
            self.assertEqual(app["terminal"], app["kind"] == "console", f"{aid}: terminal flag")
            self.assertEqual(
                app["wayland_ready"],
                app["kind"] == "gui" and app["status"] == "works",
                f"{aid}: wayland_ready flag",
            )
            alt = app["alternative"]
            if alt is not None:
                self.assertNotIn(app["status"], ("works", "unknown"), f"{aid}: unexpected alt")
                target = by_id.get(alt["id"])
                self.assertIsNotNone(target, f"{aid}: alternative {alt['id']!r} not in corpus")
                self.assertEqual(
                    target["status"], "works", f"{aid}: alternative must have Works status"
                )

    def test_offline_preflight_invariants_across_launcher_modules(self) -> None:
        # 1. installer_preflight.py: bounded I/O caps, O_NOFOLLOW, fail-closed on MSI & symlinks.
        ip = _load_module("wcos_installer_preflight_contract", INSTALLER_PREFLIGHT)
        self.assertEqual(ip.SCHEMA, "wcos-installer-preflight-v1")
        self.assertEqual(ip.MAX_HEAD_SCAN_BYTES, 512 * 1024)
        self.assertEqual(ip.MAX_TAIL_SCAN_BYTES, 512 * 1024)
        self.assertEqual(ip.MAX_SCAN_BYTES, 1024 * 1024)
        self.assertIn("O_NOFOLLOW", INSTALLER_PREFLIGHT.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            msi = t / "sample.msi"
            msi.write_bytes(ip.OLE2_MSI_MAGIC + b"\x00" * 64)
            msi_res = ip.classify_installer(str(msi))
            self.assertEqual(msi_res["schema"], ip.SCHEMA)
            self.assertFalse(msi_res["supported"], ".msi must remain unsupported fail-closed")
            self.assertFalse(msi_res["can_try_anyway"], ".msi must never allow try_anyway")

            link = t / "link.exe"
            link.symlink_to(msi)
            link_res = ip.classify_installer(str(link))
            self.assertFalse(link_res["ok"], "symlink must be refused fail-closed")

        # 2. live_compat_check.py: offline DLL suppression & live binfmt_misc verification.
        lcc = _load_module("wcos_live_compat_check_contract", LIVE_COMPAT_CHECK)
        self.assertEqual(
            lcc.REQUIRED_OFFLINE_DLLS, ("mscoree", "mshtml", "winemenubuilder.exe")
        )
        self.assertEqual(lcc.MAX_CONF_BYTES, 64 * 1024)
        self.assertIn("O_NOFOLLOW", LIVE_COMPAT_CHECK.read_text(encoding="utf-8"))
        bf = lcc.verify_binfmt_config()
        self.assertTrue(bf["ok"], f"verify_binfmt_config failed: {bf}")
        self.assertEqual(bf["handler"], "/usr/bin/wcos-run")

        # 3. phase5_compat_preflight.py: forbidden system paths & atomic 0600 O_NOFOLLOW writes.
        p5 = _load_module("wcos_phase5_preflight_contract", PHASE5_PREFLIGHT)
        self.assertEqual(p5.SCHEMA_VERSION, "wcos-phase5-compat-preflight-v1")
        self.assertEqual(p5.FORBIDDEN_SYSTEM_PREFIXES, ("/dev", "/proc", "/sys"))
        p5_src = PHASE5_PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", p5_src)
        self.assertIn("0o600", p5_src)
        for bad_out in (Path("/dev/null"), Path("/proc/self/fd/1"), Path("/sys/kernel")):
            with self.assertRaises(ValueError, msg=f"must refuse {bad_out}"):
                p5._check_safe_output_path(bad_out)
        with tempfile.TemporaryDirectory() as tmp:
            sym = Path(tmp) / "out.json"
            sym.symlink_to(Path(tmp) / "target.json")
            with self.assertRaises(ValueError, msg="must refuse symlink output path"):
                p5._check_safe_output_path(sym)

        # 4. wcos_d3d.py: executable, fail-closed on missing hwcheck, never enables DXVK blindly.
        self.assertTrue(_is_executable(WCOS_D3D), "wcos_d3d.py must be executable")
        d3d = _load_module("wcos_d3d_contract_runtime", WCOS_D3D)
        self.assertEqual(d3d.MAX_REPORT_BYTES, 1024 * 1024)
        self.assertEqual(d3d.DXVK_OVERRIDES, "d3d9,d3d10core,d3d11,dxgi=n,b")
        self.assertIn("WINEDLLOVERRIDES", d3d.D3D_ENV_VARS)
        self.assertIn("WCOS_D3D_BACKEND", d3d.D3D_ENV_VARS)
        self.assertIn("O_NOFOLLOW", WCOS_D3D.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            missing_hw = str(Path(tmp) / "does-not-exist.json")
            sel = d3d.select_d3d_backend(
                {"min_gpu_tier": "Full", "d3d_backend": "dxvk"},
                hwcheck_path=missing_hw,
            )
            self.assertEqual(sel["host_tier"], "Unsupported")
            self.assertNotEqual(sel["effective_backend"], "dxvk")
            self.assertEqual(sel["reason_code"], d3d.REASON_HWCHECK_UNAVAILABLE)
            self.assertNotIn("dxgi=n,b", str(sel.get("env", {}).get("WINEDLLOVERRIDES", "")))

    def test_spdx_headers_and_zero_hardcoded_urls(self) -> None:
        for path in SPDX_TARGETS:
            self.assertTrue(path.is_file(), f"missing {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )

        # None of the targets (including fetch-apps.sh, which reads URLs from corpus.toml)
        # may hardcode external URLs or private-key markers.
        for path in (FETCH_APPS, COMPAT_CENTER_JSON, *OFFLINE_PY_MODULES):
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertIsNone(
                    re.search(re.escape(scheme) + r"[a-z0-9]", lower),
                    f"{path.relative_to(REPO)} must not hardcode {scheme!r} URL",
                )
            self.assertNotIn("BEGIN PRIVATE KEY", text, path.name)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", text, path.name)

    def test_zero_network_ast_invariants(self) -> None:
        py_sources: list[tuple[str, str]] = [
            (str(p.relative_to(REPO)), p.read_text(encoding="utf-8"))
            for p in (*OFFLINE_PY_MODULES, Path(__file__))
        ]
        py_sources.append(
            ("compat/apps/fetch-apps.sh:<embedded>", _extract_embedded_python(FETCH_APPS.read_text(encoding="utf-8")))
        )

        for label, src in py_sources:
            tree = ast.parse(src, filename=label)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(
                            root, FORBIDDEN_NET_MODULES, f"{label} imports {root!r}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(
                        root, FORBIDDEN_NET_MODULES, f"{label} imports from {root!r}"
                    )

        # Offline Python modules must never invoke curl or wget.
        for path in OFFLINE_PY_MODULES:
            lower = path.read_text(encoding="utf-8").lower()
            self.assertNotIn('"curl"', lower, f"{path.name} must not shell out to curl")
            self.assertNotIn("'curl'", lower, f"{path.name} must not shell out to curl")
            self.assertNotIn('"wget"', lower, f"{path.name} must not shell out to wget")
            self.assertNotIn("'wget'", lower, f"{path.name} must not shell out to wget")

        # fetch-apps.sh may only invoke curl via its single fetch() helper with -fsSL.
        fetch_py = _extract_embedded_python(FETCH_APPS.read_text(encoding="utf-8"))
        self.assertEqual(fetch_py.count('"curl"'), 1)
        self.assertIn('["curl", "-fsSL", "--retry", "2"', fetch_py)


if __name__ == "__main__":
    unittest.main()
