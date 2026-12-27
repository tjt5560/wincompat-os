#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-only unit tests and shellcheck coverage for reproducible desktop build manifests & input pins.

No root, no disk image build, no QEMU.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

IMG_DIR = pathlib.Path(__file__).resolve().parents[1]
BUILD_SCRIPT = IMG_DIR / "build-image.sh"
INSTALL_DESKTOP = IMG_DIR / "desktop" / "install-desktop.sh"
VIRTIO_GPU_TEST = IMG_DIR / "virtio-gpu-test.sh"
MANIFEST_SCRIPT = IMG_DIR / "build_manifest.py"
PINS_FILE = IMG_DIR / "desktop" / "shell-handoff.pins.json"

sys.path.insert(0, str(IMG_DIR))
import build_manifest  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_fake_rootfs(
    root: pathlib.Path,
    *,
    with_explorer: bool = True,
    gate_enabled: bool = False,
    shell_bytes: bytes = b"\x7fELFfake-wcos-shell-binary-v1\n",
    explorer_bytes: bytes = b"\x7fELFfake-wcos-explorer-binary-v1\n",
) -> dict[str, bytes]:
    payloads: dict[str, bytes] = {
        "/usr/libexec/wcos/wcos-shell": shell_bytes,
        "/usr/lib/wcos/security/wcos_open_gate.py": b"#!/usr/bin/env python3\n# fake open gate\n",
        "/etc/wcos/security/open-gate.json": json.dumps({"enabled": gate_enabled}).encode("utf-8"),
        "/usr/bin/wcos-open": b"#!/usr/bin/env python3\n# fake wcos-open\n",
        "/usr/libexec/wcos/wcos_d3d.py": b"# fake wcos_d3d\n",
        "/usr/libexec/wcos/wcos-run-helper": b"#!/usr/bin/env python3\n# fake wcos-run-helper\n",
        "/usr/lib/wcos/desktop_metadata.py": b"# fake desktop_metadata\n",
        "/usr/lib/wcos/gpu_tiers.py": b"# fake gpu_tiers\n",
        "/usr/lib/wcos/wcos-hung.exe": b"MZfake-hung-pe\n",
    }
    if with_explorer:
        payloads["/usr/bin/wcos-explorer"] = explorer_bytes

    for guest_path, content in payloads.items():
        dest = root / guest_path.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
    for _, guest_path, _ in build_manifest.DESKTOP_SECURITY_SPECS:
        dest = root / guest_path.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"# fake desktop security file\n")
    link = root / build_manifest.DESKTOP_SECURITY_LINK.lstrip("/")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(build_manifest.DESKTOP_SECURITY_LINK_TARGET)
    return payloads


def _make_fake_pins(base: pathlib.Path, shell_bytes: bytes, explorer_bytes: bytes) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    shell_bin = base / "wcos-shell-fake001"
    exp_bin = base / "wcos-explorer-fake001"
    shell_bin.write_bytes(shell_bytes)
    exp_bin.write_bytes(explorer_bytes)
    pins = base / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "shell_rev": "fake001",
                "wcos-shell": {
                    "filename": shell_bin.name,
                    "sha256": _sha256(shell_bytes),
                    "size_bytes": len(shell_bytes),
                },
                "wcos-explorer": {
                    "filename": exp_bin.name,
                    "sha256": _sha256(explorer_bytes),
                    "size_bytes": len(explorer_bytes),
                },
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return pins, shell_bin, exp_bin


@contextlib.contextmanager
def _synthetic_build_tree(root):
    """Isolated source view with synthetic kernel and 7-Zip input pinned only in this copy."""
    with tempfile.TemporaryDirectory(prefix="wcos-build-inputs-") as td:
        base = pathlib.Path(td).resolve()
        expanded = {"", "kernel", "kernel/boot", "kernel/systemd-image",
                    "kernel/systemd-image/desktop", "compat", "compat/apps"}

        def build(rel):
            (base / rel).mkdir(parents=True, exist_ok=True)
            for child in (root / rel).iterdir():
                r = f"{rel}/{child.name}" if rel else child.name
                if r in (".git", "kernel/boot/work", "kernel/systemd-image/work", "compat/apps/corpus.toml"):
                    continue
                if r in expanded:
                    build(r)
                elif child.is_file() and rel.startswith("kernel/systemd-image"):
                    shutil.copy2(child, base / r)
                else:
                    (base / r).symlink_to(child)

        build("")
        work = base / "kernel/boot/work"
        (work / "apps").mkdir(parents=True)
        (work / "bzImage-wcos").write_bytes(b"synthetic kernel test input")
        data = b"synthetic 7zr test input"
        (work / "apps/7zr.exe").write_bytes(data)
        corpus = (root / "compat/apps/corpus.toml").read_text(encoding="utf-8")
        pin = next(a["sha256"] for a in tomllib.loads(corpus)["app"] if a["id"] == "7zip-7zr-26.06")
        if corpus.count(pin) != 1:
            raise AssertionError("expected one 7-Zip pin in corpus.toml")
        (base / "compat/apps/corpus.toml").write_text(
            corpus.replace(pin, hashlib.sha256(data).hexdigest()), encoding="utf-8"
        )
        yield base


def _dry_run(**env: str) -> tuple[int, dict[str, str], str]:
    with contextlib.ExitStack() as stack:
        k = stack.enter_context(tempfile.NamedTemporaryFile(prefix="bzImage-"))
        base_env = {k_: v for k_, v in os.environ.items() if not k_.startswith(("WCOS_", "GPU_", "IMG"))}
        script = BUILD_SCRIPT
        if env.get("WCOS_WINE") == "1":
            base = stack.enter_context(_synthetic_build_tree(IMG_DIR.parents[1]))
            script = base / "kernel/systemd-image/build-image.sh"
        res = subprocess.run(
            ["bash", str(script), "--dry-run"],
            capture_output=True,
            text=True,
            env={**base_env, "KERNEL": k.name, **env},
        )
    out = res.stdout + res.stderr
    parsed = dict(line.strip().split("=", 1) for line in out.splitlines() if "=" in line and line.startswith("  "))
    return res.returncode, parsed, out


class ManifestGenerationTests(unittest.TestCase):
    def test_reproducible_byte_identical_manifest_and_exact_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            rootfs = base / "rootfs"
            rootfs.mkdir()
            payloads = _make_fake_rootfs(rootfs, with_explorer=True, gate_enabled=False)

            img = base / "wcos-systemd-desktop.img"
            img_bytes = b"fake-desktop-disk-image-bytes"
            img.write_bytes(img_bytes)

            kern = base / "bzImage-wcos"
            kern_bytes = b"fake-kernel-bzImage-bytes"
            kern.write_bytes(kern_bytes)

            out1 = base / "m1.json"
            out2 = base / "m2.json"

            for out in (out1, out2):
                res = subprocess.run(
                    [
                        sys.executable,
                        str(MANIFEST_SCRIPT),
                        "--rootfs", str(rootfs),
                        "--image", str(img),
                        "--kernel", str(kern),
                        "--git-rev", "fe572c6",
                        "--wcos-wine", "1",
                        "--wcos-desktop", "1",
                        "--wcos-data", "0",
                        "--root-label", "WCOS-TEST-ONLY",
                        "--shell-source", "wcos-shell-b38e4b8",
                        "--explorer-source", "wcos-explorer-3107f37",
                        "--output", str(out),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("build-manifest: wrote", res.stdout)

            raw1 = out1.read_bytes()
            raw2 = out2.read_bytes()
            self.assertEqual(raw1, raw2)
            self.assertNotIn(str(base).encode("utf-8"), raw1)

            data = json.loads(raw1.decode("utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["variant"], {
                "git_rev": "fe572c6",
                "root_label": "WCOS-TEST-ONLY",
                "wcos_data": False,
                "wcos_desktop": True,
                "wcos_wine": True,
            })
            self.assertEqual(data["image"], {
                "name": "wcos-systemd-desktop.img",
                "sha256": _sha256(img_bytes),
                "size_bytes": len(img_bytes),
            })
            self.assertEqual(data["kernel"], {
                "name": "bzImage-wcos",
                "sha256": _sha256(kern_bytes),
                "size_bytes": len(kern_bytes),
            })

            comps = data["components"]
            self.assertEqual(comps["wcos-shell"]["sha256"], _sha256(payloads["/usr/libexec/wcos/wcos-shell"]))
            self.assertEqual(comps["wcos-shell"]["source_name"], "wcos-shell-b38e4b8")
            self.assertEqual(comps["wcos-explorer"]["sha256"], _sha256(payloads["/usr/bin/wcos-explorer"]))
            self.assertEqual(comps["wcos-explorer"]["source_name"], "wcos-explorer-3107f37")
            self.assertEqual(comps["wcos-open-gate"]["sha256"], _sha256(payloads["/usr/lib/wcos/security/wcos_open_gate.py"]))
            self.assertEqual(comps["wcos-open-gate-config"]["sha256"], _sha256(payloads["/etc/wcos/security/open-gate.json"]))
            self.assertIs(comps["wcos-open-gate-config"]["enabled"], False)
            self.assertEqual(comps["wcos-open"]["sha256"], _sha256(payloads["/usr/bin/wcos-open"]))
            self.assertEqual(comps["wcos-hung"]["sha256"], _sha256(payloads["/usr/lib/wcos/wcos-hung.exe"]))

            v_res = subprocess.run(
                [
                    sys.executable,
                    str(MANIFEST_SCRIPT),
                    "--verify", str(out1),
                    "--rootfs", str(rootfs),
                    "--image", str(img),
                    "--kernel", str(kern),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(v_res.returncode, 0, v_res.stderr)
            self.assertIn("build-manifest: OK", v_res.stdout)

    def test_optional_explorer_absent_vs_required_when_source_named(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = pathlib.Path(td) / "rootfs"
            rootfs.mkdir()
            _make_fake_rootfs(rootfs, with_explorer=False)

            manifest = build_manifest.build_manifest(rootfs)
            self.assertIs(manifest["components"]["wcos-explorer"]["present"], False)
            self.assertIsNone(manifest["components"]["wcos-explorer"]["sha256"])

            with self.assertRaisesRegex(build_manifest.ManifestError, "missing required component wcos-explorer"):
                build_manifest.build_manifest(rootfs, explorer_source="wcos-explorer-3107f37")

    def test_missing_required_components_fail_closed(self):
        required_paths = (
            "/usr/libexec/wcos/wcos-shell",
            "/usr/lib/wcos/security/wcos_open_gate.py",
            "/etc/wcos/security/open-gate.json",
            "/usr/bin/wcos-open",
            "/usr/lib/wcos/wcos-hung.exe",
        )
        for missing in required_paths:
            with self.subTest(missing=missing):
                with tempfile.TemporaryDirectory() as td:
                    rootfs = pathlib.Path(td) / "rootfs"
                    rootfs.mkdir()
                    _make_fake_rootfs(rootfs)
                    (rootfs / missing.lstrip("/")).unlink()
                    with self.assertRaisesRegex(build_manifest.ManifestError, "missing required component"):
                        build_manifest.build_manifest(rootfs)

    def test_symlinks_and_unsafe_source_names_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            rootfs = base / "rootfs"
            rootfs.mkdir()
            _make_fake_rootfs(rootfs)

            outside = base / "outside.bin"
            outside.write_bytes(b"outside")
            shell_path = rootfs / "usr/libexec/wcos/wcos-shell"
            shell_path.unlink()
            shell_path.symlink_to(outside)

            with self.assertRaisesRegex(build_manifest.ManifestError, "symlinked component"):
                build_manifest.build_manifest(rootfs)

            shell_path.unlink()
            shell_path.write_bytes(b"restored")
            manifest = build_manifest.build_manifest(rootfs)
            sym_out = base / "manifest.json"
            sym_out.symlink_to(outside)
            with self.assertRaisesRegex(build_manifest.ManifestError, "symlinked output"):
                build_manifest.write_manifest_atomic(sym_out, manifest)

            with self.assertRaisesRegex(build_manifest.ManifestError, "unsafe wcos-shell source name"):
                build_manifest.build_manifest(rootfs, shell_source="../evil")

    def test_invalid_open_gate_json_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = pathlib.Path(td) / "rootfs"
            rootfs.mkdir()
            _make_fake_rootfs(rootfs)
            cfg = rootfs / "etc/wcos/security/open-gate.json"
            cfg.write_text('{"enabled": "yes"}', encoding="utf-8")
            with self.assertRaisesRegex(build_manifest.ManifestError, "boolean 'enabled'"):
                build_manifest.build_manifest(rootfs)

    def test_desktop_metadata_tracked_and_fails_closed_on_missing_symlink_or_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            rootfs = tmp / "rootfs"
            payloads = _make_fake_rootfs(rootfs)
            manifest_path = tmp / "test.img.manifest.json"
            m = build_manifest.build_manifest(rootfs=rootfs, git_rev="fe572c6")
            dm = m["components"]["desktop-metadata"]
            self.assertEqual(dm["guest_path"], "/usr/lib/wcos/desktop_metadata.py")
            self.assertTrue(dm["present"])
            self.assertEqual(dm["sha256"], _sha256(payloads["/usr/lib/wcos/desktop_metadata.py"]))
            self.assertEqual(dm["size_bytes"], len(payloads["/usr/lib/wcos/desktop_metadata.py"]))

            build_manifest.write_manifest_atomic(manifest_path, m)
            self.assertEqual(build_manifest.verify_manifest(manifest_path, rootfs=rootfs), [])

            target = rootfs / "usr/lib/wcos/desktop_metadata.py"
            target.write_bytes(b"# tampered desktop_metadata\n")
            errs = build_manifest.verify_manifest(manifest_path, rootfs=rootfs)
            self.assertTrue(any("desktop-metadata" in e and "sha256 mismatch" in e for e in errs), errs)

            outside = tmp / "outside.py"
            outside.write_bytes(b"# outside\n")
            target.unlink()
            target.symlink_to(outside)
            with self.assertRaises(build_manifest.ManifestError):
                build_manifest.build_manifest(rootfs=rootfs, git_rev="fe572c6")

            target.unlink()
            with self.assertRaises(build_manifest.ManifestError):
                build_manifest.build_manifest(rootfs=rootfs, git_rev="fe572c6")

    def test_wcos_d3d_and_run_helper_tracked_and_fail_closed_on_missing_symlink_or_tamper(self) -> None:
        for comp_name, guest_path in (
            ("wcos-d3d", "/usr/libexec/wcos/wcos_d3d.py"),
            ("wcos-run-helper", "/usr/libexec/wcos/wcos-run-helper"),
        ):
            with self.subTest(component=comp_name), tempfile.TemporaryDirectory() as td:
                tmp = pathlib.Path(td)
                rootfs = tmp / "rootfs"
                payloads = _make_fake_rootfs(rootfs)
                manifest_path = tmp / "test.img.manifest.json"
                m = build_manifest.build_manifest(rootfs=rootfs, git_rev="b38e4b8")
                entry = m["components"][comp_name]
                self.assertEqual(entry["guest_path"], guest_path)
                self.assertTrue(entry["present"])
                self.assertEqual(entry["sha256"], _sha256(payloads[guest_path]))
                self.assertEqual(entry["size_bytes"], len(payloads[guest_path]))

                build_manifest.write_manifest_atomic(manifest_path, m)
                self.assertEqual(build_manifest.verify_manifest(manifest_path, rootfs=rootfs), [])

                target = rootfs / guest_path.lstrip("/")
                target.write_bytes(b"# tampered component\n")
                errs = build_manifest.verify_manifest(manifest_path, rootfs=rootfs)
                self.assertTrue(any(comp_name in e and "sha256 mismatch" in e for e in errs), errs)

                outside = tmp / "outside.py"
                outside.write_bytes(b"# outside\n")
                target.unlink()
                target.symlink_to(outside)
                with self.assertRaises(build_manifest.ManifestError):
                    build_manifest.build_manifest(rootfs=rootfs, git_rev="b38e4b8")

                target.unlink()
                with self.assertRaises(build_manifest.ManifestError):
                    build_manifest.build_manifest(rootfs=rootfs, git_rev="b38e4b8")

    def test_verify_detects_tampering_across_staged_components(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            rootfs = base / "rootfs"
            rootfs.mkdir()
            _make_fake_rootfs(rootfs)
            img = base / "desktop.img"
            img.write_bytes(b"img-v1")

            manifest = build_manifest.build_manifest(rootfs, image=img)
            mpath = base / "desktop.img.manifest.json"
            build_manifest.write_manifest_atomic(mpath, manifest)

            gate = rootfs / "usr/lib/wcos/security/wcos_open_gate.py"
            orig_gate = gate.read_bytes()
            gate.write_bytes(orig_gate + b"# tampered\n")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("wcos-open-gate: sha256 mismatch" in e for e in errs), errs)
            gate.write_bytes(orig_gate)

            shell_bin = rootfs / "usr/libexec/wcos/wcos-shell"
            orig_shell = shell_bin.read_bytes()
            shell_bin.write_bytes(orig_shell + b"X")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("wcos-shell: sha256 mismatch" in e for e in errs), errs)
            shell_bin.write_bytes(orig_shell)

            img.write_bytes(b"img-v2")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("image: sha256 mismatch" in e for e in errs), errs)


class InputPinningAndManifestDriftTests(unittest.TestCase):
    def test_tracked_b38e4b8_pins_file_is_valid_and_matches_staged_handoffs(self):
        pins = build_manifest.load_pins(PINS_FILE)
        self.assertEqual(pins["shell_rev"], "b38e4b8")
        self.assertEqual(pins["wcos-shell"]["filename"], "wcos-shell-b38e4b8")
        self.assertEqual(pins["wcos-explorer"]["filename"], "wcos-explorer-3107f37")

        handoff_dir = pathlib.Path("<box>/wcos-shell-build/handoff")
        staged_shell = handoff_dir / pins["wcos-shell"]["filename"]
        staged_exp = handoff_dir / pins["wcos-explorer"]["filename"]
        if staged_shell.is_file() and staged_exp.is_file():
            info = build_manifest.check_inputs(
                staged_shell,
                explorer_bin=staged_exp,
                pins_path=PINS_FILE,
                require_pinned=True,
            )
            self.assertEqual(info["pins_status"], "pinned")
            self.assertEqual(info["pins_rev"], "b38e4b8")
            self.assertEqual(info["shell_bin_sha256"], pins["wcos-shell"]["sha256"])
            self.assertEqual(info["explorer_bin_sha256"], pins["wcos-explorer"]["sha256"])

    def test_input_pinning_detects_hash_drift_unpinned_inputs_and_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            shell_bytes = b"\x7fELFshell-pinned-v1"
            exp_bytes = b"\x7fELFexplorer-pinned-v1"
            pins, shell_bin, exp_bin = _make_fake_pins(base, shell_bytes, exp_bytes)

            ok = build_manifest.check_inputs(shell_bin, explorer_bin=exp_bin, pins_path=pins, require_pinned=True)
            self.assertEqual(ok["pins_status"], "pinned")

            # Tamper pinned shell binary -> fail closed even without require_pinned
            shell_bin.write_bytes(b"\x7fELFshell-drifted")
            with self.assertRaisesRegex(build_manifest.ManifestError, "wcos-shell pin sha256 mismatch"):
                build_manifest.check_inputs(shell_bin, explorer_bin=exp_bin, pins_path=pins)
            shell_bin.write_bytes(shell_bytes)

            # Tamper pinned explorer binary -> fail closed
            exp_bin.write_bytes(b"\x7fELFexplorer-drifted")
            with self.assertRaisesRegex(build_manifest.ManifestError, "wcos-explorer pin sha256 mismatch"):
                build_manifest.check_inputs(shell_bin, explorer_bin=exp_bin, pins_path=pins)
            exp_bin.write_bytes(exp_bytes)

            # Unpinned custom name rejected under require_pinned
            other_shell = base / "wcos-shell-other"
            other_shell.write_bytes(shell_bytes)
            with self.assertRaisesRegex(build_manifest.ManifestError, "does not match pinned"):
                build_manifest.check_inputs(other_shell, explorer_bin=exp_bin, pins_path=pins, require_pinned=True)

            # Explicit --shell-sha256 mismatch fails closed
            with self.assertRaisesRegex(build_manifest.ManifestError, "wcos-shell sha256 mismatch"):
                build_manifest.check_inputs(shell_bin, shell_sha256="0" * 64)

            # Symlinked input rejected
            sym_shell = base / "sym-shell"
            sym_shell.symlink_to(shell_bin)
            with self.assertRaisesRegex(build_manifest.ManifestError, "must not be a symlink"):
                build_manifest.check_inputs(sym_shell, pins_path=pins)

    def test_check_manifest_pins_catches_manifest_drift(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            shell_bytes = b"\x7fELFshell-pinned-v1"
            exp_bytes = b"\x7fELFexplorer-pinned-v1"
            pins, _, _ = _make_fake_pins(base, shell_bytes, exp_bytes)

            rootfs_ok = base / "rootfs-ok"
            rootfs_ok.mkdir()
            _make_fake_rootfs(rootfs_ok, shell_bytes=shell_bytes, explorer_bytes=exp_bytes)
            m_ok = base / "ok.manifest.json"
            build_manifest.write_manifest_atomic(m_ok, build_manifest.build_manifest(rootfs_ok))
            self.assertEqual(build_manifest.check_manifest_pins(m_ok, pins), [])

            # Stale shell + missing explorer -> drift errors for both
            rootfs_stale = base / "rootfs-stale"
            rootfs_stale.mkdir()
            _make_fake_rootfs(rootfs_stale, with_explorer=False, shell_bytes=b"\x7fELFshell-old-rev")
            m_stale = base / "stale.manifest.json"
            build_manifest.write_manifest_atomic(m_stale, build_manifest.build_manifest(rootfs_stale))
            errs = build_manifest.check_manifest_pins(m_stale, pins)
            self.assertTrue(any("wcos-shell: manifest sha256 drift" in e for e in errs), errs)
            self.assertTrue(any("wcos-explorer: absent in manifest" in e for e in errs), errs)


class BuildImageWiringAndShellcheckTests(unittest.TestCase):
    def test_dry_run_exposes_manifest_and_pin_preflight_for_desktop_variant(self):
        rc_base, vals_base, out_base = _dry_run()
        self.assertEqual(rc_base, 0, out_base)
        self.assertNotIn("manifest", vals_base)
        self.assertNotIn("pins_rev", vals_base)

        rc_desk, vals_desk, out_desk = _dry_run(WCOS_WINE="1", WCOS_DESKTOP="1")
        self.assertEqual(rc_desk, 0, out_desk)
        self.assertTrue(vals_desk["manifest"].endswith("/wcos-systemd-desktop.img.manifest.json"), vals_desk)
        self.assertEqual(vals_desk["pins_rev"], "b38e4b8")
        self.assertEqual(vals_desk["pins_status"], "placeholder")

        # Strict pinned mode rejects default placeholder
        rc_req, _, out_req = _dry_run(WCOS_WINE="1", WCOS_DESKTOP="1", WCOS_REQUIRE_PINNED_SHELL="1")
        self.assertNotEqual(rc_req, 0)
        self.assertIn("pinned desktop build requires WCOS_EXPLORER_BIN", out_req)

        # Explicit wrong SHA-256 fails dry-run preflight
        rc_bad, _, out_bad = _dry_run(WCOS_WINE="1", WCOS_DESKTOP="1", WCOS_SHELL_SHA256="0" * 64)
        self.assertNotEqual(rc_bad, 0)
        self.assertIn("wcos-shell sha256 mismatch", out_bad)

    def test_dry_run_with_pinned_inputs_and_manifest_drift_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            shell_bytes = b"\x7fELFshell-pinned-dryrun"
            exp_bytes = b"\x7fELFexplorer-pinned-dryrun"
            pins, shell_bin, exp_bin = _make_fake_pins(base, shell_bytes, exp_bytes)

            rootfs = base / "rootfs"
            rootfs.mkdir()
            _make_fake_rootfs(rootfs, shell_bytes=shell_bytes, explorer_bytes=exp_bytes)
            m_ok = base / "ok.manifest.json"
            build_manifest.write_manifest_atomic(m_ok, build_manifest.build_manifest(rootfs))

            rc, vals, out = _dry_run(
                WCOS_WINE="1",
                WCOS_DESKTOP="1",
                WCOS_SHELL_PINS=str(pins),
                WCOS_SHELL_BIN=str(shell_bin),
                WCOS_EXPLORER_BIN=str(exp_bin),
                WCOS_REQUIRE_PINNED_SHELL="1",
                WCOS_VERIFY_MANIFEST=str(m_ok),
            )
            self.assertEqual(rc, 0, out)
            self.assertEqual(vals["pins_status"], "pinned")
            self.assertEqual(vals["shell_bin_sha256"], _sha256(shell_bytes))
            self.assertEqual(vals["explorer_bin_sha256"], _sha256(exp_bytes))

            # Manifest with drifted shell fails dry-run preflight
            rootfs_bad = base / "rootfs-bad"
            rootfs_bad.mkdir()
            _make_fake_rootfs(rootfs_bad, shell_bytes=b"old-shell", explorer_bytes=exp_bytes)
            m_bad = base / "bad.manifest.json"
            build_manifest.write_manifest_atomic(m_bad, build_manifest.build_manifest(rootfs_bad))

            rc_bad, _, out_bad = _dry_run(
                WCOS_WINE="1",
                WCOS_DESKTOP="1",
                WCOS_SHELL_PINS=str(pins),
                WCOS_SHELL_BIN=str(shell_bin),
                WCOS_EXPLORER_BIN=str(exp_bin),
                WCOS_REQUIRE_PINNED_SHELL="1",
                WCOS_VERIFY_MANIFEST=str(m_bad),
            )
            self.assertNotEqual(rc_bad, 0)
            self.assertIn("wcos-shell: manifest sha256 drift", out_bad)

    def test_build_image_writes_and_verifies_manifest_before_cleaning_rootfs(self):
        text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn('build_manifest.py"', text)
        self.assertIn('--output "$IMG.manifest.json"', text)
        self.assertIn('--verify "$IMG.manifest.json"', text)
        self.assertLess(
            text.index('--output "$IMG.manifest.json"'),
            text.index('--verify "$IMG.manifest.json"'),
        )
        self.assertLess(
            text.index('--verify "$IMG.manifest.json"'),
            text.index('if [ "${KEEP_ROOTFS:-1}" != 1 ]; then sudo rm -rf "$DIR"; fi'),
        )

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck isn't installed")
    def test_shellcheck_desktop_build_and_gpu_scripts(self):
        scripts = (BUILD_SCRIPT, INSTALL_DESKTOP, VIRTIO_GPU_TEST)
        res = subprocess.run(
            ["shellcheck", "-S", "warning", *(str(s) for s in scripts)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"shellcheck failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
