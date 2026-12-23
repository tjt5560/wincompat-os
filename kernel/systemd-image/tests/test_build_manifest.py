#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-only unit tests and shellcheck coverage for reproducible desktop build manifests.

No root, no disk image build, no QEMU.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

IMG_DIR = pathlib.Path(__file__).resolve().parents[1]
BUILD_SCRIPT = IMG_DIR / "build-image.sh"
INSTALL_DESKTOP = IMG_DIR / "desktop" / "install-desktop.sh"
VIRTIO_GPU_TEST = IMG_DIR / "virtio-gpu-test.sh"
MANIFEST_SCRIPT = IMG_DIR / "build_manifest.py"

sys.path.insert(0, str(IMG_DIR))
import build_manifest  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_fake_rootfs(root: pathlib.Path, *, with_explorer: bool = True, gate_enabled: bool = False) -> dict[str, bytes]:
    payloads: dict[str, bytes] = {
        "/usr/libexec/wcos/wcos-shell": b"\x7fELFfake-wcos-shell-binary-v1\n",
        "/usr/lib/wcos/security/wcos_open_gate.py": b"#!/usr/bin/env python3\n# fake open gate\n",
        "/etc/wcos/security/open-gate.json": json.dumps({"enabled": gate_enabled}).encode("utf-8"),
        "/usr/bin/wcos-open": b"#!/usr/bin/env python3\n# fake wcos-open\n",
        "/usr/lib/wcos/wcos-hung.exe": b"MZfake-hung-pe\n",
    }
    if with_explorer:
        payloads["/usr/bin/wcos-explorer"] = b"\x7fELFfake-wcos-explorer-binary-v1\n"

    for guest_path, content in payloads.items():
        dest = root / guest_path.lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
    return payloads


def _dry_run(**env: str) -> tuple[int, dict[str, str], str]:
    with tempfile.NamedTemporaryFile(prefix="bzImage-") as k:
        base_env = {k_: v for k_, v in os.environ.items() if not k_.startswith(("WCOS_", "GPU_", "IMG"))}
        res = subprocess.run(
            ["bash", str(BUILD_SCRIPT), "--dry-run"],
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
                        "--git-rev", "5e9ff6e",
                        "--wcos-wine", "1",
                        "--wcos-desktop", "1",
                        "--wcos-data", "0",
                        "--root-label", "WCOS-TEST-ONLY",
                        "--shell-source", "wcos-shell-b9f5559",
                        "--explorer-source", "wcos-explorer-b9f5559",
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
            # Reproducible: must not leak temporary host directory path.
            self.assertNotIn(str(base).encode("utf-8"), raw1)

            data = json.loads(raw1.decode("utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["variant"], {
                "git_rev": "5e9ff6e",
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
            self.assertEqual(comps["wcos-shell"]["source_name"], "wcos-shell-b9f5559")
            self.assertEqual(comps["wcos-explorer"]["sha256"], _sha256(payloads["/usr/bin/wcos-explorer"]))
            self.assertEqual(comps["wcos-explorer"]["source_name"], "wcos-explorer-b9f5559")
            self.assertEqual(comps["wcos-open-gate"]["sha256"], _sha256(payloads["/usr/lib/wcos/security/wcos_open_gate.py"]))
            self.assertEqual(comps["wcos-open-gate-config"]["sha256"], _sha256(payloads["/etc/wcos/security/open-gate.json"]))
            self.assertIs(comps["wcos-open-gate-config"]["enabled"], False)
            self.assertEqual(comps["wcos-open"]["sha256"], _sha256(payloads["/usr/bin/wcos-open"]))
            self.assertEqual(comps["wcos-hung"]["sha256"], _sha256(payloads["/usr/lib/wcos/wcos-hung.exe"]))

            # --verify passes on exact match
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
                build_manifest.build_manifest(rootfs, explorer_source="wcos-explorer-b9f5559")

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

            # Restore regular shell, test symlinked output target
            shell_path.unlink()
            shell_path.write_bytes(b"restored")
            manifest = build_manifest.build_manifest(rootfs)
            sym_out = base / "manifest.json"
            sym_out.symlink_to(outside)
            with self.assertRaisesRegex(build_manifest.ManifestError, "symlinked output"):
                build_manifest.write_manifest_atomic(sym_out, manifest)

            # Unsafe source name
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

            # Tamper wcos-open-gate
            gate = rootfs / "usr/lib/wcos/security/wcos_open_gate.py"
            orig_gate = gate.read_bytes()
            gate.write_bytes(orig_gate + b"# tampered\n")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("wcos-open-gate: sha256 mismatch" in e for e in errs), errs)
            gate.write_bytes(orig_gate)

            # Tamper wcos-shell
            shell_bin = rootfs / "usr/libexec/wcos/wcos-shell"
            orig_shell = shell_bin.read_bytes()
            shell_bin.write_bytes(orig_shell + b"X")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("wcos-shell: sha256 mismatch" in e for e in errs), errs)
            shell_bin.write_bytes(orig_shell)

            # Tamper image
            img.write_bytes(b"img-v2")
            errs = build_manifest.verify_manifest(mpath, rootfs, image=img)
            self.assertTrue(any("image: sha256 mismatch" in e for e in errs), errs)


class BuildImageWiringAndShellcheckTests(unittest.TestCase):
    def test_dry_run_exposes_manifest_only_for_desktop_variant(self):
        rc_base, vals_base, out_base = _dry_run()
        self.assertEqual(rc_base, 0, out_base)
        self.assertNotIn("manifest", vals_base)

        rc_desk, vals_desk, out_desk = _dry_run(WCOS_WINE="1", WCOS_DESKTOP="1")
        self.assertEqual(rc_desk, 0, out_desk)
        self.assertTrue(vals_desk["manifest"].endswith("/wcos-systemd-desktop.img.manifest.json"), vals_desk)

    def test_build_image_writes_manifest_before_cleaning_rootfs(self):
        text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn('build_manifest.py"', text)
        self.assertIn('--output "$IMG.manifest.json"', text)
        self.assertLess(
            text.index('build_manifest.py"'),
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
