# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for data_partition_guest, data_partition_layout,
desktop_screenshot, and desktop_window."""

import ast
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SMOKE_DIR = REPO_ROOT / "testing" / "smoke"
sys.path.insert(0, str(SMOKE_DIR))

import data_partition_guest as dguest  # noqa: E402
import data_partition_layout as dlayout  # noqa: E402
import desktop_screenshot as dshot  # noqa: E402
import desktop_window as dwin  # noqa: E402

SCRIPTS = (
    SMOKE_DIR / "data_partition_guest.py",
    SMOKE_DIR / "data_partition_layout.py",
    SMOKE_DIR / "desktop_screenshot.py",
    SMOKE_DIR / "desktop_window.py",
)

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
}


def _run_cli(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class TestDataPartitionAndDesktopSmokeBoundaryContract(unittest.TestCase):
    def test_ast_zero_network_and_no_shell_true(self):
        for script in SCRIPTS:
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, str(script))
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, str(script))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, str(script))
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, str(script))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell":
                            self.assertFalse(
                                isinstance(kw.value, ast.Constant) and kw.value.value is True,
                                f"{script} uses shell=True",
                            )

    def test_data_partition_layout_rejects_unsafe_paths_fifos_and_nonfinite_args(self):
        with tempfile.TemporaryDirectory(prefix="wcos-dlayout-contract-") as td:
            root = pathlib.Path(td)
            real = root / "real.img"
            real.write_bytes(b"\x00" * 4096)
            sym = root / "sym.img"
            sym.symlink_to(real)
            fifo = root / "pipe.img"
            os.mkfifo(fifo)
            anc_real = root / "sub"
            anc_real.mkdir()
            (anc_real / "disk.img").write_bytes(b"\x00" * 4096)
            anc_sym = root / "sub_link"
            anc_sym.symlink_to(anc_real)

            for bad in ("", "bad\x00path", "../escape.img", "/dev/null", "/proc/self/cmdline", "/sys/kernel", sym, anc_sym / "disk.img"):
                with self.assertRaises(ValueError):
                    dlayout._assert_safe_path(bad)
            with self.assertRaises(ValueError):
                dlayout.read_gpt(fifo)
            with self.assertRaises(ValueError):
                dlayout.read_ext4_superblock(real, -1)

            for cli_args in (
                ("--image", "/dev/null"),
                ("--image", "../escape.img"),
                ("--image", str(sym)),
                ("--image", str(real), "--min-free-mib", "nan"),
                ("--image", str(real), "--min-free-mib", "-5"),
            ):
                res = _run_cli(SMOKE_DIR / "data_partition_layout.py", *cli_args)
                self.assertEqual(res.returncode, 2, f"args={cli_args} stderr={res.stderr!r}")

    def test_data_partition_guest_rejects_unsafe_paths_fifos_dups_nan_and_writes_0600(self):
        with tempfile.TemporaryDirectory(prefix="wcos-dguest-contract-") as td:
            root = pathlib.Path(td)
            dup_dir = root / "dup"
            dup_dir.mkdir()
            (dup_dir / "facts.json").write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                dguest.verdict(dup_dir)

            nan_dir = root / "nan"
            nan_dir.mkdir()
            (nan_dir / "facts.json").write_text('{"x": NaN}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                dguest.verdict(nan_dir)

            fifo_dir = root / "fifo_dir"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "serial.log")
            with self.assertRaises(ValueError):
                dguest.verdict(fifo_dir)

            out_json = root / "nested" / "facts.json"
            dguest._write_json_atomic_0600(out_json, {"ok": True})
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_json.parent.stat().st_mode), 0o700)

            dir_target = root / "dir_target"
            dir_target.mkdir()
            with self.assertRaises(ValueError):
                dguest._write_json_atomic_0600(dir_target, {"ok": True})
            with self.assertRaises(ValueError):
                dguest._write_json_atomic_0600(root / "bad.json", {"x": float("nan")})

            for cli_args in (
                ("--verdict-only", "/proc"),
                ("--verdict-only", "../escape"),
                ("--verdict-only", str(dup_dir)),
                ("--stage-only", "/dev/shm/nope"),
                ("--timeout", "0", "--list"),
            ):
                res = _run_cli(SMOKE_DIR / "data_partition_guest.py", *cli_args)
                self.assertEqual(res.returncode, 2, f"args={cli_args} stderr={res.stderr!r}")

    def test_desktop_screenshot_and_window_reject_unsafe_paths_fifos_and_bad_ppm(self):
        with tempfile.TemporaryDirectory(prefix="wcos-desktop-contract-") as td:
            root = pathlib.Path(td)
            vdir = root / "v"
            vdir.mkdir()
            os.mkfifo(vdir / "desktop.ppm")

            with self.assertRaises(ValueError):
                dshot.verdict(vdir)
            with self.assertRaises(ValueError):
                dwin.verdict(vdir)
            with self.assertRaises(ValueError):
                dshot.read_ppm(b"P6 99999 99999 255\n")

            png_out = root / "sub" / "shot.png"
            dshot._write_bytes_atomic_0600(png_out, b"\x89PNG\r\n\x1a\n")
            self.assertEqual(stat.S_IMODE(png_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(png_out.parent.stat().st_mode), 0o700)

            for script in (SMOKE_DIR / "desktop_screenshot.py", SMOKE_DIR / "desktop_window.py"):
                for cli_args in (
                    ("--verdict-only", "/proc"),
                    ("--verdict-only", "../escape"),
                    ("--verdict-only", str(vdir)),
                    ("--image", "/dev/null"),
                    ("--timeout", "0"),
                ):
                    res = _run_cli(script, *cli_args)
                    self.assertEqual(res.returncode, 2, f"{script.name} args={cli_args} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
