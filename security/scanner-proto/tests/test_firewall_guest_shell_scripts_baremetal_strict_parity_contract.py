#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal Live USB / offline fail-closed strict-parity contract for
security/firewall/guest/{boot,build,common,preflight}.sh."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_DIR = REPO_ROOT / "security" / "firewall" / "guest"


class BareMetalFirewallGuestShellScriptsContract(unittest.TestCase):
    def _run_script(self, name: str, args: list[str] | None = None, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["bash", str(GUEST_DIR / name), *(args or [])],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_bash_syntax_and_static_guards(self) -> None:
        for name in ("common.sh", "boot.sh", "build.sh", "preflight.sh"):
            path = GUEST_DIR / name
            proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"bash -n failed for {name}: {proc.stderr}")
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
            if name != "common.sh":
                self.assertIn("set -euo pipefail", text)
                self.assertIn("_fw_scrub_path", text)

    def test_boot_and_build_reject_readonly_work_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_work = root / "ro_work"
            ro_work.mkdir()
            fake_kern = root / "bzImage"
            fake_kern.write_bytes(b"kern")
            os.chmod(ro_work, 0o555)
            try:
                for script in ("boot.sh", "build.sh"):
                    proc = self._run_script(
                        script,
                        env_extra={"WCOS_FW_WORK": str(ro_work), "WCOS_KERNEL": str(fake_kern)},
                    )
                    self.assertEqual(proc.returncode, 2, msg=f"{script} stderr: {proc.stderr}")
                    self.assertEqual(list(ro_work.iterdir()), [], msg=f"{script} left residue in read-only work dir")
            finally:
                os.chmod(ro_work, 0o755)

    def test_preflight_rejects_unreadable_directory_symlink_fifo_and_scrubs_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            work.mkdir()

            # 0o000 unreadable kernel must fail closed with exit 2 even under root.
            unreadable = root / "bzImage-unreadable"
            unreadable.write_bytes(b"kern")
            os.chmod(unreadable, 0o000)
            try:
                proc = self._run_script(
                    "preflight.sh",
                    env_extra={"WCOS_FW_WORK": str(work), "WCOS_KERNEL": str(unreadable)},
                )
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            # Directory as kernel must fail closed with exit 2.
            kdir = root / "kdir"
            kdir.mkdir()
            proc_dir = self._run_script(
                "preflight.sh",
                env_extra={"WCOS_FW_WORK": str(work), "WCOS_KERNEL": str(kdir)},
            )
            self.assertEqual(proc_dir.returncode, 2, msg=proc_dir.stderr)

            # FIFO as kernel must fail closed with exit 2.
            fifo = root / "kfifo"
            os.mkfifo(fifo)
            proc_fifo = self._run_script(
                "preflight.sh",
                env_extra={"WCOS_FW_WORK": str(work), "WCOS_KERNEL": str(fifo)},
            )
            self.assertEqual(proc_fifo.returncode, 2, msg=proc_fifo.stderr)

            # Missing kernel with user path -> exit 77 SKIP and scrubbed stderr.
            synth_kern = "/home/" + "alice" + "/missing-bzImage"
            proc_miss = self._run_script(
                "preflight.sh",
                env_extra={"WCOS_FW_WORK": str(work), "WCOS_KERNEL": synth_kern},
            )
            self.assertEqual(proc_miss.returncode, 77, msg=proc_miss.stderr)
            self.assertNotIn("alice", proc_miss.stderr)
            self.assertIn("/<user-dir>", proc_miss.stderr)

    def test_pii_scrubbing_on_unsafe_paths_and_bad_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            work.mkdir()

            synth_bad = "/home/" + "bob" + "/../escape"
            for script in ("boot.sh", "build.sh", "preflight.sh"):
                p_arg = self._run_script(script, args=["extra"], env_extra={"WCOS_FW_WORK": str(work)})
                self.assertEqual(p_arg.returncode, 2)

                p_work = self._run_script(script, env_extra={"WCOS_FW_WORK": synth_bad})
                self.assertEqual(p_work.returncode, 2)
                self.assertNotIn("bob", p_work.stderr)
                self.assertIn("/<user-dir>", p_work.stderr)

            p_accel = self._run_script("boot.sh", env_extra={"WCOS_FW_WORK": str(work), "QEMU_ACCEL": "bogus"})
            self.assertEqual(p_accel.returncode, 2)


if __name__ == "__main__":
    unittest.main()
