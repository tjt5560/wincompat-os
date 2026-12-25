#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for the final 3 kernel/ test shell harnesses.

Covers:
  - kernel/minipc/tests/test-run-wcos.sh
  - kernel/preview/tests/test_package_vm_preview.sh
  - kernel/systemd-image/tests/test_nonroot_prebuilt.sh

Verifies strict shell hygiene (set -euo pipefail, IFS=$'\\n\\t', umask 077,
EXIT INT TERM cleanup traps, bash -n), fail-closed exit 2 on unexpected CLI
args and unsafe TMPDIR overrides, and live positive execution (zero network,
zero QEMU).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HARNESSES = [
    REPO_ROOT / "kernel/minipc/tests/test-run-wcos.sh",
    REPO_ROOT / "kernel/preview/tests/test_package_vm_preview.sh",
    REPO_ROOT / "kernel/systemd-image/tests/test_nonroot_prebuilt.sh",
]


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class TestRemainingKernelTestHarnessesStrictParity(unittest.TestCase):
    def test_shell_hygiene_and_bash_n(self) -> None:
        for script in HARNESSES:
            with self.subTest(script=str(script.relative_to(REPO_ROOT))):
                self.assertTrue(script.is_file(), f"missing {script}")
                text = script.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
                self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
                self.assertIn("set -euo pipefail", text)
                self.assertIn("IFS=$'\\n\\t'", text)
                self.assertIn("umask 077", text)
                self.assertIn("_reject_unsafe_path", text)
                self.assertIn("EXIT INT TERM", text)
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_rejects_unexpected_cli_args_exit_2(self) -> None:
        for script in HARNESSES:
            with self.subTest(script=str(script.relative_to(REPO_ROOT))):
                res = _run(["bash", str(script), "--unexpected-arg"])
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("unexpected CLI argument", res.stderr)

    def test_rejects_unsafe_tmpdir_overrides_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym"
            sym_dir.symlink_to(real_dir)

            bad_values = [
                ("empty", ""),
                ("whitespace", "   "),
                ("control", "/tmp/bad\x07dir"),
                ("traversal", "/tmp/../etc"),
                ("proc", "/proc/self"),
                ("dev", "/dev/null"),
                ("symlink", str(sym_dir)),
            ]
            for script in HARNESSES:
                for label, bad in bad_values:
                    with self.subTest(
                        script=str(script.relative_to(REPO_ROOT)),
                        case=label,
                    ):
                        env = os.environ.copy()
                        env["TMPDIR"] = bad
                        res = _run(["bash", str(script)], env=env)
                        self.assertEqual(
                            res.returncode,
                            2,
                            f"{script.name} ({label}) rc={res.returncode}: {res.stdout}{res.stderr}",
                        )

    def test_live_run_test_run_wcos(self) -> None:
        script = REPO_ROOT / "kernel/minipc/tests/test-run-wcos.sh"
        res = _run(["bash", str(script)], timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("test-run-wcos: 25 passed, 0 failed", res.stdout)

    def test_live_run_test_nonroot_prebuilt(self) -> None:
        script = REPO_ROOT / "kernel/systemd-image/tests/test_nonroot_prebuilt.sh"
        res = _run(["bash", str(script)], timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("test_nonroot_prebuilt: 15 passed, 0 failed", res.stdout)

    def test_live_run_test_package_vm_preview(self) -> None:
        script = REPO_ROOT / "kernel/preview/tests/test_package_vm_preview.sh"
        env = os.environ.copy()
        with tempfile.TemporaryDirectory() as td:
            if shutil.which("qemu-img") is None:
                stub = Path(td) / "qemu-img"
                stub.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    'sub="${1:-}"\n'
                    'case "$sub" in\n'
                    "  convert)\n"
                    '    args=("$@")\n'
                    '    src="${args[$((${#args[@]}-2))]}"\n'
                    '    dst="${args[$((${#args[@]}-1))]}"\n'
                    '    cp "$src" "$dst"\n'
                    "    ;;\n"
                    "  create)\n"
                    '    args=("$@")\n'
                    '    dst="${args[$((${#args[@]}-1))]}"\n'
                    "    printf 'FAKE-QCOW2-OVERLAY\\n' > \"$dst\"\n"
                    "    ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n",
                    encoding="utf-8",
                )
                stub.chmod(stat.S_IRWXU)
                env["PATH"] = f"{td}:{env.get('PATH', '')}"
            res = _run(["bash", str(script)], env=env, timeout=120)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("test_package_vm_preview: 56 passed, 0 failed", res.stdout)


if __name__ == "__main__":
    unittest.main()
