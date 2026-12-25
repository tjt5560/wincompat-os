#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for the remaining 5
security/rust-verifier/src/ Rust modules:
  - b64.rs
  - error.rs
  - json.rs (verified byte-for-byte against shell/native/src/json.rs)
  - keys.rs
  - verify.rs
"""

from pathlib import Path
import subprocess
import unittest

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / "security" / "rust-verifier"
SRC = CRATE / "src"


class RustVerifierCoreModulesStrictParityContractTest(unittest.TestCase):
    def test_spdx_and_no_unsafe_across_five_modules(self) -> None:
        for name in ("b64.rs", "error.rs", "json.rs", "keys.rs", "verify.rs"):
            text = (SRC / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            self.assertNotIn("unsafe {", text, name)
            self.assertNotIn("unsafe fn", text, name)

    def test_b64_and_error_bounds_and_sanitization(self) -> None:
        b64 = (SRC / "b64.rs").read_text(encoding="utf-8")
        self.assertIn("pub const MAX_DECODE_INPUT: usize =", b64)
        self.assertIn("text.len() > MAX_DECODE_INPUT", b64)

        err = (SRC / "error.rs").read_text(encoding="utf-8")
        self.assertIn("pub const MAX_MESSAGE_BYTES: usize =", err)
        self.assertIn("fn sanitize_message(", err)
        self.assertIn("is_ascii_control()", err)

    def test_json_strict_parity_with_shell_copy(self) -> None:
        sec_json = (SRC / "json.rs").read_bytes()
        shell_json = (REPO / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, shell_json)
        text = sec_json.decode("utf-8")
        for needle in (
            "pub const MAX_DEPTH: usize = 32;",
            "unexpected UTF-8 BOM",
            "non-integer number",
            "duplicate key",
            "lone surrogate in a string",
            "invalid control character in a string",
        ):
            self.assertIn(needle, text)

    def test_keys_and_verify_safe_opens_and_path_guards(self) -> None:
        keys = (SRC / "keys.rs").read_text(encoding="utf-8")
        self.assertIn("pub const MAX_KEY_DIR_ENTRIES: usize =", keys)
        self.assertIn("crate::validate_safe_dir_path(dir)", keys)
        self.assertIn("libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY", keys)
        self.assertNotIn("fs::File::open(", keys)

        ver = (SRC / "verify.rs").read_text(encoding="utf-8")
        self.assertIn("fn is_safe_rel_path(", ver)
        self.assertIn("crate::validate_safe_dir_path(dir)", ver)
        self.assertIn("libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY", ver)
        self.assertIn("libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY", ver)
        self.assertIn("if size > MAX_FILE_SIZE", ver)

    def test_cargo_test_offline_passes(self) -> None:
        proc = subprocess.run(
            ["cargo", "test", "--offline", "-q"],
            cwd=CRATE,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"cargo test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
