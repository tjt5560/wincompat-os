#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract test for Compat C sources."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PELOADER_SRC = REPO / "compat" / "peloader" / "src"
PELOADER_FIXTURES = REPO / "compat" / "peloader" / "fixtures" / "bin"

MPL_C_FILES = (
    PELOADER_SRC / "main.c",
    PELOADER_SRC / "pe.c",
    PELOADER_SRC / "win32.c",
    REPO / "compat" / "apps" / "helpers" / "wcos-wintext.c",
    REPO / "compat" / "launcher" / "hung" / "wcos-hung.c",
)
MIT_C_FILES = (
    REPO / "compat" / "launcher" / "guest" / "child-start" / "child.c",
    REPO / "compat" / "launcher" / "guest" / "child-start" / "childstart.c",
    REPO / "compat" / "launcher" / "guest" / "child-start" / "parent.c",
)
ALL_C_FILES = (*MPL_C_FILES, *MIT_C_FILES)

FORBIDDEN_NET_INCLUDES = (
    "<sys/socket.h>",
    "<netdb.h>",
    "<winsock2.h>",
    "<winhttp.h>",
    "<wininet.h>",
    "<curl/curl.h>",
)


class CompatCHelpersAndPeloaderBaremetalStrictParityContractTest(unittest.TestCase):
    def test_spdx_headers_and_zero_network_includes(self) -> None:
        for path in MPL_C_FILES:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:200], str(path))
        for path in MIT_C_FILES:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MIT", text[:200], str(path))
        for path in ALL_C_FILES:
            text = path.read_text(encoding="utf-8")
            for inc in FORBIDDEN_NET_INCLUDES:
                self.assertNotIn(inc, text, f"{path} must not include {inc}")

    def test_static_parity_markers_across_all_eight_c_sources(self) -> None:
        main_src = (PELOADER_SRC / "main.c").read_text(encoding="utf-8")
        for token in (
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "O_CLOEXEC",
            "O_NOCTTY",
            "st.st_dev != lst.st_dev || st.st_ino != lst.st_ino",
            "(lst.st_mode & 0444) == 0",
            "(st.st_mode & 0444) == 0",
            "while (p[0] == '/' && p[1] == '/') p++;",
            "*s == '/' || *s == '\\\\'",
            "\"/mnt/\"",
            "match_win_users_prefix",
            "scrub_user_path(",
        ):
            self.assertIn(token, main_src, f"main.c missing {token}")

        pe_src = (PELOADER_SRC / "pe.c").read_text(encoding="utf-8")
        for token in (
            "PE_MAX_IMAGE_SIZE",
            "PE_MAX_SECTIONS",
            "PE_MAX_IMPORTS",
            "PE_MAX_RELOCS",
            "PE_MAX_EXPORTS",
            "PE_MAX_TLS_CALLBACKS",
            "if (c < 0x20U || c == 0x7fU) err[i] = '?';",
        ):
            self.assertIn(token, pe_src, f"pe.c missing {token}")

        win32_src = (PELOADER_SRC / "win32.c").read_text(encoding="utf-8")
        for token in (
            "WIN32_MAX_HEAP_ALLOC",
            "WIN32_MAX_WRITE_BYTES",
            "WIN32_MAX_SLEEP_MS",
            "win32_scrub_text",
            "\"/mnt/\"",
            "strncasecmp(q, \"users\", 5)",
        ):
            self.assertIn(token, win32_src, f"win32.c missing {token}")

        wt_src = (REPO / "compat" / "apps" / "helpers" / "wcos-wintext.c").read_text(encoding="utf-8")
        for token in (
            "is_whitespace_only_wstr",
            "has_dotdot_wpath",
            "has_dotdot_wpath(g_saveas)",
            "has_dotdot_wpath(g_dlgfile)",
            "scrub_user_path_utf8",
            "\"/mnt/\"",
            "sanitize_utf8_inplace",
        ):
            self.assertIn(token, wt_src, f"wcos-wintext.c missing {token}")

        hung_src = (REPO / "compat" / "launcher" / "hung" / "wcos-hung.c").read_text(encoding="utf-8")
        for token in (
            "WCOS_HUNG_MAX_NAME",
            "valid_exe_name",
            "all_ws",
            "QueryFullProcessImageNameW",
            "UINT_MAX",
        ):
            self.assertIn(token, hung_src, f"wcos-hung.c missing {token}")

        child_src = (REPO / "compat" / "launcher" / "guest" / "child-start" / "child.c").read_text(encoding="utf-8")
        for token in ("_Static_assert", "has_dotdot_component", "if (has_dotdot_component(argv[0])) return 2;"):
            self.assertIn(token, child_src, f"child.c missing {token}")

        dll_src = (REPO / "compat" / "launcher" / "guest" / "child-start" / "childstart.c").read_text(encoding="utf-8")
        for token in ("_Static_assert(CHILDSTART_EXPORT_VALUE == 42", "DisableThreadLibraryCalls"):
            self.assertIn(token, dll_src, f"childstart.c missing {token}")

        parent_src = (REPO / "compat" / "launcher" / "guest" / "child-start" / "parent.c").read_text(encoding="utf-8")
        for token in (
            "_Static_assert",
            "valid_sibling_name",
            "has_dotdot_component",
            "has_dotdot_wpath",
            "FILE_FLAG_OPEN_REPARSE_POINT",
            "FILE_TYPE_DISK",
            "GetFileInformationByHandle",
            "FILE_ATTRIBUTE_REPARSE_POINT",
        ):
            self.assertIn(token, parent_src, f"parent.c missing {token}")

    def test_wcos_peload_strict_c11_and_asan_baremetal_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-bm-") as td:
            td_path = pathlib.Path(td)
            # Clean non-.git archive copy of peloader/src to verify offline build without .git
            clean_src = td_path / "src"
            shutil.copytree(PELOADER_SRC, clean_src)
            c_inputs = [
                str(clean_src / "pe.c"),
                str(clean_src / "loader.c"),
                str(clean_src / "win32.c"),
                str(clean_src / "main.c"),
            ]
            bin_path = td_path / "wcos-peload"
            asan_bin = td_path / "wcos-peload-asan"
            env = dict(os.environ)
            env["HOME"] = "/nonexistent"
            env["ASAN_OPTIONS"] = "detect_leaks=0"

            for out_bin, extra in (
                (bin_path, []),
                (asan_bin, ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
            ):
                build = subprocess.run(
                    [
                        "gcc",
                        "-std=c11",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-unused-parameter",
                        *extra,
                        *c_inputs,
                        "-o",
                        str(out_bin),
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(build.returncode, 0, f"build {out_bin.name} failed:\n{build.stderr}")

            real_dir = td_path / "real"
            real_dir.mkdir()
            valid_exe = real_dir / "hello_min.exe"
            shutil.copyfile(PELOADER_FIXTURES / "hello_min.exe", valid_exe)

            unreadable = real_dir / "unreadable.exe"
            unreadable.write_bytes(b"MZ" + b"\x00" * 62)
            os.chmod(unreadable, 0o000)

            fifo_path = td_path / "pipe.exe"
            os.mkfifo(fifo_path)
            sym_file = td_path / "sym.exe"
            sym_file.symlink_to(valid_exe)
            sym_dir = td_path / "symdir"
            sym_dir.symlink_to(real_dir)

            bs = chr(92)
            try:
                for runner in (bin_path, asan_bin):
                    # Valid fixture succeeds offline with HOME=/nonexistent and no .git
                    ok = subprocess.run(
                        [str(runner), "--report", "--json", str(valid_exe)],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(ok.returncode, 0, ok.stderr)
                    doc = json.loads(ok.stdout)
                    self.assertEqual(doc["schema"], "wcos-peload/report-v1")

                    # Fail-closed boundary invocations: backslash traversal, repeated-slash sys paths,
                    # 0o000 unreadable file, FIFO, symlink, symlinked ancestor, directory
                    bad_paths = [
                        f"..{bs}escape.exe",
                        f"foo{bs}..{bs}bar.exe",
                        "//dev/null",
                        "///proc/self/cmdline",
                        "//sys/kernel",
                        str(unreadable),
                        str(fifo_path),
                        str(sym_file),
                        str(sym_dir / "hello_min.exe"),
                        str(real_dir),
                    ]
                    for bad in bad_paths:
                        proc = subprocess.run(
                            [str(runner), "--json", bad],
                            capture_output=True,
                            text=True,
                            env=env,
                            timeout=10,
                            check=False,
                        )
                        self.assertEqual(
                            proc.returncode,
                            2,
                            f"{runner.name} --json {bad!r} expected exit 2, got {proc.returncode} (stderr={proc.stderr!r})",
                        )
                        err_doc = json.loads(proc.stdout)
                        self.assertIn("error", err_doc)

                    # Unified PII path scrubbing across stderr and JSON error output
                    pii_cases = [
                        ("/home/alice/secret.exe", "alice"),
                        ("/Users/bob/secret.exe", "bob"),
                        ("/run/media/carol/usb/secret.exe", "carol"),
                        ("/media/dave/usb/secret.exe", "dave"),
                        ("/mnt/eve/usb/secret.exe", "eve"),
                        (f"C:{bs}Users{bs}frank{bs}Desktop{bs}secret.exe", "frank"),
                    ]
                    for raw_path, leak_token in pii_cases:
                        proc = subprocess.run(
                            [str(runner), "--json", raw_path],
                            capture_output=True,
                            text=True,
                            env=env,
                            timeout=10,
                            check=False,
                        )
                        self.assertEqual(proc.returncode, 2)
                        self.assertNotIn(leak_token, proc.stderr, f"stderr leaked {leak_token}: {proc.stderr!r}")
                        self.assertIn("/<user-dir>", proc.stderr, f"stderr missing /<user-dir>: {proc.stderr!r}")
                        err_doc = json.loads(proc.stdout)
                        self.assertNotIn(leak_token, err_doc["file"], f"json leaked {leak_token}: {err_doc!r}")
                        self.assertIn("/<user-dir>", err_doc["file"], f"json missing /<user-dir>: {err_doc!r}")
            finally:
                os.chmod(unreadable, 0o600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
