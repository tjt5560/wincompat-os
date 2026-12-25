#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Test double for Security's fake broker that can also answer org.wcos.Security1.Error.NotReady (Compat, test only).

Security's security/scanner-proto/tests/fake_broker.py has no NotReady mode and is not edited here. This wrapper imports
it, adds the mode "not-ready" (the Scan call gets the NotReady error, matching the broker's NotReady startup behavior while its engine
loads) and otherwise behaves like the fake. Same command line as fake_broker.py:
  notready_broker.py --spawn-bus --mode not-ready,not-ready,clean
"""
import os
import stat
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "security", "scanner-proto", "tests")
sys.path.insert(0, FAKE_DIR)

import fake_broker as fb  # noqa: E402
from dbus_next import Message  # noqa: E402

MAX_PATH_BYTES = 4096
MAX_ARG_BYTES = 4096
MAX_DEFS_VERSION_BYTES = 128
_FORBIDDEN_PREFIXES = ("/dev", "/proc", "/sys")

fb.MODES = tuple(fb.MODES) + ("not-ready",)
_orig_scan = fb.FakeBroker._scan


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_cli_string(label: str, raw: str, max_len: int = MAX_ARG_BYTES) -> str:
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise ValueError(f"invalid {label}: empty or whitespace-only")
    if len(raw.encode("utf-8")) > max_len:
        raise ValueError(f"invalid {label}: exceeds {max_len} bytes")
    if _has_control_chars(raw):
        raise ValueError(f"invalid {label}: control characters not allowed")
    return raw


def _assert_safe_log_path(raw: str) -> str:
    _validate_cli_string("--log path", raw, MAX_PATH_BYTES)
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError("invalid --log path: parent traversal not allowed")
    norm = os.path.normpath(os.path.abspath(raw))
    for prefix in _FORBIDDEN_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            raise ValueError(f"invalid --log path: system path {prefix} refused")
    # Inspect target and every existing ancestor with lstat (refuse symlinks, special files, non-dir ancestors).
    target = Path(norm)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError("invalid --log path: non-directory ancestor refused") from exc
    if st is not None:
        mode = st.st_mode
        if stat.S_ISLNK(mode):
            raise ValueError("invalid --log path: symlink refused")
        if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
            raise ValueError("invalid --log path: special file refused")
        if stat.S_ISDIR(mode):
            raise ValueError("invalid --log path: directory refused")
    for ancestor in target.parents:
        try:
            ast_ = os.lstat(ancestor)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError("invalid --log path: non-directory ancestor refused") from exc
        amode = ast_.st_mode
        if stat.S_ISLNK(amode):
            raise ValueError("invalid --log path: symlinked ancestor refused")
        if not stat.S_ISDIR(amode):
            raise ValueError("invalid --log path: non-directory ancestor refused")
    return raw


def _validate_argv(argv: list[str]) -> None:
    i = 0
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            break
        if tok in ("--log", "--address", "--mode", "--defs-version"):
            if i + 1 >= n:
                raise ValueError(f"missing value for {tok}")
            val = argv[i + 1]
            if tok == "--log":
                _assert_safe_log_path(val)
            elif tok == "--defs-version":
                _validate_cli_string(tok, val, MAX_DEFS_VERSION_BYTES)
            else:
                _validate_cli_string(tok, val, MAX_ARG_BYTES)
            i += 2
            continue
        for flag in ("--log=", "--address=", "--mode=", "--defs-version="):
            if tok.startswith(flag):
                val = tok[len(flag):]
                name = flag[:-1]
                if name == "--log":
                    _assert_safe_log_path(val)
                elif name == "--defs-version":
                    _validate_cli_string(name, val, MAX_DEFS_VERSION_BYTES)
                else:
                    _validate_cli_string(name, val, MAX_ARG_BYTES)
                break
        i += 1


def _scan(self, msg, fds):
    if not self.modes or self.modes[0] == "not-ready":
        self._close(fds)
        mode = self.next_mode() if self.modes else "not-ready"
        self._record({"member": "Scan", "mode": mode, "signature": msg.signature})
        return Message.new_error(msg, fb.ERR + "NotReady", "fake broker: the scan engine is still loading")
    return _orig_scan(self, msg, fds)


fb.FakeBroker._scan = _scan


def main(argv=None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        _validate_argv(args)
    except ValueError as exc:
        print(f"notready_broker: {exc}", file=sys.stderr)
        return 2
    return fb.main() if argv is None else fb.main(args)


if __name__ == "__main__":
    sys.exit(main())
