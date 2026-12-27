#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only offline security-environment preflight verifier (zero network, fail-closed).

Verifies required host runtime and test dependencies for the WCOS security suite
(schema ``wcos-security-env-preflight-v1``) and fails closed (exit 2) with exact
remediation hints when any dependency is missing or broken:

  1. yara_runtime            - python3-yara / libyara import + includes=False compile
  2. cpio_tool               - cpio binary on PATH (firewall guest initramfs build)
  3. busybox_static          - busybox binary on PATH (statically linked for initramfs)
  4. openssl_tool            - openssl binary on PATH (signing/key/cert helpers)
  5. compiled_yara_rules     - security/scanner-proto/rules/*.yar compile + sealed memfd
                               round-trip via precompiled_rules.py
  6. vendored_crate_inventory - license_inventory.py (125 vendored crates + 4 notices)
"""

from __future__ import annotations

import argparse
import hashlib
import errno
import json
import os
import re
import shutil
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import license_inventory as lic_inv  # noqa: E402
import precompiled_rules as pcr  # noqa: E402

SCHEMA = "wcos-security-env-preflight-v1"
RULES_REL = "security/scanner-proto/rules"

REMEDIATION_HINTS: dict[str, str] = {
    "yara_runtime": "Install python3-yara (libyara): sudo apt-get install -y python3-yara",
    "cpio_tool": "Install cpio for firewall guest initramfs builds: sudo apt-get install -y cpio",
    "busybox_static": "Install statically linked busybox: sudo apt-get install -y busybox-static",
    "openssl_tool": "Install OpenSSL CLI: sudo apt-get install -y openssl",
    "compiled_yara_rules": (
        "Ensure security/scanner-proto/rules/*.yar are valid YARA rules without include directives "
        "and python3-yara is installed: sudo apt-get install -y python3-yara"
    ),
    "vendored_crate_inventory": (
        "Run `python3 security/scanner-proto/license_inventory.py --json` to inspect missing "
        "or disallowed vendored crates and restore the offline vendor trees."
    ),
}


_USER_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _USER_PATH_RE.sub("/<user-dir>", str(text))
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


class EnvPreflightError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _parse_cli_path(raw: str | Path, label: str) -> Path:
    s = os.fspath(raw) if isinstance(raw, Path) else raw
    if not isinstance(s, str) or not s.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        raise EnvPreflightError(label, "refusing empty, whitespace-only, or control-char path")
    return Path(s)


def _check_safe_path(path: Path | str, label: str) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise EnvPreflightError(label, "refusing empty, whitespace-only, or control-char path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise EnvPreflightError(label, f"refusing '..' traversal: {_scrub_user_path(raw)}")
    slash_norm = re.sub(r"^/+", "/", raw) if raw.startswith("/") else raw
    for cand in (slash_norm, os.path.normpath(os.path.abspath(raw)), os.path.realpath(raw)):
        for bad in ("/dev", "/proc", "/sys"):
            if cand == bad or cand.startswith(bad + "/"):
                raise EnvPreflightError(label, f"refusing system path: {_scrub_user_path(cand)}")
    p = Path(os.path.abspath(raw))
    cur = Path(p.anchor)
    parts = p.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        if stat.S_ISLNK(st.st_mode):
            raise EnvPreflightError(label, f"refusing symlink component: {_scrub_user_path(cur)}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise EnvPreflightError(label, f"refusing special file component: {_scrub_user_path(cur)}")
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise EnvPreflightError(label, f"refusing non-directory ancestor: {_scrub_user_path(cur)}")
    return p


def _assert_writable_dir(path: Path | str, label: str = "output_dir") -> None:
    cur = os.path.abspath(os.fspath(path))
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise EnvPreflightError(label, f"refusing symlinked directory: {_scrub_user_path(cur)}")
            if not stat.S_ISDIR(st.st_mode):
                raise EnvPreflightError(label, f"refusing non-directory path: {_scrub_user_path(cur)}")
            if (st.st_mode & 0o222) == 0:
                raise EnvPreflightError(label, f"refusing read-only directory: {_scrub_user_path(cur)}")
            is_ro = False
            try:
                sv = os.statvfs(cur)
                flag = getattr(sv, "f_flag", None)
                if isinstance(flag, int) and bool(flag & getattr(os, "ST_RDONLY", 1)):
                    is_ro = True
            except OSError:
                pass
            if is_ro:
                raise EnvPreflightError(label, f"refusing read-only filesystem: {_scrub_user_path(cur)}")
            if not os.access(cur, os.W_OK | os.X_OK):
                raise EnvPreflightError(label, f"refusing unwritable directory: {_scrub_user_path(cur)}")
            return
        parent = os.path.dirname(cur)
        if parent == cur:
            return
        cur = parent


def _atomic_write_0600_json(out_path: Path, doc: dict[str, Any]) -> None:
    safe = _check_safe_path(out_path, "output_path")
    if safe.exists() and safe.is_dir():
        raise EnvPreflightError("output_path", f"refusing to overwrite directory: {_scrub_user_path(safe)}")
    parent = safe.parent
    _check_safe_path(parent, "output_dir")
    if not parent.is_dir():
        raise EnvPreflightError("output_dir", f"output directory does not exist: {_scrub_user_path(parent)}")
    _assert_writable_dir(parent, "output_dir")
    out_path = safe
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_name = str(parent / f".wcos-sec-env-{secrets.token_hex(6)}.tmp")
    wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(tmp_name, wflags, 0o600)
    except OSError as exc:
        raise EnvPreflightError("io", f"cannot create output file in {_scrub_user_path(parent)} (read-only or unwritable): {_scrub_user_path(exc)}") from None
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError as chmod_err:
            if chmod_err.errno not in (
                errno.EPERM,
                errno.EOPNOTSUPP,
                getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
                errno.EINVAL,
            ):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting preflight report")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(out_path))
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise EnvPreflightError("io", f"cannot write output file {_scrub_user_path(out_path)}: {_scrub_user_path(exc)}") from None
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _run_cmd(argv: list[str], timeout_s: float = 5.0) -> tuple[int, str]:
    try:
        cp = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        out = (cp.stdout or cp.stderr or "").strip()
        first_line = out.splitlines()[0].strip() if out else ""
        return cp.returncode, first_line
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)


def _elf_is_static(binary_path: str) -> bool:
    """Return True if ELF binary has no PT_INTERP program header (statically linked)."""
    if not isinstance(binary_path, str) or not binary_path or "\x00" in binary_path:
        return False
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(binary_path, flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
            os.close(fd)
            return False
    except OSError:
        os.close(fd)
        return False
    try:
        with os.fdopen(fd, "rb") as fh:
            hdr = fh.read(64)
            if len(hdr) < 64 or hdr[:4] != b"\x7fELF":
                return False
            ei_class = hdr[4]
            ei_data = hdr[5]
            endian = "little" if ei_data == 1 else "big"
            if ei_class == 2:  # 64-bit ELF
                e_phoff = int.from_bytes(hdr[32:40], endian)
                e_phentsize = int.from_bytes(hdr[54:56], endian)
                e_phnum = int.from_bytes(hdr[56:58], endian)
            elif ei_class == 1:  # 32-bit ELF
                e_phoff = int.from_bytes(hdr[28:32], endian)
                e_phentsize = int.from_bytes(hdr[42:44], endian)
                e_phnum = int.from_bytes(hdr[44:46], endian)
            else:
                return False
            if e_phentsize < 4 or e_phnum > 128:
                return False
            fh.seek(e_phoff)
            for _ in range(e_phnum):
                ph = fh.read(e_phentsize)
                if len(ph) < 4:
                    break
                p_type = int.from_bytes(ph[0:4], endian)
                if p_type == 3:  # PT_INTERP -> dynamically linked
                    return False
            return e_phnum > 0
    except OSError:
        return False


def check_yara_runtime(yara_mod: Any = None) -> dict[str, Any]:
    """Check python3-yara / libyara availability and includes=False rule compilation."""
    mod = pcr.yara if yara_mod is None else yara_mod
    if mod is None or mod is False:
        return {
            "passed": False,
            "installed": False,
            "version": None,
            "error": "python3-yara (yara module) is not installed",
            "remediation": REMEDIATION_HINTS["yara_runtime"],
        }
    try:
        rules = mod.compile(source='rule wcos_env_probe { strings: $a = "WCOS_PROBE" condition: $a }', includes=False)
        hits = rules.match(data=b"WCOS_PROBE")
        if not hits:
            return {
                "passed": False,
                "installed": True,
                "version": getattr(mod, "__version__", "unknown"),
                "error": "yara compile/match self-check returned 0 matches",
                "remediation": REMEDIATION_HINTS["yara_runtime"],
            }
        return {
            "passed": True,
            "installed": True,
            "version": str(getattr(mod, "__version__", "unknown")),
            "error": None,
            "remediation": None,
        }
    except Exception as exc:
        return {
            "passed": False,
            "installed": True,
            "version": getattr(mod, "__version__", None),
            "error": f"yara runtime self-check failed: {exc}",
            "remediation": REMEDIATION_HINTS["yara_runtime"],
        }


def check_binary_tool(
    check_name: str,
    binary: str,
    version_args: list[str],
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[[list[str]], tuple[int, str]] = _run_cmd,
    require_static: bool = False,
    static_fn: Callable[[str], bool] = _elf_is_static,
) -> dict[str, Any]:
    """Check that a required host CLI binary exists, runs, and optionally is statically linked."""
    found = which_fn(binary)
    if not found:
        return {
            "passed": False,
            "installed": False,
            "path": None,
            "version": None,
            "static": False if require_static else None,
            "error": f"required binary not found on PATH: {binary}",
            "remediation": REMEDIATION_HINTS[check_name],
        }
    rc, ver = run_fn([found, *version_args])
    if rc != 0:
        return {
            "passed": False,
            "installed": True,
            "path": found,
            "version": ver or None,
            "static": False if require_static else None,
            "error": f"{binary} exited {rc}: {ver}",
            "remediation": REMEDIATION_HINTS[check_name],
        }
    if require_static:
        is_static = bool(static_fn(found))
        if not is_static:
            return {
                "passed": False,
                "installed": True,
                "path": found,
                "version": ver or None,
                "static": False,
                "error": f"{found} is dynamically linked; initramfs staging requires busybox-static",
                "remediation": REMEDIATION_HINTS[check_name],
            }
        return {
            "passed": True,
            "installed": True,
            "path": found,
            "version": ver or None,
            "static": True,
            "error": None,
            "remediation": None,
        }
    return {
        "passed": True,
        "installed": True,
        "path": found,
        "version": ver or None,
        "static": None,
        "error": None,
        "remediation": None,
    }


def check_compiled_yara_rules(repo_root: Path, yara_mod: Any = None) -> dict[str, Any]:
    """Verify security/scanner-proto/rules/*.yar compile cleanly and round-trip via sealed memfd."""
    rules_dir = repo_root / RULES_REL
    if not rules_dir.is_dir() or rules_dir.is_symlink():
        return {
            "passed": False,
            "rule_files": 0,
            "memfd_roundtrip_ok": False,
            "error": f"rules directory missing or symlinked: {RULES_REL}",
            "remediation": REMEDIATION_HINTS["compiled_yara_rules"],
        }

    yar_files = sorted(
        p for p in rules_dir.iterdir()
        if p.is_file() and not p.is_symlink() and p.suffix in (".yar", ".yara")
    )
    if not yar_files:
        return {
            "passed": False,
            "rule_files": 0,
            "memfd_roundtrip_ok": False,
            "error": f"no .yar/.yara rule files found under {RULES_REL}",
            "remediation": REMEDIATION_HINTS["compiled_yara_rules"],
        }

    mod = pcr.yara if yara_mod is None else yara_mod
    if mod is None or mod is False:
        return {
            "passed": False,
            "rule_files": len(yar_files),
            "memfd_roundtrip_ok": False,
            "error": "cannot compile YARA rules: python3-yara is not installed",
            "remediation": REMEDIATION_HINTS["compiled_yara_rules"],
        }

    filepaths = {p.stem: str(p) for p in yar_files}
    try:
        compiled = mod.compile(filepaths=filepaths, includes=False)
        with tempfile.TemporaryDirectory(prefix="wcos-env-yara-") as td:
            bin_path = os.path.join(td, "rules.bin")
            compiled.save(bin_path)
            raw = Path(bin_path).read_bytes()
            raw_sha = hashlib.sha256(raw).hexdigest()
            fd = pcr.copy_rules_to_sealed_memfd(td, {"size": len(raw), "sha256": raw_sha})
            try:
                pcr.verify_memfd_seals(fd)
                rule_count = sum(1 for _ in compiled)
                reloaded = pcr.load_rules_from_memfd(fd, rule_count)
                if reloaded is None:
                    raise RuntimeError("load_rules_from_memfd returned None")
            finally:
                os.close(fd)
        return {
            "passed": True,
            "rule_files": len(yar_files),
            "compiled_bytes": len(raw),
            "memfd_roundtrip_ok": True,
            "error": None,
            "remediation": None,
        }
    except Exception as exc:
        return {
            "passed": False,
            "rule_files": len(yar_files),
            "memfd_roundtrip_ok": False,
            "error": f"YARA rules compile/memfd round-trip failed: {exc}",
            "remediation": REMEDIATION_HINTS["compiled_yara_rules"],
        }


def check_vendored_crate_inventory(repo_root: Path) -> dict[str, Any]:
    """Chain license_inventory.py to verify all vendored Rust crates and bundled notices."""
    inv = lic_inv.run_license_inventory(repo_root)
    checks = inv.get("checks", {})
    vc = checks.get("vendored_crates", {})
    bn = checks.get("bundled_notices", {})
    findings = list(vc.get("findings", [])) + list(bn.get("findings", []))
    ok = bool(inv.get("passed")) and len(findings) == 0
    return {
        "passed": ok,
        "vendored_crate_count": int(vc.get("total_vendored_crates", 0)),
        "bundled_notice_components": len(bn.get("components", [])),
        "finding_count": len(findings),
        "error": None if ok else f"license_inventory failed with {len(findings)} finding(s)",
        "remediation": None if ok else REMEDIATION_HINTS["vendored_crate_inventory"],
    }


def check_optional_tools(
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> dict[str, Any]:
    """Report optional host security tools honestly without failing closed."""
    specs = {
        "gitleaks": "Install gitleaks for full git-history secret scanning (required before public release).",
        "nft": "Install nftables (`sudo apt-get install -y nftables`) for local nft -c ruleset syntax checks.",
    }
    out: dict[str, Any] = {}
    for name, hint in specs.items():
        path = which_fn(name)
        out[name] = {
            "installed": path is not None,
            "path": path,
            "remediation": None if path is not None else hint,
        }
    return out


def run_security_env_preflight(
    repo_root: Path,
    *,
    yara_mod: Any = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[[list[str]], tuple[int, str]] = _run_cmd,
    static_fn: Callable[[str], bool] = _elf_is_static,
) -> dict[str, Any]:
    """Run all required host-only security-environment preflight checks."""
    root = _check_safe_path(repo_root, "repo_root")
    if not root.is_dir():
        raise EnvPreflightError("repo_root", f"repo root is not a directory: {_scrub_user_path(root)}")
    checks = {
        "yara_runtime": check_yara_runtime(yara_mod=yara_mod),
        "cpio_tool": check_binary_tool("cpio_tool", "cpio", ["--version"], which_fn=which_fn, run_fn=run_fn),
        "busybox_static": check_binary_tool(
            "busybox_static",
            "busybox",
            ["--help"],
            which_fn=which_fn,
            run_fn=run_fn,
            require_static=True,
            static_fn=static_fn,
        ),
        "openssl_tool": check_binary_tool("openssl_tool", "openssl", ["version"], which_fn=which_fn, run_fn=run_fn),
        "compiled_yara_rules": check_compiled_yara_rules(root, yara_mod=yara_mod),
        "vendored_crate_inventory": check_vendored_crate_inventory(root),
    }
    failing = [name for name, res in checks.items() if not res.get("passed")]
    remediation = [
        {"check": name, "error": str(checks[name].get("error", "")), "hint": str(checks[name].get("remediation", ""))}
        for name in failing
    ]
    return {
        "schema": SCHEMA,
        "offline_only": True,
        "telemetry_enabled": False,
        "passed": len(failing) == 0,
        "failing_checks": failing,
        "remediation": remediation,
        "checks": checks,
        "optional_tools": check_optional_tools(which_fn=which_fn),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="WCOS host-only offline security-environment preflight verifier"
    )
    ap.add_argument(
        "--repo-root",
        default=str(HERE.parent.parent),
        help="Repository root directory (default: auto-detected)",
    )
    ap.add_argument("--out", default=None, help="Optional atomic 0600 JSON output path")
    ap.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    os.umask(0o077)
    args = ap.parse_args(argv)

    try:
        report = run_security_env_preflight(_parse_cli_path(args.repo_root, "repo_root"))
        if args.out is not None:
            _atomic_write_0600_json(_parse_cli_path(args.out, "output_path"), report)
    except (EnvPreflightError, OSError, ValueError) as exc:
        print(f"security-env-preflight: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(
            f"security-env-preflight: {status} "
            f"(passed={report['passed']} failing={len(report['failing_checks'])})"
        )
        for item in report["remediation"]:
            print(f"  - {item['check']}: {item['error']} | fix: {item['hint']}", file=sys.stderr)

    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
